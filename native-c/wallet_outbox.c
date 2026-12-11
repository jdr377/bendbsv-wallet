#define _POSIX_C_SOURCE 200809L
#include "wallet_action_impl.h"
#include "wallet_outbox.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

enum { POLL_MS = 1000, BROADCAST_TIMEOUT_MS = 5000, MAX_RETRY_SECONDS = 300 };
enum { RETRYING, DELIVERED, FAILED_ATTEMPT };

typedef struct {
    uint8_t status;
    uint32_t attempts;
    uint64_t retry_at;
} delivery_state;

static delivery_state delivery_get(const wallet_snapshot *snapshot, bytes txid) {
    reader r = {.rest = wallet_record(snapshot, RECORD_DELIVERY, txid)};
    if (!r.rest.n) return (delivery_state){0};
    delivery_state status;
    status.status = (uint8_t)read_le(&r, 1);
    status.attempts = (uint32_t)read_le(&r, 4);
    status.retry_at = read_le(&r, 8);
    if (!done(&r) || status.status > FAILED_ATTEMPT) return (delivery_state){0};
    return status;
}

bool wallet_delivery_state_get(const wallet_snapshot *snapshot, bytes txid, wallet_delivery_state *out) {
    *out = (wallet_delivery_state){0};
    if (!wallet_record(snapshot, RECORD_DELIVERY, txid).p) return false;
    delivery_state state = delivery_get(snapshot, txid);
    out->status = state.status;
    out->attempts = state.attempts;
    out->retry_at = state.retry_at;
    return true;
}

static bool delivery_set(wallet_snapshot *snapshot, bytes txid, delivery_state state) {
    uint8_t raw[13];
    writer w = {.p = raw, .cap = sizeof raw};
    le(&w, state.status, 1);
    le(&w, state.attempts, 4);
    le(&w, state.retry_at, 8);
    wallet_snapshot_remove(snapshot, RECORD_DELIVERY, txid);
    return wallet_snapshot_record(snapshot, RECORD_DELIVERY, txid, slice(raw, w.n));
}

static void display_txid(bytes txid, char display[65]) {
    for (size_t i = 0; i < 32; ++i) snprintf(display + 2 * i, 3, "%02x", txid.p[31 - i]);
}

static bool verified_transmission(wallet_actions *wallet, const wallet_snapshot *s, bytes txid, bytes raw) {
    uint8_t id[32];
    size_t hash_size;
    if (bendbsv_session_hash(wallet->engine, BENDBSV_HASH_HASH256, raw.p, raw.n, id, sizeof id, &hash_size) != BENDBSV_OK ||
        hash_size != sizeof id || !same(txid, slice(id, sizeof id))) return false;
    reader retained = {.rest = wallet_record(s, RECORD_FUNDING, txid)};
    bytes atomic = take(&retained, (size_t)read_le(&retained, 4));
    bendbsv_canonical_header headers[BENDBSV_MAX_HEADERS];
    bendbsv_sparse_spv_options options;
    bendbsv_result result;
    return !retained.bad && atomic.n && action_headers(wallet, atomic, BENDBSV_ATOMIC_BEEF, &options, headers) &&
        bendbsv_session_verify_spv_at_heights(wallet->engine, atomic.p, atomic.n, &options, &result) == BENDBSV_OK &&
        same(txid, slice(result.txid, 32));
}

static pid_t broadcast(const char *program, char txid[65], bytes raw) {
    FILE *input = tmpfile();
    if (!input) return -1;
    if (fwrite(raw.p, 1, raw.n, input) != raw.n || fflush(input) || fseek(input, 0, SEEK_SET)) {
        fclose(input);
        return -1;
    }
    posix_spawn_file_actions_t actions;
    if (posix_spawn_file_actions_init(&actions)) {
        fclose(input);
        return -1;
    }
    posix_spawnattr_t attr;
    if (posix_spawnattr_init(&attr)) {
        posix_spawn_file_actions_destroy(&actions);
        fclose(input);
        return -1;
    }
    int error = posix_spawn_file_actions_adddup2(&actions, fileno(input), STDIN_FILENO);
    if (!error && fileno(input) != STDIN_FILENO) error = posix_spawn_file_actions_addclose(&actions, fileno(input));
    if (!error) error = posix_spawn_file_actions_addopen(&actions, STDOUT_FILENO, "/dev/null", O_WRONLY, 0);
    if (!error) error = posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETPGROUP);
    if (!error) error = posix_spawnattr_setpgroup(&attr, 0);
    char *const argv[] = {(char *)program, txid, NULL};
    pid_t child;
    if (!error) error = posix_spawn(&child, program, &actions, &attr, argv, environ);
    posix_spawnattr_destroy(&attr);
    posix_spawn_file_actions_destroy(&actions);
    fclose(input);
    return error ? -1 : child;
}

static bool has_queued_parent(wallet_actions *wallet, const wallet_snapshot *s, bytes raw) {
    uint8_t points[BENDBSV_MAX_BUILD_SOURCES * 36];
    size_t len;
    if (bendbsv_session_tx_input_outpoints(wallet->engine, raw.p, raw.n, points, sizeof points, &len) != BENDBSV_OK ||
        !len || len % 36) return false;  /* Full verification handles malformed transactions. */
    for (size_t i = 0; i < len; i += 36) {
        bytes parent = slice(points + i, 32);
        if (wallet_record(s, RECORD_OUTBOX, parent).p && delivery_get(s, parent).status != DELIVERED) return true;
    }
    return false;
}

static bool process_item(wallet_actions *wallet, wallet_snapshot *s, wallet_delivery *delivery, bytes txid, bytes raw) {
    char display[65];
    display_txid(txid, display);
    uint8_t key[32];
    memcpy(key, txid.p, sizeof key);
    txid = slice(key, sizeof key);
    delivery_state state = delivery_get(s, txid);
    if (state.attempts < UINT32_MAX) ++state.attempts;
    unsigned delay = 1u << (state.attempts > 9 ? 9 : state.attempts);
    if (delay <= BROADCAST_TIMEOUT_MS / 1000) delay = BROADCAST_TIMEOUT_MS / 1000 + 1;
    if (delay > MAX_RETRY_SECONDS) delay = MAX_RETRY_SECONDS;
    state.retry_at = (uint64_t)time(NULL) + delay;

    // Copy the record before writing retry metadata, which can move the snapshot's records.
    uint8_t saved[BENDBSV_MAX_RAW_BYTES];
    if (!raw.n || raw.n > sizeof saved) return false;
    memcpy(saved, raw.p, raw.n);
    raw = slice(saved, raw.n);
    bool verified = verified_transmission(wallet, s, txid, raw);
    state.status = verified ? RETRYING : FAILED_ATTEMPT;

    // Persist the retry schedule before starting the external effect. An interrupted attempt
    // sends the exact same bytes after restart, even if the peer accepted the first submission.
    if (!delivery_set(s, txid, state) || !wallet_snapshot_commit(wallet->directory, s)) return false;
    if (verified) {
        delivery->child = broadcast(delivery->program, display, raw);
        if (delivery->child > 0) {
            delivery->deadline = wallet_now_ms() + BROADCAST_TIMEOUT_MS;
            memcpy(delivery->txid, key, sizeof key);
        } else {
            state.status = FAILED_ATTEMPT;
            return delivery_set(s, txid, state) && wallet_snapshot_commit(wallet->directory, s);
        }
    }
    return true;
}

static bool finish_broadcast(wallet_actions *wallet, wallet_delivery *delivery) {
    if (delivery->child <= 0) return true;
    int status;
    pid_t child = waitpid(delivery->child, &status, WNOHANG);
    if (child < 0 && errno == EINTR) return false;
    if (child == 0) {
        if (wallet_now_ms() >= delivery->deadline) kill(-delivery->child, SIGKILL);
        return false;
    }
    delivery->child = 0;
    bool accepted = child > 0 && WIFEXITED(status) && !WEXITSTATUS(status);
    wallet_snapshot s = {0};
    bytes txid = slice(delivery->txid, sizeof delivery->txid);
    if (wallet_snapshot_load(wallet->directory, &s)) {
        delivery_state state = delivery_get(&s, txid);
        state.status = accepted ? DELIVERED : FAILED_ATTEMPT;
        if (accepted) state.retry_at = 0;
        if (delivery_set(&s, txid, state) && wallet_snapshot_commit(wallet->directory, &s)) {
            wallet_snapshot_free(&s);
            return true;
        }
    }
    wallet_snapshot_free(&s);
    fprintf(stderr, "Could not commit the broadcaster acknowledgement. The outbox will retry.\n");
    return true;
}

void wallet_deliver(wallet_actions *wallet, wallet_delivery *delivery, const wallet_discovery *discovery) {
    if (!delivery->program || !finish_broadcast(wallet, delivery) || wallet_now_ms() < delivery->poll_after) return;
    delivery->poll_after = wallet_now_ms() + POLL_MS;
    wallet_snapshot s = {0};
    if (!wallet_snapshot_load(wallet->directory, &s)) {
        fprintf(stderr, "Could not load the native outbox.\n");
        return;
    }
    s.dirty = false;
    if (!wallet_reconcile(wallet, &s) || !wallet_snapshot_commit(wallet->directory, &s)) {
        wallet_snapshot_free(&s);
        return;
    }
    reader r = {.rest = slice(s.records, s.records_len)};
    uint64_t now = (uint64_t)time(NULL);
    while (r.rest.n && !r.bad) {
        uint8_t type;
        bytes txid;
        bytes raw = wallet_record_next(&r, &type, &txid);
        if (r.bad || type != RECORD_OUTBOX || txid.n != 32) continue;
        delivery_state state = delivery_get(&s, txid);
        if (wallet_record(&s, RECORD_HELD_OWNER, txid).p || state.status == DELIVERED || state.retry_at > now || has_queued_parent(wallet, &s, raw) || wallet_conflicting_spend(wallet, &s, raw, txid)) continue;
        if (!wallet_discovery_ready(wallet, discovery)) break;
        if (!process_item(wallet, &s, delivery, txid, raw)) {
            fprintf(stderr, "Could not commit native delivery state.\n");
        }
        break;
    }
    wallet_snapshot_free(&s);
}

bool wallet_delivery_results(int directory, const wallet_delivery *delivery, const wallet_review *review,
                             uint8_t *response) {
    wallet_snapshot state = {0};
    if (!wallet_snapshot_load(directory, &state)) return false;
    bool finished = true;
    for (size_t i = 0; i < review->publication_count; ++i) {
        bytes id = slice(review->publications[i], 32);
        delivery_state item = delivery_get(&state, id);
        uint8_t status = item.status == DELIVERED ? 1 :
            item.status == FAILED_ATTEMPT || !delivery->program ? 3 : 2;
        if (status == 2) finished = false;
        response[review->status_offsets[i]] = status;
    }
    wallet_snapshot_free(&state);
    return finished;
}

int native_wallet_queue(int dir, bool status) {
    wallet_snapshot s = {0};
    if (!wallet_snapshot_load(dir, &s)) return 1;
    reader r = {.rest = slice(s.records, s.records_len)};
    while (r.rest.n && !r.bad) {
        bytes txid;
        uint8_t type;
        bytes raw = wallet_record_next(&r, &type, &txid);
        if (r.bad || type != RECORD_OUTBOX || txid.n != 32) continue;
        delivery_state delivery = delivery_get(&s, txid);
        char display[65];
        display_txid(txid, display);
        bool held = wallet_record(&s, RECORD_HELD_OWNER, txid).p;
        if (status) {
            printf("%s %s %u %llu\n", display,
                held ? "held" : delivery.status == DELIVERED ? "delivered" : delivery.attempts ? "retrying" : "queued",
                delivery.attempts, (unsigned long long)delivery.retry_at);
        } else if (!held && delivery.status != DELIVERED) {
            printf("%s ", display);
            for (size_t i = 0; i < raw.n; ++i) printf("%02x", raw.p[i]);
            putchar('\n');
        }
    }
    int rc = r.bad || ferror(stdout);
    wallet_snapshot_free(&s);
    return rc;
}
