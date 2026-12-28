#define _POSIX_C_SOURCE 200809L
#include "wallet_action_impl.h"
#include "wallet_chain.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;
enum { DISCOVERY_POLL_MS = 5000, DISCOVERY_DEADLINE_MS = 5000, DISCOVERY_CAP = 512 * 1024 };

static bool same_tip(wallet_actions *wallet, uint64_t height, const uint8_t id[32]) {
    uint64_t current;
    uint8_t anchor[32];
    return wallet->tip(wallet->context, &current, anchor) && current == height && !memcmp(id, anchor, 32);
}

static int header_order(const void *left, const void *right) {
    const bendbsv_canonical_header *a = left, *b = right;
    return (a->height > b->height) - (a->height < b->height);
}

static bool retain_height(bendbsv_canonical_header headers[BENDBSV_MAX_HEADERS], size_t *count,
                          uint64_t tip, bytes observation, size_t offset) {
    if (!observation.p) return true;
    if (observation.n != offset + 40) return false;
    reader r = {.rest = slice(observation.p + offset, 8)};
    uint64_t height = read_le(&r, 8);
    if (height > tip) return true;
    for (size_t i = 0; i < *count; ++i) if (headers[i].height == height) return true;
    if (*count == BENDBSV_MAX_HEADERS) return false;
    headers[(*count)++].height = height;
    return true;
}

/* Chain.reconcile changes output observations independently. Give Bend a WST
 * containing only these rows, keeping the original drafts and held IDs once. */
static bool reconcile_rows(wallet_actions *wallet, const wallet_output *outputs,
                           size_t count, uint64_t tip, writer *result) {
    bendbsv_canonical_header headers[BENDBSV_MAX_HEADERS];
    size_t heights = 0;
    bool observed = false;
    for (size_t i = 0; i < count; ++i) {
        observed |= outputs[i].funding_observed || outputs[i].spending_observed;
        if (!retain_height(headers, &heights, tip, outputs[i].funding, 0) ||
            !retain_height(headers, &heights, tip, outputs[i].spending, 32)) return false;
    }
    /* A batch with no observations is WST1 and cannot change. Heights
     * alone are insufficient here: observations above tip must detach. */
    if (!observed) {
        for (size_t i = 0; i < count; ++i) put(result, outputs[i].encoded);
        return !result->bad;
    }
    qsort(headers, heights, sizeof *headers, header_order);
    for (size_t i = 0; i < heights; ++i) {
        bendbsv_canonical_header *header = &headers[i];
        size_t len;
        if (!wallet->header(wallet->context, header->height, header->header) ||
            bendbsv_session_hash(wallet->engine, BENDBSV_HASH_HASH256, header->header, 80,
                header->id, sizeof header->id, &len) != BENDBSV_OK || len != 32) return false;
    }
    uint8_t *batch = malloc(BENDBSV_MAX_REPLY_BYTES);
    uint8_t *next = malloc(BENDBSV_MAX_REPLY_BYTES);
    if (!batch || !next) { free(batch); free(next); return false; }
    writer w = {.p = batch, .cap = BENDBSV_MAX_REPLY_BYTES};
    put(&w, slice("WST", 3));
    le(&w, 2, 1);
    le(&w, 0, 4); /* no drafts or released transactions */
    le(&w, count, 2);
    size_t prefix = w.n;
    for (size_t i = 0; i < count; ++i) put(&w, outputs[i].encoded);
    le(&w, 0, 2); /* no held IDs */
    size_t len;
    bool ok = !w.bad && bendbsv_session_wallet_reconcile_chain(wallet->engine, batch, w.n, tip,
            headers, heights, next, BENDBSV_MAX_REPLY_BYTES, &len) == BENDBSV_OK &&
        len >= prefix + 2 && !memcmp(next, batch, 3) && (next[3] == 1 || next[3] == 2) &&
        !memcmp(next + 4, batch + 4, prefix - 4) && !next[len - 2] && !next[len - 1];
    if (ok) {
        if (next[3] == 2) result->p[3] = 2;
        put(result, slice(next + prefix, len - prefix - 2));
        ok = !result->bad;
    }
    free(batch);
    free(next);
    return ok;
}

bool wallet_reconcile(wallet_actions *wallet, wallet_snapshot *s) {
    wallet_output outputs[MAX_OUTPUTS];
    size_t count;
    if (!wallet_outputs(slice(s->state, s->state_len), outputs, MAX_OUTPUTS, &count, NULL, (bytes){0})) return false;
    if (s->state[3] == 1 || !count) return true;
    uint64_t tip;
    uint8_t id[32];
    if (!wallet->tip(wallet->context, &tip, id)) return false;

    uint8_t *next = malloc(BENDBSV_MAX_REPLY_BYTES);
    if (!next) return false;
    writer result = {.p = next, .cap = BENDBSV_MAX_REPLY_BYTES};
    put(&result, slice(s->state, (size_t)(outputs[0].encoded.p - s->state)));
    next[3] = 1; /* upgraded if any batch retains observations */
    /* Each output can cite both a funding height and a spending height. */
    const size_t limit = BENDBSV_MAX_HEADERS / 2;
    bool ok = true;
    for (size_t i = 0; i < count; i += limit) {
        size_t n = count - i < limit ? count - i : limit;
        if (!reconcile_rows(wallet, outputs + i, n, tip, &result)) { ok = false; break; }
    }
    if (ok) {
        bytes last = outputs[count - 1].encoded;
        const uint8_t *suffix = last.p + last.n;
        put(&result, slice(suffix, (size_t)(s->state + s->state_len - suffix)));
        if (result.bad || !same_tip(wallet, tip, id)) ok = false;
        else {
            bytes state = slice(next, result.n);
            ok = same(state, slice(s->state, s->state_len)) || wallet_snapshot_state(s, state);
        }
    }
    free(next);
    return ok;
}

static bool apply_reports(wallet_actions *wallet, wallet_discovery *d, bytes response) {
    wallet_snapshot s = {0};
    if (!wallet_snapshot_load(wallet->directory, &s)) return false;
    s.dirty = false;
    bool ok = same_tip(wallet, d->height, d->tip) && wallet_reconcile(wallet, &s);
    reader reports = {.rest = response};
    uint8_t *next = malloc(BENDBSV_MAX_REPLY_BYTES);
    bendbsv_canonical_header headers[BENDBSV_MAX_HEADERS];
    if (!next) ok = false;
    while (ok && reports.rest.n && !reports.bad) {
        size_t width = (size_t)read_le(&reports, 4);
        if (!width || width > BENDBSV_MAX_RECEIPT_BYTES) { reports.bad = true; break; }
        bytes atomic = take(&reports, width);
        bendbsv_sparse_spv_options opts;
        if (!atomic.n || !action_headers(wallet, atomic, BENDBSV_ATOMIC_BEEF, &opts, headers)) continue;
        if (headers[opts.header_count - 1].height > d->height) continue;
        size_t len;
        if (bendbsv_session_wallet_observe_mined(wallet->engine, s.state, s.state_len,
                atomic.p, atomic.n, &opts, next, BENDBSV_MAX_REPLY_BYTES, &len) != BENDBSV_OK) continue;
        bytes state = slice(next, len);
        if (!same(state, slice(s.state, s.state_len))) ok = wallet_snapshot_state(&s, state);
    }
    free(next);
    ok = ok && done(&reports) && same_tip(wallet, d->height, d->tip) && wallet_snapshot_commit(wallet->directory, &s);
    wallet_snapshot_free(&s);
    return ok;
}

static pid_t start_discovery(const char *program, FILE *input, int *read_fd) {
    int pipe_fds[2];
    if (pipe(pipe_fds)) return -1;
    if (fcntl(pipe_fds[0], F_SETFL, O_NONBLOCK) < 0 || fcntl(pipe_fds[0], F_SETFD, FD_CLOEXEC) < 0 ||
        fcntl(pipe_fds[1], F_SETFD, FD_CLOEXEC) < 0) {
        close(pipe_fds[0]); close(pipe_fds[1]); return -1;
    }
    posix_spawn_file_actions_t actions;
    int error = posix_spawn_file_actions_init(&actions);
    pid_t pid = -1;
    if (!error) {
        error = posix_spawn_file_actions_adddup2(&actions, fileno(input), STDIN_FILENO);
        if (!error) error = posix_spawn_file_actions_adddup2(&actions, pipe_fds[1], STDOUT_FILENO);
        if (!error && fileno(input) > STDERR_FILENO)
            error = posix_spawn_file_actions_addclose(&actions, fileno(input));
        if (!error) {
            posix_spawnattr_t attr;
            error = posix_spawnattr_init(&attr);
            if (!error) {
                error = posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETPGROUP);
                if (!error) error = posix_spawnattr_setpgroup(&attr, 0);
                char *const argv[] = {(char *)program, NULL};
                if (!error) error = posix_spawn(&pid, program, &actions, &attr, argv, environ);
                posix_spawnattr_destroy(&attr);
            }
        }
        posix_spawn_file_actions_destroy(&actions);
    }
    close(pipe_fds[1]);
    if (error) { close(pipe_fds[0]); return -1; }
    *read_fd = pipe_fds[0];
    return pid;
}

static void launch(wallet_actions *wallet, wallet_discovery *d) {
    wallet_snapshot s = {0};
    wallet_output outputs[MAX_OUTPUTS];
    size_t count;
    if (!wallet_snapshot_load(wallet->directory, &s)) return;
    s.dirty = false;
    bool ready = wallet_reconcile(wallet, &s) && wallet_snapshot_commit(wallet->directory, &s) &&
        wallet_outputs(slice(s.state, s.state_len), outputs, MAX_OUTPUTS, &count, NULL, (bytes){0});
    if (d->program && ready) ready = wallet->tip(wallet->context, &d->height, d->tip);
    if (d->program && ready && !count) d->synced = true;
    if (d->program && ready && count) {
        FILE *input = tmpfile();
        if (input) {
            for (size_t i = 0; i < count; ++i) {
                bytes point = outputs[i].point;
                for (size_t j = 32; j; --j) fprintf(input, "%02x", point.p[j - 1]);
                reader index = {.rest = slice(point.p + 32, 4)};
                fprintf(input, ".%u\n", (unsigned)read_le(&index, 4));
            }
            d->len = 0;
            if (!ferror(input) && !fflush(input) && !fseek(input, 0, SEEK_SET)) {
                d->reply = malloc(DISCOVERY_CAP + 1);
                if (d->reply) d->child = start_discovery(d->program, input, &d->fd);
                if (d->child > 0) d->deadline = wallet_now_ms() + DISCOVERY_DEADLINE_MS;
                else { free(d->reply); d->reply = NULL; }
            }
            fclose(input);
        }
    }
    wallet_snapshot_free(&s);
}

static ssize_t read_discovery(wallet_discovery *d) {
    while (d->len <= DISCOVERY_CAP) {
        ssize_t n = read(d->fd, d->reply + d->len, DISCOVERY_CAP + 1 - d->len);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return n;
        d->len += (size_t)n;
    }
    errno = EOVERFLOW;
    return -1;
}

static void collect(wallet_actions *wallet, wallet_discovery *d) {
    ssize_t n = read_discovery(d);
    bool invalid = wallet_now_ms() >= d->deadline ||
        (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK);
    if (invalid) kill(-d->child, SIGKILL);
    int status;
    pid_t result = waitpid(d->child, &status, WNOHANG);
    if (!result || (result < 0 && errno == EINTR)) return;
    // The child can write and exit after the first nonblocking read.
    if (!invalid && result == d->child && WIFEXITED(status) && !WEXITSTATUS(status) &&
        (n == 0 || read_discovery(d) == 0)) {
        d->synced = apply_reports(wallet, d, slice(d->reply, d->len));
    }
    close(d->fd);
    free(d->reply);
    d->reply = NULL;
    d->child = 0;
}

void wallet_discover(wallet_actions *wallet, wallet_discovery *d) {
    if (d->child > 0) { collect(wallet, d); return; }
    uint64_t now = wallet_now_ms();
    if (now < d->next_poll) return;
    d->next_poll = now + DISCOVERY_POLL_MS;
    d->synced = false;
    launch(wallet, d);
}

bool wallet_discovery_ready(wallet_actions *wallet, const wallet_discovery *d) {
    return !d->program || (d->synced && same_tip(wallet, d->height, d->tip));
}

typedef struct {
    bytes raw;
    uint8_t txid[32];
    bool has_txid;
} local_ancestor;

bool wallet_conflicting_spend(wallet_actions *wallet, const wallet_snapshot *s, bytes raw, bytes txid) {
    wallet_output rows[MAX_OUTPUTS];
    size_t count;
    if (!wallet_outputs(slice(s->state, s->state_len), rows, MAX_OUTPUTS, &count, NULL, (bytes){0})) return true;
    bool has_spending = false;
    for (size_t i = 0; i < count; ++i) if (rows[i].spending.p) has_spending = true;
    if (!has_spending) return false;

    local_ancestor queue[MAX_OUTPUTS] = {{.raw = raw, .has_txid = txid.n == 32}};
    if (queue[0].has_txid) memcpy(queue[0].txid, txid.p, 32);
    size_t pending = 1;
    for (size_t next = 0; next < pending; ++next) {
        const local_ancestor *item = &queue[next];
        uint8_t points[BENDBSV_MAX_BUILD_SOURCES * 36];
        size_t point_len;
        if (bendbsv_session_tx_input_outpoints(wallet->engine, item->raw.p, item->raw.n,
                points, sizeof points, &point_len) != BENDBSV_OK || !point_len || point_len % 36) return true;
        for (size_t j = 0; j < point_len; j += 36) {
            bytes point = slice(points + j, 36);
            for (size_t i = 0; i < count; ++i) {
                if (rows[i].spending.p && same(rows[i].point, point) &&
                    (rows[i].spending.n != 72 || !item->has_txid || memcmp(item->txid, rows[i].spending.p, 32))) return true;
            }
            bytes parent = slice(point.p, 32);
            bytes parent_raw = wallet_record(s, RECORD_OUTBOX, parent);
            if (!parent_raw.p) continue;
            size_t found = 0;
            while (found < pending && (!queue[found].has_txid || memcmp(queue[found].txid, parent.p, 32))) ++found;
            if (found < pending) continue;
            if (pending == MAX_OUTPUTS) return true;

            queue[pending] = (local_ancestor){.raw = parent_raw, .has_txid = true};
            memcpy(queue[pending++].txid, parent.p, 32);
        }
    }
    return false;
}
