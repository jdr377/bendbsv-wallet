#include "wallet_chain.h"
#include "wallet_state.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>

typedef struct { unsigned reads, tips; bool reorg, shorter; } archive;

static bool header(void *ctx, uint64_t height, uint8_t raw[80]) {
    archive *a = ctx;
    assert(height == ++a->reads);
    memset(raw, 0, 80);
    return true;
}

static bool tip(void *ctx, uint64_t *height, uint8_t id[32]) {
    archive *a = ctx;
    *height = a->shorter ? 200 : 300;
    memset(id, a->reorg && a->tips ? 1 : 0, 32);
    ++a->tips;
    return true;
}

int main(int argc, char **argv) {
    assert(argc == 3);
    archive a = {.reorg = true};
    wallet_actions wallet = {.context = &a, .header = header, .tip = tip};
    assert(bendbsv_session_open(argv[1], argv[2], 5000, &wallet.engine) == BENDBSV_OK);
    uint8_t raw[80] = {0}, id[32], stale[32] = {1};
    size_t len;
    assert(bendbsv_session_hash(wallet.engine, BENDBSV_HASH_HASH256, raw, sizeof raw,
                                id, sizeof id, &len) == BENDBSV_OK && len == 32);
    /* 257 distinct heights. Only the final row still matches the archive. */
    enum { rows = BENDBSV_MAX_HEADERS + 1 };
    uint8_t *state = malloc(BENDBSV_MAX_REPLY_BYTES);
    assert(state != NULL);
    writer w = {.p = state, .cap = BENDBSV_MAX_REPLY_BYTES};
    put(&w, slice("WST\2", 4));
    le(&w, 0, 4);
    le(&w, rows, 2);
    for (unsigned i = 1; i <= rows; ++i) {
        put(&w, slice(id, 32));
        le(&w, i, 4);
        le(&w, 100, 8);
        put_blob(&w, slice("\x51", 1));
        le(&w, 0, 4); /* basket, tags, instructions */
        le(&w, 3, 1);
        le(&w, 0, 1);
        le(&w, 1, 1);
        le(&w, 40, 2);
        le(&w, i, 8);
        put(&w, slice(i == rows ? id : stale, 32));
        le(&w, 0, 1);
    }
    le(&w, 1, 2);
    put(&w, slice(id, 32));
    assert(!w.bad);
    wallet_snapshot s = {0};
    assert(wallet_snapshot_state(&s, slice(state, w.n)));
    s.dirty = false;
    assert(!wallet_reconcile(&wallet, &s));
    assert(a.reads == rows && a.tips == 2);
    assert(!s.dirty && same(slice(s.state, s.state_len), slice(state, w.n)));
    a = (archive){0};
    assert(wallet_reconcile(&wallet, &s));
    assert(a.reads == rows && a.tips == 2 && s.dirty && s.state[3] == 2);
    wallet_output out[rows];
    size_t count;
    assert(wallet_outputs(slice(s.state, s.state_len), out, rows, &count, NULL, (bytes){0}));
    assert(count == rows);
    for (size_t i = 0; i < count; ++i) {
        assert(out[i].held && out[i].satoshis == 100);
        assert(out[i].funding_observed == (i + 1 == count));
    }
    /* A second pass has two full batches with no remaining observations. */
    s.dirty = false;
    a = (archive){.reads = rows - 1};
    assert(wallet_reconcile(&wallet, &s));
    assert(a.reads == rows && a.tips == 2 && !s.dirty);
    /* The last observation is above a shorter tip and needs no header read. */
    a = (archive){.shorter = true};
    assert(wallet_reconcile(&wallet, &s));
    assert(!a.reads && a.tips == 2 && s.dirty && s.state[3] == 1);
    wallet_snapshot_free(&s);
    free(state);
    bendbsv_session_close(wallet.engine);
    puts("NATIVE_RECONCILE_OK");
}
