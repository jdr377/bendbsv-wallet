/* Synthetic custody test. Include the signer to exercise its private key gate
 * without exposing a test hook or a private-key API in the application. */
#include "wallet_spend.c"
#include <assert.h>
#include <stdio.h>

static bool synthetic_secret(void *ctx, uint8_t out[32]) {
    (void)ctx;
    memset(out, 7, 32);
    return true;
}

/* BRC-100 createAction wire input with one caller-funded deferred input. */
static bool deferred_create(uint64_t length, uint8_t no_send, uint64_t change, bool batch) {
    uint8_t buf[512], txid[32] = {0};
    writer w = {.p = buf, .cap = sizeof buf};
    put_field(&w, slice("deferred", 8));
    put_field(&w, slice("x", 1)); /* proof checked separately by the engine */
    varint(&w, 1);
    put(&w, slice(txid, 32));
    varint(&w, 0);
    varint(&w, UINT64_MAX);
    varint(&w, length);
    put_field(&w, slice("input", 5));
    varint(&w, UINT64_MAX);
    varint(&w, 1);
    put_field(&w, slice("Q", 1));
    varint(&w, 42);
    put_field(&w, slice("output", 6));
    for (unsigned i = 0; i < 6; ++i) varint(&w, UINT64_MAX);
    le(&w, 1, 1); /* options */
    le(&w, 1, 1); /* signAndProcess */
    le(&w, 255, 1);
    le(&w, 255, 1);
    varint(&w, UINT64_MAX);
    le(&w, 255, 1);
    le(&w, no_send, 1);
    varint(&w, change);
    varint(&w, batch ? 1 : UINT64_MAX);
    if (batch) put(&w, slice(txid, 32));
    le(&w, 255, 1);
    create_args args = {0};
    uint8_t label_data[64];
    writer labels = {.p = label_data, .cap = sizeof label_data};
    wallet_actions dummy = {0};
    const char *err = NULL;
    return !w.bad && parse_create(&dummy, slice(buf, w.n), &args, &labels, &err) == 0 && args.defer;
}

int main(int argc, char **argv) {
    assert(deferred_create(1, 255, UINT64_MAX, false));
    assert(!deferred_create(0, 255, UINT64_MAX, false));
    assert(!deferred_create(1, 255, 0, false));
    assert(!deferred_create(1, 0, 0, false));
    assert(deferred_create(1, 1, 0, false));
    assert(!deferred_create(1, 1, 0, true));
    assert(argc == 3);
    wallet_actions w = {.secret = synthetic_secret};
    assert(bendbsv_session_open(argv[1], argv[2], 5000, &w.engine) == BENDBSV_OK);
    wallet_snapshot state = {0};
    uint8_t root[32], fund[32], selected[32], id[33], pub[33], lock[25], master[25], point[36] = {0};
    synthetic_secret(NULL, root);
    assert(p2pkh(&w, root, id, master));
    assert(funding_key(&w, root, fund, lock));
    assert(bendbsv_session_public_key_from_private(w.engine, fund, pub) == BENDBSV_OK);
    /* Same self-invoice vector as the JS local and companion signers. */
    static const uint8_t expected[33] = {0x03,0xbb,0xd9,0xd9,0xae,0x17,0x0e,0xbe,0xc8,0x7a,0x4f,0xe4,0x5d,0x4b,0x87,0xa6,0xaa,0x59,0x44,0xe5,0x54,0x4c,0x92,0xca,0x08,0xff,0xd2,0x5e,0x9d,0x84,0x52,0x5a,0x36};
    assert(!memcmp(pub, expected, sizeof pub));
    wallet_output row = {.point = slice(point, 36), .script = slice(master, 25)};
    assert(!native_wallet_output_signable(&w, &state, &row));
    row.script = slice(lock, 25);
    assert(native_wallet_output_signable(&w, &state, &row));
    memset(selected, 0, sizeof selected);
    assert(!spend_key(&w, &state, row.point, row.script, root, root, row.script, selected));
    assert(selected[0] == 0);
    assert(spend_key(&w, &state, row.point, row.script, root, fund, row.script, selected));
    uint8_t digest[32] = {9}, sig[72];
    size_t len;
    assert(bendbsv_session_ecdsa_sign(w.engine, digest, selected, 1, sig, sizeof sig, &len) == BENDBSV_OK);
    assert(bendbsv_session_ecdsa_verify(w.engine, digest, sig, len, pub, 33, 1) == BENDBSV_OK);
    assert(bendbsv_session_ecdsa_verify(w.engine, digest, sig, len, id, 33, 1) != BENDBSV_OK);
    assert(!state.dirty);
    bendbsv_session_close(w.engine);
    puts("BRC42_NATIVE_SIGNER_OK");
    return 0;
}
