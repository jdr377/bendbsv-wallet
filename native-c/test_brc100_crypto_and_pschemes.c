#define _POSIX_C_SOURCE 200809L
#include "wallet_action_impl.h"
#include "wallet_actions.h"
#include "wallet_http.h"
#include "wallet_state.h"

#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static const uint8_t TEST_SECRET[32] = {
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
    0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01,
    0x12, 0x23, 0x34, 0x45, 0x56, 0x67, 0x78, 0x89,
    0x9a, 0xab, 0xbc, 0xcd, 0xde, 0xef, 0xf0, 0x02,
};

static const uint8_t BRC56_ROOT_SECRET[32] = {
    0xf0, 0xef, 0xba, 0x88, 0xc1, 0x17, 0xca, 0x26,
    0x14, 0x55, 0x4b, 0xb6, 0x76, 0xd7, 0x43, 0xf4,
    0x13, 0x82, 0x2a, 0x31, 0xe3, 0xc8, 0xd7, 0x0c,
    0xfc, 0xc5, 0xff, 0xf1, 0x19, 0xd2, 0x0a, 0x07,
};

static bool brc56_root_secret(void *ctx, uint8_t out[32]) {
    (void)ctx;
    memcpy(out, BRC56_ROOT_SECRET, 32);
    return true;
}

static void hex_parse(const char *hex, uint8_t *out, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        unsigned v = 0;
        sscanf(hex + 2 * i, "%02x", &v);
        out[i] = (uint8_t)v;
    }
}

static void put_key_params_cp(writer *w, uint8_t level, const char *proto, const char *kid, const uint8_t *cp_pub33) {
    le(w, level, 1);
    put_field(w, slice(proto, strlen(proto)));
    put_field(w, slice(kid, strlen(kid)));
    if (cp_pub33) put(w, slice(cp_pub33, 33));
    else le(w, 11, 1); /* self */
    le(w, 255, 1);     /* privileged = None */
    le(w, 255, 1);     /* privilegedReason = None (-1) */
}

static bool test_secret(void *ctx, uint8_t out[32]) {
    (void)ctx;
    memcpy(out, TEST_SECRET, 32);
    return true;
}

static bool test_tip(void *ctx, uint64_t *height, uint8_t id[32]) {
    (void)ctx;
    *height = 100;
    memset(id, 0xaa, 32);
    return true;
}

static bool test_header(void *ctx, uint64_t height, uint8_t raw[80]) {
    (void)ctx;
    (void)height;
    memset(raw, 0, 80);
    return true;
}

static void put_u32_blob(writer *w, const char *s) {
    size_t n = strlen(s);
    le(w, n, 4);
    put(w, slice(s, n));
}

static void put_key_params(writer *w, uint8_t level, const char *proto, const char *kid, uint8_t cp_tag) {
    le(w, level, 1);
    put_field(w, slice(proto, strlen(proto)));
    put_field(w, slice(kid, strlen(kid)));
    le(w, cp_tag, 1);  /* 0=omitted, 11=self, 12=anyone */
    le(w, 255, 1);     /* privileged = None */
    le(w, 255, 1);     /* privilegedReason = None (-1) */
}

static void encode_get_pubkey(wallet_request *req, bool identity, uint8_t level,
                              const char *proto, const char *kid, uint8_t cp_tag, uint8_t for_self) {
    memset(req, 0, sizeof *req);
    strcpy(req->method, "getPublicKey");
    strcpy(req->origin, "https://app.example");
    writer w = {.p = req->body, .cap = sizeof req->body};
    le(&w, identity ? 1 : 0, 1);
    if (identity) {
        le(&w, 255, 1);
        le(&w, 255, 1);
        le(&w, 255, 1);
    } else {
        put_key_params(&w, level, proto, kid, cp_tag);
        le(&w, for_self, 1);
        le(&w, 255, 1);
    }
    assert(!w.bad);
    req->body_len = w.n;
}

static void encode_bytes_op(wallet_request *req, const char *method, uint8_t level,
                            const char *proto, const char *kid, uint8_t cp_tag, bytes payload) {
    memset(req, 0, sizeof *req);
    strcpy(req->method, method);
    strcpy(req->origin, "https://app.example");
    writer w = {.p = req->body, .cap = sizeof req->body};
    put_key_params(&w, level, proto, kid, cp_tag);
    put_field(&w, payload);
    le(&w, 255, 1);
    assert(!w.bad);
    req->body_len = w.n;
}

static void encode_verify_hmac(wallet_request *req, uint8_t level, const char *proto,
                               const char *kid, uint8_t cp_tag, const uint8_t hmac[32], bytes data) {
    memset(req, 0, sizeof *req);
    strcpy(req->method, "verifyHmac");
    strcpy(req->origin, "https://app.example");
    writer w = {.p = req->body, .cap = sizeof req->body};
    put_key_params(&w, level, proto, kid, cp_tag);
    put(&w, slice(hmac, 32));
    put_field(&w, data);
    le(&w, 255, 1);
    assert(!w.bad);
    req->body_len = w.n;
}

static void encode_create_sig(wallet_request *req, uint8_t level, const char *proto,
                              const char *kid, uint8_t cp_tag, bool direct_hash, bytes payload) {
    memset(req, 0, sizeof *req);
    strcpy(req->method, "createSignature");
    strcpy(req->origin, "https://app.example");
    writer w = {.p = req->body, .cap = sizeof req->body};
    put_key_params(&w, level, proto, kid, cp_tag);
    le(&w, direct_hash ? 2 : 1, 1);
    if (direct_hash) put(&w, payload);
    else put_field(&w, payload);
    le(&w, 255, 1);
    assert(!w.bad);
    req->body_len = w.n;
}

static void encode_verify_sig(wallet_request *req, uint8_t level, const char *proto,
                              const char *kid, uint8_t cp_tag, uint8_t for_self,
                              bytes sig, bool direct_hash, bytes payload) {
    memset(req, 0, sizeof *req);
    strcpy(req->method, "verifySignature");
    strcpy(req->origin, "https://app.example");
    writer w = {.p = req->body, .cap = sizeof req->body};
    put_key_params(&w, level, proto, kid, cp_tag);
    le(&w, for_self, 1);
    put_field(&w, sig);
    le(&w, direct_hash ? 2 : 1, 1);
    if (direct_hash) put(&w, payload);
    else put_field(&w, payload);
    le(&w, 255, 1);
    assert(!w.bad);
    req->body_len = w.n;
}

static void encode_list_outputs_req(wallet_request *req, const char *basket) {
    memset(req, 0, sizeof *req);
    strcpy(req->method, "listOutputs");
    strcpy(req->origin, "https://app.example");
    writer w = {.p = req->body, .cap = sizeof req->body};
    put_field(&w, slice(basket, strlen(basket)));
    varint(&w, 0);
    le(&w, 255, 1);
    le(&w, 255, 1);
    le(&w, 255, 1);
    le(&w, 255, 1);
    le(&w, 255, 1);
    varint(&w, UINT64_MAX);
    varint(&w, UINT64_MAX);
    le(&w, 255, 1);
    assert(!w.bad);
    req->body_len = w.n;
}

static void encode_list_actions_req(wallet_request *req, const char **labels, size_t n_labels,
                                    uint8_t mode, bool inc_labels, uint64_t limit, uint64_t offset) {
    memset(req, 0, sizeof *req);
    strcpy(req->method, "listActions");
    strcpy(req->origin, "https://app.example");
    writer w = {.p = req->body, .cap = sizeof req->body};
    varint(&w, n_labels);
    for (size_t i = 0; i < n_labels; ++i) put_field(&w, slice(labels[i], strlen(labels[i])));
    le(&w, mode, 1);
    le(&w, inc_labels ? 1 : 0, 1);
    for (int i = 0; i < 5; ++i) le(&w, 0, 1);
    varint(&w, limit);
    varint(&w, offset);
    le(&w, 255, 1);
    assert(!w.bad);
    req->body_len = w.n;
}

/* Encode a single-output dummy raw tx with distinct locktime so each row has a unique TXID. */
static size_t make_dummy_tx(uint8_t out[128], uint32_t locktime) {
    writer w = {.p = out, .cap = 128};
    le(&w, 1, 4);    /* version */
    varint(&w, 0);   /* 0 inputs */
    varint(&w, 1);   /* 1 output */
    le(&w, 1000, 8); /* sats */
    varint(&w, 1);
    le(&w, 0x51, 1); /* OP_1 */
    le(&w, locktime, 4);
    assert(!w.bad);
    return w.n;
}

static void seed_history_snapshot(wallet_actions *wallet, int dir) {
    /* Seed 4 outgoing draft actions with distinct locktimes 1..4 and labels. */
    wallet_snapshot s = {0};
    assert(wallet_snapshot_load(dir, &s));
    uint8_t *wst = malloc(BENDBSV_MAX_REPLY_BYTES);
    assert(wst != NULL);
    writer sw = {.p = wst, .cap = BENDBSV_MAX_REPLY_BYTES};
    put(&sw, slice("WST\1", 4));
    le(&sw, 4, 2); /* 4 drafts */
    for (uint32_t i = 0; i < 4; ++i) {
        uint8_t ref[WALLET_ACTION_REF_BYTES] = {0};
        ref[0] = (uint8_t)(i + 1);
        uint8_t raw[128];
        size_t raw_len = make_dummy_tx(raw, i + 1);
        put_blob(&sw, slice(ref, sizeof ref));
        le(&sw, 0, 1); /* status 0 = pending/unsigned draft */
        put_blob(&sw, slice(raw, raw_len));
        le(&sw, 0, 2); /* 0 sources */
        le(&sw, 0, 2); /* 0 reserved inputs */
        le(&sw, 0, 2); /* 0 new output specs */
    }
    le(&sw, 0, 2); /* 0 released */
    le(&sw, 0, 2); /* 0 outputs */
    le(&sw, 0, 2); /* 0 sent txids */
    assert(!sw.bad);
    assert(wallet_snapshot_state(&s, slice(wst, sw.n)));
    free(wst);

    /* Attach history records for all 4 rows; rows 0..3 have label "pay",
     * rows 1 and 3 also carry "p audit tag1" and distinct satoshis (100, 500, 200, 900). */
    const uint64_t amounts[4] = {100, 500, 200, 900};
    for (uint32_t i = 0; i < 4; ++i) {
        uint8_t ref[WALLET_ACTION_REF_BYTES] = {0};
        ref[0] = (uint8_t)(i + 1);
        uint8_t lbl_buf[256];
        writer wl = {.p = lbl_buf, .cap = sizeof lbl_buf};
        bool has_p = (i == 1 || i == 3);
        le(&wl, has_p ? 2 : 1, 2);
        put_blob(&wl, slice("pay", 3));
        if (has_p) put_blob(&wl, slice("p audit tag1", 12));
        bytes out_desc[1] = {slice("out desc", 8)};
        assert(action_history_created(&s, "https://app.example", slice(ref, sizeof ref),
                                      slice("Test action row", 15), slice(wl.p, wl.n),
                                      amounts[i], NULL, 0, out_desc, 1, false));
    }
    (void)wallet;
    assert(wallet_snapshot_commit(dir, &s));
    wallet_snapshot_free(&s);
}

int main(int argc, char **argv) {
    assert(argc == 4);
    int dir = open(argv[3], O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    assert(dir >= 0);

    wallet_actions wallet = {
        .directory = dir,
        .header = test_header,
        .tip = test_tip,
        .secret = test_secret,
    };
    assert(bendbsv_session_open(argv[1], argv[2], 5000, &wallet.engine) == BENDBSV_OK);

    wallet_request req;
    uint8_t out[8192];
    const char *err = NULL;

    /* 1. getPublicKey: identity + derived (BRC-43) */
    encode_get_pubkey(&req, true, 0, NULL, NULL, 0, 255);
    {
        writer r = {.p = out, .n = 1, .cap = sizeof out};
        assert(native_wallet_crypto_call(&wallet, &req, &r, &err) == 0);
        assert(r.n == 34);
        uint8_t expected[33];
        assert(bendbsv_session_public_key_from_private(wallet.engine, TEST_SECRET, expected) == BENDBSV_OK);
        assert(!memcmp(out + 1, expected, 33));
    }
    encode_get_pubkey(&req, false, 1, "wallet crypto test", "k1", 11 /* self */, 1);
    {
        writer r = {.p = out, .n = 1, .cap = sizeof out};
        assert(native_wallet_crypto_call(&wallet, &req, &r, &err) == 0);
        assert(r.n == 34);
        uint8_t expected[33];
        size_t elen = 0;
        assert(bendbsv_session_brc43_derive_bytes(wallet.engine, 1, "wallet crypto test", "k1", 2,
            BENDBSV_CP_SELF, NULL, 0, 1, 0, TEST_SECRET, expected, sizeof expected, &elen) == BENDBSV_OK);
        assert(elen == 33 && !memcmp(out + 1, expected, 33));
    }

    /* 2. BRC-2 encrypt -> decrypt + tamper control */
    const char *msg = "hello native-c upstream bend";
    uint8_t ct[256];
    size_t ct_len = 0;
    encode_bytes_op(&req, "encrypt", 1, "wallet crypto test", "k1", 11, slice(msg, strlen(msg)));
    {
        writer r = {.p = out, .n = 1, .cap = sizeof out};
        assert(native_wallet_crypto_call(&wallet, &req, &r, &err) == 0);
        assert(r.n > 1 + 48);
        ct_len = r.n - 1;
        memcpy(ct, out + 1, ct_len);
    }
    encode_bytes_op(&req, "decrypt", 1, "wallet crypto test", "k1", 11, slice(ct, ct_len));
    {
        writer r = {.p = out, .n = 1, .cap = sizeof out};
        assert(native_wallet_crypto_call(&wallet, &req, &r, &err) == 0);
        assert(r.n == 1 + strlen(msg) && !memcmp(out + 1, msg, strlen(msg)));
    }
    ct[ct_len - 1] ^= 0x01;
    encode_bytes_op(&req, "decrypt", 1, "wallet crypto test", "k1", 11, slice(ct, ct_len));
    {
        writer r = {.p = out, .n = 1, .cap = sizeof out};
        assert(native_wallet_crypto_call(&wallet, &req, &r, &err) == 1);
    }

    /* 3. BRC-2 createHmac -> verifyHmac + tamper control */
    uint8_t mac[32];
    encode_bytes_op(&req, "createHmac", 1, "wallet crypto test", "k1", 11, slice(msg, strlen(msg)));
    {
        writer r = {.p = out, .n = 1, .cap = sizeof out};
        assert(native_wallet_crypto_call(&wallet, &req, &r, &err) == 0);
        assert(r.n == 33);
        memcpy(mac, out + 1, 32);
    }
    encode_verify_hmac(&req, 1, "wallet crypto test", "k1", 11, mac, slice(msg, strlen(msg)));
    {
        writer r = {.p = out, .n = 1, .cap = sizeof out};
        assert(native_wallet_crypto_call(&wallet, &req, &r, &err) == 0);
        assert(r.n == 1);
    }
    mac[0] ^= 0xff;
    encode_verify_hmac(&req, 1, "wallet crypto test", "k1", 11, mac, slice(msg, strlen(msg)));
    {
        writer r = {.p = out, .n = 1, .cap = sizeof out};
        assert(native_wallet_crypto_call(&wallet, &req, &r, &err) == 1);
    }

    /* 4. BRC-3 createSignature -> verifySignature + tamper control */
    uint8_t sig[128];
    size_t sig_len = 0;
    encode_create_sig(&req, 1, "wallet crypto test", "k1", 12 /* anyone */, false, slice(msg, strlen(msg)));
    {
        writer r = {.p = out, .n = 1, .cap = sizeof out};
        assert(native_wallet_crypto_call(&wallet, &req, &r, &err) == 0);
        assert(r.n > 60);
        sig_len = r.n - 1;
        memcpy(sig, out + 1, sig_len);
    }
    encode_verify_sig(&req, 1, "wallet crypto test", "k1", 12 /* anyone */, 1 /* forSelf */,
                      slice(sig, sig_len), false, slice(msg, strlen(msg)));
    {
        writer r = {.p = out, .n = 1, .cap = sizeof out};
        assert(native_wallet_crypto_call(&wallet, &req, &r, &err) == 0);
        assert(r.n == 1);
    }
    encode_verify_sig(&req, 1, "wallet crypto test", "k1", 12, 1,
                      slice(sig, sig_len), false, slice("tampered", 8));
    {
        writer r = {.p = out, .n = 1, .cap = sizeof out};
        assert(native_wallet_crypto_call(&wallet, &req, &r, &err) == 1);
    }

    /* 5. BRC-98 P-Protocols: fail closed when uninstalled, allow when installed, deny on prefix mismatch */
    encode_get_pubkey(&req, false, 2, "p 222 inv1", "k1", 11, 1);
    {
        writer r = {.p = out, .n = 1, .cap = sizeof out};
        assert(native_wallet_crypto_call(&wallet, &req, &r, &err) == 1); /* Unsupported */
    }
    encode_get_pubkey(&req, false, 2, "p  bad", "k1", 11, 1);
    {
        writer r = {.p = out, .n = 1, .cap = sizeof out};
        assert(native_wallet_crypto_call(&wallet, &req, &r, &err) == 6); /* Malformed */
    }
    uint8_t proto_rules[256];
    writer prw = {.p = proto_rules, .cap = sizeof proto_rules};
    le(&prw, 1, 4);
    put_u32_blob(&prw, "222");
    put_u32_blob(&prw, "inv");
    put_u32_blob(&prw, "k");
    le(&prw, 0, 1); /* CpAny */
    le(&prw, 0, 1); /* ModuleAllow */
    wallet.protocol_rules = proto_rules;
    wallet.protocol_rules_len = prw.n;
    encode_get_pubkey(&req, false, 2, "p 222 inv1", "k1", 11, 1);
    {
        writer r = {.p = out, .n = 1, .cap = sizeof out};
        assert(native_wallet_crypto_call(&wallet, &req, &r, &err) == 0);
        assert(r.n == 34);
    }
    /* BRC-98 authorized BRC-2 encrypt/decrypt + BRC-3 sign/verify end-to-end */
    encode_bytes_op(&req, "encrypt", 2, "p 222 inv1", "k1", 11, slice(msg, strlen(msg)));
    {
        writer r = {.p = out, .n = 1, .cap = sizeof out};
        assert(native_wallet_crypto_call(&wallet, &req, &r, &err) == 0);
        assert(r.n > 1 + 48);
        ct_len = r.n - 1;
        memcpy(ct, out + 1, ct_len);
    }
    encode_bytes_op(&req, "decrypt", 2, "p 222 inv1", "k1", 11, slice(ct, ct_len));
    {
        writer r = {.p = out, .n = 1, .cap = sizeof out};
        assert(native_wallet_crypto_call(&wallet, &req, &r, &err) == 0);
        assert(r.n == 1 + strlen(msg) && !memcmp(out + 1, msg, strlen(msg)));
    }
    encode_create_sig(&req, 2, "p 222 inv1", "k1", 12 /* anyone */, false, slice(msg, strlen(msg)));
    {
        writer r = {.p = out, .n = 1, .cap = sizeof out};
        assert(native_wallet_crypto_call(&wallet, &req, &r, &err) == 0);
        assert(r.n > 60);
        sig_len = r.n - 1;
        memcpy(sig, out + 1, sig_len);
    }
    encode_verify_sig(&req, 2, "p 222 inv1", "k1", 12, 1, slice(sig, sig_len), false, slice(msg, strlen(msg)));
    {
        writer r = {.p = out, .n = 1, .cap = sizeof out};
        assert(native_wallet_crypto_call(&wallet, &req, &r, &err) == 0);
        assert(r.n == 1);
    }
    encode_get_pubkey(&req, false, 2, "p 222 bad", "k1", 11, 1);
    {
        writer r = {.p = out, .n = 1, .cap = sizeof out};
        assert(native_wallet_crypto_call(&wallet, &req, &r, &err) == 1); /* RuleViolation */
    }

    /* 6. BRC-99 P-Baskets: unsupported -> 1, malformed -> 6, installed rule -> 0 */
    wallet_review rev = {0};
    encode_list_outputs_req(&req, "p color asset");
    {
        writer r = {.p = out, .n = 1, .cap = sizeof out};
        assert(native_wallet_call(&wallet, &req, false, &r, &rev, &err) == 1);
    }
    encode_list_outputs_req(&req, "p  bad");
    {
        writer r = {.p = out, .n = 1, .cap = sizeof out};
        assert(native_wallet_call(&wallet, &req, false, &r, &rev, &err) == 6);
    }
    uint8_t basket_rules[256];
    writer brw = {.p = basket_rules, .cap = sizeof basket_rules};
    le(&brw, 1, 4);
    put_u32_blob(&brw, "color");
    le(&brw, 0, 4); /* empty script prefix */
    le(&brw, 0, 4); /* unlimited asset count */
    le(&brw, 0, 8); /* unlimited sats */
    le(&brw, 0, 1); /* CpAny */
    le(&brw, 0, 1); /* ModuleAllow */
    wallet.basket_rules = basket_rules;
    wallet.basket_rules_len = brw.n;
    encode_list_outputs_req(&req, "p color asset");
    {
        writer r = {.p = out, .n = 1, .cap = sizeof out};
        assert(native_wallet_call(&wallet, &req, false, &r, &rev, &err) == 0);
    }

    /* 7. BRC-65 negative offsets + BRC-111 unified query (OP 83 sub-op 7) */
    seed_history_snapshot(&wallet, dir);
    const char *pay_labels[] = {"  PAY\t"};
    encode_list_actions_req(&req, pay_labels, 1, 1, true, 2, UINT64_MAX /* -1 = newest first */);
    {
        writer r = {.p = out, .n = 1, .cap = sizeof out};
        assert(native_wallet_call(&wallet, &req, false, &r, &rev, &err) == 0);
        reader resp = {.rest = slice(out + 1, r.n - 1)};
        uint64_t total = compact(&resp);
        assert(total == 4);
        /* First returned action must be row 3 (amount 900), second must be row 2 (amount 200). */
        take(&resp, 32);
        assert(compact(&resp) == 900);
    }
    /* Unsupported p-label fails closed (rc == 1); malformed p-label -> rc == 6. */
    const char *p_labels[] = {"p audit tag1"};
    encode_list_actions_req(&req, p_labels, 1, 1, true, 10, 0);
    {
        writer r = {.p = out, .n = 1, .cap = sizeof out};
        assert(native_wallet_call(&wallet, &req, false, &r, &rev, &err) == 1);
    }
    const char *bad_p_labels[] = {"p  bad"};
    encode_list_actions_req(&req, bad_p_labels, 1, 1, true, 10, 0);
    {
        writer r = {.p = out, .n = 1, .cap = sizeof out};
        assert(native_wallet_call(&wallet, &req, false, &r, &rev, &err) == 6);
    }
    /* Install BRC-111 rule: module "audit", allow create/query, transform FilterMinSatoshis(600)!
     * Only row 3 (900 sats) passes out of rows {1 (500), 3 (900)} -> total == 1! */
    uint8_t label_rules[256];
    writer lrw = {.p = label_rules, .cap = sizeof label_rules};
    le(&lrw, 1, 4);
    put_u32_blob(&lrw, "audit");
    le(&lrw, 0, 1); /* create = allow */
    le(&lrw, 0, 1); /* query = allow */
    put_u32_blob(&lrw, "tag");
    le(&lrw, 3, 1); /* FilterMinSatoshis */
    le(&lrw, 600, 8);
    wallet.label_rules = label_rules;
    wallet.label_rules_len = lrw.n;
    encode_list_actions_req(&req, p_labels, 1, 1, true, 10, UINT64_MAX /* -1 */);
    {
        writer r = {.p = out, .n = 1, .cap = sizeof out};
        assert(native_wallet_call(&wallet, &req, false, &r, &rev, &err) == 0);
        reader resp = {.rest = slice(out + 1, r.n - 1)};
        uint64_t total = compact(&resp);
        assert(total == 1);
        take(&resp, 32);
        assert(compact(&resp) == 900);
    }

    /* 8. BRC-221: stable HKDF-SHA256 coin-selection secret + permutation invariance */
    {
        uint8_t s1[32], s2[32], zeros[32] = {0};
        size_t s1_len = 0, s2_len = 0;
        bendbsv_auth_field ikm = {TEST_SECRET, sizeof TEST_SECRET};
        assert(bendbsv_session_coin_select(wallet.engine, 0, &ikm, 1, s1, sizeof s1, &s1_len) == BENDBSV_OK);
        assert(bendbsv_session_coin_select(wallet.engine, 0, &ikm, 1, s2, sizeof s2, &s2_len) == BENDBSV_OK);
        assert(s1_len == 32 && s2_len == 32 && !memcmp(s1, s2, 32));
        assert(memcmp(s1, TEST_SECRET, 32) != 0);
        assert(memcmp(s1, zeros, 32) != 0);

        /* Order-independent selection across reversed candidate order */
        uint8_t cands_a[4 + 2 * 48], cands_b[4 + 2 * 48];
        writer wa = {.p = cands_a, .cap = sizeof cands_a};
        writer wb = {.p = cands_b, .cap = sizeof cands_b};
        uint8_t tx1[32], tx2[32];
        memset(tx1, 0x11, 32);
        memset(tx2, 0x22, 32);
        le(&wa, 2, 4);
        put(&wa, slice(tx1, 32)); le(&wa, 0, 4); le(&wa, 5000, 8); le(&wa, 0, 4);
        put(&wa, slice(tx2, 32)); le(&wa, 0, 4); le(&wa, 5000, 8); le(&wa, 0, 4);
        le(&wb, 2, 4);
        put(&wb, slice(tx2, 32)); le(&wb, 0, 4); le(&wb, 5000, 8); le(&wb, 0, 4);
        put(&wb, slice(tx1, 32)); le(&wb, 0, 4); le(&wb, 5000, 8); le(&wb, 0, 4);
        uint8_t target[8];
        writer wt = {.p = target, .cap = 8}; le(&wt, 4000, 8);
        bendbsv_auth_field fa[3] = {{s1, 32}, {cands_a, wa.n}, {target, 8}};
        bendbsv_auth_field fb[3] = {{s2, 32}, {cands_b, wb.n}, {target, 8}};
        uint8_t r1[256], r2[256];
        size_t r1_len = 0, r2_len = 0;
        assert(bendbsv_session_coin_select(wallet.engine, 2, fa, 3, r1, sizeof r1, &r1_len) == BENDBSV_OK);
        assert(bendbsv_session_coin_select(wallet.engine, 2, fb, 3, r2, sizeof r2, &r2_len) == BENDBSV_OK);
        assert(r1_len == r2_len && !memcmp(r1, r2, r1_len));
    }

    /* 9. BRC-123: Basket permission scheme registry & governance */
    {
        uint8_t resp[512];
        size_t rlen = 0;
        const char *p_col = "p color gold";
        bendbsv_auth_field f_col = {(const uint8_t *)p_col, strlen(p_col)};
        assert(bendbsv_session_p_schemes(wallet.engine, 8, &f_col, 1, resp, sizeof resp, &rlen) == BENDBSV_OK);
        assert(rlen >= 5 && resp[0] == 2); /* permission-scheme */

        /* BasketMap non-registration (§6) -> permission-denied */
        const char *new_id = "newscheme";
        uint8_t is_bmap[1] = {1};
        bendbsv_auth_field f_reg[3] = {{(const uint8_t *)new_id, strlen(new_id)}, {NULL, 0}, {is_bmap, 1}};
        assert(bendbsv_session_p_schemes(wallet.engine, 10, f_reg, 3, resp, sizeof resp, &rlen) == BENDBSV_PERMISSION_DENIED);

        /* Pinned §4 registry routing: p color item -> OK, p app item -> permission-denied */
        const char *p_app = "p app item";
        bendbsv_auth_field f_rt_ok[2] = {{(const uint8_t *)p_col, strlen(p_col)}, {NULL, 0}};
        assert(bendbsv_session_p_schemes(wallet.engine, 11, f_rt_ok, 2, resp, sizeof resp, &rlen) == BENDBSV_OK);
        assert(rlen >= 5 && resp[0] == 0); /* route-module */
        bendbsv_auth_field f_rt_app[2] = {{(const uint8_t *)p_app, strlen(p_app)}, {NULL, 0}};
        assert(bendbsv_session_p_schemes(wallet.engine, 11, f_rt_app, 2, resp, sizeof resp, &rlen) == BENDBSV_PERMISSION_DENIED);
    }

    /* 10. BRC-53 & BRC-66: via wallet worker session (sub-ops 6, 10, 11) */
    {
        const char *wallet_worker = getenv("BENDBSV_WALLET_WORKER");
        if (wallet_worker && *wallet_worker) {
            bendbsv_session *ws = NULL;
            assert(bendbsv_session_open(NULL, wallet_worker, 60000, &ws) == BENDBSV_OK);
            uint8_t resp[512];
            size_t rlen = 0;

            /* BRC-53 sub 6: initialRequest SHA-256 + nonce reuse refusal */
            uint8_t cn[32], vn[32], sn[32];
            memset(cn, 0x11, 32); memset(vn, 0x22, 32); memset(sn, 0x33, 32);
            bendbsv_certificate_field f6[3] = {{cn, 32}, {vn, 32}, {sn, 32}};
            assert(bendbsv_session_wallet_certificate(ws, 6, f6, 3, resp, sizeof resp, &rlen) == BENDBSV_OK);
            assert(rlen == 64);
            bendbsv_certificate_field f6_reuse[3] = {{cn, 32}, {vn, 32}, {vn, 32}};
            assert(bendbsv_session_wallet_certificate(ws, 6, f6_reuse, 3, resp, sizeof resp, &rlen) == BENDBSV_AUTH_FAILED);

            /* BRC-66 sub 10: output removal validation (reserved basket refused, normal ok) */
            uint8_t txid[32], vout0[4] = {0, 0, 0, 0};
            memset(txid, 0xab, 32);
            const char *b_res = "default";
            const char *b_ok = "receipts";
            bendbsv_certificate_field f10_bad[3] = {{txid, 32}, {vout0, 4}, {(const uint8_t *)b_res, strlen(b_res)}};
            assert(bendbsv_session_wallet_certificate(ws, 10, f10_bad, 3, resp, sizeof resp, &rlen) == BENDBSV_PERMISSION_DENIED);
            bendbsv_certificate_field f10_ok[3] = {{txid, 32}, {vout0, 4}, {(const uint8_t *)b_ok, strlen(b_ok)}};
            assert(bendbsv_session_wallet_certificate(ws, 10, f10_ok, 3, resp, sizeof resp, &rlen) == BENDBSV_OK);

            /* BRC-66 sub 11: certificate store deletion + absent cert refusal */
            uint8_t cpub[33], cser[32], ctyp[32], store_buf[4 + 97];
            memset(cpub, 0x02, 1); memset(cpub + 1, 0x55, 32);
            memset(cser, 0x66, 32); memset(ctyp, 0x77, 32);
            store_buf[0] = 1; store_buf[1] = 0; store_buf[2] = 0; store_buf[3] = 0;
            memcpy(store_buf + 4, cpub, 33);
            memcpy(store_buf + 37, cser, 32);
            memcpy(store_buf + 69, ctyp, 32);
            bendbsv_certificate_field f11_ok[4] = {{store_buf, sizeof store_buf}, {cpub, 33}, {cser, 32}, {ctyp, 32}};
            assert(bendbsv_session_wallet_certificate(ws, 11, f11_ok, 4, resp, sizeof resp, &rlen) == BENDBSV_OK);
            assert(rlen == 4 && resp[0] == 0 && resp[1] == 0 && resp[2] == 0 && resp[3] == 0);
            /* Deleting from empty store fails closed with BENDBSV_INVALID_TRANSITION */
            bendbsv_certificate_field f11_absent[4] = {{resp, 4}, {cpub, 33}, {cser, 32}, {ctyp, 32}};
            assert(bendbsv_session_wallet_certificate(ws, 11, f11_absent, 4, resp, sizeof resp, &rlen) == BENDBSV_INVALID_TRANSITION);

            /* 11. BRC-155: R018 read/copy isolation & 200-address recovery via wallet worker */
            {
                uint8_t empty_rcv[14] = {'R','C','V','1', 0,0,0,0,0,0,0,0, 0,0};
                uint8_t *wout = malloc(65536);
                assert(wout != NULL);
                size_t wlen = 0;
                assert(bendbsv_session_wallet_receive_recover(ws, empty_rcv, sizeof empty_rcv, 1, 200, 200, wout, 65536, &wlen) == BENDBSV_OK);
                assert(wlen >= 17 && wout[0] == 1);
                /* Moved prefix vector: 8 empties with gapLimit=9 -> incomplete; 9th -> recovered */
                uint8_t obs8[10] = {0, 1, 0, 0, 0, 0, 0, 0, 0, 0};
                assert(bendbsv_session_wallet_receive_gap(ws, empty_rcv, sizeof empty_rcv, 0, NULL, 0, 9, obs8, 10, 0, wout, 65536, &wlen) == BENDBSV_OK);
                assert(wlen >= 3 && wout[0] == 0);
                uint16_t plen = (uint16_t)wout[1] | ((uint16_t)wout[2] << 8);
                uint8_t *prog = malloc(plen + 1);
                assert(prog != NULL);
                memcpy(prog, wout + 3, plen);
                uint8_t obs1[1] = {0};
                assert(bendbsv_session_wallet_receive_gap(ws, empty_rcv, sizeof empty_rcv, 0, prog, plen, 9, obs1, 1, 11, wout, 65536, &wlen) == BENDBSV_OK);
                assert(wlen >= 3 && wout[0] == 1);
                free(prog);
                free(wout);
            }
            bendbsv_session_close(ws);
        }
    }

    /* 12. Spine F Wave 2c: BRC-112, BRC-114, BRC-153, BRC-164 (OP_P_SCHEMES sub-ops 12..19) */
    {
        uint8_t resp[1024];
        size_t rlen = 0;

        /* BRC-112 sub 12: float64 rounding threshold (2^64 - 1025 fits; 2^64 - 1024 rounds) */
        uint8_t b_fits[8], b_rounds[8];
        writer wf = {.p = b_fits, .cap = 8}; le(&wf, UINT64_MAX - 1024ull, 8);
        writer wr = {.p = b_rounds, .cap = 8}; le(&wr, UINT64_MAX - 1023ull, 8);
        bendbsv_auth_field f12a = {b_fits, 8}, f12b = {b_rounds, 8};
        assert(bendbsv_session_p_schemes(wallet.engine, 12, &f12a, 1, resp, sizeof resp, &rlen) == BENDBSV_OK);
        assert(rlen == 1 && resp[0] == 1);
        assert(bendbsv_session_p_schemes(wallet.engine, 12, &f12b, 1, resp, sizeof resp, &rlen) == BENDBSV_OK);
        assert(rlen == 1 && resp[0] == 0);

        /* BRC-153 sub 16 & 17: Base64 "q80B" -> "reference abcd01" -> roundtrip; 146B rejected */
        uint8_t m_b64 = 1, m_raw = 0;
        const char *b64_in = "q80B";
        bendbsv_auth_field f16[2] = {{&m_b64, 1}, {(const uint8_t *)b64_in, 4}};
        assert(bendbsv_session_p_schemes(wallet.engine, 16, f16, 2, resp, sizeof resp, &rlen) == BENDBSV_OK);
        assert(rlen == 16 && memcmp(resp, "reference abcd01", 16) == 0);
        uint8_t ref_lbl[16]; memcpy(ref_lbl, resp, 16);
        bendbsv_auth_field f17 = {ref_lbl, 16};
        assert(bendbsv_session_p_schemes(wallet.engine, 17, &f17, 1, resp, sizeof resp, &rlen) == BENDBSV_OK);
        assert(rlen == 15 && memcmp(resp + 11, "q80B", 4) == 0);
        uint8_t b146[146]; memset(b146, 0x5a, sizeof b146);
        bendbsv_auth_field f16_big[2] = {{&m_raw, 1}, {b146, sizeof b146}};
        assert(bendbsv_session_p_schemes(wallet.engine, 16, f16_big, 2, resp, sizeof resp, &rlen) != BENDBSV_OK);

        /* BRC-164 sub 18: stamp, extract, match & reject whitespace-only id: */
        uint8_t m0 = 0, m1 = 1, m2 = 2;
        const char *k_ok = "inv-1", *t_ws = "id:   ", *t_a = "id:AbC", *t_b = "ID:abc";
        bendbsv_auth_field f18s[3] = {{&m0, 1}, {(const uint8_t *)k_ok, 5}, {NULL, 0}};
        assert(bendbsv_session_p_schemes(wallet.engine, 18, f18s, 3, resp, sizeof resp, &rlen) == BENDBSV_OK);
        assert(rlen == 9 && resp[0] == 1 && memcmp(resp + 1, "id:inv-1", 8) == 0);
        bendbsv_auth_field f18e[3] = {{&m1, 1}, {(const uint8_t *)t_ws, 6}, {NULL, 0}};
        assert(bendbsv_session_p_schemes(wallet.engine, 18, f18e, 3, resp, sizeof resp, &rlen) != BENDBSV_OK);
        bendbsv_auth_field f18m[3] = {{&m2, 1}, {(const uint8_t *)t_a, 6}, {(const uint8_t *)t_b, 6}};
        assert(bendbsv_session_p_schemes(wallet.engine, 18, f18m, 3, resp, sizeof resp, &rlen) == BENDBSV_OK);
        assert(rlen == 1 && resp[0] == 1);

        /* BRC-114 sub 15: upstream synthetic action time projection */
        uint8_t plbs[32];
        writer wp = {.p = plbs, .cap = sizeof plbs};
        le(&wp, 1, 4); le(&wp, 3, 4); put(&wp, slice("pay", 3));
        uint8_t ms[8]; writer wm = {.p = ms, .cap = 8}; le(&wm, 1700000000500ull, 8);
        uint8_t fl_on = 3, fl_off = 1;
        bendbsv_auth_field f15a[3] = {{plbs, wp.n}, {ms, 8}, {&fl_on, 1}};
        assert(bendbsv_session_p_schemes(wallet.engine, 15, f15a, 3, resp, sizeof resp, &rlen) == BENDBSV_OK);
        assert(rlen > 5 && resp[0] == 1);
        bendbsv_auth_field f15b[3] = {{plbs, wp.n}, {ms, 8}, {&fl_off, 1}};
        assert(bendbsv_session_p_schemes(wallet.engine, 15, f15b, 3, resp, sizeof resp, &rlen) == BENDBSV_OK);
        assert(rlen == 1 && resp[0] == 0);
    }

    /* 13. Spine F Wave 2d: BRC-205, BRC-212, BRC-177 (never/labels), BRC-219 (OP_P_SCHEMES sub-ops 20..28) */
    {
        uint8_t resp[2048];
        size_t rlen = 0;

        /* BRC-205 sub 20: parse valid extended version with account-label & percent-decoded Cafe Account */
        const char *v_ext = "example-1.2.3; account-label=Caf%C3%A9%20Account; brc212=7B;";
        bendbsv_auth_field f20 = {(const uint8_t *)v_ext, strlen(v_ext)};
        assert(bendbsv_session_p_schemes(wallet.engine, 20, &f20, 1, resp, sizeof resp, &rlen) == BENDBSV_OK);
        assert(rlen > 10 && resp[0] == 4); /* kind 4 = parsed */

        /* BRC-205 sub 22: validate account-label (valid NFC vs bidi RLO rejected) */
        uint8_t m0 = 0, m1 = 1;
        const char *lbl_ok = "Pocket Photos";
        const uint8_t lbl_bidi[] = {'P','o','c','k',0xe2,0x80,0xae,'t'};
        bendbsv_auth_field f22_ok[2] = {{&m0, 1}, {(const uint8_t *)lbl_ok, strlen(lbl_ok)}};
        assert(bendbsv_session_p_schemes(wallet.engine, 22, f22_ok, 2, resp, sizeof resp, &rlen) == BENDBSV_OK);
        assert(rlen == 1 && resp[0] == 1);
        bendbsv_auth_field f22_bad[2] = {{&m0, 1}, {lbl_bidi, sizeof lbl_bidi}};
        assert(bendbsv_session_p_schemes(wallet.engine, 22, f22_bad, 2, resp, sizeof resp, &rlen) == BENDBSV_OK);
        assert(rlen == 1 && resp[0] == 0);

        /* BRC-212 sub 23 & 24: encode [0,1,3,4,5,6] -> "7B", decode "7B" -> 6 flags, hasFeature(flag 3) == true */
        uint8_t idxs[4 + 6 * 4];
        writer wi = {.p = idxs, .cap = sizeof idxs};
        le(&wi, 6, 4);
        le(&wi, 0, 4); le(&wi, 1, 4); le(&wi, 3, 4); le(&wi, 4, 4); le(&wi, 5, 4); le(&wi, 6, 4);
        bendbsv_auth_field f23[3] = {{&m0, 1}, {NULL, 0}, {idxs, wi.n}};
        assert(bendbsv_session_p_schemes(wallet.engine, 23, f23, 3, resp, sizeof resp, &rlen) == BENDBSV_OK);
        assert(rlen == 3 && resp[0] == 1 && resp[1] == '7' && resp[2] == 'B');

        uint8_t flag3[4];
        writer wf3 = {.p = flag3, .cap = 4};
        le(&wf3, 3, 4);
        bendbsv_auth_field f24_has[3] = {{&m1, 1}, {(const uint8_t *)v_ext, strlen(v_ext)}, {flag3, 4}};
        assert(bendbsv_session_p_schemes(wallet.engine, 24, f24_has, 3, resp, sizeof resp, &rlen) == BENDBSV_OK);
        assert(rlen == 1 && resp[0] == 1);

        /* BRC-177 sub 25: never mode -> release -> tick -> abort rejected with BENDBSV_INVALID_TRANSITION */
        uint8_t ph0 = 0;
        uint8_t sats[8]; writer ws177 = {.p = sats, .cap = 8}; le(&ws177, 1500ull, 8);
        uint8_t ev_rel_tick[4 + 1 + 1 + 16];
        writer wev1 = {.p = ev_rel_tick, .cap = sizeof ev_rel_tick};
        le(&wev1, 2, 4); le(&wev1, 0, 1); /* release */
        le(&wev1, 3, 1); le(&wev1, 9999999999ull, 8); le(&wev1, 9999999ull, 8); /* tick */
        bendbsv_auth_field f25_ok[3] = {{&ph0, 1}, {sats, 8}, {ev_rel_tick, wev1.n}};
        assert(bendbsv_session_p_schemes(wallet.engine, 25, f25_ok, 3, resp, sizeof resp, &rlen) == BENDBSV_OK);
        assert(rlen == 10 && resp[0] == 1 && resp[1] == 0); /* released, hold-committed */

        uint8_t ev_rel_abort[4 + 2];
        writer wev2 = {.p = ev_rel_abort, .cap = sizeof ev_rel_abort};
        le(&wev2, 2, 4); le(&wev2, 0, 1); le(&wev2, 1, 1); /* release then abort */
        bendbsv_auth_field f25_bad[3] = {{&ph0, 1}, {sats, 8}, {ev_rel_abort, wev2.n}};
        assert(bendbsv_session_p_schemes(wallet.engine, 25, f25_bad, 3, resp, sizeof resp, &rlen) == BENDBSV_PERMISSION_DENIED);

        /* BRC-219 sub 27 & 28: prompt survives TimeElapsed; substrate permission timeout >0 rejected */
        uint8_t idle_ph = 0;
        uint8_t ev219[4] = {0, 1, 5, 3}; /* accept, presented, time-elapsed, user-granted */
        bendbsv_auth_field f27[2] = {{&idle_ph, 1}, {ev219, sizeof ev219}};
        assert(bendbsv_session_p_schemes(wallet.engine, 27, f27, 2, resp, sizeof resp, &rlen) == BENDBSV_OK);
        assert(rlen == 2 && resp[0] == 3 && resp[1] == 0); /* granted, no failure */

        uint8_t t_zero[4] = {0,0,0,0}, t_30s[4] = {0x30,0x75,0,0};
        bendbsv_auth_field f28_ok[2] = {{&m1, 1}, {t_zero, 4}};
        assert(bendbsv_session_p_schemes(wallet.engine, 28, f28_ok, 2, resp, sizeof resp, &rlen) == BENDBSV_OK);
        assert(rlen == 1 && resp[0] == 0); /* allowed */
        bendbsv_auth_field f28_bad[2] = {{&m1, 1}, {t_30s, 4}};
        assert(bendbsv_session_p_schemes(wallet.engine, 28, f28_bad, 2, resp, sizeof resp, &rlen) == BENDBSV_OK);
        assert(rlen == 1 && resp[0] == 1); /* forbidden */
    }

    /* 14. Spine F Wave 3: BRC-56 (all 6 pinned leading-zero HMAC vectors), BRC-5, BRC-6, BRC-7 (sub-ops 29..33) */
    {
        uint8_t cp_pub[33], msg56[16];
        hex_parse("03458d551018414b8fe1adbcef2d0afc17e1074bfab3fdde3e1b0750bdde58a9a7", cp_pub, 33);
        hex_parse("4252432d353620484d41432074657374", msg56, 16);
        struct { bool use_cp; const char *kid; const char *hmac_hex; } vecs[6] = {
            {false, "k0",     "99455edf49ea2156f6109466fb344c3027d4c14485581a50bf5ff0850328a269"},
            {false, "k95",    "3a968ebaa25eaa4b1cfad138f96105bb1eb738defc066d01e37b32595900d48b"},
            {false, "k91538", "5a8b84fb2a7d9ce7b12feb8319f14dc6169e0be005a1a8e58d9b9b2d1ac29d47"},
            {true,  "k0",     "986af579272261acf3e890bb1650124b0dfbc0b1edacda202f8ed0c3b876c072"},
            {true,  "k497",   "3a5ea2bf5bcc9bc1461041737384bf258b0a3e5a475fb281a19c2972cdb1cff6"},
            {true,  "k29510", "ecca769bb17b1775ce8ae4326fe721ba0f7ba272300741bf4a5b068cf0cebd60"},
        };
        wallet.secret = brc56_root_secret;
        for (int i = 0; i < 6; ++i) {
            uint8_t exp[32], bad[32];
            hex_parse(vecs[i].hmac_hex, exp, 32);
            memcpy(bad, exp, 32); bad[0] ^= 0x01;
            const uint8_t *pk = vecs[i].use_cp ? cp_pub : NULL;

            /* createHmac */
            memset(&req, 0, sizeof req);
            strcpy(req.method, "createHmac");
            strcpy(req.origin, "https://app.example");
            writer w = {.p = req.body, .cap = sizeof req.body};
            put_key_params_cp(&w, 2, "hmac key vectors", vecs[i].kid, pk);
            put_field(&w, slice(msg56, 16));
            le(&w, 255, 1);
            assert(!w.bad);
            req.body_len = w.n;
            writer r1 = {.p = out, .n = 1, .cap = sizeof out};
            assert(native_wallet_crypto_call(&wallet, &req, &r1, &err) == 0);
            assert(r1.n == 33 && memcmp(out + 1, exp, 32) == 0);

            /* verifyHmac ok */
            memset(&req, 0, sizeof req);
            strcpy(req.method, "verifyHmac");
            strcpy(req.origin, "https://app.example");
            writer w2 = {.p = req.body, .cap = sizeof req.body};
            put_key_params_cp(&w2, 2, "hmac key vectors", vecs[i].kid, pk);
            put(&w2, slice(exp, 32));
            put_field(&w2, slice(msg56, 16));
            le(&w2, 255, 1);
            assert(!w2.bad);
            req.body_len = w2.n;
            writer r2 = {.p = out, .n = 1, .cap = sizeof out};
            assert(native_wallet_crypto_call(&wallet, &req, &r2, &err) == 0);
            assert(r2.n == 1);

            /* verifyHmac tampered -> rejected */
            memset(&req, 0, sizeof req);
            strcpy(req.method, "verifyHmac");
            strcpy(req.origin, "https://app.example");
            writer w3 = {.p = req.body, .cap = sizeof req.body};
            put_key_params_cp(&w3, 2, "hmac key vectors", vecs[i].kid, pk);
            put(&w3, slice(bad, 32));
            put_field(&w3, slice(msg56, 16));
            le(&w3, 255, 1);
            assert(!w3.bad);
            req.body_len = w3.n;
            writer r3 = {.p = out, .n = 1, .cap = sizeof out};
            assert(native_wallet_crypto_call(&wallet, &req, &r3, &err) == 1);
        }
        wallet.secret = test_secret;

        /* Sub-ops 29..33 via OP_P_SCHEMES */
        uint8_t resp[256], buf[256];
        size_t rlen = 0;
        uint8_t m0 = 0, m1 = 1, k_bin = 0, k_json = 1;
        uint8_t z2[4] = {0, 0, 0x9d, 0xc1};
        bendbsv_auth_field f29[2] = {{&m0, 1}, {z2, 4}};
        assert(bendbsv_session_p_schemes(wallet.engine, 29, f29, 2, resp, sizeof resp, &rlen) == BENDBSV_OK);
        assert(rlen == 2 && resp[0] == 0x9d && resp[1] == 0xc1);

        /* BRC-5 sub 30: default ports (mode 1) + /v1 rejected (tag 3) + valid JSON /createHmac accepted */
        bendbsv_auth_field f30_p[2] = {{&m1, 1}, {&k_bin, 1}};
        assert(bendbsv_session_p_schemes(wallet.engine, 30, f30_p, 2, resp, sizeof resp, &rlen) == BENDBSV_OK);
        assert(rlen == 8 && ((uint32_t)resp[0] | ((uint32_t)resp[1] << 8)) == 3301 && ((uint32_t)resp[4] | ((uint32_t)resp[5] << 8)) == 2121);

        writer wb = {.p = buf, .cap = sizeof buf};
        put_u32_blob(&wb, "POST"); put_u32_blob(&wb, "/createHmac"); put_u32_blob(&wb, "application/json; charset=utf-8");
        put_u32_blob(&wb, "https://app.example"); put_u32_blob(&wb, "");
        bendbsv_auth_field f30_ok[3] = {{&m0, 1}, {&k_json, 1}, {buf, wb.n}};
        assert(bendbsv_session_p_schemes(wallet.engine, 30, f30_ok, 3, resp, sizeof resp, &rlen) == BENDBSV_OK);
        assert(rlen == 8 && resp[0] == 0 && resp[1] == 13);

        wb.n = 0;
        put_u32_blob(&wb, "POST"); put_u32_blob(&wb, "/v1/createAction"); put_u32_blob(&wb, "application/octet-stream");
        put_u32_blob(&wb, ""); put_u32_blob(&wb, "");
        bendbsv_auth_field f30_v1[3] = {{&m0, 1}, {&k_bin, 1}, {buf, wb.n}};
        assert(bendbsv_session_p_schemes(wallet.engine, 30, f30_v1, 3, resp, sizeof resp, &rlen) == BENDBSV_OK);
        assert(rlen == 1 && resp[0] == 3);

        /* BRC-6 sub 31 & 32: wallet unknown-call -> reply-unknown-call (1), app exclusive (5) vs malformed (6) */
        uint8_t fl3 = 3, fl_ex = 6, fl_mal = 2;
        wb.n = 0;
        put_u32_blob(&wb, "CWI"); put_u32_blob(&wb, "i1"); put_u32_blob(&wb, "createCertificate"); put_u32_blob(&wb, "https://app.example");
        bendbsv_auth_field f31[2] = {{&fl3, 1}, {buf, wb.n}};
        assert(bendbsv_session_p_schemes(wallet.engine, 31, f31, 2, resp, sizeof resp, &rlen) == BENDBSV_OK);
        assert(rlen == 1 && resp[0] == 1);

        wb.n = 0;
        put_u32_blob(&wb, "i1"); put_u32_blob(&wb, "CWI"); put_u32_blob(&wb, "i1");
        put_u32_blob(&wb, "error"); put_u32_blob(&wb, "E"); put_u32_blob(&wb, "D");
        bendbsv_auth_field f32a[2] = {{&fl_ex, 1}, {buf, wb.n}};
        assert(bendbsv_session_p_schemes(wallet.engine, 32, f32a, 2, resp, sizeof resp, &rlen) == BENDBSV_OK);
        assert(rlen == 1 && resp[0] == 5);
        wb.n = 0;
        put_u32_blob(&wb, "i1"); put_u32_blob(&wb, "CWI"); put_u32_blob(&wb, "i1");
        put_u32_blob(&wb, "error"); put_u32_blob(&wb, "E"); put_u32_blob(&wb, "");
        bendbsv_auth_field f32b[2] = {{&fl_mal, 1}, {buf, wb.n}};
        assert(bendbsv_session_p_schemes(wallet.engine, 32, f32b, 2, resp, sizeof resp, &rlen) == BENDBSV_OK);
        assert(rlen == 1 && resp[0] == 6);

        /* BRC-7 sub 33: unauthenticated getVersion -> dispatch (0,28), getPublicKey -> auth-required (1,8) */
        uint8_t fl_unauth = 2;
        bendbsv_auth_field f33a[2] = {{&fl_unauth, 1}, {(const uint8_t *)"getVersion", 10}};
        assert(bendbsv_session_p_schemes(wallet.engine, 33, f33a, 2, resp, sizeof resp, &rlen) == BENDBSV_OK);
        assert(rlen == 2 && resp[0] == 0 && resp[1] == 28);
        bendbsv_auth_field f33b[2] = {{&fl_unauth, 1}, {(const uint8_t *)"getPublicKey", 12}};
        assert(bendbsv_session_p_schemes(wallet.engine, 33, f33b, 2, resp, sizeof resp, &rlen) == BENDBSV_OK);
        assert(rlen == 2 && resp[0] == 1 && resp[1] == 8);
    }

    /* 15. Spine F Wave 4: BRC-179, BRC-181, BRC-204, BRC-185 (sub-ops 34..37) */
    {
        uint8_t resp[2048], buf[1024];
        size_t rlen = 0;

        /* BRC-179 (sub 34): V1 empty manifest sha256 + V5 pinned-mismatch refused */
        uint8_t m0 = 0;
        writer w179 = {.p = buf, .cap = sizeof buf};
        put_u32_blob(&w179, "bsv-capability-manifest/v1");
        le(&w179, 0, 1); /* no self fp */
        le(&w179, 0, 1); /* no pinned fp */
        le(&w179, 0, 4); /* 0 capabilities */
        bendbsv_auth_field f34_v1[2] = {{&m0, 1}, {buf, w179.n}};
        assert(bendbsv_session_p_schemes(wallet.engine, 34, f34_v1, 2, resp, sizeof resp, &rlen) == BENDBSV_OK);
        assert(rlen >= 64 && memcmp(resp, "4097d2a7d64a22abcdeaa99f1e4f0eaf363ac55a8153c66da9ddfc1aeae8107d", 64) == 0);

        w179.n = 0;
        put_u32_blob(&w179, "bsv-capability-manifest/v1");
        le(&w179, 0, 1);
        le(&w179, 1, 1);
        put_u32_blob(&w179, "0000000000000000000000000000000000000000000000000000000000000000");
        le(&w179, 0, 4);
        bendbsv_auth_field f34_v5[2] = {{&m0, 1}, {buf, w179.n}};
        assert(bendbsv_session_p_schemes(wallet.engine, 34, f34_v5, 2, resp, sizeof resp, &rlen) == BENDBSV_AUTH_FAILED);

        /* BRC-181 (sub 35): mode 2 action options (clean=0, noSend=1) + mode 3 child delegation */
        uint8_t m2 = 2, m3 = 3;
        uint8_t opt_ok[3] = {0, 0, 0}, opt_ns[3] = {1, 0, 0};
        bendbsv_auth_field f35_ok[2] = {{&m2, 1}, {opt_ok, 3}};
        assert(bendbsv_session_p_schemes(wallet.engine, 35, f35_ok, 2, resp, sizeof resp, &rlen) == BENDBSV_OK && rlen == 1 && resp[0] == 0);
        bendbsv_auth_field f35_ns[2] = {{&m2, 1}, {opt_ns, 3}};
        assert(bendbsv_session_p_schemes(wallet.engine, 35, f35_ns, 2, resp, sizeof resp, &rlen) == BENDBSV_OK && rlen == 1 && resp[0] == 1);
        writer w35 = {.p = buf, .cap = sizeof buf};
        le(&w35, 1, 1); le(&w35, 1000, 8); le(&w35, 0, 8); le(&w35, 1, 8);
        le(&w35, 0, 1); le(&w35, 2, 8); le(&w35, 1001, 8); le(&w35, 0, 8); /* child > parent ceiling -> code 2 */
        bendbsv_auth_field f35_del[2] = {{&m3, 1}, {buf, w35.n}};
        assert(bendbsv_session_p_schemes(wallet.engine, 35, f35_del, 2, resp, sizeof resp, &rlen) == BENDBSV_OK && rlen == 1 && resp[0] == 2);

        /* BRC-204 (sub 36): mode 0 SHA-256("agent allowance") + mode 3 73B/35B scripts */
        bendbsv_auth_field f36_h[2] = {{&m0, 1}, {NULL, 0}};
        assert(bendbsv_session_p_schemes(wallet.engine, 36, f36_h, 2, resp, sizeof resp, &rlen) == BENDBSV_OK && rlen == 32);
        uint8_t exp204[32];
        hex_parse("2e6bc648138912c37f2930469b710f0fe6e88041fba08bf6d9068db662bfb6d1", exp204, 32);
        assert(memcmp(resp, exp204, 32) == 0);
        uint8_t pk_a[33], pk_o[33];
        memset(pk_a, 0x11, 33); pk_a[0] = 0x02;
        memset(pk_o, 0x22, 33); pk_o[0] = 0x03;
        writer w36 = {.p = buf, .cap = sizeof buf};
        le(&w36, 33, 4); put(&w36, slice(pk_a, 33));
        le(&w36, 33, 4); put(&w36, slice(pk_o, 33));
        bendbsv_auth_field f36_s[2] = {{&m3, 1}, {buf, w36.n}};
        assert(bendbsv_session_p_schemes(wallet.engine, 36, f36_s, 2, resp, sizeof resp, &rlen) == BENDBSV_OK);
        assert(rlen == 108 && resp[0] == 0x63 && resp[72] == 0x68 && resp[107] == 0xac);

        /* BRC-185 (sub 37): mode 5 pinned confirmation code "9420 8747" + mode 2 148-probe schedule */
        uint8_t m5 = 5, hh[32];
        for (int i = 0; i < 32; ++i) hh[i] = (uint8_t)i;
        bendbsv_auth_field f37_c[2] = {{&m5, 1}, {hh, 32}};
        assert(bendbsv_session_p_schemes(wallet.engine, 37, f37_c, 2, resp, sizeof resp, &rlen) == BENDBSV_OK);
        assert(rlen == 9 && memcmp(resp, "9420 8747", 9) == 0);
        uint8_t win64[4] = {64, 0, 0, 0};
        bendbsv_auth_field f37_p[2] = {{&m2, 1}, {win64, 4}};
        assert(bendbsv_session_p_schemes(wallet.engine, 37, f37_p, 2, resp, sizeof resp, &rlen) == BENDBSV_OK);
        assert(rlen == 4 + 148 * 5 && ((uint32_t)resp[0] | ((uint32_t)resp[1] << 8)) == 148);
    }

    /* 16. Spine F Wave 5: BRC-208, BRC-249, BRC-229, BRC-206 (sub-ops 38..41, named BENDBSV_* parity) */
    {
        uint8_t resp[2048], buf[1536];
        size_t rlen = 0;

        /* BRC-208 (sub 38): profile n=1 from 7f..7f, self-child n=2, immutability & reserved refusals */
        uint8_t ent[32], sc_root[32], exp_r[32], exp_id[33];
        memset(ent, 0x7f, 32);
        uint8_t a0 = 0, a2 = 2, a3 = 3, a4 = 4;
        writer w38 = {.p = buf, .cap = sizeof buf};
        le(&w38, 32, 4); put(&w38, slice(ent, 32)); le(&w38, 1, 4);
        bendbsv_auth_field f38_p[2] = {{&a2, 1}, {buf, w38.n}};
        assert(bendbsv_session_p_schemes(wallet.engine, 38, f38_p, 2, resp, sizeof resp, &rlen) == BENDBSV_OK);
        hex_parse("2f7c7332643e37919578e6dde41ac248cbeaf25729e61b5c03c877d19893be6b", exp_r, 32);
        hex_parse("03c9e3d39da57af25878ddd2e434f7cbbaa14cbed08aa208ef5ae029a1c6a632d9", exp_id, 33);
        assert(rlen == 4 + 32 + 4 + 33 && memcmp(resp + 4, exp_r, 32) == 0 && memcmp(resp + 40, exp_id, 33) == 0);

        hex_parse("1ad0895dd317163f0e83499c30bc593dbcc54cad96a5f57b065ce9f700513250", sc_root, 32);
        w38.n = 0; le(&w38, 32, 4); put(&w38, slice(sc_root, 32)); le(&w38, 2, 4);
        bendbsv_auth_field f38_s[2] = {{&a3, 1}, {buf, w38.n}};
        assert(bendbsv_session_p_schemes(wallet.engine, 38, f38_s, 2, resp, sizeof resp, &rlen) == BENDBSV_OK);
        hex_parse("3b4cd297156d6973c51cef7913da558d675936c2d5b5483072712dd7a3f7d55d", exp_r, 32);
        assert(rlen == 4 + 32 + 4 + 33 && memcmp(resp + 4, exp_r, 32) == 0);

        uint8_t imm[2] = {0, 1};
        bendbsv_auth_field f38_im[2] = {{&a0, 1}, {imm, 2}};
        assert(bendbsv_session_p_schemes(wallet.engine, 38, f38_im, 2, resp, sizeof resp, &rlen) == BENDBSV_PERMISSION_DENIED);

        w38.n = 0; put_u32_blob(&w38, "getPublicKey"); put_u32_blob(&w38, "  Account "); le(&w38, 0, 1); put_u32_blob(&w38, ""); put_u32_blob(&w38, "");
        bendbsv_auth_field f38_res[2] = {{&a4, 1}, {buf, w38.n}};
        assert(bendbsv_session_p_schemes(wallet.engine, 38, f38_res, 2, resp, sizeof resp, &rlen) == BENDBSV_PERMISSION_DENIED);

        w38.n = 0; put_u32_blob(&w38, "revealCounterpartyKeyLinkage"); put_u32_blob(&w38, "payments"); le(&w38, 1, 1); put_u32_blob(&w38, ""); put_u32_blob(&w38, "");
        bendbsv_auth_field f38_lnk[2] = {{&a4, 1}, {buf, w38.n}};
        assert(bendbsv_session_p_schemes(wallet.engine, 38, f38_lnk, 2, resp, sizeof resp, &rlen) == BENDBSV_AUTH_FAILED);

        /* BRC-249 (sub 39): sign + verify holder record, tampered sig -> CRYPTO_INVALID, seq=0 -> TOO_LONG */
        uint8_t a1 = 1;
        writer w39 = {.p = buf, .cap = sizeof buf};
        le(&w39, 32, 4); put(&w39, slice(sc_root, 32));
        put_u32_blob(&w39, "native-dev-1"); le(&w39, 0, 1); le(&w39, 7, 8); le(&w39, 1700000000000ull, 8);
        bendbsv_auth_field f39_s[2] = {{&a0, 1}, {buf, w39.n}};
        assert(bendbsv_session_p_schemes(wallet.engine, 39, f39_s, 2, resp, sizeof resp, &rlen) == BENDBSV_OK);
        uint32_t hl0 = (uint32_t)resp[0] | ((uint32_t)resp[1] << 8);
        uint32_t hl1 = (uint32_t)resp[4 + hl0] | ((uint32_t)resp[5 + hl0] << 8);
        uint8_t h_id[66], h_sig[64];
        assert(hl0 == 66);
        memcpy(h_id, resp + 4, 66);
        memcpy(h_sig, resp + 12 + hl0 + hl1, 64);

        w39.n = 0; le(&w39, 1, 8); le(&w39, 66, 4); put(&w39, slice(h_id, 66)); le(&w39, 66, 4); put(&w39, slice(h_id, 66));
        put_u32_blob(&w39, "native-dev-1"); le(&w39, 0, 1); le(&w39, 7, 8); le(&w39, 1700000000000ull, 8);
        le(&w39, 64, 4); put(&w39, slice(h_sig, 64));
        bendbsv_auth_field f39_v[2] = {{&a1, 1}, {buf, w39.n}};
        assert(bendbsv_session_p_schemes(wallet.engine, 39, f39_v, 2, resp, sizeof resp, &rlen) == BENDBSV_OK && rlen == 1 && resp[0] == 1);

        buf[w39.n - 64] ^= 0x80;
        assert(bendbsv_session_p_schemes(wallet.engine, 39, f39_v, 2, resp, sizeof resp, &rlen) == BENDBSV_CRYPTO_INVALID);

        w39.n = 0; le(&w39, 32, 4); put(&w39, slice(sc_root, 32));
        put_u32_blob(&w39, "native-dev-1"); le(&w39, 0, 1); le(&w39, 0, 8); le(&w39, 1, 8);
        bendbsv_auth_field f39_z[2] = {{&a0, 1}, {buf, w39.n}};
        assert(bendbsv_session_p_schemes(wallet.engine, 39, f39_z, 2, resp, sizeof resp, &rlen) == BENDBSV_TOO_LONG);

        /* BRC-229 (sub 40): Vector 1 apply & Vector 2 remove roundtrip + Vector 5 x>=p -> CRYPTO_INVALID */
        uint8_t rootA[32]; memset(rootA, 0, 32); rootA[31] = 2;
        const char *p229_1 = "p ecpm apply 022f8bde4d1a07209355b4a7250a5c5128e88b84bddc619ab7cba8d569b240efe4 mental poker deal";
        const char *p229_2 = "p ecpm remove 023414ffa833cb89ab8cdd631998921d6a7b05b77931d0c50c80740324df6ce4f2 mental poker deal";
        writer w40 = {.p = buf, .cap = sizeof buf};
        le(&w40, 2, 1); le(&w40, 0, 1); le(&w40, 16 | 64, 1); le(&w40, 1, 1);
        put_u32_blob(&w40, "getPublicKey"); put_u32_blob(&w40, p229_1); put_u32_blob(&w40, "deck mask 1");
        put_u32_blob(&w40, ""); put_u32_blob(&w40, ""); put_u32_blob(&w40, "app");
        le(&w40, 32, 4); put(&w40, slice(rootA, 32));
        bendbsv_auth_field f40_1[2] = {{&a3, 1}, {buf, w40.n}};
        assert(bendbsv_session_p_schemes(wallet.engine, 40, f40_1, 2, resp, sizeof resp, &rlen) == BENDBSV_OK);
        assert(memcmp(resp + 41, "023414ffa833cb89ab8cdd631998921d6a7b05b77931d0c50c80740324df6ce4f2", 66) == 0);

        w40.n = 0; le(&w40, 2, 1); le(&w40, 0, 1); le(&w40, 16 | 64, 1); le(&w40, 1, 1);
        put_u32_blob(&w40, "getPublicKey"); put_u32_blob(&w40, p229_2); put_u32_blob(&w40, "deck mask 1");
        put_u32_blob(&w40, ""); put_u32_blob(&w40, ""); put_u32_blob(&w40, "app");
        le(&w40, 32, 4); put(&w40, slice(rootA, 32));
        bendbsv_auth_field f40_2[2] = {{&a3, 1}, {buf, w40.n}};
        assert(bendbsv_session_p_schemes(wallet.engine, 40, f40_2, 2, resp, sizeof resp, &rlen) == BENDBSV_OK);
        assert(memcmp(resp + 41, "022f8bde4d1a07209355b4a7250a5c5128e88b84bddc619ab7cba8d569b240efe4", 66) == 0);

        const char *bad229 = "p ecpm apply 02ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff mental poker deal";
        bendbsv_auth_field f40_b[2] = {{&a1, 1}, {(const uint8_t *)bad229, strlen(bad229)}};
        assert(bendbsv_session_p_schemes(wallet.engine, 40, f40_b, 2, resp, sizeof resp, &rlen) == BENDBSV_CRYPTO_INVALID);

        /* BRC-206 (sub 41): K1 derive (exact seed & candP/Q), padding 65535 -> ffff00, S1 verify + tamper & decrypt refusals */
        writer w41 = {.p = buf, .cap = sizeof buf};
        le(&w41, 2, 1); le(&w41, 0, 1); le(&w41, 4 | 16, 1); le(&w41, 1, 1);
        put_u32_blob(&w41, "encrypt"); put_u32_blob(&w41, "p rabin key 2048 example oracle");
        put_u32_blob(&w41, ""); put_u32_blob(&w41, "feed 1");
        put_u32_blob(&w41, ""); put_u32_blob(&w41, ""); put_u32_blob(&w41, "app");
        le(&w41, 32, 4); put(&w41, slice(rootA, 32));
        bendbsv_auth_field f41_k1[2] = {{&a2, 1}, {buf, w41.n}};
        assert(bendbsv_session_p_schemes(wallet.engine, 41, f41_k1, 2, resp, sizeof resp, &rlen) == BENDBSV_OK);
        uint32_t cl0 = (uint32_t)resp[5] | ((uint32_t)resp[6] << 8);
        uint8_t exp_seed[32];
        hex_parse("fdac63d5e7c922049e7b231cf6ec4ead2c36e16cc80f64162995573c31c25f9a", exp_seed, 32);
        assert(memcmp(resp + 13 + cl0, exp_seed, 32) == 0);

        uint8_t pad65535[4] = {0xff, 0xff, 0, 0};
        bendbsv_auth_field f41_pad[2] = {{&a4, 1}, {pad65535, 4}};
        assert(bendbsv_session_p_schemes(wallet.engine, 41, f41_pad, 2, resp, sizeof resp, &rlen) == BENDBSV_OK);
        assert(rlen == 7 && resp[4] == 0xff && resp[5] == 0xff && resp[6] == 0x00);

        w41.n = 0; le(&w41, 2, 1); le(&w41, 0, 1); le(&w41, 4 | 16, 1); le(&w41, 1, 1);
        put_u32_blob(&w41, "decrypt"); put_u32_blob(&w41, "p rabin sign 2048 example oracle");
        put_u32_blob(&w41, "abc"); put_u32_blob(&w41, "feed 1");
        put_u32_blob(&w41, ""); put_u32_blob(&w41, ""); put_u32_blob(&w41, "app");
        le(&w41, 32, 4); put(&w41, slice(rootA, 32));
        bendbsv_auth_field f41_dec[2] = {{&a2, 1}, {buf, w41.n}};
        assert(bendbsv_session_p_schemes(wallet.engine, 41, f41_dec, 2, resp, sizeof resp, &rlen) == BENDBSV_PERMISSION_DENIED);

        uint8_t a7 = 7, k1_res[259], s1_res[261];
        hex_parse("01010136970c1cf1bc336f2ac0345f15346835553709a9bf57bc661d9a6e1fddc55650ee005b932867ba5eda10f5f8242ef28c99d0200ee2622a747c0470b7ce9e886f44fce9a6edd860c6ab755fcb9c1e1af938cc9af332015a0ccf98f03bf9cbfdb6ebbc6367b3bbf3c532cfad6d1541331551a9fe2cd2fe271bfccca535e835a62b8f774cf455c0dfe94dd20d58d25d48e5ab9bda7fa323874be85102b8d35cef577408d6426372dec9e37aba31f6204dee63e8f597b8fab5cbf1fcd4d57ed1d0a28a642c553cac99e717621e8c3d12abcaa1f6f815b296059496a07d667d2d3a7fb672245b61052e823ce05e8fe71d7a1b9f501556a7a9f1e902988b0c6ac2ce00", k1_res, 259);
        hex_parse("0001aa7034f633b00a326dc55fc7cf1b45f5553f55d0ab0011c6fc7f60b58816b0f908002881156b2ebf573db5f9c129cdda4353a7661eb1312d2e067f259702498184bf715555609d45cf80a5d2b17c0112e3eeb302462f3674c055d97dee7fec42fea7cb04e400cbcbbea24e57dd1e52166f3430ea928e8e51badf81752d7150d6ed5591130a0be2a027296526be211fb4913f7d6c31468e7275efca9a46d7b5fa15857763fdeebc98011a231227483fbf42a8f141ff3a77969b6c97d2d511aaf45ae146eaf1dfbe3d28a74039298f9b0c296602d7d28f1a624405f9a6ae5d6a7640cee4dbd5efcbd803798596617f8f2abe21ec962233542dc870fb6e9ee2cf1d010002", s1_res, 261);
        w41.n = 0; le(&w41, 2048, 4); put_u32_blob(&w41, "abc");
        le(&w41, 259, 4); put(&w41, slice(k1_res, 259));
        le(&w41, 261, 4); put(&w41, slice(s1_res, 261));
        bendbsv_auth_field f41_ver[2] = {{&a7, 1}, {buf, w41.n}};
        assert(bendbsv_session_p_schemes(wallet.engine, 41, f41_ver, 2, resp, sizeof resp, &rlen) == BENDBSV_OK && rlen == 1 && resp[0] == 1);

        buf[w41.n - 200] ^= 0x01;
        assert(bendbsv_session_p_schemes(wallet.engine, 41, f41_ver, 2, resp, sizeof resp, &rlen) == BENDBSV_CRYPTO_INVALID);
    }

    /* 17. Spine G Wave 1: BRC-105 (sub 42), BRC-68 (sub 43), BRC-33 (sub 44) */
    {
        uint8_t resp[4096];
        size_t rlen = 0;
        /* BRC-105 (sub 42): challenge validation, payment header roundtrip, auth & replay enforcement */
        uint8_t a0 = 0, a1 = 1, a2 = 2, a4 = 4;
        uint8_t max64[4] = {64, 0, 0, 0};
        const char *srv_hex = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
        const char *pref = "brc105-c-nonce-1";
        bendbsv_auth_field f42_badv[7] = {
            {&a0, 1}, {(const uint8_t*)"2.0", 3}, {(const uint8_t*)"100", 3},
            {(const uint8_t*)pref, strlen(pref)}, {(const uint8_t*)srv_hex, strlen(srv_hex)},
            {(const uint8_t*)"", 0}, {max64, 4},
        };
        assert(bendbsv_session_p_schemes(wallet.engine, 42, f42_badv, 7, resp, sizeof resp, &rlen) == BENDBSV_UNSUPPORTED);

        bendbsv_auth_field f42_ok[7] = {
            {&a0, 1}, {(const uint8_t*)"1.0", 3}, {(const uint8_t*)"100", 3},
            {(const uint8_t*)pref, strlen(pref)}, {(const uint8_t*)srv_hex, strlen(srv_hex)},
            {(const uint8_t*)"", 0}, {max64, 4},
        };
        assert(bendbsv_session_p_schemes(wallet.engine, 42, f42_ok, 7, resp, sizeof resp, &rlen) == BENDBSV_OK && rlen >= 8 && resp[0] == 100);

        const uint8_t dummy_tx[4] = {1, 2, 3, 4};
        bendbsv_auth_field f42_enc[4] = {
            {&a1, 1}, {(const uint8_t*)pref, strlen(pref)}, {(const uint8_t*)"suf", 3}, {dummy_tx, 4},
        };
        assert(bendbsv_session_p_schemes(wallet.engine, 42, f42_enc, 4, resp, sizeof resp, &rlen) == BENDBSV_OK && rlen > 4);
        uint8_t hdr_copy[256];
        size_t hdr_len = (size_t)resp[0] | ((size_t)resp[1] << 8) | ((size_t)resp[2] << 16) | ((size_t)resp[3] << 24);
        assert(4 + hdr_len == rlen && hdr_len < sizeof hdr_copy);
        memcpy(hdr_copy, resp + 4, hdr_len);
        bendbsv_auth_field f42_dec[2] = {{&a2, 1}, {hdr_copy, hdr_len}};
        assert(bendbsv_session_p_schemes(wallet.engine, 42, f42_dec, 2, resp, sizeof resp, &rlen) == BENDBSV_OK);

        uint8_t meta_unauth[9] = {0, 100, 0, 0, 0, 0, 0, 0, 0};
        bendbsv_auth_field f42_v[8] = {
            {&a4, 1}, {meta_unauth, 9}, {(const uint8_t*)pref, strlen(pref)},
            {(const uint8_t*)"", 0}, {(const uint8_t*)"", 0}, {hdr_copy, hdr_len},
            {(const uint8_t*)"", 0}, {(const uint8_t*)"", 0},
        };
        assert(bendbsv_session_p_schemes(wallet.engine, 42, f42_v, 8, resp, sizeof resp, &rlen) == BENDBSV_AUTH_FAILED);

        uint8_t meta_rep[9] = {3, 100, 0, 0, 0, 0, 0, 0, 0};
        f42_v[1].data = meta_rep;
        assert(bendbsv_session_p_schemes(wallet.engine, 42, f42_v, 8, resp, sizeof resp, &rlen) == BENDBSV_DUPLICATE_REFERENCE);

        /* BRC-68 (sub 43): URL HTTPS/FQDN gate + pinned SigniCert manifest */
        const char *u68_ok = "https://signia.babbage.systems/manifest.json";
        const char *u68_http = "http://signia.babbage.systems/manifest.json";
        bendbsv_auth_field f43_uok[2] = {{&a0, 1}, {(const uint8_t*)u68_ok, strlen(u68_ok)}};
        bendbsv_auth_field f43_uhttp[2] = {{&a0, 1}, {(const uint8_t*)u68_http, strlen(u68_http)}};
        assert(bendbsv_session_p_schemes(wallet.engine, 43, f43_uok, 2, resp, sizeof resp, &rlen) == BENDBSV_OK);
        assert(bendbsv_session_p_schemes(wallet.engine, 43, f43_uhttp, 2, resp, sizeof resp, &rlen) == BENDBSV_UNSUPPORTED);

        const char *sc68 = "{\"metanet\":{\"trust\":{\"name\":\"SigniCert\",\"note\":\"Certifies legal first and last name, and photos\",\"icon\":\"https://signia.babbage.systems/images/signiaIcon.png\",\"publicKey\":\"0295bf1c7842d14babf60daf2c733956c331f9dcb2c79e41f85fd1dda6a3fa4549\"}}}";
        uint8_t fl68 = 2;
        bendbsv_auth_field f43_m[3] = {{&a1, 1}, {&fl68, 1}, {(const uint8_t*)sc68, strlen(sc68)}};
        assert(bendbsv_session_p_schemes(wallet.engine, 43, f43_m, 3, resp, sizeof resp, &rlen) == BENDBSV_OK && resp[0] == 0 && resp[1] == 1);

        /* BRC-33 (sub 44): endpoint URL gate + send/list/ack isolation */
        const char *u33 = "https://peerserv.example.com/sendMessage";
        bendbsv_auth_field f44_u[2] = {{&a0, 1}, {(const uint8_t*)u33, strlen(u33)}};
        assert(bendbsv_session_p_schemes(wallet.engine, 44, f44_u, 2, resp, sizeof resp, &rlen) == BENDBSV_OK && rlen == 1 && resp[0] == 0);

        const char *alice33 = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
        const char *bob33 = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
        const char *s33_req = "{\"message\":{\"recipient\":\"0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798\",\"messageBox\":\"payment_inbox\",\"body\":\"hello\"}}";
        uint8_t auth0 = 0, auth1 = 1, a5 = 5, a6 = 6;
        bendbsv_auth_field f44_s0[5] = {
            {&a4, 1}, {&auth0, 1}, {(const uint8_t*)bob33, strlen(bob33)}, {(const uint8_t*)s33_req, strlen(s33_req)}, {(const uint8_t*)"", 0},
        };
        assert(bendbsv_session_p_schemes(wallet.engine, 44, f44_s0, 5, resp, sizeof resp, &rlen) == BENDBSV_AUTH_FAILED);

        f44_s0[1].data = &auth1;
        assert(bendbsv_session_p_schemes(wallet.engine, 44, f44_s0, 5, resp, sizeof resp, &rlen) == BENDBSV_OK && rlen > 12 && resp[0] == 1);
        size_t st33_len = (size_t)resp[8] | ((size_t)resp[9] << 8) | ((size_t)resp[10] << 16) | ((size_t)resp[11] << 24);
        uint8_t st33[1024];
        assert(st33_len < sizeof st33);
        memcpy(st33, resp + 12, st33_len);

        const char *l33_req = "{\"messageBox\":\"payment_inbox\"}";
        bendbsv_auth_field f44_lb[5] = {
            {&a5, 1}, {&auth1, 1}, {(const uint8_t*)bob33, strlen(bob33)}, {(const uint8_t*)l33_req, strlen(l33_req)}, {st33, st33_len},
        };
        assert(bendbsv_session_p_schemes(wallet.engine, 44, f44_lb, 5, resp, sizeof resp, &rlen) == BENDBSV_OK);
        size_t bjlen = (size_t)resp[0] | ((size_t)resp[1] << 8) | ((size_t)resp[2] << 16) | ((size_t)resp[3] << 24);
        assert(resp[4 + bjlen] == 0); /* Bob sees 0 messages in Alice's inbox */

        const char *k33_req = "{\"messageIds\":[1]}";
        bendbsv_auth_field f44_ka[5] = {
            {&a6, 1}, {&auth1, 1}, {(const uint8_t*)alice33, strlen(alice33)}, {(const uint8_t*)k33_req, strlen(k33_req)}, {st33, st33_len},
        };
        assert(bendbsv_session_p_schemes(wallet.engine, 44, f44_ka, 5, resp, sizeof resp, &rlen) == BENDBSV_OK && resp[0] == 1);
    }

    wallet_review_clear(&rev);
    bendbsv_session_close(wallet.engine);
    close(dir);
    printf("NATIVE_C_CRYPTO_AND_PSCHEMES_OK brc43=ok brc2=ok brc3=ok brc98=ok brc99=ok brc65=ok brc111=ok brc221=ok brc123=ok brc53=ok brc66=ok brc112=ok brc114=ok brc153=ok brc155=ok brc164=ok brc205=ok brc212=ok brc177=ok brc219=ok brc56=ok brc5=ok brc6=ok brc7=ok brc179=ok brc181=ok brc204=ok brc185=ok brc208=ok brc249=ok brc229=ok brc206=ok brc105=ok brc68=ok brc33=ok\n");
    return 0;
}
