#define _POSIX_C_SOURCE 200809L
#include "wallet_action_impl.h"
#include "wallet_actions.h"
#include "wallet_state.h"

#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static bool dummy_tip(void *ctx, uint64_t *height, uint8_t id[32]) {
    (void)ctx;
    *height = 0;
    memset(id, 0, 32);
    return false;
}

static bool dummy_header(void *ctx, uint64_t height, uint8_t raw[80]) {
    (void)ctx;
    (void)height;
    memset(raw, 0, 80);
    return false;
}

static bool dummy_secret(void *ctx, uint8_t out[32]) {
    (void)ctx;
    memset(out, 0, 32);
    return false;
}

typedef struct {
    uint8_t txid[32];
    uint32_t vout;
    uint64_t satoshis;
    const uint8_t *script;
    size_t script_len;
    const char *basket;
    const char *tag;
    const char *instructions;
    uint8_t status; /* 0=unspent, 2=spent */
} seed_output;

static void write_seed_state(int dir, const seed_output *outs, size_t n) {
    uint8_t *buf = malloc(BENDBSV_MAX_REPLY_BYTES);
    assert(buf != NULL);
    writer w = {.p = buf, .cap = BENDBSV_MAX_REPLY_BYTES};
    put(&w, slice("WST\1", 4));
    le(&w, 0, 2); /* 0 drafts */
    le(&w, 0, 2); /* 0 blobs */
    le(&w, n, 2);
    for (size_t i = 0; i < n; ++i) {
        put(&w, slice(outs[i].txid, 32));
        le(&w, outs[i].vout, 4);
        le(&w, outs[i].satoshis, 8);
        put_blob(&w, slice(outs[i].script, outs[i].script_len));
        if (outs[i].basket) {
            le(&w, 1, 1);
            put_blob(&w, slice(outs[i].basket, strlen(outs[i].basket)));
        } else {
            le(&w, 0, 1);
        }
        if (outs[i].tag) {
            le(&w, 1, 2);
            put_blob(&w, slice(outs[i].tag, strlen(outs[i].tag)));
        } else {
            le(&w, 0, 2);
        }
        if (outs[i].instructions) {
            le(&w, 1, 1);
            put_blob(&w, slice(outs[i].instructions, strlen(outs[i].instructions)));
        } else {
            le(&w, 0, 1);
        }
        le(&w, outs[i].status, 1);
    }
    le(&w, 0, 2); /* 0 hidden noSend txids */
    assert(!w.bad);
    wallet_snapshot s = {0};
    assert(wallet_snapshot_load(dir, &s));
    assert(wallet_snapshot_state(&s, slice(buf, w.n)));
    assert(wallet_snapshot_commit(dir, &s));
    wallet_snapshot_free(&s);
    free(buf);
}

static void encode_req(wallet_request *req, const char *basket, const char *tag,
                       uint8_t mode, uint8_t include, uint8_t instr, uint8_t inc_tags,
                       uint8_t inc_labels, uint64_t limit, uint64_t offset, uint8_t seek,
                       const uint8_t *ext, size_t ext_len) {
    memset(req, 0, sizeof *req);
    strcpy(req->method, "listOutputs");
    strcpy(req->origin, "https://app.example");
    writer w = {.p = req->body, .cap = sizeof req->body};
    put_field(&w, slice(basket, strlen(basket)));
    if (tag) {
        varint(&w, 1);
        put_field(&w, slice(tag, strlen(tag)));
    } else {
        varint(&w, 0);
    }
    le(&w, mode, 1);
    le(&w, include, 1);
    le(&w, instr, 1);
    le(&w, inc_tags, 1);
    le(&w, inc_labels, 1);
    varint(&w, limit);
    varint(&w, offset);
    le(&w, seek, 1);
    if (ext_len) put(&w, slice(ext, ext_len));
    assert(!w.bad);
    req->body_len = w.n;
}

static void check_balance_bytes(const uint8_t *buf, size_t len, bool ext1, uint64_t expected_sats) {
    assert(len >= 2 && buf[0] == 0);
    reader r = {.rest = slice(buf + 1, len - 1)};
    if (ext1) {
        assert(compact(&r) == UINT64_MAX);
    }
    assert(compact(&r) == expected_sats);
    assert(compact(&r) == UINT64_MAX); /* absent BEEF */
    assert(done(&r));                  /* zero output records */
}

int main(int argc, char **argv) {
    assert(argc == 4);
    int dir = open(argv[3], O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    assert(dir >= 0);

    wallet_actions wallet = {
        .directory = dir,
        .header = dummy_header,
        .tip = dummy_tip,
        .secret = dummy_secret,
    };
    assert(bendbsv_session_open(argv[1], argv[2], 5000, &wallet.engine) == BENDBSV_OK);

    static const uint8_t script_a[] = {0x51};
    uint8_t txid[32];
    for (size_t i = 0; i < 32; ++i) txid[i] = (uint8_t)(i + 1);

    /* 1. BRC-112 single 17-satoshi output (+ 99-satoshi spent output excluded) */
    seed_output bal17[2] = {
        { .vout = 0, .satoshis = 17, .script = script_a, .script_len = 1,
          .basket = "savings", .tag = "alpha", .instructions = "meta17", .status = 0 },
        { .vout = 1, .satoshis = 99, .script = script_a, .script_len = 1,
          .basket = "savings", .tag = "alpha", .instructions = NULL, .status = 2 },
    };
    memcpy(bal17[0].txid, txid, 32);
    memcpy(bal17[1].txid, txid, 32);
    write_seed_state(dir, bal17, 2);

    wallet_request req;
    uint8_t out[4096];
    wallet_review rev = {0};
    const char *err = NULL;
    uint8_t ext1 = 1;

    /* Legacy balance query -> exact total 17 (NOT count 1 or 0) */
    encode_req(&req, "balance savings", NULL, 255, 255, 255, 255, 255, UINT64_MAX, 0, 255, NULL, 0);
    {
        writer reply = {.p = out, .n = 1, .cap = sizeof out};
        out[0] = 0;
        assert(native_wallet_call(&wallet, &req, false, &reply, &rev, &err) == 0);
        check_balance_bytes(out, reply.n, false, 17);
    }
    /* Extension-1 balance query -> signed -1 ack precedes 17 */
    encode_req(&req, "balance savings", NULL, 255, 255, 255, 255, 255, UINT64_MAX, 0, 255, &ext1, 1);
    {
        writer reply = {.p = out, .n = 1, .cap = sizeof out};
        out[0] = 0;
        assert(native_wallet_call(&wallet, &req, false, &reply, &rev, &err) == 0);
        check_balance_bytes(out, reply.n, true, 17);
    }
    /* Tag-filtered balance match vs miss */
    encode_req(&req, "balance savings", "alpha", 1, 255, 255, 255, 255, UINT64_MAX, 0, 255, NULL, 0);
    {
        writer reply = {.p = out, .n = 1, .cap = sizeof out};
        out[0] = 0;
        assert(native_wallet_call(&wallet, &req, false, &reply, &rev, &err) == 0);
        check_balance_bytes(out, reply.n, false, 17);
    }
    encode_req(&req, "balance savings", "other", 1, 255, 255, 255, 255, UINT64_MAX, 0, 255, NULL, 0);
    {
        writer reply = {.p = out, .n = 1, .cap = sizeof out};
        out[0] = 0;
        assert(native_wallet_call(&wallet, &req, false, &reply, &rev, &err) == 0);
        check_balance_bytes(out, reply.n, false, 0);
    }
    /* Reject BRC-112 module fallbacks */
    encode_req(&req, "balance p color asset", NULL, 255, 255, 255, 255, 255, UINT64_MAX, 0, 255, NULL, 0);
    {
        writer reply = {.p = out, .n = 1, .cap = sizeof out};
        assert(native_wallet_call(&wallet, &req, false, &reply, &rev, &err) == 1);
    }
    encode_req(&req, "p color balance asset", NULL, 255, 255, 255, 255, 255, UINT64_MAX, 0, 255, NULL, 0);
    {
        writer reply = {.p = out, .n = 1, .cap = sizeof out};
        assert(native_wallet_call(&wallet, &req, false, &reply, &rev, &err) == 1);
    }

    /* 2. Exact legacy vs extension-1 wire bytes WITH and WITHOUT attachments */
    for (int ext_mode = 0; ext_mode < 2; ++ext_mode) {
        for (int attached = 0; attached < 2; ++attached) {
            encode_req(&req, "savings", NULL, 255,
                       attached ? 1 : 255, attached ? 1 : 0, attached ? 1 : 0, 0,
                       UINT64_MAX, 0, 255, ext_mode ? &ext1 : NULL, ext_mode ? 1 : 0);
            writer reply = {.p = out, .n = 1, .cap = sizeof out};
            out[0] = 0;
            assert(native_wallet_call(&wallet, &req, false, &reply, &rev, &err) == 0);
            reader r = {.rest = slice(out + 1, reply.n - 1)};
            if (ext_mode) assert(compact(&r) == UINT64_MAX); /* -1 ack */
            assert(compact(&r) == 1);                        /* totalOutputs = 1 */
            assert(compact(&r) == UINT64_MAX);               /* BEEF absent */
            bytes rev_txid = take(&r, 32);
            for (size_t i = 0; i < 32; ++i) assert(rev_txid.p[i] == txid[31 - i]);
            assert(compact(&r) == 0);                        /* vout */
            assert(compact(&r) == 17);                       /* satoshis */
            if (attached) {
                bytes ls = field(&r, 64, false);
                assert(ls.n == 1 && ls.p[0] == 0x51);
            } else {
                assert(compact(&r) == UINT64_MAX);
            }
            if (ext_mode) {
                assert(read_le(&r, 1) == 1);                 /* spendable = true */
            }
            if (attached) {
                bytes ci = field(&r, 64, false);
                assert(equals(ci, "meta17"));
                assert(compact(&r) == 1);
                assert(equals(field(&r, 64, false), "alpha"));
            } else {
                assert(compact(&r) == UINT64_MAX);           /* customInstructions absent */
                assert(compact(&r) == UINT64_MAX);           /* tags absent */
            }
            assert(compact(&r) == UINT64_MAX);               /* labels absent */
            assert(done(&r));
        }
    }

    /* 3. Signed pagination: 0, +1, -1, -2, -3, -4, -4294967296, out-of-range */
    seed_output three[3] = {
        { .vout = 0, .satoshis = 100, .script = script_a, .script_len = 1, .basket = "savings", .status = 0 },
        { .vout = 1, .satoshis = 200, .script = script_a, .script_len = 1, .basket = "savings", .status = 0 },
        { .vout = 2, .satoshis = 300, .script = script_a, .script_len = 1, .basket = "savings", .status = 0 },
    };
    for (int i = 0; i < 3; ++i) memcpy(three[i].txid, txid, 32);
    write_seed_state(dir, three, 3);

    struct { uint64_t offset; size_t want_n; uint32_t vouts[2]; } pages[] = {
        { 0, 2, {0, 1} },
        { 1, 2, {1, 2} },
        { UINT64_MAX, 2, {2, 1} },              /* -1: newest-first skip 0 */
        { UINT64_MAX - 1, 2, {1, 0} },          /* -2: newest-first skip 1 */
        { UINT64_MAX - 2, 1, {0, 0} },          /* -3: oldest only */
        { UINT64_MAX - 3, 0, {0, 0} },          /* -4: empty */
        { UINT64_C(0xffffffff00000000), 0, {0, 0} }, /* -4294967296: max valid negative */
    };
    for (size_t p = 0; p < sizeof pages / sizeof pages[0]; ++p) {
        encode_req(&req, "savings", NULL, 255, 255, 255, 255, 255, 2, pages[p].offset, 255, NULL, 0);
        writer reply = {.p = out, .n = 1, .cap = sizeof out};
        out[0] = 0;
        assert(native_wallet_call(&wallet, &req, false, &reply, &rev, &err) == 0);
        reader r = {.rest = slice(out + 1, reply.n - 1)};
        assert(compact(&r) == 3);          /* totalOutputs = 3 */
        assert(compact(&r) == UINT64_MAX); /* BEEF absent */
        for (size_t k = 0; k < pages[p].want_n; ++k) {
            take(&r, 32);
            assert(compact(&r) == pages[p].vouts[k]);
            compact(&r); /* satoshis */
            assert(compact(&r) == UINT64_MAX); /* script */
            assert(compact(&r) == UINT64_MAX); /* instr */
            assert(compact(&r) == UINT64_MAX); /* tags */
            assert(compact(&r) == UINT64_MAX); /* labels */
        }
        assert(done(&r));
    }
    /* Out-of-range offsets (+2^32 and -2^32 - 1) */
    encode_req(&req, "savings", NULL, 255, 255, 255, 255, 255, 2, UINT64_C(0x100000000), 255, NULL, 0);
    { writer reply = {.p = out, .n = 1, .cap = sizeof out}; assert(native_wallet_call(&wallet, &req, false, &reply, &rev, &err) == 6); }
    encode_req(&req, "savings", NULL, 255, 255, 255, 255, 255, 2, UINT64_C(0xfffffffeffffffff), 255, NULL, 0);
    { writer reply = {.p = out, .n = 1, .cap = sizeof out}; assert(native_wallet_call(&wallet, &req, false, &reply, &rev, &err) == 6); }

    /* 4. Large >32-bit BRC-112 balance and U64 overflow rejection */
    seed_output big2[2] = {
        { .vout = 0, .satoshis = UINT64_C(3000000000), .script = script_a, .script_len = 1, .basket = "savings", .status = 0 },
        { .vout = 1, .satoshis = UINT64_C(2000000000), .script = script_a, .script_len = 1, .basket = "savings", .status = 0 },
    };
    memcpy(big2[0].txid, txid, 32);
    memcpy(big2[1].txid, txid, 32);
    write_seed_state(dir, big2, 2);
    encode_req(&req, "balance savings", NULL, 255, 255, 255, 255, 255, UINT64_MAX, 0, 255, &ext1, 1);
    {
        writer reply = {.p = out, .n = 1, .cap = sizeof out};
        out[0] = 0;
        assert(native_wallet_call(&wallet, &req, false, &reply, &rev, &err) == 0);
        check_balance_bytes(out, reply.n, true, UINT64_C(5000000000));
    }

    seed_output ovf2[2] = {
        { .vout = 0, .satoshis = UINT64_MAX - 5, .script = script_a, .script_len = 1, .basket = "savings", .status = 0 },
        { .vout = 1, .satoshis = 10, .script = script_a, .script_len = 1, .basket = "savings", .status = 0 },
    };
    memcpy(ovf2[0].txid, txid, 32);
    memcpy(ovf2[1].txid, txid, 32);
    write_seed_state(dir, ovf2, 2);
    encode_req(&req, "balance savings", NULL, 255, 255, 255, 255, 255, UINT64_MAX, 0, 255, NULL, 0);
    {
        writer reply = {.p = out, .n = 1, .cap = sizeof out};
        assert(native_wallet_call(&wallet, &req, false, &reply, &rev, &err) != 0);
    }

    /* 5. Malformed request booleans/enums & extensions -> 6; unsupported include=2/labels=1 -> 2 */
    uint8_t bad_ext0 = 0, bad_ext2 = 2, trailing[2] = {1, 0};
    encode_req(&req, "savings", NULL, 3, 255, 255, 255, 255, 10, 0, 255, NULL, 0);
    { writer reply = {.p = out, .n = 1, .cap = sizeof out}; assert(native_wallet_call(&wallet, &req, false, &reply, &rev, &err) == 6); }
    encode_req(&req, "savings", NULL, 255, 3, 255, 255, 255, 10, 0, 255, NULL, 0);
    { writer reply = {.p = out, .n = 1, .cap = sizeof out}; assert(native_wallet_call(&wallet, &req, false, &reply, &rev, &err) == 6); }
    encode_req(&req, "savings", NULL, 255, 255, 2, 255, 255, 10, 0, 255, NULL, 0);
    { writer reply = {.p = out, .n = 1, .cap = sizeof out}; assert(native_wallet_call(&wallet, &req, false, &reply, &rev, &err) == 6); }
    encode_req(&req, "savings", NULL, 255, 255, 255, 2, 255, 10, 0, 255, NULL, 0);
    { writer reply = {.p = out, .n = 1, .cap = sizeof out}; assert(native_wallet_call(&wallet, &req, false, &reply, &rev, &err) == 6); }
    encode_req(&req, "savings", NULL, 255, 255, 255, 255, 2, 10, 0, 255, NULL, 0);
    { writer reply = {.p = out, .n = 1, .cap = sizeof out}; assert(native_wallet_call(&wallet, &req, false, &reply, &rev, &err) == 6); }
    encode_req(&req, "savings", NULL, 255, 255, 255, 255, 255, 10, 0, 2, NULL, 0);
    { writer reply = {.p = out, .n = 1, .cap = sizeof out}; assert(native_wallet_call(&wallet, &req, false, &reply, &rev, &err) == 6); }
    encode_req(&req, "savings", NULL, 255, 255, 255, 255, 255, 10, 0, 255, &bad_ext0, 1);
    { writer reply = {.p = out, .n = 1, .cap = sizeof out}; assert(native_wallet_call(&wallet, &req, false, &reply, &rev, &err) == 6); }
    encode_req(&req, "savings", NULL, 255, 255, 255, 255, 255, 10, 0, 255, &bad_ext2, 1);
    { writer reply = {.p = out, .n = 1, .cap = sizeof out}; assert(native_wallet_call(&wallet, &req, false, &reply, &rev, &err) == 6); }
    encode_req(&req, "savings", NULL, 255, 255, 255, 255, 255, 10, 0, 255, trailing, 2);
    { writer reply = {.p = out, .n = 1, .cap = sizeof out}; assert(native_wallet_call(&wallet, &req, false, &reply, &rev, &err) == 6); }
    encode_req(&req, "savings", NULL, 255, 2, 255, 255, 255, 10, 0, 255, NULL, 0);
    { writer reply = {.p = out, .n = 1, .cap = sizeof out}; assert(native_wallet_call(&wallet, &req, false, &reply, &rev, &err) == 2); }
    encode_req(&req, "savings", NULL, 255, 255, 255, 255, 1, 10, 0, 255, NULL, 0);
    { writer reply = {.p = out, .n = 1, .cap = sizeof out}; assert(native_wallet_call(&wallet, &req, false, &reply, &rev, &err) == 2); }

    /* 6. Non-spendable record (available=0) & malformed boolean (available=2) in reply encoder */
    uint8_t pt[36];
    memcpy(pt, txid, 32);
    memset(pt + 32, 0, 4);
    uint8_t empty_tags[2] = {0, 0};
    wallet_output synth_row = {
        .point = slice(pt, 36),
        .script = slice(script_a, 1),
        .basket = slice("savings", 7),
        .tags = slice(empty_tags, 2),
        .satoshis = 17,
        .available = false,
    };
    for (uint8_t avail = 0; avail <= 2; ++avail) {
        uint8_t chosen_buf[256];
        writer cw = {.p = chosen_buf, .cap = sizeof chosen_buf};
        le(&cw, 1, 4);               /* total_count */
        le(&cw, 17, 8);              /* total_sats */
        le(&cw, 1, 2);               /* take_count */
        put(&cw, slice(pt, 36));
        put_blob(&cw, slice("savings", 7));
        le(&cw, 0, 2);               /* 0 tags */
        le(&cw, 17, 8);              /* satoshis */
        le(&cw, avail, 1);           /* available */
        le(&cw, 1, 8);               /* created_at */
        assert(!cw.bad);
        /* Legacy mode: only avail=1 succeeds; avail=0 and avail=2 fail */
        {
            writer reply = {.p = out, .n = 1, .cap = sizeof out};
            out[0] = 0;
            int rc = encode_list_outputs_reply(false, false, 1, 0, 0, &synth_row, 1, slice(chosen_buf, cw.n), &reply, &err);
            assert(rc == (avail == 1 ? 0 : 1));
        }
        /* Extension-1 mode: avail=0 and avail=1 succeed with exact spendable byte; avail=2 fails */
        {
            writer reply = {.p = out, .n = 1, .cap = sizeof out};
            out[0] = 0;
            int rc = encode_list_outputs_reply(false, true, 1, 0, 0, &synth_row, 1, slice(chosen_buf, cw.n), &reply, &err);
            assert(rc == (avail <= 1 ? 0 : 1));
            if (avail <= 1) {
                reader r = {.rest = slice(out + 1, reply.n - 1)};
                assert(compact(&r) == UINT64_MAX);
                assert(compact(&r) == 1);
                assert(compact(&r) == UINT64_MAX);
                take(&r, 32);
                assert(compact(&r) == 0);
                assert(compact(&r) == 17);
                bytes ls = field(&r, 64, false);
                assert(ls.n == 1 && ls.p[0] == 0x51);
                assert(read_le(&r, 1) == avail);
                assert(compact(&r) == UINT64_MAX);
                assert(compact(&r) == UINT64_MAX);
                assert(compact(&r) == UINT64_MAX);
                assert(done(&r));
            }
        }
    }

    bendbsv_session_close(wallet.engine);
    close(dir);
    printf("NATIVE_C_LIST_OUTPUTS_OK brc112_17=ok ext1_ack=ok signed_offset=ok overflow=ok booleans=ok nonspendable=ok\n");
    return 0;
}
