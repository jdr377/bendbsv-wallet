/*
 * Reference Native C99 Wallet Shell (Layers 3 & 4 over installed libbendbsv).
 *
 * Uses Wave 4's reusable bendbsv_session handle, an atomic temp+fsync+rename
 * CAS file store on disk, and real BRC-29/43/77/78/95/100 flows.
 * Zero third-party libraries (pure C99 + POSIX libc + installed libbendbsv).
 */
#define _POSIX_C_SOURCE 200809L
#include <bendbsv.h>

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define REQ(cond) do { \
    if (!(cond)) { fprintf(stderr, "wallet_shell failed at line %d\n", __LINE__); return 1; } \
} while (0)

/* --- Minimal byte/wire helpers --- */

static size_t from_hex(const char *hex, uint8_t *out, size_t cap) {
    size_t n = strlen(hex);
    if ((n & 1u) != 0 || n / 2 > cap) return 0;
    for (size_t i = 0; i < n / 2; ++i) {
        unsigned hi = (unsigned)hex[2 * i];
        unsigned lo = (unsigned)hex[2 * i + 1];
        hi = (hi >= 'a') ? (hi - 'a' + 10u) : (hi >= 'A' ? (hi - 'A' + 10u) : (hi - '0'));
        lo = (lo >= 'a') ? (lo - 'a' + 10u) : (lo >= 'A' ? (lo - 'A' + 10u) : (lo - '0'));
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return n / 2;
}

static uint16_t r_u16(const uint8_t *p) { return (uint16_t)p[0] | ((uint16_t)p[1] << 8); }
static uint32_t r_u32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint64_t r_u64(const uint8_t *p) {
    uint64_t v = 0;
    for (unsigned i = 0; i < 8; ++i) v |= ((uint64_t)p[i]) << (8 * i);
    return v;
}

typedef struct {
    uint8_t buf[16384];
    size_t pos;
} writer;

static void w_u8(writer *w, uint8_t v) { w->buf[w->pos++] = v; }
static void w_u16(writer *w, uint16_t v) { w->buf[w->pos++] = (uint8_t)(v & 0xffu); w->buf[w->pos++] = (uint8_t)(v >> 8); }
static void w_u32(writer *w, uint32_t v) { for (unsigned i = 0; i < 4; ++i) w->buf[w->pos++] = (uint8_t)((v >> (8 * i)) & 0xffu); }
static void w_u64(writer *w, uint64_t v) { for (unsigned i = 0; i < 8; ++i) w->buf[w->pos++] = (uint8_t)((v >> (8 * i)) & 0xffu); }
static void w_raw(writer *w, const uint8_t *p, size_t n) { if (n > 0) memcpy(w->buf + w->pos, p, n); w->pos += n; }
static void w_blob(writer *w, const uint8_t *p, size_t n) { w_u16(w, (uint16_t)n); w_raw(w, p, n); }
static void w_str(writer *w, const char *s) { w_blob(w, (const uint8_t *)s, strlen(s)); }
static void w_opt_str(writer *w, const char *s) { if (!s) w_u8(w, 0); else { w_u8(w, 1); w_str(w, s); } }

/* --- Atomic POSIX File CAS Store: [4-byte magic "CAS1"][4-byte LE version][WST1 bytes] --- */

static int cas_write_atomic(const char *path, uint32_t version, const uint8_t *wst1, size_t len) {
    char tmp[512];
    int n = snprintf(tmp, sizeof tmp, "%s.tmp.%ld", path, (long)getpid());
    if (n <= 0 || (size_t)n >= sizeof tmp) return -1;
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return -1;
    uint8_t hdr[8] = {'C', 'A', 'S', '1',
                      (uint8_t)(version & 0xffu), (uint8_t)((version >> 8) & 0xffu),
                      (uint8_t)((version >> 16) & 0xffu), (uint8_t)((version >> 24) & 0xffu)};
    ssize_t w1 = write(fd, hdr, sizeof hdr);
    ssize_t w2 = (w1 == (ssize_t)sizeof hdr) ? write(fd, wst1, len) : -1;
    int ok = (w2 == (ssize_t)len) && (fsync(fd) == 0);
    close(fd);
    if (!ok) { unlink(tmp); return -1; }
    return rename(tmp, path);
}

static int cas_load(const char *path, uint32_t *version_out, uint8_t *wst1_out, size_t cap, size_t *len_out) {
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    uint8_t hdr[8];
    if (fread(hdr, 1, 8, f) != 8 || memcmp(hdr, "CAS1", 4) != 0) { fclose(f); return -1; }
    *version_out = r_u32(hdr + 4);
    size_t got = fread(wst1_out, 1, cap, f);
    int eof_ok = feof(f) && !ferror(f);
    fclose(f);
    if (!eof_ok) return -1;
    *len_out = got;
    return 0;
}

static int cas_commit(const char *path, uint32_t expected_version, const uint8_t *next_wst1, size_t len) {
    static uint8_t cur[16384];
    uint32_t cur_ver = 0;
    size_t cur_len = 0;
    if (cas_load(path, &cur_ver, cur, sizeof cur, &cur_len) != 0) return -1;
    if (cur_ver != expected_version) return -2; /* CAS conflict */
    return cas_write_atomic(path, cur_ver + 1, next_wst1, len);
}

int main(int argc, char **argv) {
    if (argc != 4) {
        fprintf(stderr, "Usage: %s <bendbsv-worker> <bendbsv-wallet-worker> <data-dir>\n", argv[0]);
        return 2;
    }
    const char *w1 = argv[1];
    const char *w2 = argv[2];
    const char *dir = argv[3];

    char alice_store[512], bob_store[512];
    REQ(snprintf(alice_store, sizeof alice_store, "%s/alice.cas", dir) > 0);
    REQ(snprintf(bob_store, sizeof bob_store, "%s/bob.cas", dir) > 0);

    /* Keys & real mined funding anchor */
    uint8_t alice_fund_priv[32] = {0}; alice_fund_priv[31] = 7;
    uint8_t alice_id_priv[32] = {0}; alice_id_priv[31] = 11;
    uint8_t bob_id_priv[32] = {0}; bob_id_priv[31] = 42;

    uint8_t parent_txid[32], parent_raw[256], parent_script[32], bump[128], anchor_id[32], header[80];
    REQ(from_hex("e4e6ae12ff75d25c3ce5a18eb5e6ccefaed6e8faf11efc597f01a1494e0c6ffa", parent_txid, 32) == 32);
    size_t parent_raw_len = from_hex(
        "02000000010000000000000000000000000000000000000000000000000000000000000000ffffffff020101"
        "ffffffff0188130000000000001976a9145dedfbf9ea599dd4e3ca6a80b333c472fd0b3f6988ac00000000",
        parent_raw, sizeof parent_raw);
    size_t parent_script_len = from_hex("76a9145dedfbf9ea599dd4e3ca6a80b333c472fd0b3f6988ac", parent_script, sizeof parent_script);
    size_t bump_len = from_hex(
        "fde80301020002e4e6ae12ff75d25c3ce5a18eb5e6ccefaed6e8faf11efc597f01a1494e0c6ffa0100"
        "249a6c5c967b9301d88bb7f67ef6749668571e71eb103c45ee069f46842b4b12",
        bump, sizeof bump);
    REQ(from_hex("3edfb5d9d90f49d109fb4e70b963c9a765238e2c45cc513f4135222e93d7e938", anchor_id, 32) == 32);
    REQ(from_hex(
        "010000000000000000000000000000000000000000000000000000000000000000000000"
        "26b58e0695ee240fb2403043d11531deb79d4fa221d7d545306e862de50aee5b00f15365ffff7f2002000000",
        header, 80) == 80);

    uint8_t headers[1][80];
    memcpy(headers[0], header, 80);
    bendbsv_spv_options spv_beef = {
        .mode = 0, .script_flags = 25, .has_anchor = 1, .has_finality = 0,
        .script_work = 4096, .base_height = 1000, .anchor_height = 1000,
        .minimum_fee = 0, .finality_height = 0, .finality_mtp = 0,
        .headers = headers, .header_count = 1,
    };
    memcpy(spv_beef.anchor_id, anchor_id, 32);
    bendbsv_spv_options spv_atomic = spv_beef;
    spv_atomic.mode = 1;

    /* Build inputBEEF for parent_tx */
    writer w_inbeef = { .pos = 0 };
    uint8_t beef_hdr[5] = {0x02, 0x00, 0xbe, 0xef, 0x01};
    uint8_t tx_tag[3] = {0x01, 0x01, 0x00};
    w_raw(&w_inbeef, beef_hdr, 5);
    w_raw(&w_inbeef, bump, bump_len);
    w_raw(&w_inbeef, tx_tag, 3);
    w_raw(&w_inbeef, parent_raw, parent_raw_len);

    /* Initialize Alice's & Bob's atomic CAS stores on disk */
    writer w_init = { .pos = 0 };
    w_raw(&w_init, (const uint8_t *)"WST\x01", 4);
    w_u16(&w_init, 0); w_u16(&w_init, 0); w_u16(&w_init, 1);
    w_raw(&w_init, parent_txid, 32);
    w_u32(&w_init, 0);
    w_u64(&w_init, 5000);
    w_blob(&w_init, parent_script, parent_script_len);
    w_opt_str(&w_init, "default");
    w_u16(&w_init, 0);
    w_opt_str(&w_init, NULL);
    w_u8(&w_init, 0);
    w_u16(&w_init, 0);
    REQ(cas_write_atomic(alice_store, 0, w_init.buf, w_init.pos) == 0);

    const uint8_t empty_wst1[12] = {'W','S','T',1, 0,0, 0,0, 0,0, 0,0};
    REQ(cas_write_atomic(bob_store, 0, empty_wst1, sizeof empty_wst1) == 0);

    /* === Phase 1 (Session #1): Alice creates, signs, and commits payment to disk === */
    bendbsv_session *sess = NULL;
    REQ(bendbsv_session_open(w1, w2, 5000, &sess) == BENDBSV_OK);

    uint8_t alice_fund_pub[33], alice_id_pub[33], bob_id_pub[33];
    REQ(bendbsv_session_public_key_from_private(sess, alice_fund_priv, alice_fund_pub) == BENDBSV_OK);
    REQ(bendbsv_session_public_key_from_private(sess, alice_id_priv, alice_id_pub) == BENDBSV_OK);
    REQ(bendbsv_session_public_key_from_private(sess, bob_id_priv, bob_id_pub) == BENDBSV_OK);

    /* Derive BRC-29 payment script for Bob + change script for Alice */
    uint8_t brc29_pub[33], brc29_h160[20], brc29_lock[25];
    uint8_t chg_h160[20], chg_lock[25];
    size_t n = 0;
    REQ(bendbsv_session_brc43_derive(sess, 2, "3241645161d8", "c99pref c99suff",
                                     BENDBSV_CP_EXPLICIT, bob_id_pub, 33, 0, 0,
                                     alice_id_priv, brc29_pub, 33, &n) == BENDBSV_OK && n == 33);
    REQ(bendbsv_session_hash(sess, BENDBSV_HASH_HASH160, brc29_pub, 33, brc29_h160, 20, &n) == BENDBSV_OK && n == 20);
    REQ(bendbsv_session_p2pkh_lock_script(sess, brc29_h160, brc29_lock) == BENDBSV_OK);
    REQ(bendbsv_session_hash(sess, BENDBSV_HASH_HASH160, alice_id_pub, 33, chg_h160, 20, &n) == BENDBSV_OK && n == 20);
    REQ(bendbsv_session_p2pkh_lock_script(sess, chg_h160, chg_lock) == BENDBSV_OK);

    /* Build unsigned draft transaction via Wave 1 build_tx over session */
    uint8_t secret[32];
    for (int i = 0; i < 32; ++i) secret[i] = (uint8_t)(i + 1);
    uint8_t group_key[1] = {1};
    bendbsv_funding_input src = {
        .vout = 0, .satoshis = 5000, .unlocking_size = 107, .sequence = 0xffffffffu,
        .locking_script = parent_script, .locking_script_len = parent_script_len,
        .group_key = group_key, .group_key_len = 1,
    };
    memcpy(src.txid, parent_txid, 32);
    bendbsv_recipient rcp = { .satoshis = 3000, .locking_script = brc29_lock, .locking_script_len = 25 };
    bendbsv_build_tx_request breq = {
        .version = 2, .locktime = 0, .sat_per_kb = 1000, .dust_floor = 546,
        .max_attempts = 8, .has_change = 1,
        .change_script = chg_lock, .change_script_len = 25,
        .secret = secret, .secret_len = 32,
        .sources = &src, .source_count = 1,
        .recipients = &rcp, .recipient_count = 1,
    };
    bendbsv_build_tx_result bmeta;
    uint8_t draft_tx[512];
    size_t draft_len = 0;
    REQ(bendbsv_session_build_tx(sess, &breq, &bmeta, draft_tx, sizeof draft_tx, &draft_len) == BENDBSV_OK);
    REQ(bmeta.fee > 0 && bmeta.change > 0);

    /* Load Alice CAS v0 -> createAction -> commit CAS v1 (and verify stale CAS conflict rejected!) */
    static uint8_t state_buf[16384], resp[16384];
    uint32_t ver = 0;
    size_t state_len = 0, resp_len = 0;
    REQ(cas_load(alice_store, &ver, state_buf, sizeof state_buf, &state_len) == 0 && ver == 0);

    writer w_cp = { .pos = 0 };
    w_u8(&w_cp, 0);
    w_u16(&w_cp, 1); w_raw(&w_cp, parent_txid, 32); w_u16(&w_cp, 1); w_u64(&w_cp, 5000); w_blob(&w_cp, parent_script, parent_script_len);
    w_u16(&w_cp, 1); w_raw(&w_cp, parent_txid, 32); w_u32(&w_cp, 0);
    w_u16(&w_cp, 1); w_u32(&w_cp, 1); w_opt_str(&w_cp, "change"); w_u16(&w_cp, 1); w_str(&w_cp, "change"); w_opt_str(&w_cp, NULL);
    w_u16(&w_cp, 0);

    const uint8_t ref[] = "c99-pay-01";
    REQ(bendbsv_session_wallet_create_action(sess, state_buf, state_len, ref, sizeof(ref) - 1,
                                             draft_tx, draft_len, w_cp.buf, w_cp.pos,
                                             w_inbeef.buf, w_inbeef.pos, &spv_beef,
                                             resp, sizeof resp, &resp_len) == BENDBSV_OK);
    uint16_t next_st_len = r_u16(resp);
    REQ(cas_commit(alice_store, 0, resp + 2, next_st_len) == 0);
    REQ(cas_commit(alice_store, 0, resp + 2, next_st_len) == -2); /* stale CAS rejected! */

    /* Sign input + signAction + commit CAS v2 */
    uint8_t digest[32], der_sig[80], unlock_script[128];
    size_t der_len = 0, unlock_len = 0;
    REQ(bendbsv_session_sighash_digest(sess, draft_tx, draft_len, 0, 5000, parent_script, parent_script_len, 0x41, digest) == BENDBSV_OK);
    REQ(bendbsv_session_ecdsa_sign(sess, digest, alice_fund_priv, 1, der_sig, sizeof der_sig, &der_len) == BENDBSV_OK);
    REQ(bendbsv_session_p2pkh_unlock_script(sess, der_sig, der_len, 0x41, alice_fund_pub, 33, unlock_script, sizeof unlock_script, &unlock_len) == BENDBSV_OK);

    writer w_sp = { .pos = 0 };
    w_u8(&w_sp, 0);
    w_u16(&w_sp, 1); w_u32(&w_sp, 0); w_blob(&w_sp, unlock_script, unlock_len); w_u8(&w_sp, 0);
    w_u16(&w_sp, 0);

    REQ(cas_load(alice_store, &ver, state_buf, sizeof state_buf, &state_len) == 0 && ver == 1);
    REQ(bendbsv_session_wallet_sign_action(sess, state_buf, state_len, ref, sizeof(ref) - 1,
                                           w_sp.buf, w_sp.pos, &spv_beef,
                                           resp, sizeof resp, &resp_len) == BENDBSV_OK);
    uint8_t signed_txid[32], signed_tx[512];
    memcpy(signed_txid, resp, 32);
    uint64_t fee = r_u64(resp + 32);
    uint16_t signed_tx_len = r_u16(resp + 40);
    REQ(fee == bmeta.fee && signed_tx_len < sizeof signed_tx);
    memcpy(signed_tx, resp + 42, signed_tx_len);
    uint16_t st2_len = r_u16(resp + 42 + signed_tx_len);
    REQ(cas_commit(alice_store, 1, resp + 44 + signed_tx_len, st2_len) == 0);

    bendbsv_session_stats_info st_info;
    REQ(bendbsv_session_stats(sess, &st_info) == BENDBSV_OK);
    REQ(st_info.core_spawns == 1 && st_info.wallet_spawns == 1);

    /* Simulate full process restart: tear down session completely! */
    bendbsv_session_close(sess);
    sess = NULL;

    /* === Phase 2 (Fresh Session #2): Package Atomic BEEF -> Bob internalizes + lists === */
    REQ(bendbsv_session_open(w1, w2, 5000, &sess) == BENDBSV_OK);

    writer w_abeef = { .pos = 0 };
    uint8_t atomic_hdr[4] = {1, 1, 1, 1};
    uint8_t tx2_hdr[3] = {0x02, 0x01, 0x00};
    w_raw(&w_abeef, atomic_hdr, 4);
    w_raw(&w_abeef, signed_txid, 32);
    w_raw(&w_abeef, beef_hdr, 5);
    w_raw(&w_abeef, bump, bump_len);
    w_raw(&w_abeef, tx2_hdr, 3);
    w_raw(&w_abeef, parent_raw, parent_raw_len);
    w_u8(&w_abeef, 0x00);
    w_raw(&w_abeef, signed_tx, signed_tx_len);

    writer w_specs = { .pos = 0 };
    w_u16(&w_specs, 1);
    w_u32(&w_specs, 0);
    w_u8(&w_specs, 0); /* BRC-29 wallet payment */
    w_str(&w_specs, "c99pref");
    w_str(&w_specs, "c99suff");
    w_blob(&w_specs, alice_id_pub, 33);

    REQ(cas_load(bob_store, &ver, state_buf, sizeof state_buf, &state_len) == 0 && ver == 0);
    REQ(bendbsv_session_wallet_internalize_action(sess, state_buf, state_len,
                                                  w_abeef.buf, w_abeef.pos, bob_id_priv,
                                                  w_specs.buf, w_specs.pos, &spv_atomic,
                                                  resp, sizeof resp, &resp_len) == BENDBSV_OK);
    REQ(memcmp(resp, signed_txid, 32) == 0);
    uint16_t bob_st1_len = r_u16(resp + 32);
    REQ(cas_commit(bob_store, 0, resp + 34, bob_st1_len) == 0);

    /* List Bob's outputs (authorized -> 3000 sats; denied -> PERMISSION_DENIED) */
    writer w_q = { .pos = 0 };
    w_u8(&w_q, 0); /* authorized */
    w_u8(&w_q, 0); /* tagMode=any */
    w_u32(&w_q, 100); w_u32(&w_q, 0);
    w_opt_str(&w_q, "default");
    w_u16(&w_q, 0);
    w_u16(&w_q, 1);
    w_raw(&w_q, signed_txid, 32);
    w_u32(&w_q, 0);
    w_str(&w_q, "default");
    w_u16(&w_q, 0);
    w_u64(&w_q, 3000);
    w_u8(&w_q, 1);
    w_u64(&w_q, 1);

    REQ(bendbsv_session_wallet_list_outputs(sess, w_q.buf, w_q.pos, resp, sizeof resp, &resp_len) == BENDBSV_OK);
    REQ(r_u32(resp) == 1 && r_u64(resp + 4) == 3000);
    w_q.buf[0] = 2; /* denied */
    REQ(bendbsv_session_wallet_list_outputs(sess, w_q.buf, w_q.pos, resp, sizeof resp, &resp_len) == BENDBSV_PERMISSION_DENIED);

    /* BRC-77 & BRC-78 messaging between Alice and Bob over the same session */
    uint8_t kid[32], iv[32], env[512], pt_out[128], peer_pub[33];
    memset(kid, 0x55, 32); memset(iv, 0x66, 32);
    const uint8_t note[] = "c99 desktop wallet receipt";
    size_t env_len = 0, pt_len = 0;
    REQ(bendbsv_session_brc77_sign(sess, 1, alice_id_priv, bob_id_pub, 33, kid, note, sizeof(note) - 1, env, sizeof env, &env_len) == BENDBSV_OK);
    REQ(bendbsv_session_brc77_verify(sess, env, env_len, note, sizeof(note) - 1, bob_id_priv, 32, peer_pub) == BENDBSV_OK);
    REQ(memcmp(peer_pub, alice_id_pub, 33) == 0);
    REQ(bendbsv_session_brc78_encrypt(sess, alice_id_priv, bob_id_pub, kid, iv, note, sizeof(note) - 1, env, sizeof env, &env_len) == BENDBSV_OK);
    REQ(bendbsv_session_brc78_decrypt(sess, env, env_len, bob_id_priv, peer_pub, pt_out, sizeof pt_out, &pt_len) == BENDBSV_OK);
    REQ(memcmp(peer_pub, alice_id_pub, 33) == 0 && pt_len == sizeof(note) - 1 && memcmp(pt_out, note, pt_len) == 0);

    REQ(bendbsv_session_stats(sess, &st_info) == BENDBSV_OK);
    REQ(st_info.core_spawns == 0 || st_info.core_spawns == 1);
    REQ(st_info.wallet_spawns == 1);
    bendbsv_session_close(sess);

    printf("NATIVE_C_WALLET_OK fee=%llu bob_sats=3000 cas_restart=ok brc77_78=ok\n", (unsigned long long)fee);
    return 0;
}
