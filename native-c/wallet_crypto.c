#include "wallet_action_impl.h"

#include <stdlib.h>
#include <string.h>

/* ============================================================================
 * Bend-backed BRC-65 / BRC-98 / BRC-99 / BRC-111 P-Scheme Evaluation (OP 83)
 * and BRC-100 Derived-Key Crypto Methods (Calls 8, 11-16)
 *
 * All wire framing, BRC-65 normalization, BRC-98/99/111 scheme policy,
 * BRC-43 key derivation, BRC-2 AES-GCM/HMAC, and BRC-3 ECDSA signing/verify
 * execute upstream in Bend. C acts strictly as a thin I/O adapter.
 * ============================================================================ */

static const uint8_t EMPTY_RULES[4] = {0, 0, 0, 0};

static int map_p_scheme_error(bendbsv_status status, const char **error, const char *perm_msg, const char *arg_msg) {
    if (status == BENDBSV_UNSUPPORTED || status == BENDBSV_PERMISSION_DENIED) {
        if (error) *error = perm_msg;
        return 1;
    }
    if (error) *error = arg_msg;
    return 6;
}

int wallet_p_normalize_label(bendbsv_session *engine, bytes raw, uint8_t *out, size_t cap, size_t *out_len) {
    if (!engine || !out || !out_len) return 1;
    const bendbsv_auth_field fields[] = {{raw.p ? raw.p : (const uint8_t *)"", raw.n}};
    bendbsv_status st = bendbsv_session_p_schemes(engine, 0, fields, 1, out, cap, out_len);
    if (st == BENDBSV_OK) return 0;
    return 6;
}

static size_t encode_cp_blob(uint8_t cp_mode, const uint8_t *cp_pub, size_t cp_len, uint8_t out[34]) {
    if (cp_mode == BENDBSV_CP_SELF) { out[0] = 0; return 1; }
    if (cp_mode == BENDBSV_CP_ANYONE) { out[0] = 1; return 1; }
    if (cp_mode == BENDBSV_CP_EXPLICIT && cp_pub && cp_len == 33) {
        out[0] = 2;
        memcpy(out + 1, cp_pub, 33);
        return 34;
    }
    return 0;
}

int wallet_p_eval_protocol(wallet_actions *wallet, uint8_t level, bytes proto, bytes key_id,
                           uint8_t cp_mode, const uint8_t *cp_pub, size_t cp_len,
                           uint8_t *action_out, const char **error) {
    if (!wallet || !wallet->engine) return 1;
    uint8_t cp_blob[34];
    size_t cp_blob_len = encode_cp_blob(cp_mode, cp_pub, cp_len, cp_blob);
    if (!cp_blob_len) {
        if (error) *error = "Invalid counterparty public key encoding.";
        return 6;
    }
    const uint8_t *rules = (wallet->protocol_rules && wallet->protocol_rules_len) ? wallet->protocol_rules : EMPTY_RULES;
    size_t rules_len = (wallet->protocol_rules && wallet->protocol_rules_len) ? wallet->protocol_rules_len : sizeof EMPTY_RULES;
    const bendbsv_auth_field fields[] = {
        {&level, 1},
        {proto.p ? proto.p : (const uint8_t *)"", proto.n},
        {key_id.p ? key_id.p : (const uint8_t *)"", key_id.n},
        {cp_blob, cp_blob_len},
        {rules, rules_len},
    };
    uint8_t reply[2048];
    size_t rlen = 0;
    bendbsv_status st = bendbsv_session_p_schemes(wallet->engine, 3, fields, 5, reply, sizeof reply, &rlen);
    if (st != BENDBSV_OK) {
        return map_p_scheme_error(st, error,
            "Unsupported or denied BRC-98 protocol permission scheme.",
            "Invalid or malformed BRC-98 protocol identifier.");
    }
    if (rlen < 1) return 1;
    if (reply[0] == 0) {
        if (action_out) *action_out = 0xFF; /* StandardPass */
        return 0;
    }
    if (reply[0] == 1 && rlen >= 2) {
        uint8_t act = reply[1];
        if (action_out) *action_out = act;
        if (act == 1) { /* ModuleDeny */
            if (error) *error = "BRC-98 protocol module denied this request.";
            return 1;
        }
        return 0;
    }
    return 1;
}

int wallet_p_eval_basket(wallet_actions *wallet, bytes basket, bytes script,
                         uint32_t asset_count, uint64_t satoshis,
                         uint8_t *action_out, const char **error) {
    if (!wallet || !wallet->engine) return 1;
    uint8_t cnt_le[4], sats_le[8], cp_self[1] = {0};
    writer wc = {.p = cnt_le, .cap = sizeof cnt_le};
    writer ws = {.p = sats_le, .cap = sizeof sats_le};
    le(&wc, asset_count, 4);
    le(&ws, satoshis, 8);
    const uint8_t *rules = (wallet->basket_rules && wallet->basket_rules_len) ? wallet->basket_rules : EMPTY_RULES;
    size_t rules_len = (wallet->basket_rules && wallet->basket_rules_len) ? wallet->basket_rules_len : sizeof EMPTY_RULES;
    const bendbsv_auth_field fields[] = {
        {basket.p ? basket.p : (const uint8_t *)"", basket.n},
        {script.p ? script.p : (const uint8_t *)"", script.n},
        {cnt_le, sizeof cnt_le},
        {sats_le, sizeof sats_le},
        {cp_self, sizeof cp_self},
        {rules, rules_len},
    };
    uint8_t reply[2048];
    size_t rlen = 0;
    bendbsv_status st = bendbsv_session_p_schemes(wallet->engine, 4, fields, 6, reply, sizeof reply, &rlen);
    if (st != BENDBSV_OK) {
        return map_p_scheme_error(st, error,
            "Unsupported or denied BRC-99 basket permission scheme.",
            "Invalid or malformed BRC-99 basket identifier.");
    }
    if (rlen < 1) return 1;
    if (reply[0] == 0) {
        if (action_out) *action_out = 0xFF; /* StandardPass */
        return 0;
    }
    if (reply[0] == 1 && rlen >= 2) {
        uint8_t act = reply[1];
        if (action_out) *action_out = act;
        if (act == 1) { /* ModuleDeny */
            if (error) *error = "BRC-99 basket module denied this request.";
            return 1;
        }
        return 0;
    }
    return 1;
}

int wallet_p_eval_label(wallet_actions *wallet, bytes label, uint8_t op_kind,
                        uint8_t *action_out, const char **error) {
    if (!wallet || !wallet->engine) return 1;
    const uint8_t *rules = (wallet->label_rules && wallet->label_rules_len) ? wallet->label_rules : EMPTY_RULES;
    size_t rules_len = (wallet->label_rules && wallet->label_rules_len) ? wallet->label_rules_len : sizeof EMPTY_RULES;
    const bendbsv_auth_field fields[] = {
        {label.p ? label.p : (const uint8_t *)"", label.n},
        {&op_kind, 1},
        {rules, rules_len},
    };
    uint8_t reply[2048];
    size_t rlen = 0;
    bendbsv_status st = bendbsv_session_p_schemes(wallet->engine, 5, fields, 3, reply, sizeof reply, &rlen);
    if (st != BENDBSV_OK) {
        return map_p_scheme_error(st, error,
            "Unsupported or denied BRC-111 label permission scheme.",
            "Invalid or malformed BRC-111 label identifier.");
    }
    if (rlen < 1) return 1;
    if (reply[0] == 0) {
        if (action_out) *action_out = 0xFF;
        return 0;
    }
    if (reply[0] == 1 && rlen >= 3) {
        uint8_t act = reply[1];
        if (action_out) *action_out = act;
        if (act == 1) {
            if (error) *error = "BRC-111 label module denied this request.";
            return 1;
        }
        return 0;
    }
    return 1;
}

/* ============================================================================
 * BRC-100 Binary Wire Crypto Dispatch (Calls 8, 11-16)
 * ============================================================================ */

static uint8_t crypto_call_code(const char *method) {
    if (!strcmp(method, "getPublicKey")) return 8;
    if (!strcmp(method, "encrypt")) return 11;
    if (!strcmp(method, "decrypt")) return 12;
    if (!strcmp(method, "createHmac")) return 13;
    if (!strcmp(method, "verifyHmac")) return 14;
    if (!strcmp(method, "createSignature")) return 15;
    if (!strcmp(method, "verifySignature")) return 16;
    return 0;
}

bool native_wallet_crypto_method(const char *method) {
    return crypto_call_code(method) != 0;
}

typedef struct {
    uint8_t level;
    bytes proto;
    bytes key_id;
    uint8_t cp_mode;
    uint8_t cp_pub[33];
    size_t cp_pub_len;
    bool privileged;
} parsed_key_params;

static bool read_opt_bool(reader *r, uint8_t *out) {
    uint64_t b = read_le(r, 1);
    if (r->bad || (b != 0 && b != 1 && b != 255)) return false;
    *out = (uint8_t)b;
    return true;
}

static bool read_priv_params(reader *r, bool *privileged) {
    uint8_t priv = 255;
    if (!read_opt_bool(r, &priv)) return false;
    int8_t reason_len = (int8_t)read_le(r, 1);
    if (r->bad) return false;
    if (reason_len >= 0) {
        take(r, (size_t)reason_len);
        if (r->bad) return false;
    } else if (reason_len != -1) {
        return false;
    }
    *privileged = (priv == 1);
    return true;
}

static bool read_key_params(reader *r, parsed_key_params *kp, uint8_t default_cp) {
    memset(kp, 0, sizeof *kp);
    uint64_t lvl = read_le(r, 1);
    if (r->bad || lvl > 2) return false;
    kp->level = (uint8_t)lvl;
    kp->proto = field(r, 400, false);
    kp->key_id = field(r, 800, false);
    uint64_t cp_tag = read_le(r, 1);
    if (r->bad) return false;
    if (cp_tag == 0) {
        kp->cp_mode = default_cp;
    } else if (cp_tag == 11) {
        kp->cp_mode = BENDBSV_CP_SELF;
    } else if (cp_tag == 12) {
        kp->cp_mode = BENDBSV_CP_ANYONE;
    } else if (cp_tag == 2 || cp_tag == 3) {
        bytes tail = take(r, 32);
        if (r->bad) return false;
        kp->cp_mode = BENDBSV_CP_EXPLICIT;
        kp->cp_pub[0] = (uint8_t)cp_tag;
        memcpy(kp->cp_pub + 1, tail.p, 32);
        kp->cp_pub_len = 33;
    } else {
        return false;
    }
    return read_priv_params(r, &kp->privileged);
}

static bool read_sig_input(reader *r, uint8_t *is_direct_hash, bytes *payload) {
    uint64_t tag = read_le(r, 1);
    if (r->bad) return false;
    if (tag == 1) {
        *is_direct_hash = 0;
        *payload = field(r, BENDBSV_MAX_DATA_BYTES, false);
        return !r->bad;
    }
    if (tag == 2) {
        *is_direct_hash = 1;
        *payload = take(r, 32);
        return !r->bad;
    }
    return false;
}

static bool validate_wire100_request_frame(wallet_actions *wallet, uint8_t code,
                                           const uint8_t *body, size_t body_len) {
    /* Validate exact BRC-100 request framing upstream via Bend OP 54. */
    size_t frame_len = 2 + body_len; /* [code, originator_len=0] || body */
    uint8_t *frame = malloc(frame_len);
    uint8_t *canon = malloc(frame_len + 64);
    if (!frame || !canon) {
        free(frame);
        free(canon);
        return false;
    }
    frame[0] = code;
    frame[1] = 0;
    if (body_len) memcpy(frame + 2, body, body_len);
    uint8_t out_code = 0;
    char orig[256];
    size_t orig_len = 0, canon_len = 0;
    bendbsv_status st = bendbsv_session_wallet_wire100_request(
        wallet->engine, frame, frame_len, &out_code, orig, sizeof orig, &orig_len,
        canon, frame_len + 64, &canon_len);
    free(frame);
    free(canon);
    return st == BENDBSV_OK && out_code == code;
}

static bool copy_cstr_no_nul(bytes b, char *out, size_t cap) {
    if (!b.p && b.n) return false;
    if (b.n + 1 > cap) return false;
    if (b.n && memchr(b.p, 0, b.n)) return false;
    if (b.n) memcpy(out, b.p, b.n);
    out[b.n] = 0;
    return true;
}

static int map_crypto_status(bendbsv_status st, const char **error, const char *bad_msg) {
    if (st == BENDBSV_OK) return 0;
    if (st == BENDBSV_CRYPTO_INVALID || st == BENDBSV_AUTH_FAILED) {
        if (error) *error = bad_msg;
        return 1;
    }
    return action_error(st, error);
}

int native_wallet_crypto_call(wallet_actions *wallet, const wallet_request *request,
                              writer *reply, const char **error) {
    *error = "Desktop wallet crypto request failed.";
    if (!wallet || !wallet->engine || !wallet->secret || !request || !reply) return 1;
    uint8_t code = crypto_call_code(request->method);
    if (!code) {
        *error = "Unsupported wallet cryptographic method.";
        return 2;
    }
    if (!validate_wire100_request_frame(wallet, code, request->body, request->body_len)) {
        *error = "Invalid BRC-100 binary wire request frame.";
        return 6;
    }
    reader r = {.rest = slice(request->body, request->body_len)};
    uint8_t secret[32];
    if (!wallet->secret(wallet->context, secret)) {
        *error = "Desktop identity key is unavailable.";
        return 1;
    }

    int rc = 1;
    if (code == 8) { /* getPublicKey */
        uint64_t identity_key = read_le(&r, 1);
        if (r.bad || identity_key > 1) { *error = "Invalid getPublicKey arguments."; rc = 6; goto wipe; }
        if (identity_key == 1) {
            bool privileged = false;
            uint8_t seek = 255;
            if (!read_priv_params(&r, &privileged) || !read_opt_bool(&r, &seek) || !done(&r)) {
                *error = "Invalid getPublicKey identity arguments.";
                rc = 6;
                goto wipe;
            }
            if (privileged) {
                *error = "Privileged identity keys are unsupported on this desktop endpoint.";
                rc = 2;
                goto wipe;
            }
            uint8_t pub[33];
            bendbsv_status st = bendbsv_session_public_key_from_private(wallet->engine, secret, pub);
            if (st != BENDBSV_OK) { rc = action_error(st, error); goto wipe; }
            put(reply, slice(pub, sizeof pub));
            rc = reply->bad ? 1 : 0;
            goto wipe;
        }
        parsed_key_params kp;
        uint8_t for_self = 255, seek = 255;
        if (!read_key_params(&r, &kp, BENDBSV_CP_SELF) || !read_opt_bool(&r, &for_self) ||
            !read_opt_bool(&r, &seek) || !done(&r)) {
            *error = "Invalid getPublicKey derivation arguments.";
            rc = 6;
            goto wipe;
        }
        if (kp.privileged) {
            *error = "Privileged derived keys are unsupported on this desktop endpoint.";
            rc = 2;
            goto wipe;
        }
        uint8_t act = 0xFF;
        rc = wallet_p_eval_protocol(wallet, kp.level, kp.proto, kp.key_id,
                                    kp.cp_mode, kp.cp_pub, kp.cp_pub_len, &act, error);
        if (rc) goto wipe;
        char proto_str[401];
        if (!copy_cstr_no_nul(kp.proto, proto_str, sizeof proto_str)) {
            *error = "Protocol name contains invalid NUL bytes.";
            rc = 6;
            goto wipe;
        }
        uint8_t pub[33];
        size_t pub_len = 0;
        bendbsv_status st = bendbsv_session_brc43_derive_bytes_p(
            wallet->engine, kp.level, proto_str,
            (const char *)(kp.key_id.p ? kp.key_id.p : (const uint8_t *)""), kp.key_id.n,
            kp.cp_mode, kp.cp_pub_len ? kp.cp_pub : NULL, kp.cp_pub_len,
            for_self == 1 ? 1 : 0, 0, secret,
            wallet->protocol_rules, wallet->protocol_rules_len,
            pub, sizeof pub, &pub_len);
        if (st != BENDBSV_OK || pub_len != 33) {
            rc = map_crypto_status(st, error, "BRC-43 public key derivation failed.");
            goto wipe;
        }
        put(reply, slice(pub, 33));
        rc = reply->bad ? 1 : 0;
        goto wipe;
    }

    /* Calls 11-16 all begin with WireKeyParams. Default counterparty per BRC-100:
     * encrypt/decrypt/createHmac/verifyHmac -> self; createSignature/verifySignature -> anyone (when omitted? BRC-100 defaults self for encrypt/hmac and anyone for createSignature/verifySignature). */
    uint8_t default_cp = (code == 15 || code == 16) ? BENDBSV_CP_ANYONE : BENDBSV_CP_SELF;
    parsed_key_params kp;
    if (!read_key_params(&r, &kp, default_cp)) {
        *error = "Invalid BRC-100 key derivation parameters.";
        rc = 6;
        goto wipe;
    }
    if (kp.privileged) {
        *error = "Privileged cryptographic keys are unsupported on this desktop endpoint.";
        rc = 2;
        goto wipe;
    }
    uint8_t act = 0xFF;
    rc = wallet_p_eval_protocol(wallet, kp.level, kp.proto, kp.key_id,
                                kp.cp_mode, kp.cp_pub, kp.cp_pub_len, &act, error);
    if (rc) goto wipe;

    char proto_str[401], kid_str[801];
    if (!copy_cstr_no_nul(kp.proto, proto_str, sizeof proto_str) ||
        !copy_cstr_no_nul(kp.key_id, kid_str, sizeof kid_str)) {
        *error = "Protocol name or key ID contains invalid NUL bytes.";
        rc = 6;
        goto wipe;
    }

    if (code == 11 || code == 12 || code == 13) { /* encrypt, decrypt, createHmac */
        bytes payload = field(&r, BENDBSV_MAX_DATA_BYTES, false);
        uint8_t seek = 255;
        if (r.bad || !read_opt_bool(&r, &seek) || !done(&r)) {
            *error = "Invalid cryptographic payload arguments.";
            rc = 6;
            goto wipe;
        }
        if (code == 11) { /* encrypt */
            uint8_t iv[32];
            if (!wallet_random(iv, sizeof iv)) {
                *error = "Desktop CSPRNG entropy is unavailable for encryption.";
                rc = 1;
                goto wipe;
            }
            size_t cap = payload.n + 64;
            uint8_t *ct = malloc(cap);
            if (!ct) { rc = 1; goto wipe; }
            size_t ct_len = 0;
            bendbsv_status st = bendbsv_session_brc2_encrypt_p(
                wallet->engine, kp.level, proto_str, kid_str,
                kp.cp_mode, kp.cp_pub_len ? kp.cp_pub : NULL, kp.cp_pub_len,
                iv, sizeof iv, payload.p, payload.n, secret,
                wallet->protocol_rules, wallet->protocol_rules_len,
                ct, cap, &ct_len);
            wallet_wipe(iv, sizeof iv);
            if (st == BENDBSV_OK) { put(reply, slice(ct, ct_len)); rc = reply->bad ? 1 : 0; }
            else rc = map_crypto_status(st, error, "BRC-2 encryption failed.");
            free(ct);
        } else if (code == 12) { /* decrypt */
            size_t cap = payload.n + 64;
            uint8_t *pt = malloc(cap);
            if (!pt) { rc = 1; goto wipe; }
            size_t pt_len = 0;
            bendbsv_status st = bendbsv_session_brc2_decrypt_p(
                wallet->engine, kp.level, proto_str, kid_str,
                kp.cp_mode, kp.cp_pub_len ? kp.cp_pub : NULL, kp.cp_pub_len,
                payload.p, payload.n, secret,
                wallet->protocol_rules, wallet->protocol_rules_len,
                pt, cap, &pt_len);
            if (st == BENDBSV_OK) { put(reply, slice(pt, pt_len)); rc = reply->bad ? 1 : 0; }
            else rc = map_crypto_status(st, error, "BRC-2 decryption authentication failed.");
            wallet_wipe(pt, cap);
            free(pt);
        } else { /* createHmac */
            uint8_t mac[32];
            bendbsv_status st = bendbsv_session_brc2_create_hmac_p(
                wallet->engine, kp.level, proto_str, kid_str,
                kp.cp_mode, kp.cp_pub_len ? kp.cp_pub : NULL, kp.cp_pub_len,
                payload.p, payload.n, secret,
                wallet->protocol_rules, wallet->protocol_rules_len, mac);
            if (st == BENDBSV_OK) { put(reply, slice(mac, sizeof mac)); rc = reply->bad ? 1 : 0; }
            else rc = map_crypto_status(st, error, "BRC-2 HMAC creation failed.");
        }
    } else if (code == 14) { /* verifyHmac */
        bytes hmac = take(&r, 32);
        bytes data = field(&r, BENDBSV_MAX_DATA_BYTES, false);
        uint8_t seek = 255;
        if (r.bad || !read_opt_bool(&r, &seek) || !done(&r)) {
            *error = "Invalid verifyHmac arguments.";
            rc = 6;
            goto wipe;
        }
        bendbsv_status st = bendbsv_session_brc2_verify_hmac_p(
            wallet->engine, kp.level, proto_str, kid_str,
            kp.cp_mode, kp.cp_pub_len ? kp.cp_pub : NULL, kp.cp_pub_len,
            data.p, data.n, hmac.p, hmac.n, secret,
            wallet->protocol_rules, wallet->protocol_rules_len);
        rc = map_crypto_status(st, error, "BRC-2 HMAC verification failed.");
    } else if (code == 15) { /* createSignature */
        uint8_t is_direct = 0;
        bytes payload = {0};
        uint8_t seek = 255;
        if (!read_sig_input(&r, &is_direct, &payload) || !read_opt_bool(&r, &seek) || !done(&r)) {
            *error = "Invalid createSignature arguments.";
            rc = 6;
            goto wipe;
        }
        uint8_t sig[128];
        size_t sig_len = 0;
        bendbsv_status st = bendbsv_session_brc3_create_signature_p(
            wallet->engine, kp.level, proto_str, kid_str,
            kp.cp_mode, kp.cp_pub_len ? kp.cp_pub : NULL, kp.cp_pub_len,
            is_direct, payload.p, payload.n, secret,
            wallet->protocol_rules, wallet->protocol_rules_len,
            sig, sizeof sig, &sig_len);
        if (st == BENDBSV_OK) { put(reply, slice(sig, sig_len)); rc = reply->bad ? 1 : 0; }
        else rc = map_crypto_status(st, error, "BRC-3 signature creation failed.");
    } else if (code == 16) { /* verifySignature */
        uint8_t for_self = 255, is_direct = 0, seek = 255;
        bytes sig = {0}, payload = {0};
        if (!read_opt_bool(&r, &for_self)) { *error = "Invalid verifySignature forSelf flag."; rc = 6; goto wipe; }
        sig = field(&r, 128, false);
        if (r.bad || !read_sig_input(&r, &is_direct, &payload) || !read_opt_bool(&r, &seek) || !done(&r)) {
            *error = "Invalid verifySignature arguments.";
            rc = 6;
            goto wipe;
        }
        bendbsv_status st = bendbsv_session_brc3_verify_signature_p(
            wallet->engine, kp.level, proto_str, kid_str,
            kp.cp_mode, kp.cp_pub_len ? kp.cp_pub : NULL, kp.cp_pub_len,
            for_self == 1 ? 1 : 0, is_direct, payload.p, payload.n,
            sig.p, sig.n, secret,
            wallet->protocol_rules, wallet->protocol_rules_len);
        rc = map_crypto_status(st, error, "BRC-3 signature verification failed.");
    }

wipe:
    wallet_wipe(secret, sizeof secret);
    return rc;
}
