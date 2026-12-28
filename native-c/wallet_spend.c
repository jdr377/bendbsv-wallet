#include "wallet_action_impl.h"
#include "wallet_chain.h"

#include <stdio.h>
#include <stdlib.h>

enum { REF_BYTES = WALLET_ACTION_REF_BYTES, DEFERRED_INPUT = 1, SUPPLIED_INPUT = 2, DESKTOP_INPUT = 0 };

typedef struct {
    uint8_t point[36];
    uint32_t size, sequence;
    bytes script, description;
    uint8_t kind;
} funding;

typedef struct {
    uint8_t beef[BENDBSV_MAX_RECEIPT_BYTES];
    size_t beef_len;
    funding inputs[BENDBSV_MAX_BUILD_SOURCES];
    size_t count;
    uint64_t fee;
} draft_context;

typedef struct {
    size_t count;
    uint8_t ids[MAX_SEND_WITH][32];
    bool no_send, immediate, txid_only;
} publication_args;

typedef struct {
    bytes proof, description;
    funding required[BENDBSV_MAX_BUILD_SOURCES];
    size_t required_count;
    bendbsv_recipient recipients[BENDBSV_MAX_BUILD_RECIPIENTS];
    bytes output_descriptions[BENDBSV_MAX_BUILD_RECIPIENTS + 1];
    size_t recipient_count;
    uint32_t version;
    publication_args publication;
    uint8_t held_change[BENDBSV_MAX_BUILD_SOURCES][36];
    size_t held_count;
    bool defer, randomize;
} create_args;

static bool skip_empty(reader *r) {
    size_t n;
    return action_count(r, 0, &n, true);
}

static bool wire_point(reader *r, uint8_t out[36]) {
    bytes txid = take(r, 32);
    uint64_t index = compact(r);
    if (r->bad || index > UINT32_MAX) return false;
    writer w = {.p = out, .cap = 36};
    put_reversed(&w, txid);
    le(&w, index, 4);
    return true;
}

static bool read_batch(reader *r, publication_args *args) {
    if (!action_count(r, MAX_SEND_WITH, &args->count, true)) return false;
    for (size_t i = 0; i < args->count; ++i) {
        bytes id = take(r, 32);
        if (r->bad) return false;
        for (size_t j = 0; j < 32; ++j) args->ids[i][j] = id.p[31 - j];
    }
    return true;
}

static void put_batch(writer *w, const publication_args *args) {
    le(w, args->count, 2);
    for (size_t i = 0; i < args->count; ++i) put(w, slice(args->ids[i], 32));
}

static bool held_owner(const wallet_snapshot *s, bytes id, const char *origin) {
    return equals(wallet_record(s, RECORD_HELD_OWNER, id), origin);
}

static int validate_batch(wallet_actions *wallet, wallet_snapshot *s, const publication_args *args,
                          const char *origin, bool release, const char **error) {
    if (!args->count) return 0;
    if (args->no_send) { *error = "A held transaction cannot publish a batch."; return 6; }
    for (size_t i = 0; i < args->count; ++i) {
        bytes id = slice(args->ids[i], 32);
        if (!held_owner(s, id, origin) || !wallet_record(s, RECORD_OUTBOX, id).p) {
            *error = "A held transaction is unavailable to this origin.";
            return 6;
        }
    }
    uint8_t ids[2 + MAX_SEND_WITH * 32];
    uint8_t *next = malloc(BENDBSV_MAX_REPLY_BYTES);
    if (!next) return 1;
    writer w = {.p = ids, .cap = sizeof ids};
    put_batch(&w, args);
    const bendbsv_nosend_field fields[] = {{s->state, s->state_len}, {ids, w.n}};
    size_t len;
    bendbsv_status result = bendbsv_session_wallet_nosend(wallet->engine, BENDBSV_NOSEND_RELEASE_HELD,
          fields, sizeof fields / sizeof fields[0], next, BENDBSV_MAX_REPLY_BYTES, &len);
    if (result != BENDBSV_OK) { free(next); return action_error(result, error); }
    if (release) {
        if (!wallet_snapshot_state(s, slice(next, len))) { free(next); return 1; }
        for (size_t i = 0; i < args->count; ++i)
            if (!wallet_snapshot_remove(s, RECORD_HELD_OWNER, slice(args->ids[i], 32))) { free(next); return 1; }
    }
    free(next);
    return 0;
}

static void publication_result(writer *reply, wallet_review *review, const publication_args *args, bytes subject) {
    size_t count = args->count + (subject.n == 32);
    if (!count) { varint(reply, UINT64_MAX); return; }
    review->publication_count = count;
    review->wait_publication = args->immediate;
    varint(reply, count);
    for (size_t i = 0; i < count; ++i) {
        bytes id = i < args->count ? slice(args->ids[i], 32) : subject;
        memcpy(review->publications[i], id.p, 32);
        put_reversed(reply, id);
        review->status_offsets[i] = reply->n;
        le(reply, 2, 1); /* sending */
    }
}

static int parse_create(wallet_actions *wallet, bytes input, create_args *args, writer *labels, const char **error) {
    reader r = {.rest = input};
    args->description = field(&r, 8000, false);
    if (!action_description(args->description)) return 6;
    args->proof = field(&r, BENDBSV_MAX_RECEIPT_BYTES, true);
    if (!action_count(&r, BENDBSV_MAX_BUILD_SOURCES, &args->required_count, true) ||
        (args->required_count && !args->proof.n)) return 6;
    for (size_t i = 0; i < args->required_count; ++i) {
        funding *source = &args->required[i];
        if (!wire_point(&r, source->point)) return 6;
        source->script = field(&r, BENDBSV_MAX_DATA_BYTES, true);
        source->kind = source->script.p ? SUPPLIED_INPUT : DEFERRED_INPUT;
        uint64_t size = source->script.p ? source->script.n : compact(&r);
        source->description = field(&r, 8000, false);
        if ((!source->script.p && !size) || size > BENDBSV_MAX_DATA_BYTES || !action_description(source->description)) return 6;
        source->size = (uint32_t)size;
        uint64_t sequence = compact(&r);
        if (sequence != UINT64_MAX && sequence > UINT32_MAX) return 6;
        source->sequence = sequence == UINT64_MAX ? UINT32_MAX : (uint32_t)sequence;
    }

    if (!action_count(&r, BENDBSV_MAX_BUILD_RECIPIENTS, &args->recipient_count, true)) return 6;
    for (size_t i = 0; i < args->recipient_count; ++i) {
        bytes script = field(&r, BENDBSV_MAX_DATA_BYTES, false);
        uint64_t amount = compact(&r);
        args->output_descriptions[i] = field(&r, 8000, false);
        if (!amount || amount > MAX_MONEY || !action_description(args->output_descriptions[i]) ||
            field(&r, 300, true).p || field(&r, 1000, true).p || !skip_empty(&r)) return 6;
        args->recipients[i] = (bendbsv_recipient){amount, script.p, script.n};
    }
    uint64_t locktime = compact(&r), version = compact(&r);
    if ((locktime && locktime != UINT64_MAX) || (version > UINT32_MAX && version != UINT64_MAX)) return 6;
    int lrc = action_history_labels(wallet, &r, labels, false, NULL, NULL, error);
    if (lrc) return lrc;
    args->version = version == UINT64_MAX ? 1 : (uint32_t)version;
    args->randomize = true;
    uint64_t options = read_le(&r, 1);
    if (options == 1) {
        uint8_t process, delayed, only, no_send, randomize;
        if (!action_flag(&r, &process) || !action_flag(&r, &delayed) ||
            read_le(&r, 1) != 255 || !skip_empty(&r) ||
            !action_flag(&r, &only) || !action_flag(&r, &no_send)) return 6;
        /* BRC-100 line 687 distinguishes an absent noSendChange from an empty list. */
        uint64_t held = compact(&r);
        if (r.bad || (held != UINT64_MAX && (no_send != 1 || held > BENDBSV_MAX_BUILD_SOURCES))) return 6;
        args->held_count = held == UINT64_MAX ? 0 : (size_t)held;
        for (size_t i = 0; i < args->held_count; ++i) if (!wire_point(&r, args->held_change[i])) return 6;
        if (!read_batch(&r, &args->publication) || !action_flag(&r, &randomize)) return 6;
        args->defer = process == 0;
        args->publication.txid_only = only == 1;
        args->publication.no_send = no_send == 1;
        args->publication.immediate = delayed == 0;
        args->randomize = randomize != 0;
    } else if (options) return 6;
    for (size_t i = 0; i < args->required_count; ++i) if (args->required[i].kind == DEFERRED_INPUT) args->defer = true;
    if (args->publication.count && args->publication.no_send) return 6;
    if (!args->recipient_count && (!args->publication.count || args->required_count ||
        args->proof.p || args->defer || args->publication.no_send)) return 6;
    return done(&r) ? 0 : 6;
}

static bytes lookup_funding(const wallet_snapshot *s, bytes txid, reader *remittance) {
    reader r = {.rest = wallet_record(s, RECORD_FUNDING, txid)};
    bytes beef = take(&r, (size_t)read_le(&r, 4));
    if (remittance) *remittance = r;
    return beef;
}

static bool p2pkh(wallet_actions *wallet, const uint8_t key[32], uint8_t pub[33], uint8_t script[25]) {
    uint8_t hash[20];
    size_t n;
    return bendbsv_session_public_key_from_private(wallet->engine, key, pub) == BENDBSV_OK &&
           bendbsv_session_hash(wallet->engine, BENDBSV_HASH_HASH160, pub, 33, hash, sizeof hash, &n) == BENDBSV_OK &&
           n == 20 && bendbsv_session_p2pkh_lock_script(wallet->engine, hash, script) == BENDBSV_OK;
}

/* BRC-42 line 65. A zero tweak must never authorize a master signature. */
static bool separate_key(const uint8_t identity[32], const uint8_t candidate[32]) {
    unsigned diff = 0;
    for (size_t i = 0; i < 32; ++i) diff |= identity[i] ^ candidate[i];
    return diff != 0;
}

/* Local self invoice shared with src/adapters/signing_keys.mjs. */
static bool funding_key(wallet_actions *wallet, const uint8_t identity[32],
                        uint8_t funding_secret[32], uint8_t script[25]) {
    static const uint8_t invoice[] = "2-wallet funding-1";
    uint8_t pub[33];
    return bendbsv_session_public_key_from_private(wallet->engine, identity, pub) == BENDBSV_OK &&
           bendbsv_session_brc42_derive_private(wallet->engine, identity, pub, sizeof pub,
               invoice, sizeof invoice - 1, funding_secret) == BENDBSV_OK &&
           separate_key(identity, funding_secret) && p2pkh(wallet, funding_secret, pub, script);
}

static bool spend_key(wallet_actions *wallet, const wallet_snapshot *s, bytes point, bytes script,
                      const uint8_t identity[32], const uint8_t funding_secret[32], bytes funding_script, uint8_t key[32]) {
    if (same(script, funding_script)) {
        if (!separate_key(identity, funding_secret)) return false;
        memcpy(key, funding_secret, 32);
        return true;
    }
    reader remit;
    if (point.n != 36 || !lookup_funding(s, slice(point.p, 32), &remit).n || !remit.rest.n) return false;
    reader index = {.rest = slice(point.p + 32, 4)};
    uint32_t vout = (uint32_t)read_le(&index, 4);
    size_t count = (size_t)read_le(&remit, 2);
    for (size_t i = 0; i < count && !remit.bad; ++i) {
        uint64_t output = read_le(&remit, 4);
        uint64_t protocol = read_le(&remit, 1);
        if (protocol == 0) {
            bytes prefix = blob(&remit), suffix = blob(&remit), sender = blob(&remit);
            if (vout != output) continue;
            if (remit.bad || sender.n != 33) return false;
            uint8_t invoice[1620];
            writer w = {.p = invoice, .cap = sizeof invoice};
            put(&w, slice("2-3241645161d8-", 15));
            put(&w, prefix);
            put(&w, slice(" ", 1));
            put(&w, suffix);
            uint8_t pub[33], actual[25];
            return !w.bad && bendbsv_session_brc42_derive_private(wallet->engine, identity, sender.p,
                sender.n, invoice, w.n, key) == BENDBSV_OK &&
                separate_key(identity, key) && p2pkh(wallet, key, pub, actual) && same(slice(actual, sizeof actual), script);
        }
        if (protocol != 1) return false;
        blob(&remit);
        optional_blob(&remit);
        size_t n = (size_t)read_le(&remit, 2);
        for (size_t j = 0; j < n && !remit.bad; ++j) blob(&remit);
    }
    return false;
}

bool action_unwrap_beef(wallet_actions *wallet, bytes beef, uint8_t *bare, size_t *size) {
    if (beef.n >= 4 && !memcmp(beef.p, "\1\1\1\1", 4)) {
        uint8_t txid[32];
        return bendbsv_session_atomic_beef_decode(wallet->engine, beef.p, beef.n, txid,
                                                  bare, BENDBSV_MAX_RECEIPT_BYTES, size) == BENDBSV_OK;
    }
    if (!beef.n || beef.n > BENDBSV_MAX_RECEIPT_BYTES) return false;
    memcpy(bare, beef.p, beef.n);
    *size = beef.n;
    return true;
}

static bool merge(wallet_actions *wallet, draft_context *ctx, bytes beef) {
    if (!ctx->beef_len) return action_unwrap_beef(wallet, beef, ctx->beef, &ctx->beef_len);
    uint8_t *bare = malloc(BENDBSV_MAX_RECEIPT_BYTES);
    uint8_t *merged = malloc(BENDBSV_MAX_RECEIPT_BYTES);
    if (!bare || !merged) { free(bare); free(merged); return false; }
    size_t size, merged_len;
    bool ok = action_unwrap_beef(wallet, beef, bare, &size) &&
        bendbsv_session_beef_merge(wallet->engine, ctx->beef, ctx->beef_len, bare, size,
                                  merged, BENDBSV_MAX_RECEIPT_BYTES, &merged_len) == BENDBSV_OK;
    if (ok) {
        memcpy(ctx->beef, merged, merged_len);
        ctx->beef_len = merged_len;
    }
    free(bare);
    free(merged);
    return ok;
}

static bool atomic(wallet_actions *wallet, const draft_context *ctx, bytes raw, uint8_t txid[32],
                   uint8_t *out, size_t *out_len) {
    uint8_t *root = malloc(BENDBSV_MAX_RAW_BYTES + 7);
    uint8_t *merged = malloc(BENDBSV_MAX_RECEIPT_BYTES);
    if (!root || !merged) { free(root); free(merged); return false; }
    writer w = {.p = root, .cap = BENDBSV_MAX_RAW_BYTES + 7};
    const uint8_t envelope[] = {2, 0, 0xbe, 0xef, 0, 1, 0};
    put(&w, slice(envelope, sizeof envelope));
    put(&w, raw);
    size_t merged_len, hash_len;
    bool ok = !w.bad && bendbsv_session_hash(wallet->engine, BENDBSV_HASH_HASH256, raw.p, raw.n,
                  txid, 32, &hash_len) == BENDBSV_OK && hash_len == 32 &&
        bendbsv_session_beef_merge(wallet->engine, ctx->beef, ctx->beef_len, w.p, w.n,
                                  merged, BENDBSV_MAX_RECEIPT_BYTES, &merged_len) == BENDBSV_OK &&
        bendbsv_session_atomic_beef_encode(wallet->engine, txid, merged, merged_len,
                                         out, BENDBSV_MAX_RECEIPT_BYTES, out_len) == BENDBSV_OK;
    free(root);
    free(merged);
    return ok;
}

static void set_source(bendbsv_funding_input *source, const funding *f, uint64_t amount, bytes script) {
    reader point = {.rest = slice(f->point + 32, 4)};
    *source = (bendbsv_funding_input){.vout = (uint32_t)read_le(&point, 4), .satoshis = amount,
        .unlocking_size = f->size, .sequence = f->sequence,
        .locking_script = script.p, .locking_script_len = script.n,
        .group_key = script.p, .group_key_len = script.n};
    memcpy(source->txid, f->point, 32);
}

static bool fresh_proof(wallet_actions *wallet, bytes beef, uint8_t mode) {
    bendbsv_canonical_header headers[BENDBSV_MAX_HEADERS];
    bendbsv_sparse_spv_options spv;
    bendbsv_result result;
    return action_headers(wallet, beef, mode, &spv, headers) &&
        bendbsv_session_verify_spv_at_heights(wallet->engine, beef.p, beef.n, &spv, &result) == BENDBSV_OK;
}

static int build_draft(wallet_actions *wallet, const wallet_snapshot *s, create_args *args, draft_context *ctx,
                       wallet_review *review, writer *raw, bendbsv_build_tx_result *quote, const char *origin, const char **error) {
    uint8_t identity[32], child[32], funding_secret[32], coin_secret[32], change[25];
    size_t coin_secret_len = 0;
    bool ready = wallet->secret(wallet->context, identity) && funding_key(wallet, identity, funding_secret, change);
    if (ready) {
        bendbsv_auth_field coin_ikm = {identity, sizeof identity};
        ready = bendbsv_session_coin_select(wallet->engine, 0, &coin_ikm, 1,
                coin_secret, sizeof coin_secret, &coin_secret_len) == BENDBSV_OK &&
            coin_secret_len == sizeof coin_secret &&
            memcmp(coin_secret, identity, sizeof coin_secret) != 0 &&
            memcmp(coin_secret, funding_secret, sizeof coin_secret) != 0;
    }
    if (!ready) {
        wallet_wipe(coin_secret, sizeof coin_secret);
        wallet_wipe(funding_secret, sizeof funding_secret);
        wallet_wipe(identity, sizeof identity);
        return 1;
    }
    wallet_output rows[MAX_OUTPUTS] = {0};
    size_t count;
    if (!wallet_outputs(slice(s->state, s->state_len), rows, MAX_OUTPUTS, &count, NULL, (bytes){0})) {
        wallet_wipe(coin_secret, sizeof coin_secret);
        wallet_wipe(funding_secret, sizeof funding_secret);
        wallet_wipe(identity, sizeof identity);
        return 1;
    }
    for (size_t i = 0; i < args->required_count; ++i) {
        for (size_t j = 0; j < count; ++j) {
            if (same(slice(args->required[i].point, 36), rows[j].point)) {
                *error = "Caller inputs must be external to the desktop wallet.";
                wallet_wipe(coin_secret, sizeof coin_secret);
                wallet_wipe(funding_secret, sizeof funding_secret);
                wallet_wipe(identity, sizeof identity);
                return 6;
            }
        }
    }
    for (size_t i = 0; i < args->held_count; ++i) {
        bytes point = slice(args->held_change[i], 36);
        size_t j = 0;
        while (j < count && !same(rows[j].point, point)) ++j;
        if (j == count || !rows[j].held || !rows[j].available || !held_owner(s, slice(point.p, 32), origin)) {
            *error = "Requested held change is unavailable to this origin.";
            wallet_wipe(coin_secret, sizeof coin_secret);
            wallet_wipe(funding_secret, sizeof funding_secret);
            wallet_wipe(identity, sizeof identity);
            return 6;
        }
    }
    uint8_t *resolved = malloc(BENDBSV_MAX_REPLY_BYTES);
    if (!resolved) {
        wallet_wipe(coin_secret, sizeof coin_secret);
        wallet_wipe(funding_secret, sizeof funding_secret);
        wallet_wipe(identity, sizeof identity);
        return 1;
    }
    bendbsv_funding_input sources[BENDBSV_MAX_BUILD_SOURCES];
    funding offered[BENDBSV_MAX_BUILD_SOURCES];
    bytes proofs[BENDBSV_MAX_BUILD_SOURCES] = {0};
    memcpy(offered, args->required, args->required_count * sizeof(funding));
    size_t offered_count = args->required_count;
    if (offered_count) {
        uint8_t points[BENDBSV_MAX_BUILD_SOURCES * 36];
        size_t len;
        for (size_t i = 0; i < offered_count; ++i) memcpy(points + 36 * i, offered[i].point, 36);
        if (!merge(wallet, ctx, args->proof) ||
            !fresh_proof(wallet, slice(ctx->beef, ctx->beef_len), BENDBSV_BEEF) ||
            bendbsv_session_beef_source_outputs(wallet->engine, ctx->beef, ctx->beef_len,
                points, offered_count, resolved, BENDBSV_MAX_REPLY_BYTES, &len) != BENDBSV_OK) {
            free(resolved);
            wallet_wipe(coin_secret, sizeof coin_secret);
            wallet_wipe(funding_secret, sizeof funding_secret);
            wallet_wipe(identity, sizeof identity);
            *error = "Caller inputs need valid canonical funding proofs.";
            return 4;
        }
        reader r = {.rest = slice(resolved, len)};
        for (size_t i = 0; i < offered_count; ++i) {
            uint64_t amount = read_le(&r, 8);
            bytes script = take(&r, (size_t)read_le(&r, 4));
            set_source(&sources[i], &offered[i], amount, script);
        }
        if (!done(&r)) { free(resolved); wallet_wipe(coin_secret, sizeof coin_secret); wallet_wipe(funding_secret, sizeof funding_secret); wallet_wipe(identity, sizeof identity); return 1; }
    }
    for (size_t i = 0; i < count && offered_count < BENDBSV_MAX_BUILD_SOURCES; ++i) {
        const wallet_output *row = &rows[i];
        bool allowed = !row->held;
        if (row->held && held_owner(s, slice(row->point.p, 32), origin)) {
            for (size_t j = 0; j < args->held_count; ++j)
                if (same(row->point, slice(args->held_change[j], 36))) allowed = true;
        }
        if (!allowed || !row->available || !spend_key(wallet, s, row->point, row->script, identity, funding_secret, slice(change, 25), child)) continue;
        wallet_wipe(child, sizeof child);
        bytes parent_id = slice(row->point.p, 32);
        bytes parent = wallet_record(s, RECORD_OUTBOX, parent_id);
        if (parent.p && wallet_conflicting_spend(wallet, s, parent, parent_id)) continue;
        bytes proof = lookup_funding(s, parent_id, NULL);
        if (!proof.n || !fresh_proof(wallet, proof, BENDBSV_ATOMIC_BEEF)) continue;
        proofs[offered_count] = proof;
        funding *candidate = &offered[offered_count];
        *candidate = (funding){.size = 107, .sequence = UINT32_MAX, .kind = DESKTOP_INPUT};
        memcpy(candidate->point, row->point.p, 36);
        set_source(&sources[offered_count++], candidate, row->satoshis, row->script);
    }
    wallet_wipe(child, sizeof child);
    wallet_wipe(funding_secret, sizeof funding_secret);
    wallet_wipe(identity, sizeof identity);
    if (!offered_count) {
        wallet_wipe(coin_secret, sizeof coin_secret);
        free(resolved);
        *error = "Insufficient verified funds.";
        return 7;
    }
    uint8_t entropy[32];
    size_t hash_len;
    if (bendbsv_session_hash(wallet->engine, BENDBSV_HASH_SHA256, review->nonce, REF_BYTES,
            entropy, sizeof entropy, &hash_len) != BENDBSV_OK || hash_len != sizeof entropy) {
        wallet_wipe(coin_secret, sizeof coin_secret);
        free(resolved);
        return 1;
    }
    if (args->randomize) {
        for (size_t i = args->recipient_count; i > 1; --i) {
            size_t j = (size_t)entropy[(i - 2) % sizeof entropy] % i;
            bendbsv_recipient swap = args->recipients[i - 1];
            args->recipients[i - 1] = args->recipients[j];
            args->recipients[j] = swap;
            bytes description = args->output_descriptions[i - 1];
            args->output_descriptions[i - 1] = args->output_descriptions[j];
            args->output_descriptions[j] = description;
        }
    }
    bendbsv_build_tx_request req = {
        .version = args->version, .sat_per_kb = 100, .dust_floor = 1, .max_attempts = 8,
        .has_change = 1, .change_script = change, .change_script_len = sizeof change,
        .secret = coin_secret, .secret_len = sizeof coin_secret, .sources = sources, .source_count = offered_count,
        .recipients = args->recipients, .recipient_count = args->recipient_count,
    };
    bendbsv_status status = args->required_count
        ? bendbsv_session_build_tx_with_required(wallet->engine, &req, args->required_count, quote, raw->p, raw->cap, &raw->n)
        : bendbsv_session_build_tx(wallet->engine, &req, quote, raw->p, raw->cap, &raw->n);
    wallet_wipe(coin_secret, sizeof coin_secret);
    free(resolved);
    if (status != BENDBSV_OK) return action_error(status, error);
    uint8_t points[BENDBSV_MAX_BUILD_SOURCES * 36];
    size_t len;
    if (bendbsv_session_tx_input_outpoints(wallet->engine, raw->p, raw->n, points, sizeof points, &len) != BENDBSV_OK ||
        !len || len % 36) return 1;
    ctx->count = len / 36;
    ctx->fee = quote->fee;
    for (size_t i = 0; i < ctx->count; ++i) {
        size_t j = 0;
        while (j < offered_count && memcmp(points + 36 * i, offered[j].point, 36)) ++j;
        if (j == offered_count) return 1;
        if (proofs[j].n && !merge(wallet, ctx, proofs[j])) {
            *error = "The selected funding proofs could not be combined.";
            return 4;
        }
        ctx->inputs[i] = offered[j];
    }
    return 0;
}

static void put_spend(writer *w, size_t index, bytes script) {
    le(w, index, 4);
    put_blob(w, script);
    le(w, 0, 1); /* Keep the approved sequence. */
}

static int complete_spend(wallet_actions *wallet, wallet_snapshot *s, const draft_context *ctx, bytes ref,
                           bytes draft, const bytes scripts[BENDBSV_MAX_BUILD_SOURCES],
                           bool from_create, const publication_args *publication, wallet_review *review,
                           uint32_t change_index, const char *origin, writer *reply, const char **error) {
    if (wallet_conflicting_spend(wallet, s, draft, (bytes){0})) {
        *error = "A canonical competing spend conflicts with the approved transaction.";
        return 1;
    }
    if (!fresh_proof(wallet, slice(ctx->beef, ctx->beef_len), BENDBSV_BEEF)) {
        *error = "Funding proofs are no longer valid on the canonical chain.";
        return 4;
    }
    uint8_t points[BENDBSV_MAX_BUILD_SOURCES * 36];
    uint8_t *sources = malloc(BENDBSV_MAX_REPLY_BYTES);
    uint8_t *sign = malloc(BENDBSV_MAX_REPLY_BYTES);
    uint8_t *result_buf = malloc(BENDBSV_MAX_REPLY_BYTES);
    uint8_t *envelope = malloc(BENDBSV_MAX_RECEIPT_BYTES);
    uint8_t *funding_record = malloc(BENDBSV_MAX_RECEIPT_BYTES + 4);
    int rc = 1;
    if (!sources || !sign || !result_buf || !envelope || !funding_record) goto done_spend;
    size_t point_len, src_len;
    if (bendbsv_session_tx_input_outpoints(wallet->engine, draft.p, draft.n, points, sizeof points, &point_len) != BENDBSV_OK ||
        point_len != ctx->count * 36 || bendbsv_session_beef_source_outputs(wallet->engine, ctx->beef,
        ctx->beef_len, points, ctx->count, sources, BENDBSV_MAX_REPLY_BYTES, &src_len) != BENDBSV_OK) goto done_spend;
    if (!publication->no_send) {
        for (size_t i = 0; i < point_len; i += 36) {
            bytes parent = slice(points + i, 32);
            if (!wallet_record(s, RECORD_HELD_OWNER, parent).p) continue;
            size_t j = 0;
            while (j < publication->count && !same(parent, slice(publication->ids[j], 32))) ++j;
            if (j == publication->count) {
                *error = "The transaction needs its held parent in the publication batch.";
                rc = 6;
                goto done_spend;
            }
        }
    }
    writer w = {.p = sign, .cap = BENDBSV_MAX_REPLY_BYTES};
    size_t count = 0;
    for (size_t i = 0; i < ctx->count; ++i) if (ctx->inputs[i].kind != SUPPLIED_INPUT) ++count;
    le(&w, publication->no_send, 1);
    le(&w, count, 2);
    uint8_t identity[32], funding_secret[32], pub[33], funding_script[25], key[32];
    const bool got_key = wallet->secret(wallet->context, identity) &&
        funding_key(wallet, identity, funding_secret, funding_script);
    bool ok = true;
    reader rows = {.rest = slice(sources, src_len)};
    for (size_t i = 0; i < ctx->count && ok && !rows.bad; ++i) {
        uint64_t amount = read_le(&rows, 8);
        bytes script = take(&rows, (size_t)read_le(&rows, 4));
        if (ctx->inputs[i].kind == SUPPLIED_INPUT) continue;
        if (ctx->inputs[i].kind == DEFERRED_INPUT) {
            put_spend(&w, i, scripts[i]);
            continue;
        }
        uint8_t digest[32], signature[72], unlocking[108], lock[25];
        size_t sig_len, unlock_len;
        ok = !rows.bad && got_key && spend_key(wallet, s, slice(points + i * 36, 36), script, identity, funding_secret,
            slice(funding_script, sizeof funding_script), key) && p2pkh(wallet, key, pub, lock) &&
            bendbsv_session_sighash_digest(wallet->engine, draft.p, draft.n, (uint32_t)i, amount,
                script.p, script.n, 0x41, digest) == BENDBSV_OK &&
            bendbsv_session_ecdsa_sign(wallet->engine, digest, key, 1, signature, sizeof signature, &sig_len) == BENDBSV_OK &&
            bendbsv_session_p2pkh_unlock_script(wallet->engine, signature, sig_len, 0x41, pub, sizeof pub,
                unlocking, sizeof unlocking, &unlock_len) == BENDBSV_OK;
        wallet_wipe(key, sizeof key);
        if (ok) put_spend(&w, i, slice(unlocking, unlock_len));
    }
    wallet_wipe(funding_secret, sizeof funding_secret);
    wallet_wipe(identity, sizeof identity);
    if (!ok || !done(&rows)) { *error = "Desktop signing key is unavailable for an approved input."; goto done_spend; }
    put_batch(&w, publication);
    if (w.bad) goto done_spend;
    bendbsv_spv_options policy = {.mode = BENDBSV_BEEF, .script_flags = 25, .script_work = BENDBSV_MAX_SCRIPT_WORK};
    size_t len;
    bendbsv_status status = bendbsv_session_wallet_sign_action(wallet->engine, s->state, s->state_len, ref.p, ref.n,
                sign, w.n, &policy, result_buf, BENDBSV_MAX_REPLY_BYTES, &len);
    if (status != BENDBSV_OK) { rc = action_error(status, error); goto done_spend; }
    if (!fresh_proof(wallet, slice(ctx->beef, ctx->beef_len), BENDBSV_BEEF)) {
        *error = "Funding proofs changed during desktop signing.";
        rc = 4;
        goto done_spend;
    }
    reader returned = {.rest = slice(result_buf, len)};
    bytes txid = take(&returned, 32);
    uint64_t fee = read_le(&returned, 8);
    bytes signed_tx = blob(&returned), state = blob(&returned);
    uint8_t actual[32];
    size_t envelope_len;
    if (returned.bad || fee != ctx->fee ||
        !atomic(wallet, ctx, signed_tx, actual, envelope, &envelope_len) || !same(txid, slice(actual, 32))) goto done_spend;
    writer fund = {.p = funding_record, .cap = BENDBSV_MAX_RECEIPT_BYTES + 4};
    le(&fund, envelope_len, 4);
    put(&fund, slice(envelope, envelope_len));
    if (fund.bad || !wallet_snapshot_state(s, state) ||
        !wallet_snapshot_record(s, RECORD_FUNDING, txid, slice(funding_record, fund.n)) ||
        !wallet_snapshot_record(s, RECORD_OUTBOX, txid, signed_tx)) goto done_spend;
    if (!strcmp(origin, WALLET_OPERATOR_ORIGIN) &&
        !wallet_snapshot_record(s, RECORD_OPERATOR_SEND, slice(review->nonce, sizeof review->nonce), txid))
        goto done_spend;
    if (publication->no_send && !wallet_snapshot_record(s, RECORD_HELD_OWNER, txid, slice(origin, strlen(origin)))) goto done_spend;
    for (size_t i = 0; i < publication->count; ++i)
        if (!wallet_snapshot_remove(s, RECORD_HELD_OWNER, slice(publication->ids[i], 32))) goto done_spend;
    if (!from_create && !wallet_snapshot_remove(s, RECORD_PENDING, ref)) goto done_spend;
    le(reply, 1, 1);
    put_reversed(reply, txid);
    le(reply, !publication->txid_only, 1);
    if (!publication->txid_only) put_field(reply, slice(envelope, envelope_len));
    if (from_create) {
        const bool held_change = publication->no_send && change_index != UINT32_MAX;
        varint(reply, held_change ? 1 : UINT64_MAX);
        if (held_change) { put_reversed(reply, txid); varint(reply, change_index); }
    }
    if (!publication->no_send && (publication->count || publication->immediate))
        publication_result(reply, review, publication, txid);
    else varint(reply, UINT64_MAX);
    if (from_create) le(reply, 0, 1);
    rc = 0;
done_spend:
    free(sources);
    free(sign);
    free(result_buf);
    free(envelope);
    free(funding_record);
    return rc;
}

static int create_action(wallet_actions *wallet, wallet_snapshot *s, const wallet_request *request,
                         bool approved, writer *reply, wallet_review *review, const char **error) {
    create_args args = {0};
    uint8_t *label_data = malloc(BENDBSV_MAX_REPLY_BYTES);
    draft_context *ctx = NULL;
    uint8_t *draft = NULL;
    uint8_t *payload = NULL;
    uint8_t *state = NULL;
    uint8_t *info = NULL;
    uint8_t *envelope = NULL;
    int rc = 1;
    if (!label_data) return 1;
    writer labels = {.p = label_data, .cap = BENDBSV_MAX_REPLY_BYTES};
    *error = "Unsupported or malformed createAction inputs, outputs, or options.";
    int prc = parse_create(wallet, slice(request->body, request->body_len), &args, &labels, error);
    if (prc) { rc = prc; goto done_create; }
    const publication_args *publication = &args.publication;
    int batch = validate_batch(wallet, s, publication, request->origin, false, error);
    if (batch) { rc = batch; goto done_create; }
    if (!args.recipient_count) {
        bytes ids = slice(publication->ids, publication->count * 32);
        int approval = action_review(review, ids, 0, REVIEW_PUBLICATION, approved, error);
        if (approval) { rc = approval; goto done_create; }
        batch = validate_batch(wallet, s, publication, request->origin, true, error);
        if (batch) { rc = batch; goto done_create; }
        le(reply, 0, 2);
        varint(reply, UINT64_MAX);
        publication_result(reply, review, publication, (bytes){0});
        le(reply, 0, 1);
        rc = 0;
        goto done_create;
    }
    review->no_send = publication->no_send;
    for (size_t i = 0; i < publication->count; ++i) memcpy(review->publications[i], publication->ids[i], 32);
    review->publication_count = publication->count;
    ctx = calloc(1, sizeof *ctx);
    draft = malloc(BENDBSV_MAX_RAW_BYTES);
    payload = malloc(BENDBSV_MAX_REPLY_BYTES);
    state = malloc(BENDBSV_MAX_REPLY_BYTES);
    if (!ctx || !draft || !payload || !state) goto done_create;
    writer raw = {.p = draft, .cap = BENDBSV_MAX_RAW_BYTES};
    bendbsv_build_tx_result quote;
    int status = build_draft(wallet, s, &args, ctx, review, &raw, &quote, request->origin, error);
    if (status) { rc = status; goto done_create; }
    bytes ref = slice(review->nonce, REF_BYTES);
    writer cp = {.p = payload, .cap = BENDBSV_MAX_REPLY_BYTES};
    le(&cp, publication->no_send, 1); le(&cp, 0, 2); le(&cp, 0, 2);
    le(&cp, quote.change != 0, 2);
    if (quote.change) {
        le(&cp, args.recipient_count, 4);
        put_optional_blob(&cp, slice("change", 6));
        le(&cp, 0, 2);
        put_optional_blob(&cp, (bytes){0});
    }
    put_batch(&cp, publication);
    size_t initial = 0;
    for (size_t i = 0; i < ctx->count; ++i) if (ctx->inputs[i].kind == SUPPLIED_INPUT) ++initial;
    if (initial) {
        le(&cp, initial, 2);
        for (size_t i = 0; i < ctx->count; ++i) {
            if (ctx->inputs[i].kind == SUPPLIED_INPUT) put_spend(&cp, i, ctx->inputs[i].script);
        }
    }
    if (cp.bad) goto done_create;
    bendbsv_canonical_header headers[BENDBSV_MAX_HEADERS];
    bendbsv_sparse_spv_options spv;
    if (!action_headers(wallet, slice(ctx->beef, ctx->beef_len), BENDBSV_BEEF, &spv, headers)) {
        *error = "The transaction needs canonical funding proofs.";
        rc = 4;
        goto done_create;
    }
    size_t len;
    bendbsv_status result = bendbsv_session_wallet_create_action_at_heights(wallet->engine, s->state, s->state_len,
        ref.p, ref.n, raw.p, raw.n, cp.p, cp.n, ctx->beef, ctx->beef_len, &spv, state, BENDBSV_MAX_REPLY_BYTES, &len);
    if (result != BENDBSV_OK) { rc = action_error(result, error); goto done_create; }
    reader returned = {.rest = slice(state, len)};
    bytes next = blob(&returned);
    wallet_output rows[MAX_OUTPUTS] = {0};
    wallet_draft created = {0};
    size_t rows_count;
    if (returned.bad || !wallet_outputs(next, rows, MAX_OUTPUTS, &rows_count, &created, ref) || !created.draft.n) goto done_create;
    int approval = action_review(review, created.draft, quote.fee, args.defer ? REVIEW_DRAFT : REVIEW_SIGNING, approved, error);
    if (approval) { rc = approval; goto done_create; }
    bytes inputs[BENDBSV_MAX_BUILD_SOURCES];
    for (size_t i = 0; i < ctx->count; ++i) {
        inputs[i] = ctx->inputs[i].description.p ? ctx->inputs[i].description : slice("Wallet funding input", 20);
    }
    uint64_t amount = 0;
    for (size_t i = 0; i < args.recipient_count; ++i) {
        if (args.recipients[i].satoshis > MAX_MONEY - amount) { rc = 6; goto done_create; }
        amount += args.recipients[i].satoshis;
    }
    if (quote.change) args.output_descriptions[args.recipient_count] = slice("Wallet change", 13);
    if (!wallet_snapshot_state(s, next) ||
        !action_history_created(s, request->origin, ref, args.description, slice(labels.p, labels.n), amount,
                                inputs, ctx->count, args.output_descriptions, args.recipient_count + (quote.change != 0), quote.change != 0))
        goto done_create;
    if (!args.defer) {
        const bytes scripts[BENDBSV_MAX_BUILD_SOURCES] = {0};
        rc = complete_spend(wallet, s, ctx, ref, created.draft, scripts, true, publication, review,
            quote.change ? (uint32_t)args.recipient_count : UINT32_MAX, request->origin, reply, error);
        goto done_create;
    }
    size_t info_cap = BENDBSV_MAX_RECEIPT_BYTES + WALLET_ORIGIN_MAX + BENDBSV_MAX_BUILD_SOURCES * 9 + 16;
    info = malloc(info_cap);
    envelope = malloc(BENDBSV_MAX_RECEIPT_BYTES);
    if (!info || !envelope) goto done_create;
    writer meta = {.p = info, .cap = info_cap};
    put_blob(&meta, slice(request->origin, strlen(request->origin)));
    le(&meta, ctx->fee, 8);
    le(&meta, ctx->beef_len, 4);
    put(&meta, slice(ctx->beef, ctx->beef_len));
    le(&meta, ctx->count, 2);
    for (size_t i = 0; i < ctx->count; ++i) {
        le(&meta, ctx->inputs[i].kind, 1);
        le(&meta, ctx->inputs[i].size, 4);
        le(&meta, ctx->inputs[i].sequence, 4);
    }
    le(&meta, publication->no_send, 1);
    uint8_t txid[32];
    size_t envelope_len;
    if (meta.bad || !atomic(wallet, ctx, created.draft, txid, envelope, &envelope_len) ||
        !wallet_snapshot_record(s, RECORD_PENDING, ref, slice(meta.p, meta.n))) goto done_create;
    le(reply, 0, 2);
    varint(reply, UINT64_MAX); varint(reply, UINT64_MAX);
    le(reply, 1, 1);
    put_field(reply, slice(envelope, envelope_len));
    put_field(reply, ref);
    rc = 0;
done_create:
    free(label_data);
    free(ctx);
    free(draft);
    free(payload);
    free(state);
    free(info);
    free(envelope);
    return rc;
}

static bool load_pending(const wallet_snapshot *s, const wallet_request *request, bytes ref, draft_context *ctx, bool *was_held) {
    reader r = {.rest = wallet_record(s, RECORD_PENDING, ref)};
    if (!equals(blob(&r), request->origin)) return false;
    ctx->fee = read_le(&r, 8);
    bytes beef = take(&r, (size_t)read_le(&r, 4));
    if (!beef.n || beef.n > sizeof ctx->beef) return false;
    ctx->beef_len = beef.n;
    memcpy(ctx->beef, beef.p, beef.n);
    ctx->count = (size_t)read_le(&r, 2);
    if (!ctx->count || ctx->count > BENDBSV_MAX_BUILD_SOURCES) return false;
    for (size_t i = 0; i < ctx->count; ++i) {
        ctx->inputs[i].kind = (uint8_t)read_le(&r, 1);
        if (ctx->inputs[i].kind > SUPPLIED_INPUT) return false;
        ctx->inputs[i].size = (uint32_t)read_le(&r, 4);
        ctx->inputs[i].sequence = (uint32_t)read_le(&r, 4);
    }
    *was_held = r.rest.n && read_le(&r, 1) == 1;
    return done(&r);
}

static int sign_action(wallet_actions *wallet, wallet_snapshot *s, const wallet_request *request, bool approved,
                       writer *reply, wallet_review *review, const char **error) {
    reader r = {.rest = slice(request->body, request->body_len)};
    bytes scripts[BENDBSV_MAX_BUILD_SOURCES] = {0};
    uint64_t sequences[BENDBSV_MAX_BUILD_SOURCES] = {0};
    size_t n;
    *error = "Invalid signAction arguments or caller input scripts.";
    if (!action_count(&r, BENDBSV_MAX_BUILD_SOURCES, &n, false)) return 6;
    for (size_t i = 0; i < n; ++i) {
        uint64_t index = compact(&r);
        if (index >= BENDBSV_MAX_BUILD_SOURCES || scripts[index].p) return 6;
        scripts[index] = field(&r, BENDBSV_MAX_DATA_BYTES, false);
        sequences[index] = compact(&r);
    }
    bytes ref = field(&r, REF_BYTES, false);
    uint64_t options = read_le(&r, 1);
    uint8_t no_send = 255;
    publication_args publication = {0};
    if (options == 1) {
        uint8_t delayed, only;
        if (!action_flag(&r, &delayed) || !action_flag(&r, &only) ||
            !action_flag(&r, &no_send) || !read_batch(&r, &publication)) return 6;
        publication.immediate = delayed == 0;
        publication.txid_only = only == 1;
    } else if (options) return 6;
    if (ref.n != REF_BYTES || !done(&r)) return 6;
    draft_context *ctx = calloc(1, sizeof *ctx);
    if (!ctx) return 1;
    bool draft_held;
    if (!load_pending(s, request, ref, ctx, &draft_held)) {
        free(ctx);
        *error = "Prepared payment is unavailable to this origin.";
        return 1;
    }
    publication.no_send = no_send == 255 ? draft_held : no_send == 1;
    int batch = validate_batch(wallet, s, &publication, request->origin, false, error);
    if (batch) { free(ctx); return batch; }
    review->no_send = publication.no_send;
    for (size_t i = 0; i < publication.count; ++i) memcpy(review->publications[i], publication.ids[i], 32);
    review->publication_count = publication.count;
    for (size_t i = 0; i < ctx->count; ++i) {
        if (ctx->inputs[i].kind != DEFERRED_INPUT) {
            if (scripts[i].p) { free(ctx); return 6; }
        } else if (!scripts[i].p || scripts[i].n > ctx->inputs[i].size ||
                   (sequences[i] != UINT64_MAX && sequences[i] != ctx->inputs[i].sequence)) { free(ctx); return 6; }
    }
    for (size_t i = ctx->count; i < BENDBSV_MAX_BUILD_SOURCES; ++i) if (scripts[i].p) { free(ctx); return 6; }
    wallet_output rows[MAX_OUTPUTS] = {0};
    wallet_draft prepared = {0};
    size_t count;
    if (!wallet_outputs(slice(s->state, s->state_len), rows, MAX_OUTPUTS, &count, &prepared, ref) || !prepared.draft.n) { free(ctx); return 1; }
    int approval = action_review(review, prepared.draft, ctx->fee, REVIEW_SIGNING, approved, error);
    if (approval) { free(ctx); return approval; }
    int rc = complete_spend(wallet, s, ctx, ref, prepared.draft, scripts, false, &publication, review,
        UINT32_MAX, request->origin, reply, error);
    free(ctx);
    return rc;
}

static int abort_action(wallet_actions *wallet, wallet_snapshot *s, const wallet_request *request, const char **error) {
    bytes ref = slice(request->body, request->body_len);
    if (ref.n != REF_BYTES) {
        reader body = {.rest = ref};
        ref = field(&body, REF_BYTES, false);
        if (ref.n != REF_BYTES || !done(&body)) return 6;
    }
    reader r = {.rest = wallet_record(s, RECORD_PENDING, ref)};
    if (ref.n != REF_BYTES || !equals(blob(&r), request->origin)) {
        *error = "Prepared payment is unavailable to this origin.";
        return 8;
    }
    uint8_t *state = malloc(BENDBSV_MAX_REPLY_BYTES);
    if (!state) return 1;
    size_t len;
    bendbsv_status status = bendbsv_session_wallet_abort_action(wallet->engine, s->state, s->state_len, ref.p, ref.n,
                                                              state, BENDBSV_MAX_REPLY_BYTES, &len);
    int rc = 0;
    if (status != BENDBSV_OK) rc = action_error(status, error);
    else if (!wallet_snapshot_state(s, slice(state, len)) || !wallet_snapshot_remove(s, RECORD_PENDING, ref)) rc = 1;
    else if (wallet_record(s, RECORD_ACTION_HISTORY, ref).p && !wallet_snapshot_remove(s, RECORD_ACTION_HISTORY, ref)) rc = 1;
    free(state);
    return rc;
}

wallet_funding_status native_wallet_funding_status(wallet_actions *wallet, const wallet_snapshot *s,
                                                    bytes txid) {
    bytes proof = lookup_funding(s, txid, NULL);
    bendbsv_canonical_header headers[BENDBSV_MAX_HEADERS];
    bendbsv_sparse_spv_options spv;
    bendbsv_result result;
    if (!proof.n || !action_headers(wallet, proof, BENDBSV_ATOMIC_BEEF, &spv, headers) ||
        bendbsv_session_verify_spv_at_heights(wallet->engine, proof.p, proof.n, &spv, &result) != BENDBSV_OK ||
        !same(txid, slice(result.txid, sizeof result.txid))) return FUNDING_UNVERIFIED;

    uint8_t *observed = malloc(BENDBSV_MAX_REPLY_BYTES);
    if (!observed) return FUNDING_PENDING;
    size_t observed_len;
    /* Bend's mined observation rejects an unmined subject even when its
       ancestors verify. Projection never commits the returned state. */
    wallet_funding_status out = bendbsv_session_wallet_observe_mined(wallet->engine, s->state, s->state_len,
                proof.p, proof.n, &spv, observed, BENDBSV_MAX_REPLY_BYTES, &observed_len) == BENDBSV_OK
        ? FUNDING_CONFIRMED : FUNDING_PENDING;
    free(observed);
    return out;
}

bool native_wallet_output_signable(wallet_actions *wallet, const wallet_snapshot *s,
                                   const wallet_output *row) {
    if (wallet == NULL || s == NULL || row == NULL) return false;
    uint8_t identity[32], fund[32], funding_script[25], child[32];
    bool ok = wallet->secret(wallet->context, identity) &&
              funding_key(wallet, identity, fund, funding_script) &&
              spend_key(wallet, s, row->point, row->script, identity, fund,
                        slice(funding_script, sizeof funding_script), child);
    wallet_wipe(child, sizeof child);
    wallet_wipe(fund, sizeof fund); wallet_wipe(identity, sizeof identity);
    return ok;
}

int native_spend(wallet_actions *wallet, wallet_snapshot *s, const wallet_request *request,
                 bool approved, writer *reply, wallet_review *review, const char **error) {
    if (!strcmp(request->method, "createAction")) return create_action(wallet, s, request, approved, reply, review, error);
    if (!strcmp(request->method, "signAction")) return sign_action(wallet, s, request, approved, reply, review, error);
    return abort_action(wallet, s, request, error);
}
