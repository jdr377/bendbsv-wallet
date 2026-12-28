#include "wallet_action_impl.h"
#include "wallet_chain.h"

#include <stdio.h>
#include <stdlib.h>

bool action_count(reader *r, size_t max, size_t *count, bool optional) {
    uint64_t n = compact(r);
    if (optional && n == UINT64_MAX) n = 0;
    *count = n <= max ? (size_t)n : 0;
    return !r->bad && n <= max;
}

bool action_flag(reader *r, uint8_t *flag) {
    *flag = (uint8_t)read_le(r, 1);
    return !r->bad && (*flag == 255 || *flag <= 1);
}

static uint8_t lower_ascii(uint8_t c) {
    return (c >= 'A' && c <= 'Z') ? (uint8_t)(c + 32) : c;
}

static bool equals_ci(bytes a, const char *lit) {
    size_t n = strlen(lit);
    if (a.n != n) return false;
    for (size_t i = 0; i < n; ++i) {
        if (lower_ascii(a.p[i]) != lower_ascii((uint8_t)lit[i])) return false;
    }
    return true;
}

static bool starts_with_ci(bytes a, const char *lit) {
    size_t n = strlen(lit);
    if (a.n < n) return false;
    for (size_t i = 0; i < n; ++i) {
        if (lower_ascii(a.p[i]) != lower_ascii((uint8_t)lit[i])) return false;
    }
    return true;
}

static bool basket_reserved(bytes a, bool insertion) {
    return equals_ci(a, "default") || equals_ci(a, "internal-vault") ||
           (insertion && equals_ci(a, "change")) ||
           starts_with_ci(a, "admin") || starts_with_ci(a, "p ");
}

/* BRC-100 lines 362-375 & 546 (safe interoperable 5..300 ASCII intersection):
 * lowercase ASCII letters/digits/single spaces, trimmed, no consecutive spaces,
 * and must not end with " basket". */
static bool basket_brc100_valid(bytes a) {
    if (a.n < 5 || a.n > 300) return false;
    bool prev_space = true;
    for (size_t i = 0; i < a.n; ++i) {
        uint8_t c = a.p[i];
        if (c == ' ') {
            if (prev_space) return false;
            prev_space = true;
        } else if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
            prev_space = false;
        } else {
            return false;
        }
    }
    if (prev_space) return false;
    if (a.n >= 7 && !memcmp(a.p + a.n - 7, " basket", 7)) return false;
    return true;
}

bool action_basket(bytes a) {
    return !basket_reserved(a, true) && basket_brc100_valid(a);
}

bool action_headers(wallet_actions *wallet, bytes beef, uint8_t mode,
                    bendbsv_sparse_spv_options *options, bendbsv_canonical_header *headers) {
    uint64_t heights[BENDBSV_MAX_HEADERS];
    size_t count = 0;
    if (bendbsv_session_beef_required_heights(wallet->engine, beef.p, beef.n,
                                              heights, BENDBSV_MAX_HEADERS, &count) != BENDBSV_OK || !count) return false;
    for (size_t i = 0; i < count; ++i) {
        bendbsv_canonical_header *entry = &headers[i];
        entry->height = heights[i];
        size_t len = 0;
        if (!wallet->header(wallet->context, entry->height, entry->header) ||
            bendbsv_session_hash(wallet->engine, BENDBSV_HASH_HASH256, entry->header, 80,
                                 entry->id, sizeof entry->id, &len) != BENDBSV_OK || len != 32) return false;
    }
    // Detect a canonical switch while obtaining the sparse header set.
    for (size_t i = 0; i < count; ++i) {
        uint8_t current[80];
        if (!wallet->header(wallet->context, headers[i].height, current) ||
            memcmp(current, headers[i].header, sizeof current)) return false;
    }
    *options = (bendbsv_sparse_spv_options){
        .mode = mode, .script_flags = 25, .script_work = BENDBSV_MAX_SCRIPT_WORK,
        .headers = headers, .header_count = count,
    };
    return true;
}

bool wallet_review_set_raw(wallet_review *review, bytes raw) {
    if (!review || !raw.n || raw.n > BENDBSV_MAX_RAW_BYTES) return false;
    uint8_t *copy = malloc(raw.n);
    if (!copy) return false;
    memcpy(copy, raw.p, raw.n);
    free(review->raw);
    review->raw = copy;
    review->raw_len = raw.n;
    return true;
}

bool wallet_review_copy(wallet_review *dst, const wallet_review *src) {
    if (!dst || !src) return false;
    uint8_t *copy = NULL;
    if (src->raw && src->raw_len) {
        copy = malloc(src->raw_len);
        if (!copy) return false;
        memcpy(copy, src->raw, src->raw_len);
    }
    free(dst->raw);
    *dst = *src;
    dst->raw = copy;
    dst->raw_len = copy ? src->raw_len : 0;
    return true;
}

void wallet_review_clear(wallet_review *review) {
    if (!review) return;
    free(review->raw);
    memset(review, 0, sizeof *review);
}

int action_review(wallet_review *review, bytes payload, uint64_t fee, uint8_t kind,
                  bool approved, const char **error) {
    if (!approved) {
        if (!wallet_review_set_raw(review, payload)) return 1;
        review->fee = fee;
        review->kind = kind;
        return WALLET_NEEDS_REVIEW;
    }
    if (review->kind != kind || review->fee != fee || !same(slice(review->raw, review->raw_len), payload)) {
        *error = "The transaction changed while waiting for desktop approval.";
        return 1;
    }
    return 0;
}

int action_error(bendbsv_status status, const char **error) {
    switch (status) {
    case BENDBSV_OK:
        return 0;
    case BENDBSV_BAD_ARGUMENT:
    case BENDBSV_INVALID_FORMAT:
    case BENDBSV_BRC29_MISMATCH:
        *error = "Bend rejected the wallet arguments.";
        return 6;
    case BENDBSV_INSUFFICIENT_FUNDS:
        *error = "Insufficient verified funds.";
        return 7;
    case BENDBSV_INVALID_RECEIPT:
    case BENDBSV_SCRIPT_INVALID:
    case BENDBSV_UNTRUSTED_ANCHOR:
        *error = "Bend rejected transaction verification.";
        return 4;
    default:
        *error = "The native wallet could not complete the action.";
        return 1;
    }
}

static bool copy_tags(reader *r, writer *w, bool optional, bool insertion) {
    size_t count;
    if (!action_count(r, MAX_TAGS, &count, optional)) return false;
    le(w, count, 2);
    for (size_t i = 0; i < count; ++i) {
        bytes tag = field(r, 300, false);
        if (!tag.n || (insertion && tag.n >= 9 && !memcmp(tag.p, "p nosend ", 9))) return false;
        put_blob(w, tag);
    }
    return !r->bad && !w->bad;
}

static size_t base64(bytes input, uint8_t *out) {
    static const uint8_t alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t used = 0;
    for (size_t i = 0; i < input.n; i += 3) {
        size_t left = input.n - i;
        uint32_t n = (uint32_t)input.p[i] << 16;
        if (left >= 2) n |= (uint32_t)input.p[i + 1] << 8;
        if (left >= 3) n |= input.p[i + 2];
        out[used++] = alphabet[n >> 18];
        out[used++] = alphabet[(n >> 12) & 63];
        out[used++] = left >= 2 ? alphabet[(n >> 6) & 63] : '=';
        out[used++] = left >= 3 ? alphabet[n & 63] : '=';
    }
    return used;
}

static int check_basket_access(wallet_actions *wallet, bytes basket, bool insertion,
                               bytes script, uint32_t asset_count, uint64_t satoshis,
                               const char **error) {
    if (!basket.n) {
        *error = "Invalid BRC-100 basket identifier.";
        return 6;
    }
    if (starts_with_ci(basket, "p ")) {
        uint8_t act = 0xFF;
        return wallet_p_eval_basket(wallet, basket, script, asset_count, satoshis, &act, error);
    }
    if (basket_reserved(basket, insertion)) {
        *error = "The basket is reserved by the desktop wallet.";
        return 1;
    }
    if (!basket_brc100_valid(basket)) {
        *error = "Invalid BRC-100 basket identifier.";
        return 6;
    }
    return 0;
}

static int import_spec_checked(wallet_actions *wallet, reader *r, writer *w, uint32_t *vout, const char **error) {
    uint64_t index = compact(r);
    if (index > UINT32_MAX) return 6;
    *vout = (uint32_t)index;
    le(w, index, 4);
    uint64_t protocol = read_le(r, 1);
    if (protocol == 1) {
        bytes sender = take(r, 33);
        bytes prefix = field(r, 600, false);
        bytes suffix = field(r, 600, false);
        if (r->bad || !prefix.n || !suffix.n) return 6;
        uint8_t encoded[800];
        le(w, 0, 1);
        put_blob(w, slice(encoded, base64(prefix, encoded)));
        put_blob(w, slice(encoded, base64(suffix, encoded)));
        put_blob(w, sender);
        return w->bad ? 1 : 0;
    }
    if (protocol != 2) return 6;
    bytes basket = field(r, 300, false);
    bytes instructions = field(r, 1000, true);
    int brc = check_basket_access(wallet, basket, true, (bytes){0}, 1, 0, error);
    if (brc) return brc;
    le(w, 1, 1);
    put_blob(w, basket);
    put_optional_blob(w, instructions);
    return copy_tags(r, w, false, true) ? 0 : 6;
}

static int import_action(wallet_actions *wallet, wallet_snapshot *s, const wallet_request *request,
                         bool approved, wallet_review *review, const char **error) {
    reader r = {.rest = slice(request->body, request->body_len)};
    bytes beef = field(&r, BENDBSV_MAX_RECEIPT_BYTES, false);
    size_t count;
    uint8_t seek;
    *error = "Invalid or unsupported transaction import arguments.";
    if (!beef.n || !action_count(&r, BENDBSV_MAX_BUILD_RECIPIENTS, &count, false) || !count) return 6;

    uint8_t *specs = malloc(BENDBSV_MAX_REPLY_BYTES);
    uint8_t *label_data = malloc(BENDBSV_MAX_REPLY_BYTES);
    uint8_t *result_buf = malloc(BENDBSV_MAX_REPLY_BYTES);
    uint8_t *display = malloc(BENDBSV_MAX_REPLY_BYTES);
    uint8_t *funding = malloc(BENDBSV_MAX_RECEIPT_BYTES + BENDBSV_MAX_REPLY_BYTES + 4);
    bendbsv_canonical_header *headers = malloc(sizeof *headers * BENDBSV_MAX_HEADERS);
    int rc = 1;
    if (!specs || !label_data || !result_buf || !display || !funding || !headers) goto cleanup;

    writer w = {.p = specs, .cap = BENDBSV_MAX_REPLY_BYTES};
    le(&w, count, 2);
    uint32_t indices[BENDBSV_MAX_BUILD_RECIPIENTS];
    for (size_t i = 0; i < count; ++i) {
        int sc = import_spec_checked(wallet, &r, &w, &indices[i], error);
        if (sc) { rc = sc; goto cleanup; }
    }
    writer labels = {.p = label_data, .cap = BENDBSV_MAX_REPLY_BYTES};
    int lrc = action_history_labels(wallet, &r, &labels, false, NULL, NULL, error);
    if (lrc) { rc = lrc; goto cleanup; }
    bytes description = field(&r, 8000, false);
    if (!action_description(description) || !action_flag(&r, &seek) || !done(&r)) { rc = 6; goto cleanup; }
    if (seek == 0) { *error = "Desktop approval is required to import."; rc = 1; goto cleanup; }
    bendbsv_sparse_spv_options spv;
    if (!action_headers(wallet, beef, BENDBSV_ATOMIC_BEEF, &spv, headers)) {
        *error = "The import needs proofs from the local canonical archive.";
        rc = 4;
        goto cleanup;
    }
    uint8_t secret[32];
    size_t len;
    if (!wallet->secret(wallet->context, secret)) {
        wallet_wipe(secret, sizeof secret);
        *error = "Desktop custody is unavailable.";
        rc = 1;
        goto cleanup;
    }
    bendbsv_status code = bendbsv_session_wallet_internalize_action_at_heights(wallet->engine,
        s->state, s->state_len, beef.p, beef.n, secret, w.p, w.n, &spv, result_buf, BENDBSV_MAX_REPLY_BYTES, &len);
    wallet_wipe(secret, sizeof secret);
    if (code != BENDBSV_OK) { rc = action_error(code, error); goto cleanup; }
    reader returned = {.rest = slice(result_buf, len)};
    bytes txid = take(&returned, 32);
    bytes state = blob(&returned);
    if (returned.bad) { rc = 1; goto cleanup; }
    wallet_output rows[MAX_OUTPUTS];
    size_t rows_count;
    if (!wallet_outputs(state, rows, MAX_OUTPUTS, &rows_count, NULL, (bytes){0})) { rc = 1; goto cleanup; }
    writer preview = {.p = display, .cap = BENDBSV_MAX_REPLY_BYTES};
    put_reversed(&preview, txid);
    le(&preview, count, 2);
    uint64_t amount = 0;
    for (size_t i = 0; i < count; ++i) {
        size_t j = 0;
        while (j < rows_count) {
            bytes point = rows[j].point;
            reader index = {.rest = slice(point.p + 32, 4)};
            if (!memcmp(point.p, txid.p, 32) && read_le(&index, 4) == indices[i]) break;
            ++j;
        }
        if (j == rows_count || rows[j].satoshis > MAX_MONEY - amount) { rc = 1; goto cleanup; }
        if (starts_with_ci(rows[j].basket, "p ")) {
            int brc = check_basket_access(wallet, rows[j].basket, true, rows[j].script, 1, rows[j].satoshis, error);
            if (brc) { rc = brc; goto cleanup; }
        }
        amount += rows[j].satoshis;
        le(&preview, indices[i], 4);
        le(&preview, rows[j].satoshis, 8);
        put_blob(&preview, rows[j].script);
        put_blob(&preview, rows[j].basket);
    }
    if (preview.bad) { rc = 1; goto cleanup; }
    int decision = action_review(review, slice(preview.p, preview.n), 0, REVIEW_IMPORT, approved, error);
    if (decision) { rc = decision; goto cleanup; }

    writer record = {.p = funding, .cap = BENDBSV_MAX_RECEIPT_BYTES + BENDBSV_MAX_REPLY_BYTES + 4};
    le(&record, beef.n, 4);
    put(&record, beef);
    // A later import of another output of the same transaction keeps its previous remittances.
    reader retained = {.rest = wallet_record(s, RECORD_FUNDING, txid)};
    bool replacing = retained.rest.p != NULL;
    if (replacing) take(&retained, (size_t)read_le(&retained, 4));
    size_t previous = retained.rest.n ? (size_t)read_le(&retained, 2) : 0;
    if (retained.bad || previous + count > UINT16_MAX) { rc = 1; goto cleanup; }
    le(&record, previous + count, 2);
    put(&record, retained.rest);
    put(&record, slice(specs + 2, w.n - 2));
    if (record.bad || !wallet_snapshot_state(s, state) ||
        (replacing && !wallet_snapshot_remove(s, RECORD_FUNDING, txid)) ||
        !wallet_snapshot_record(s, RECORD_FUNDING, txid, slice(record.p, record.n)) ||
        !action_history_imported(wallet, s, request->origin, txid, description, slice(labels.p, labels.n), amount, indices, count)) {
        *error = "Could not retain the imported wallet state.";
        rc = 1;
        goto cleanup;
    }
    rc = 0;
cleanup:
    free(specs);
    free(label_data);
    free(result_buf);
    free(display);
    free(funding);
    free(headers);
    return rc;
}

int encode_list_outputs_reply(bool is_balance, bool spendable, uint64_t include,
                              uint8_t instructions, uint8_t include_tags,
                              const wallet_output *rows, size_t count, bytes chosen_bytes,
                              writer *reply, const char **error) {
    reader chosen = {.rest = chosen_bytes};
    uint64_t total_count = read_le(&chosen, 4);
    uint64_t total_sats = read_le(&chosen, 8);
    size_t take_count = (size_t)read_le(&chosen, 2);
    if (chosen.bad) return 1;
    if (is_balance) {
        if (total_count != 0 || take_count != 0 || !done(&chosen)) return 1;
        /* BRC-100 lines 2001-2007: extension-1 acknowledgement precedes balance;
         * totalOutputs carries the full U64 balance, BEEF is absent, and no rows follow. */
        if (spendable) varint(reply, UINT64_MAX);
        varint(reply, total_sats);
        varint(reply, UINT64_MAX);
        return !reply->bad ? 0 : 1;
    }
    if (take_count > total_count) return 1;
    if (spendable) varint(reply, UINT64_MAX);
    varint(reply, total_count);
    varint(reply, UINT64_MAX); /* no transaction attachments */
    for (size_t i = 0; i < take_count && !chosen.bad; ++i) {
        bytes point = take(&chosen, 36);
        if (chosen.bad) return 1;
        blob(&chosen);
        size_t tags_count = (size_t)read_le(&chosen, 2);
        for (size_t j = 0; j < tags_count && !chosen.bad; ++j) blob(&chosen);
        uint64_t satoshis = read_le(&chosen, 8);
        uint64_t available = read_le(&chosen, 1);
        take(&chosen, 8);
        if (chosen.bad || available > 1) {
            *error = "Invalid spendability flag in output listing.";
            return 1;
        }
        /* BRC-100 lines 1988-1990: legacy encoding cannot carry non-spendable outputs. */
        if (!spendable && available != 1) {
            *error = "Non-spendable outputs require encoding extension 1.";
            return 1;
        }
        size_t idx = 0;
        while (idx < count && !same(rows[idx].point, point)) ++idx;
        if (idx == count) return 1;
        const wallet_output *row = &rows[idx];
        put_reversed(reply, slice(point.p, 32));
        reader index = {.rest = slice(point.p + 32, 4)};
        varint(reply, read_le(&index, 4));
        varint(reply, satoshis);
        if (include == 1) put_field(reply, row->script); else varint(reply, UINT64_MAX);
        if (spendable) le(reply, available, 1);
        if (instructions == 1 && row->instructions.p) put_field(reply, row->instructions);
        else varint(reply, UINT64_MAX);
        if (include_tags == 1) {
            reader row_tags = {.rest = row->tags};
            size_t n = (size_t)read_le(&row_tags, 2);
            varint(reply, n);
            for (size_t j = 0; j < n; ++j) put_field(reply, blob(&row_tags));
            if (!done(&row_tags)) return 1;
        } else varint(reply, UINT64_MAX);
        varint(reply, UINT64_MAX);
    }
    return done(&chosen) && !reply->bad ? 0 : 1;
}

static int list_outputs(wallet_actions *wallet, const wallet_snapshot *s, const wallet_request *request,
                        writer *reply, const char **error) {
    reader r = {.rest = slice(request->body, request->body_len)};
    bytes basket = field(&r, 300, false);
    if (!basket.n) { *error = "Invalid BRC-100 basket identifier."; return 6; }
    bool is_balance = basket.n >= 8 && !memcmp(basket.p, "balance ", 8);
    bytes target = is_balance ? slice(basket.p + 8, basket.n - 8) : basket;
    int brc = check_basket_access(wallet, target, false, (bytes){0}, 1, 0, error);
    if (brc) return brc;
    uint8_t filter[2 + MAX_TAGS * (2 + 300)];
    writer tags = {.p = filter, .cap = sizeof filter};
    if (!copy_tags(&r, &tags, false, false)) { *error = "Invalid BRC-100 output tags."; return 6; }
    uint64_t mode = read_le(&r, 1), include = read_le(&r, 1);
    uint8_t instructions, include_tags, labels, seek;
    if (r.bad || (mode != 1 && mode != 2 && mode != 255) ||
        (include != 1 && include != 2 && include != 255) ||
        !action_flag(&r, &instructions) || !action_flag(&r, &include_tags) ||
        !action_flag(&r, &labels)) {
        *error = "Invalid BRC-100 output listing flags.";
        return 6;
    }
    uint64_t limit = compact(&r), raw_offset = compact(&r);
    if (limit == UINT64_MAX) limit = 10;
    /* BRC-100 line 1959: offset >= 0 skips oldest-first; offset < 0 counts from
     * newest where -1 (UINT64_MAX) starts at the newest output (skip 0) and
     * -2 (UINT64_MAX - 1) skips the newest output (skip 1). */
    bool newest = (int64_t)raw_offset < 0;
    uint64_t skip = newest ? ~raw_offset : raw_offset;
    if (r.bad || !limit || limit > 10000 || skip > UINT32_MAX || !action_flag(&r, &seek)) {
        *error = "Invalid BRC-100 output listing pagination.";
        return 6;
    }
    bool spendable = r.rest.n == 1;
    if ((spendable && read_le(&r, 1) != 1) || !done(&r)) {
        *error = "Invalid listOutputs encoding extension.";
        return 6;
    }
    if (include == 2 || labels == 1) {
        *error = "Entire transactions and action labels are unavailable on this endpoint.";
        return 2;
    }

    wallet_output rows[MAX_OUTPUTS] = {0};
    size_t count;
    if (!wallet_outputs(slice(s->state, s->state_len), rows, MAX_OUTPUTS, &count, NULL, (bytes){0})) return 1;
    uint8_t *query = malloc(BENDBSV_MAX_REPLY_BYTES);
    uint8_t *result_buf = malloc(BENDBSV_MAX_REPLY_BYTES);
    if (!query || !result_buf) { free(query); free(result_buf); return 1; }
    writer w = {.p = query, .cap = BENDBSV_MAX_REPLY_BYTES};
    le(&w, 0, 1);
    le(&w, (uint64_t)((mode == 1 ? 1u : 0u) | (newest ? 2u : 0u)), 1);
    le(&w, limit, 4);
    le(&w, skip, 4);
    put_optional_blob(&w, basket);
    put(&w, slice(tags.p, tags.n));
    le(&w, count, 2);
    for (size_t i = 0; i < count; ++i) {
        const wallet_output *row = &rows[i];
        put(&w, row->point);
        put_blob(&w, row->basket);
        put(&w, row->tags);
        le(&w, row->satoshis, 8);
        le(&w, row->available && !row->held, 1);
        le(&w, i + 1, 8);
    }
    if (w.bad) { free(query); free(result_buf); return 1; }
    size_t len;
    bendbsv_status status = bendbsv_session_wallet_list_outputs(wallet->engine, w.p, w.n,
                                                               result_buf, BENDBSV_MAX_REPLY_BYTES, &len);
    int out_rc = status != BENDBSV_OK
        ? action_error(status, error)
        : encode_list_outputs_reply(is_balance, spendable, include, instructions, include_tags,
                                    rows, count, slice(result_buf, len), reply, error);
    free(query);
    free(result_buf);
    return out_rc;
}

static int relinquish_output(wallet_actions *wallet, wallet_snapshot *s, const wallet_request *request,
                             const char **error) {
    reader r = {.rest = slice(request->body, request->body_len)};
    bytes basket = field(&r, 300, false);
    bytes display_id = take(&r, 32);
    uint64_t vout = compact(&r);
    if (!done(&r) || vout > UINT32_MAX) {
        *error = "Invalid application basket or output.";
        return 6;
    }
    int brc = check_basket_access(wallet, basket, true, (bytes){0}, 1, 0, error);
    if (brc) return brc;

    uint8_t point[36];
    writer key = {.p = point, .cap = sizeof point};
    put_reversed(&key, display_id);
    le(&key, vout, 4);
    *error = "The basket output is unavailable to this origin.";
    if (!action_history_imported_output(wallet, s, request->origin, slice(point, 32), (uint32_t)vout)) return 1;
    uint8_t *next = malloc(BENDBSV_MAX_REPLY_BYTES);
    if (!next) return 1;
    size_t len;
    bendbsv_status result = bendbsv_session_wallet_relinquish_output(wallet->engine, s->state, s->state_len,
                                      basket.p, basket.n, point, next, BENDBSV_MAX_REPLY_BYTES, &len);
    int out_rc = 0;
    if (result == BENDBSV_INVALID_TRANSITION) out_rc = 1;
    else if (result != BENDBSV_OK) out_rc = action_error(result, error);
    else out_rc = wallet_snapshot_state(s, slice(next, len)) ? 0 : 1;
    free(next);
    return out_rc;
}

bool native_wallet_method(const char *method) {
    return !strcmp(method, "listOutputs") || !strcmp(method, "listActions") || !strcmp(method, "internalizeAction") ||
           !strcmp(method, "relinquishOutput") ||
           !strcmp(method, "createAction") || !strcmp(method, "signAction") || !strcmp(method, "abortAction");
}

int native_wallet_call(wallet_actions *wallet, const wallet_request *request, bool approved,
                       writer *reply, wallet_review *review, const char **error) {
    wallet_snapshot s = {0};
    *error = "The native wallet could not complete the request.";
    if (!wallet_snapshot_load(wallet->directory, &s)) return 1;
    s.dirty = false;
    bool relinquishing = !strcmp(request->method, "relinquishOutput");
    if (!relinquishing && (!wallet_reconcile(wallet, &s) || !wallet_snapshot_commit(wallet->directory, &s))) {
        *error = "Could not reconcile wallet observations with the canonical archive.";
        wallet_snapshot_free(&s);
        return 1;
    }
    s.dirty = false;
    int result;
    if (relinquishing) result = relinquish_output(wallet, &s, request, error);
    else if (!strcmp(request->method, "listOutputs")) result = list_outputs(wallet, &s, request, reply, error);
    else if (!strcmp(request->method, "listActions")) result = action_history_list(wallet, &s, request, reply, error);
    else if (!strcmp(request->method, "internalizeAction")) result = import_action(wallet, &s, request, approved, review, error);
    else result = native_spend(wallet, &s, request, approved, reply, review, error);
    if (!result && (reply->bad || !wallet_snapshot_commit(wallet->directory, &s))) result = 1;
    wallet_snapshot_free(&s);
    return result;
}
