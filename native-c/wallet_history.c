#define _POSIX_C_SOURCE 200809L
#include "wallet_action_impl.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

enum { MAX_ACTION_LABELS = 64, ACTION_LABEL_BYTES = 300, LABEL_PACKET_BYTES = 32000 };
enum { HISTORY_COMPLETED = 1, HISTORY_UNPROVEN = 4, HISTORY_UNSIGNED = 5, HISTORY_NOSEND = 6 };

/* A history record keeps origin and presentation metadata. Outgoing records
 * use the Bend draft reference as key and read transaction bytes and status
 * from the current WST. Imported records use an origin-bound hash key and
 * keep the transaction ID and outpoint indices imported by that origin. */
typedef struct {
    bytes reference, description, labels, details;
    uint64_t created, amount;
} history_row;

typedef struct {
    bool labels, inputs, source_scripts, unlock_scripts, outputs, lock_scripts, time_filter;
} history_fields;

static bool prefix(bytes value, const char *part) {
    size_t n = strlen(part);
    return value.n >= n && !memcmp(value.p, part, n);
}

/* Count scalar values while rejecting overlong, surrogate and out-of-range encodings. */
static bool utf8(bytes value, size_t minimum, size_t maximum, bool label) {
    reader r = {.rest = value};
    size_t count = 0;
    while (r.rest.n) {
        uint32_t scalar = (uint32_t)read_le(&r, 1);
        if (scalar >= 0x80) {
            size_t remaining;
            uint32_t lower;
            if (scalar >= 0xc2 && scalar <= 0xdf) { remaining = 1; lower = 0x80; scalar &= 0x1f; }
            else if (scalar >= 0xe0 && scalar <= 0xef) { remaining = 2; lower = 0x800; scalar &= 0x0f; }
            else if (scalar >= 0xf0 && scalar <= 0xf4) { remaining = 3; lower = 0x10000; scalar &= 7; }
            else return false;
            while (remaining--) {
                uint32_t next = (uint32_t)read_le(&r, 1);
                if ((next & 0xc0) != 0x80) return false;
                scalar = (scalar << 6) | (next & 0x3f);
            }
            if (scalar < lower || (scalar >= 0xd800 && scalar <= 0xdfff) || scalar > 0x10ffff) return false;
        }
        if (++count > maximum || (label && (scalar < 32 || (scalar >= 127 && scalar <= 159)))) return false;
    }
    return count >= minimum;
}

bool action_description(bytes value) {
    return utf8(value, 5, 2000, false);
}

static bool time_control(bytes value) {
    return prefix(value, "action time from ") || prefix(value, "action time to ");
}

static bool has_label(bytes labels, bytes expected) {
    reader r = {.rest = labels};
    size_t count = (size_t)read_le(&r, 2);
    for (size_t i = 0; i < count && !r.bad; ++i) {
        if (same(blob(&r), expected)) return true;
    }
    return false;
}

int action_history_labels(wallet_actions *wallet, reader *r, writer *labels, bool query,
                          bool *time_filter, bool *has_p_labels, const char **error) {
    size_t count;
    if (!action_count(r, query ? 1024 : MAX_ACTION_LABELS, &count, !query)) return 6;
    le(labels, count, 2);
    if (has_p_labels) *has_p_labels = false;
    for (size_t i = 0; i < count; ++i) {
        bytes raw = field(r, ACTION_LABEL_BYTES, false);
        if (r->bad) return 6;
        uint8_t norm_buf[ACTION_LABEL_BYTES];
        size_t norm_len = 0;
        /* BRC-65 canonical UTF-8 validation, whitespace trim & lowercase in Bend OP 83 sub-op 0. */
        int nrc = wallet_p_normalize_label(wallet ? wallet->engine : NULL, raw, norm_buf, sizeof norm_buf, &norm_len);
        if (nrc) {
            if (error) *error = "Invalid BRC-65 action label.";
            return 6;
        }
        bytes value = slice(norm_buf, norm_len);
        if (prefix(value, "admin") || (!query && prefix(value, "reference "))) {
            if (error) *error = "Reserved action label is not allowed.";
            return 1;
        }
        if (prefix(value, "p ")) {
            uint8_t act = 0xFF;
            int prc = wallet_p_eval_label(wallet, value, query ? 1 : 0, &act, error);
            if (prc) return prc;
            if (has_p_labels) *has_p_labels = true;
        }
        /* BRC-114 controls preserve exact caller bytes for Bend's BRC-114 parser. */
        if (time_control(value) || time_control(raw)) value = raw;
        if (time_filter && time_control(value)) *time_filter = true;
        put_blob(labels, value);
    }
    return (!r->bad && !labels->bad) ? 0 : 6;
}

static uint64_t created_now(void) {
    struct timespec now;
    if (clock_gettime(CLOCK_REALTIME, &now) || now.tv_sec < 0) return 0;
    return (uint64_t)now.tv_sec * 1000 + (uint64_t)now.tv_nsec / 1000000;
}

static void put_action_prefix(writer *w, const char *origin, uint64_t created, uint64_t amount, bytes description) {
    put_blob(w, slice(origin, strlen(origin)));
    le(w, created, 8);
    le(w, amount, 8);
    put_blob(w, description);
}

static bool read_action(reader *r, history_row *row) {
    row->created = read_le(r, 8);
    row->amount = read_le(r, 8);
    row->description = blob(r);
    bytes start = r->rest;
    size_t count = (size_t)read_le(r, 2);
    if (count > MAX_ACTION_LABELS) return false;
    for (size_t i = 0; i < count && !r->bad; ++i) blob(r);
    if (r->bad || row->amount > MAX_MONEY || !action_description(row->description)) return false;
    row->labels = slice(start.p, start.n - r->rest.n);
    row->details = r->rest;
    return true;
}

bool action_history_created(wallet_snapshot *s, const char *origin, bytes reference,
                            bytes description, bytes labels, uint64_t amount,
                            const bytes *inputs, size_t input_count, const bytes *outputs, size_t output_count, bool change) {
    uint8_t data[WALLET_REQUEST_MAX + 1024];
    writer w = {.p = data, .cap = sizeof data};
    put_action_prefix(&w, origin, created_now(), amount, description);
    put(&w, labels);
    le(&w, input_count, 2);
    for (size_t i = 0; i < input_count; ++i) put_blob(&w, inputs[i]);
    le(&w, output_count, 2);
    for (size_t i = 0; i < output_count; ++i) put_blob(&w, outputs[i]);
    le(&w, change, 1);
    return !w.bad && wallet_snapshot_record(s, RECORD_ACTION_HISTORY, reference, slice(w.p, w.n));
}

static bool import_history_key(wallet_actions *wallet, const char *origin, bytes txid, uint8_t id[32]) {
    uint8_t binding[WALLET_ORIGIN_MAX + 32];
    writer key = {.p = binding, .cap = sizeof binding};
    put(&key, txid);
    put(&key, slice(origin, strlen(origin)));
    size_t len;
    return !key.bad && bendbsv_session_hash(wallet->engine, BENDBSV_HASH_SHA256, key.p, key.n,
                                           id, 32, &len) == BENDBSV_OK && len == 32;
}

bool action_history_imported_output(wallet_actions *wallet, const wallet_snapshot *s, const char *origin,
                                    bytes txid, uint32_t vout) {
    uint8_t id[32];
    if (!import_history_key(wallet, origin, txid, id)) return false;
    reader entry = {.rest = wallet_record(s, RECORD_ACTION_HISTORY, slice(id, sizeof id))};
    history_row row;
    if (!equals(blob(&entry), origin) || !read_action(&entry, &row)) return false;
    reader details = {.rest = row.details};
    if (!same(take(&details, 32), txid)) return false;
    size_t count = (size_t)read_le(&details, 2);
    if (count > MAX_OUTPUTS || details.rest.n != count * 4) return false;
    for (size_t i = 0; i < count; ++i)
        if (read_le(&details, 4) == vout) return true;
    return false;
}

bool action_history_imported(wallet_actions *wallet, wallet_snapshot *s, const char *origin,
                             bytes txid, bytes description, bytes labels, uint64_t amount, const uint32_t *indices, size_t count) {
    uint8_t id[32];
    if (!import_history_key(wallet, origin, txid, id)) return false;
    bytes reference = slice(id, sizeof id);
    reader prior = {.rest = wallet_record(s, RECORD_ACTION_HISTORY, reference)};
    uint8_t data[WALLET_ORIGIN_MAX + 8000 + MAX_ACTION_LABELS * (ACTION_LABEL_BYTES + 2) + 60 + MAX_OUTPUTS * 4];
    writer w = {.p = data, .cap = sizeof data};
    bytes old_indices = {0};
    size_t old_count = 0;
    if (prior.rest.p) {
        history_row old;
        if (!equals(blob(&prior), origin) || !read_action(&prior, &old) || amount > MAX_MONEY - old.amount)
            return false;
        reader details = {.rest = old.details};
        if (!same(take(&details, 32), txid)) return false;
        old_count = (size_t)read_le(&details, 2);
        if (old_count + count > MAX_OUTPUTS) return false;
        old_indices = take(&details, old_count * 4);
        if (!done(&details)) return false;
        put_action_prefix(&w, origin, old.created, old.amount + amount, old.description);
        size_t pos = w.n;
        put(&w, old.labels);
        reader incoming = {.rest = labels};
        size_t incoming_count = (size_t)read_le(&incoming, 2);
        size_t retained = old.labels.p[0];
        for (size_t i = 0; i < incoming_count && !incoming.bad; ++i) {
            bytes label = blob(&incoming);
            if (has_label(slice(w.p + pos, w.n - pos), label)) continue;
            if (retained == MAX_ACTION_LABELS || w.bad) return false;
            put_blob(&w, label);
            w.p[pos] = (uint8_t)++retained;
        }
        if (!done(&incoming)) return false;
    } else {
        put_action_prefix(&w, origin, created_now(), amount, description);
        put(&w, labels);
    }
    put(&w, txid);
    le(&w, old_count + count, 2);
    put(&w, old_indices);
    for (size_t i = 0; i < count; ++i) le(&w, indices[i], 4);
    if (w.bad || (prior.rest.p && !wallet_snapshot_remove(s, RECORD_ACTION_HISTORY, reference))) return false;
    return wallet_snapshot_record(s, RECORD_ACTION_HISTORY, reference, slice(w.p, w.n));
}

static bytes funding_proof(const wallet_snapshot *s, uint8_t type, bytes key) {
    reader r = {.rest = wallet_record(s, type, key)};
    if (type == RECORD_PENDING) {
        blob(&r); /* origin */
        read_le(&r, 8); /* fee */
    }
    return take(&r, (size_t)read_le(&r, 4));
}

static void optional_field(writer *out, bytes value, bool include) {
    if (include) put_field(out, value);
    else varint(out, UINT64_MAX);
}

static void action_labels(writer *out, history_row row, history_fields fields) {
    if (!fields.labels) { varint(out, UINT64_MAX); return; }
    uint8_t reference[sizeof "reference " - 1 + 64] = "reference ";
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < row.reference.n; ++i) {
        reference[10 + 2 * i] = (uint8_t)hex[row.reference.p[i] >> 4];
        reference[11 + 2 * i] = (uint8_t)hex[row.reference.p[i] & 15];
    }
    char timestamp[32];
    int n = snprintf(timestamp, sizeof timestamp, "action time %" PRIu64, row.created);
    bytes time = slice(timestamp, n > 0 ? (size_t)n : 0);
    bool add_time = fields.time_filter && row.created;
    reader r = {.rest = row.labels};
    size_t count = (size_t)read_le(&r, 2);
    bytes ordinary[MAX_ACTION_LABELS];
    size_t kept = 0;
    for (size_t i = 0; i < count; ++i) {
        bytes label = blob(&r);
        if (!prefix(label, "reference ") && !(add_time && same(label, time))) ordinary[kept++] = label;
    }
    varint(out, kept + 1 + add_time);
    for (size_t i = 0; i < kept; ++i) put_field(out, ordinary[i]);
    put_field(out, slice(reference, 10 + 2 * row.reference.n));
    if (add_time) put_field(out, time);
}

static const wallet_output *tracked_output(const wallet_output *rows, size_t count, bytes txid, uint32_t index) {
    for (size_t i = 0; i < count; ++i) {
        bytes point = rows[i].point;
        if (memcmp(point.p, txid.p, 32)) continue;
        reader vout = {.rest = slice(point.p + 32, 4)};
        if (read_le(&vout, 4) == index) return &rows[i];
    }
    return NULL;
}

static void put_output(writer *out, uint32_t index, uint64_t amount, bytes script, bytes description,
                        const wallet_output *tracked, history_fields fields) {
    varint(out, index);
    varint(out, amount);
    optional_field(out, script, fields.lock_scripts);
    le(out, tracked && tracked->available && !tracked->held, 1);
    put_field(out, description);
    optional_field(out, tracked ? tracked->basket : (bytes){0}, tracked && tracked->basket.p);
    if (tracked) {
        reader tags = {.rest = tracked->tags};
        size_t count = (size_t)read_le(&tags, 2);
        varint(out, count);
        for (size_t i = 0; i < count; ++i) put_field(out, blob(&tags));
    } else varint(out, UINT64_MAX);
    optional_field(out, tracked ? tracked->instructions : (bytes){0}, tracked && tracked->instructions.p);
}

static bool resolve_action_meta(wallet_actions *wallet, const wallet_snapshot *s, history_row row,
                                const wallet_output *rows, size_t rows_count,
                                bool *outgoing_out, uint8_t *status_out) {
    bool outgoing = row.reference.n == WALLET_ACTION_REF_BYTES;
    bytes state = slice(s->state, s->state_len);
    uint8_t id[32];
    size_t len;
    bytes txid;
    bool unsigned_action = false;
    if (outgoing) {
        wallet_draft draft;
        if (!wallet_find_draft(state, row.reference, &draft) || draft.status > 1 ||
            bendbsv_session_hash(wallet->engine, BENDBSV_HASH_HASH256, draft.draft.p, draft.draft.n,
                                id, sizeof id, &len) != BENDBSV_OK || len != sizeof id)
            return false;
        unsigned_action = draft.status == 0;
        txid = slice(id, sizeof id);
    } else {
        reader details = {.rest = row.details};
        txid = take(&details, 32);
        if (txid.n != sizeof id) return false;
    }
    uint8_t status = HISTORY_UNPROVEN;
    if (unsigned_action) status = HISTORY_UNSIGNED;
    else if (wallet_record(s, RECORD_HELD_OWNER, txid).p) status = HISTORY_NOSEND;
    if (!unsigned_action) {
        for (size_t i = 0; i < rows_count; ++i) {
            if (rows[i].funding_observed && !memcmp(rows[i].point.p, txid.p, 32)) {
                status = HISTORY_COMPLETED;
                break;
            }
        }
    }
    if (!outgoing && status == HISTORY_UNPROVEN && native_wallet_funding_status(wallet, s, txid) == FUNDING_CONFIRMED)
        status = HISTORY_COMPLETED;
    *outgoing_out = outgoing;
    *status_out = status;
    return true;
}

static bool project_action(wallet_actions *wallet, const wallet_snapshot *s, history_row row,
                           const wallet_output *rows, size_t rows_count, history_fields fields, writer *out) {
    bool outgoing = row.reference.n == WALLET_ACTION_REF_BYTES;
    bytes state = slice(s->state, s->state_len);
    uint8_t *imported = NULL;
    uint8_t *source_data = NULL;
    uint8_t *bare = NULL;
    uint8_t id[32];
    size_t len;
    bytes raw, proof, txid;
    bool unsigned_action = false, change = false, ok = false;
    uint32_t indices[MAX_OUTPUTS];
    size_t index_count = 0;
    if (outgoing) {
        wallet_draft draft;
        if (!wallet_find_draft(state, row.reference, &draft) || draft.status > 1 ||
            bendbsv_session_hash(wallet->engine, BENDBSV_HASH_HASH256, draft.draft.p, draft.draft.n,
                                id, sizeof id, &len) != BENDBSV_OK || len != sizeof id)
            goto done_proj;
        unsigned_action = draft.status == 0;
        if (!row.details.n || row.details.p[row.details.n - 1] > 1) goto done_proj;
        change = row.details.p[--row.details.n] != 0;
        raw = draft.draft;
        txid = slice(id, sizeof id);
        proof = unsigned_action ? funding_proof(s, RECORD_PENDING, row.reference) : funding_proof(s, RECORD_FUNDING, txid);
    } else {
        reader details = {.rest = row.details};
        txid = take(&details, 32);
        index_count = (size_t)read_le(&details, 2);
        if (index_count > MAX_OUTPUTS) goto done_proj;
        for (size_t i = 0; i < index_count; ++i) indices[i] = (uint32_t)read_le(&details, 4);
        if (!done(&details)) goto done_proj;
        proof = funding_proof(s, RECORD_FUNDING, txid);
        imported = malloc(BENDBSV_MAX_RAW_BYTES);
        if (!imported || txid.n != sizeof id || !proof.n ||
            bendbsv_session_wallet_atomic_subject(wallet->engine, proof.p, proof.n,
                                                  imported, BENDBSV_MAX_RAW_BYTES, &len) != BENDBSV_OK)
            goto done_proj;
        raw = slice(imported, len);
    }
    uint8_t status = HISTORY_UNPROVEN;
    if (unsigned_action) status = HISTORY_UNSIGNED;
    else if (wallet_record(s, RECORD_HELD_OWNER, txid).p) status = HISTORY_NOSEND;
    if (!unsigned_action) {
        for (size_t i = 0; i < rows_count; ++i) {
            if (rows[i].funding_observed && !memcmp(rows[i].point.p, txid.p, 32)) {
                status = HISTORY_COMPLETED;
                break;
            }
        }
    }
    if (!outgoing && status == HISTORY_UNPROVEN && native_wallet_funding_status(wallet, s, txid) == FUNDING_CONFIRMED)
        status = HISTORY_COMPLETED;
    put_reversed(out, txid);
    varint(out, row.amount);
    le(out, status, 1);
    le(out, outgoing, 1);
    put_field(out, row.description);
    action_labels(out, row, fields);

    reader tx = {.rest = raw};
    uint64_t version = read_le(&tx, 4);
    if (raw.n < 4) goto done_proj;
    reader tail = {.rest = slice(raw.p + raw.n - 4, 4)};
    varint(out, version);
    varint(out, read_le(&tail, 4));

    size_t input_count;
    if (!action_count(&tx, 1024, &input_count, false)) goto done_proj;
    reader descriptions = {.rest = row.details};
    if (outgoing && read_le(&descriptions, 2) != input_count) goto done_proj;
    varint(out, fields.inputs ? input_count : UINT64_MAX);
    uint8_t points[BENDBSV_MAX_BUILD_SOURCES * 36];
    reader sources = {0};
    if (fields.inputs && input_count) {
        source_data = malloc(BENDBSV_MAX_REPLY_BYTES);
        bare = malloc(BENDBSV_MAX_RECEIPT_BYTES);
        size_t bare_len;
        if (!source_data || !bare || input_count > BENDBSV_MAX_BUILD_SOURCES || !proof.n ||
            !action_unwrap_beef(wallet, proof, bare, &bare_len) ||
            bendbsv_session_tx_input_outpoints(wallet->engine, raw.p, raw.n,
                                                points, sizeof points, &len) != BENDBSV_OK ||
            len != input_count * 36 ||
            bendbsv_session_beef_source_outputs(wallet->engine, bare, bare_len, points, input_count,
                                                 source_data, BENDBSV_MAX_REPLY_BYTES, &len) != BENDBSV_OK)
            goto done_proj;
        sources.rest = slice(source_data, len);
    }
    for (size_t i = 0; i < input_count; ++i) {
        bytes source_txid = take(&tx, 32);
        uint64_t vout = read_le(&tx, 4);
        bytes unlocking = field(&tx, BENDBSV_MAX_RAW_BYTES, false);
        uint64_t sequence = read_le(&tx, 4);
        bytes description = outgoing ? blob(&descriptions) : row.description;
        if (tx.bad || descriptions.bad) goto done_proj;
        if (!fields.inputs) continue;
        uint64_t amount = read_le(&sources, 8);
        bytes lock = take(&sources, (size_t)read_le(&sources, 4));
        if (sources.bad) goto done_proj;
        put_reversed(out, source_txid);
        varint(out, vout);
        varint(out, amount);
        optional_field(out, lock, fields.source_scripts);
        optional_field(out, unlocking, fields.unlock_scripts);
        put_field(out, description);
        varint(out, sequence);
    }
    if (!done(&sources)) goto done_proj;

    size_t output_count;
    if (!action_count(&tx, 1024, &output_count, false) ||
        (outgoing && read_le(&descriptions, 2) != output_count)) goto done_proj;
    varint(out, fields.outputs ? output_count : UINT64_MAX);
    for (size_t i = 0; i < output_count; ++i) {
        uint64_t amount = read_le(&tx, 8);
        bytes script = field(&tx, BENDBSV_MAX_RAW_BYTES, false);
        bytes description = outgoing ? blob(&descriptions) : row.description;
        if (tx.bad || descriptions.bad) goto done_proj;
        if (fields.outputs) {
            bool owned = outgoing && change && i + 1 == output_count;
            for (size_t j = 0; j < index_count && !owned; ++j) owned = indices[j] == i;
            const wallet_output *tracked = owned && !unsigned_action
                ? tracked_output(rows, rows_count, txid, (uint32_t)i) : NULL;
            put_output(out, (uint32_t)i, amount, script, description, tracked, fields);
        }
    }
    read_le(&tx, 4);
    ok = done(&tx) && (!outgoing || done(&descriptions)) && !out->bad;
done_proj:
    free(imported);
    free(source_data);
    free(bare);
    return ok;
}

typedef struct {
    uint32_t total, offset, limit, emitted;
    uint8_t mode;
    history_fields fields;
    writer body;
} history_page;

enum { ACTION_CHUNK_ROWS = 1024 };

static int select_history(wallet_actions *wallet, const wallet_snapshot *s, history_page *page,
                          writer *packet, size_t count_pos, const history_row *rows, size_t count,
                          const wallet_output *outputs, size_t output_count, const char **error) {
    writer header = {.p = packet->p, .cap = packet->cap};
    le(&header, 0, 1);
    le(&header, page->mode, 1);
    le(&header, page->emitted < page->limit ? page->limit - page->emitted : 1, 4);
    le(&header, page->offset > page->total ? page->offset - page->total : 0, 4);
    writer row_count = {.p = packet->p + count_pos, .cap = 2};
    le(&row_count, count, 2);
    uint8_t *selected = malloc(BENDBSV_MAX_REPLY_BYTES);
    if (!selected) return 1;
    size_t len;
    bendbsv_status status = bendbsv_session_wallet_list_actions(wallet->engine, packet->p, packet->n,
                                                                selected, BENDBSV_MAX_REPLY_BYTES, &len);
    if (status != BENDBSV_OK) { free(selected); return action_error(status, error); }
    reader result = {.rest = slice(selected, len)};
    uint64_t matches = read_le(&result, 4);
    size_t found = (size_t)read_le(&result, 2);
    int rc = 0;
    if (matches > count || found > matches || matches > UINT32_MAX - page->total) { rc = 1; goto done_sel; }
    page->total += (uint32_t)matches;
    for (size_t i = 0; i < found; ++i) {
        size_t index = (size_t)read_le(&result, 2);
        take(&result, 30);
        if (result.bad || index >= count) { rc = 1; goto done_sel; }
        if (page->emitted == page->limit) continue;
        if (!project_action(wallet, s, rows[index], outputs, output_count, page->fields, &page->body)) {
            *error = "Could not project action history within the response limit or with the available funding records.";
            rc = 1;
            goto done_sel;
        }
        ++page->emitted;
    }
    rc = done(&result) ? 0 : 1;
done_sel:
    free(selected);
    return rc;
}

static uint8_t history_status_to_p_scheme_code(uint8_t st) {
    switch (st) {
    case HISTORY_COMPLETED: return 0;
    case HISTORY_UNPROVEN:  return 3;
    case HISTORY_UNSIGNED:  return 4;
    case HISTORY_NOSEND:    return 5;
    default:                return 3;
    }
}

/* Unified Bend OP 83 sub-op 7 path for BRC-111 p-label queries:
 * Bend performs BRC-114 time filtering, BRC-65 label matching (any/all),
 * BRC-111 query transforms, total counting, and signed newest-first pagination. */
static int query_history_via_p_schemes(wallet_actions *wallet, const wallet_snapshot *s,
                                       bytes query_labels_u16, bool match_all, bool newest,
                                       uint32_t skip, uint32_t limit,
                                       const history_row *all_rows, size_t all_count,
                                       const wallet_output *tracked, size_t tracked_count,
                                       history_fields fields, writer *body, uint32_t *total_out,
                                       const char **error) {
    static const uint8_t EMPTY_RULES[4] = {0, 0, 0, 0};
    uint8_t meta[9];
    writer wm = {.p = meta, .cap = sizeof meta};
    le(&wm, (uint64_t)((match_all ? 1u : 0u) | (newest ? 2u : 0u)), 1);
    le(&wm, skip, 4);
    le(&wm, limit, 4);

    /* Convert u16-prefixed query labels into Bend OP 83 u32-prefixed label list. */
    uint8_t *ql_buf = malloc(LABEL_PACKET_BYTES * 2 + 16);
    uint8_t *rows_buf = malloc(BENDBSV_MAX_REPLY_BYTES);
    uint8_t *reply_buf = malloc(BENDBSV_MAX_REPLY_BYTES);
    int rc = 1;
    if (!ql_buf || !rows_buf || !reply_buf) goto done_pq;

    writer wq = {.p = ql_buf, .cap = LABEL_PACKET_BYTES * 2 + 16};
    reader rq = {.rest = query_labels_u16};
    size_t qcnt = (size_t)read_le(&rq, 2);
    le(&wq, qcnt, 4);
    for (size_t i = 0; i < qcnt && !rq.bad; ++i) {
        bytes lbl = blob(&rq);
        le(&wq, lbl.n, 4);
        put(&wq, lbl);
    }
    if (!done(&rq) || wq.bad) goto done_pq;

    /* Encode timed action rows for Bend OP 83 sub-op 7. */
    writer wr = {.p = rows_buf, .cap = BENDBSV_MAX_REPLY_BYTES};
    le(&wr, all_count, 4);
    for (size_t i = 0; i < all_count; ++i) {
        bool outgoing = false;
        uint8_t hst = HISTORY_UNPROVEN;
        if (!resolve_action_meta(wallet, s, all_rows[i], tracked, tracked_count, &outgoing, &hst)) goto done_pq;
        uint8_t id4[4];
        writer wid = {.p = id4, .cap = sizeof id4};
        le(&wid, i, 4);
        le(&wr, 4, 4);
        put(&wr, slice(id4, 4));
        le(&wr, all_rows[i].amount, 8);
        le(&wr, outgoing ? 1 : 0, 1);
        le(&wr, history_status_to_p_scheme_code(hst), 1);
        le(&wr, all_rows[i].created != 0 ? 1 : 0, 1);
        if (all_rows[i].created) le(&wr, all_rows[i].created, 8);
        reader rls = {.rest = all_rows[i].labels};
        size_t lcnt = (size_t)read_le(&rls, 2);
        le(&wr, lcnt, 4);
        for (size_t j = 0; j < lcnt && !rls.bad; ++j) {
            bytes lbl = blob(&rls);
            le(&wr, lbl.n, 4);
            put(&wr, lbl);
        }
        if (rls.bad || wr.bad) goto done_pq;
    }

    const uint8_t *rules = (wallet->label_rules && wallet->label_rules_len) ? wallet->label_rules : EMPTY_RULES;
    size_t rules_len = (wallet->label_rules && wallet->label_rules_len) ? wallet->label_rules_len : sizeof EMPTY_RULES;
    const bendbsv_auth_field fields_op[] = {
        {meta, sizeof meta},
        {ql_buf, wq.n},
        {rules, rules_len},
        {rows_buf, wr.n},
    };
    size_t out_len = 0;
    bendbsv_status st = bendbsv_session_p_schemes(wallet->engine, 7, fields_op, 4,
                                                  reply_buf, BENDBSV_MAX_REPLY_BYTES, &out_len);
    if (st != BENDBSV_OK) {
        rc = (st == BENDBSV_UNSUPPORTED || st == BENDBSV_PERMISSION_DENIED) ? 1 : action_error(st, error);
        goto done_pq;
    }
    reader res = {.rest = slice(reply_buf, out_len)};
    uint32_t total = (uint32_t)read_le(&res, 4);
    (void)read_le(&res, 1); /* needs_prompt */
    uint8_t has_time = (uint8_t)read_le(&res, 1);
    uint32_t page_cnt = (uint32_t)read_le(&res, 4);
    if (res.bad) goto done_pq;
    fields.time_filter = has_time == 1;
    uint8_t lbl_repack[LABEL_PACKET_BYTES];
    for (uint32_t i = 0; i < page_cnt; ++i) {
        uint32_t id_len = (uint32_t)read_le(&res, 4);
        bytes id_bs = take(&res, id_len);
        (void)read_le(&res, 8); /* satoshis */
        (void)read_le(&res, 1); /* outgoing */
        (void)read_le(&res, 1); /* status */
        uint32_t lcnt = (uint32_t)read_le(&res, 4);
        if (res.bad || id_len != 4 || lcnt > MAX_ACTION_LABELS) goto done_pq;
        reader rid = {.rest = id_bs};
        size_t idx = (size_t)read_le(&rid, 4);
        if (idx >= all_count) goto done_pq;
        writer wl = {.p = lbl_repack, .cap = sizeof lbl_repack};
        le(&wl, lcnt, 2);
        for (uint32_t j = 0; j < lcnt; ++j) {
            uint32_t llen = (uint32_t)read_le(&res, 4);
            bytes lb = take(&res, llen);
            if (res.bad) goto done_pq;
            put_blob(&wl, lb);
        }
        if (wl.bad) goto done_pq;
        history_row proj_row = all_rows[idx];
        proj_row.labels = slice(wl.p, wl.n);
        if (!project_action(wallet, s, proj_row, tracked, tracked_count, fields, body)) {
            *error = "Could not project action history within the response limit or with the available funding records.";
            goto done_pq;
        }
    }
    if (!done(&res)) goto done_pq;
    *total_out = total;
    rc = 0;
done_pq:
    free(ql_buf);
    free(rows_buf);
    free(reply_buf);
    return rc;
}

int action_history_list(wallet_actions *wallet, const wallet_snapshot *s, const wallet_request *request,
                        writer *reply, const char **error) {
    reader r = {.rest = slice(request->body, request->body_len)};
    uint8_t query[10 + LABEL_PACKET_BYTES + 2];
    writer labels = {.p = query, .n = 10, .cap = sizeof query - 2};
    bool time_filter = false, has_p_labels = false;
    *error = "Invalid action history query.";
    int lrc = action_history_labels(wallet, &r, &labels, true, &time_filter, &has_p_labels, error);
    if (lrc) return lrc;
    uint64_t mode = read_le(&r, 1);
    uint8_t include[6], seek;
    for (size_t i = 0; i < 6; ++i) if (!action_flag(&r, &include[i])) return 6;
    uint64_t limit = compact(&r), raw_offset = compact(&r);
    /* BRC-65 / BRC-100: negative offset counts newest-first (-1 -> skip 0, -2 -> skip 1). */
    bool newest = (int64_t)raw_offset < 0;
    uint64_t skip = newest ? ~raw_offset : raw_offset;
    if (!action_flag(&r, &seek) || !done(&r) || (mode != 1 && mode != 2 && mode != 255) ||
        (limit != UINT64_MAX && (!limit || limit > 10000)) || skip > UINT32_MAX)
        return 6;

    uint32_t eff_limit = limit == UINT64_MAX ? 10u : (uint32_t)limit;
    uint32_t eff_skip = (uint32_t)skip;
    history_fields fields = {
        include[0] == 1, include[1] == 1, include[2] == 1,
        include[3] == 1, include[4] == 1, include[5] == 1, time_filter
    };

    uint8_t *body = malloc(reply->cap);
    if (!body) return 1;
    wallet_output tracked[MAX_OUTPUTS];
    size_t tracked_count;
    int result = 1;
    uint32_t total_actions = 0;
    writer body_w = {.p = body, .cap = reply->cap};

    /* Collect origin's history rows into a growable heap array so both newest-first
     * chunked OP 50 selection and unified OP 83 sub-op 7 p-label queries stay exact. */
    history_row *all_rows = NULL;
    size_t all_count = 0, all_cap = 0;
    if (wallet_outputs(slice(s->state, s->state_len), tracked, MAX_OUTPUTS, &tracked_count, NULL, (bytes){0})) {
        reader records = {.rest = slice(s->records, s->records_len)};
        result = 0;
        while (records.rest.n && !records.bad) {
            uint8_t type;
            history_row row;
            bytes data = wallet_record_next(&records, &type, &row.reference);
            if (type != RECORD_ACTION_HISTORY || records.bad) continue;
            reader entry = {.rest = data};
            bytes origin = blob(&entry);
            if (entry.bad) { result = 1; break; }
            if (!equals(origin, request->origin)) continue;
            if ((row.reference.n != WALLET_ACTION_REF_BYTES && row.reference.n != 32) ||
                !read_action(&entry, &row)) { result = 1; break; }
            if (all_count == all_cap) {
                size_t next_cap = all_cap ? all_cap * 2 : 64;
                history_row *grown = realloc(all_rows, next_cap * sizeof *all_rows);
                if (!grown) { result = 1; break; }
                all_rows = grown;
                all_cap = next_cap;
            }
            all_rows[all_count++] = row;
        }
        if (records.bad) result = 1;

        if (!result && has_p_labels) {
            result = query_history_via_p_schemes(
                wallet, s, slice(query + 10, labels.n - 10), mode == 2, newest,
                eff_skip, eff_limit, all_rows, all_count, tracked, tracked_count,
                fields, &body_w, &total_actions, error);
        } else if (!result) {
            size_t count_pos = labels.n;
            size_t start = count_pos + 2;
            uint8_t *query_packet = malloc(BENDBSV_MAX_REPLY_BYTES);
            if (!query_packet) {
                result = 1;
            } else {
                memcpy(query_packet, query, count_pos);
                history_page page = {
                    .offset = eff_skip,
                    .limit = eff_limit,
                    .mode = (uint8_t)((mode == 2 ? 1u : 0u) | (time_filter ? 2u : 0u) | (newest ? 8u : 0u)),
                    .fields = fields,
                    .body = body_w,
                };
                writer packet = {.p = query_packet, .n = start, .cap = BENDBSV_MAX_REPLY_BYTES};
                history_row *chunk = calloc(ACTION_CHUNK_ROWS, sizeof *chunk);
                if (!chunk) {
                    result = 1;
                } else {
                    size_t c = 0;
                    if (!newest) {
                        for (size_t i = 0; i < all_count && !result; ++i) {
                            history_row row = all_rows[i];
                            size_t size = 40 + row.labels.n + (time_filter ? 1 + (row.created ? 8 : 0) : 0);
                            if (c == ACTION_CHUNK_ROWS || size > packet.cap - packet.n) {
                                result = select_history(wallet, s, &page, &packet, count_pos, chunk, c, tracked, tracked_count, error);
                                c = 0;
                                packet.n = start;
                                if (result) break;
                            }
                            uint8_t index[32] = {0};
                            writer selector = {.p = index, .cap = sizeof index};
                            le(&selector, c, 2);
                            put(&packet, slice(index, sizeof index));
                            le(&packet, row.amount, 8);
                            put(&packet, row.labels);
                            if (time_filter) {
                                le(&packet, row.created != 0, 1);
                                if (row.created) le(&packet, row.created, 8);
                            }
                            chunk[c++] = row;
                        }
                        if (!result) result = select_history(wallet, s, &page, &packet, count_pos, chunk, c, tracked, tracked_count, error);
                    } else {
                        /* Visit chunks from newest to oldest while keeping rows oldest-to-newest inside
                         * each chunk so Bend OP 50 mode bit 3 reverses each chunk into global newest-first order. */
                        size_t end = all_count;
                        while (end > 0 && !result) {
                            size_t begin = end;
                            size_t used = start;
                            while (begin > 0 && (end - begin) < ACTION_CHUNK_ROWS) {
                                history_row row = all_rows[begin - 1];
                                size_t size = 40 + row.labels.n + (time_filter ? 1 + (row.created ? 8 : 0) : 0);
                                if (begin < end && size > packet.cap - used) break;
                                used += size;
                                begin -= 1;
                            }
                            c = 0;
                            packet.n = start;
                            for (size_t i = begin; i < end; ++i) {
                                history_row row = all_rows[i];
                                uint8_t index[32] = {0};
                                writer selector = {.p = index, .cap = sizeof index};
                                le(&selector, c, 2);
                                put(&packet, slice(index, sizeof index));
                                le(&packet, row.amount, 8);
                                put(&packet, row.labels);
                                if (time_filter) {
                                    le(&packet, row.created != 0, 1);
                                    if (row.created) le(&packet, row.created, 8);
                                }
                                chunk[c++] = row;
                            }
                            result = select_history(wallet, s, &page, &packet, count_pos, chunk, c, tracked, tracked_count, error);
                            end = begin;
                        }
                        if (!all_count && !result) {
                            result = select_history(wallet, s, &page, &packet, count_pos, chunk, 0, tracked, tracked_count, error);
                        }
                    }
                    free(chunk);
                }
                body_w = page.body;
                total_actions = page.total;
                free(query_packet);
            }
        }
    }
    if (!result) {
        varint(reply, total_actions);
        put(reply, slice(body, body_w.n));
    }
    free(all_rows);
    free(body);
    return result;
}
