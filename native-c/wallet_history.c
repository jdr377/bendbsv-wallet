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

bool action_history_labels(reader *r, writer *labels, bool query, bool *time_filter) {
    size_t count;
    if (!action_count(r, query ? 1024 : MAX_ACTION_LABELS, &count, !query)) return false;
    le(labels, count, 2);
    for (size_t i = 0; i < count; ++i) {
        bytes raw = field(r, ACTION_LABEL_BYTES, false);
        if (!utf8(raw, 1, ACTION_LABEL_BYTES, true)) return false;
        bytes trimmed = raw;
        while (trimmed.n && trimmed.p[0] == ' ') { ++trimmed.p; --trimmed.n; }
        while (trimmed.n && trimmed.p[trimmed.n - 1] == ' ') --trimmed.n;
        if (!trimmed.n) return false;
        uint8_t lowered[ACTION_LABEL_BYTES];
        for (size_t j = 0; j < trimmed.n; ++j) {
            uint8_t c = trimmed.p[j];
            lowered[j] = (c >= 'A' && c <= 'Z') ? (uint8_t)(c + ('a' - 'A')) : c;
        }
        bytes value = slice(lowered, trimmed.n);
        if (prefix(value, "admin") || prefix(value, "p ") || (!query && prefix(value, "reference "))) return false;
        /* BRC-114 controls use their exact spelling and bytes. */
        if (time_control(value) || time_control(raw)) value = raw;
        if (time_filter && time_control(value)) *time_filter = true;
        put_blob(labels, value);
    }
    return !r->bad && !labels->bad;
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

static bool project_action(wallet_actions *wallet, const wallet_snapshot *s, history_row row,
                           const wallet_output *rows, size_t rows_count, history_fields fields, writer *out) {
    bool outgoing = row.reference.n == WALLET_ACTION_REF_BYTES;
    bytes state = slice(s->state, s->state_len);
    uint8_t imported[BENDBSV_MAX_RAW_BYTES], id[32];
    size_t len;
    bytes raw, proof, txid;
    bool unsigned_action = false, change = false;
    uint32_t indices[MAX_OUTPUTS];
    size_t index_count = 0;
    if (outgoing) {
        wallet_draft draft;
        if (!wallet_find_draft(state, row.reference, &draft) || draft.status > 1 ||
            bendbsv_session_hash(wallet->engine, BENDBSV_HASH_HASH256, draft.draft.p, draft.draft.n,
                                id, sizeof id, &len) != BENDBSV_OK || len != sizeof id)
            return false;
        unsigned_action = draft.status == 0;
        if (!row.details.n || row.details.p[row.details.n - 1] > 1) return false;
        change = row.details.p[--row.details.n] != 0;
        raw = draft.draft;
        txid = slice(id, sizeof id);
        proof = unsigned_action ? funding_proof(s, RECORD_PENDING, row.reference) : funding_proof(s, RECORD_FUNDING, txid);
    } else {
        reader details = {.rest = row.details};
        txid = take(&details, 32);
        index_count = (size_t)read_le(&details, 2);
        if (index_count > MAX_OUTPUTS) return false;
        for (size_t i = 0; i < index_count; ++i) indices[i] = (uint32_t)read_le(&details, 4);
        if (!done(&details)) return false;
        proof = funding_proof(s, RECORD_FUNDING, txid);
        if (txid.n != sizeof id || !proof.n ||
            bendbsv_session_wallet_atomic_subject(wallet->engine, proof.p, proof.n,
                                                  imported, sizeof imported, &len) != BENDBSV_OK)
            return false;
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
    if (raw.n < 4) return false;
    reader tail = {.rest = slice(raw.p + raw.n - 4, 4)};
    varint(out, version);
    varint(out, read_le(&tail, 4));

    size_t input_count;
    if (!action_count(&tx, 1024, &input_count, false)) return false;
    reader descriptions = {.rest = row.details};
    if (outgoing && read_le(&descriptions, 2) != input_count) return false;
    varint(out, fields.inputs ? input_count : UINT64_MAX);
    uint8_t points[BENDBSV_MAX_BUILD_SOURCES * 36], source_data[BENDBSV_MAX_REPLY_BYTES];
    reader sources = {0};
    if (fields.inputs && input_count) {
        uint8_t bare[BENDBSV_MAX_RECEIPT_BYTES];
        size_t bare_len;
        if (input_count > BENDBSV_MAX_BUILD_SOURCES || !proof.n ||
            !action_unwrap_beef(wallet, proof, bare, &bare_len) ||
            bendbsv_session_tx_input_outpoints(wallet->engine, raw.p, raw.n,
                                                points, sizeof points, &len) != BENDBSV_OK ||
            len != input_count * 36 ||
            bendbsv_session_beef_source_outputs(wallet->engine, bare, bare_len, points, input_count,
                                                 source_data, sizeof source_data, &len) != BENDBSV_OK)
            return false;
        sources.rest = slice(source_data, len);
    }
    for (size_t i = 0; i < input_count; ++i) {
        bytes source_txid = take(&tx, 32);
        uint64_t vout = read_le(&tx, 4);
        bytes unlocking = field(&tx, BENDBSV_MAX_RAW_BYTES, false);
        uint64_t sequence = read_le(&tx, 4);
        bytes description = outgoing ? blob(&descriptions) : row.description;
        if (tx.bad || descriptions.bad) return false;
        if (!fields.inputs) continue;
        uint64_t amount = read_le(&sources, 8);
        bytes lock = take(&sources, (size_t)read_le(&sources, 4));
        if (sources.bad) return false;
        put_reversed(out, source_txid);
        varint(out, vout);
        varint(out, amount);
        optional_field(out, lock, fields.source_scripts);
        optional_field(out, unlocking, fields.unlock_scripts);
        put_field(out, description);
        varint(out, sequence);
    }
    if (!done(&sources)) return false;

    size_t output_count;
    if (!action_count(&tx, 1024, &output_count, false) ||
        (outgoing && read_le(&descriptions, 2) != output_count)) return false;
    varint(out, fields.outputs ? output_count : UINT64_MAX);
    for (size_t i = 0; i < output_count; ++i) {
        uint64_t amount = read_le(&tx, 8);
        bytes script = field(&tx, BENDBSV_MAX_RAW_BYTES, false);
        bytes description = outgoing ? blob(&descriptions) : row.description;
        if (tx.bad || descriptions.bad) return false;
        if (fields.outputs) {
            bool owned = outgoing && change && i + 1 == output_count;
            for (size_t j = 0; j < index_count && !owned; ++j) owned = indices[j] == i;
            const wallet_output *tracked = owned && !unsigned_action
                ? tracked_output(rows, rows_count, txid, (uint32_t)i) : NULL;
            put_output(out, (uint32_t)i, amount, script, description, tracked, fields);
        }
    }
    read_le(&tx, 4);
    return done(&tx) && (!outgoing || done(&descriptions)) && !out->bad;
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
    uint8_t selected[BENDBSV_MAX_REPLY_BYTES];
    size_t len;
    bendbsv_status status = bendbsv_session_wallet_list_actions(wallet->engine, packet->p, packet->n,
                                                                selected, sizeof selected, &len);
    if (status != BENDBSV_OK) return action_error(status, error);
    reader result = {.rest = slice(selected, len)};
    uint64_t matches = read_le(&result, 4);
    size_t found = (size_t)read_le(&result, 2);
    if (matches > count || found > matches || matches > UINT32_MAX - page->total) return 1;
    page->total += (uint32_t)matches;
    for (size_t i = 0; i < found; ++i) {
        size_t index = (size_t)read_le(&result, 2);
        take(&result, 30);
        if (result.bad || index >= count) return 1;
        if (page->emitted == page->limit) continue;
        if (!project_action(wallet, s, rows[index], outputs, output_count, page->fields, &page->body)) {
            *error = "Could not project action history within the response limit or with the available funding records.";
            return 1;
        }
        ++page->emitted;
    }
    return done(&result) ? 0 : 1;
}

int action_history_list(wallet_actions *wallet, const wallet_snapshot *s, const wallet_request *request,
                        writer *reply, const char **error) {
    reader r = {.rest = slice(request->body, request->body_len)};
    uint8_t query[10 + LABEL_PACKET_BYTES + 2];
    writer labels = {.p = query, .n = 10, .cap = sizeof query - 2};
    bool time_filter = false;
    *error = "Invalid action history query.";
    if (!action_history_labels(&r, &labels, true, &time_filter)) return 6;
    uint64_t mode = read_le(&r, 1);
    uint8_t include[6], seek;
    for (size_t i = 0; i < 6; ++i) if (!action_flag(&r, &include[i])) return 6;
    uint64_t limit = compact(&r), offset = compact(&r);
    if (!action_flag(&r, &seek) || !done(&r) || (mode != 1 && mode != 2 && mode != 255) ||
        (limit != UINT64_MAX && (!limit || limit > 10000)) || (offset != UINT64_MAX && offset > UINT32_MAX))
        return 6;
    size_t count_pos = labels.n;
    size_t start = count_pos + 2;
    uint8_t query_packet[BENDBSV_MAX_REPLY_BYTES];
    memcpy(query_packet, query, count_pos);

    uint8_t *body = malloc(reply->cap);
    if (!body) return 1;
    history_page page = {
        .offset = offset == UINT64_MAX ? 0 : (uint32_t)offset,
        .limit = limit == UINT64_MAX ? 10 : (uint32_t)limit,
        .mode = (mode == 2) + (time_filter ? 2 : 0),
        .fields = {include[0] == 1, include[1] == 1, include[2] == 1, include[3] == 1,
                   include[4] == 1, include[5] == 1, time_filter},
        .body = {.p = body, .cap = reply->cap},
    };
    wallet_output tracked[MAX_OUTPUTS];
    size_t tracked_count;
    int result = 1;
    if (wallet_outputs(slice(s->state, s->state_len), tracked, MAX_OUTPUTS, &tracked_count, NULL, (bytes){0})) {
        reader records = {.rest = slice(s->records, s->records_len)};
        writer packet = {.p = query_packet, .n = start, .cap = sizeof query_packet};
        history_row rows[ACTION_CHUNK_ROWS];
        size_t count = 0;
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
            size_t size = 40 + row.labels.n + (time_filter ? 1 + (row.created ? 8 : 0) : 0);
            if (count == ACTION_CHUNK_ROWS || size > packet.cap - packet.n) {
                result = select_history(wallet, s, &page, &packet, count_pos, rows, count, tracked, tracked_count, error);
                if (result) break;
                count = 0;
                packet.n = start;
            }
            /* Bend returns this row selector, allowing several drafts to share a raw TXID. */
            uint8_t index[32] = {0};
            writer selector = {.p = index, .cap = sizeof index};
            le(&selector, count, 2);
            put(&packet, slice(index, sizeof index));
            le(&packet, row.amount, 8);
            put(&packet, row.labels);
            if (time_filter) {
                le(&packet, row.created != 0, 1);
                if (row.created) le(&packet, row.created, 8);
            }
            rows[count++] = row;
        }
        if (packet.bad || records.bad) result = 1;
        if (!result) result = select_history(wallet, s, &page, &packet, count_pos, rows, count, tracked, tracked_count, error);
    }
    if (!result) {
        varint(reply, page.total);
        put(reply, slice(body, page.body.n));
    }
    free(body);
    return result;
}
