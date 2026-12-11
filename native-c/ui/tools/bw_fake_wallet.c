/* BendBSV desktop wallet UI — scripted fake operator child (lane 10).
 *
 * Stateful in-memory double speaking the frozen operator framing
 * (OPERATOR.md): NDJSON on stdin/stdout, protocol-only stdout, one banner
 * line on stderr. It is never a wallet: the banner and the constant instance
 * id "fixture-instance-1" say so.
 *
 * The CMake target links glib only, so this file hand-parses the small
 * request shapes the real client sends (string/int extraction with full
 * JSON string escape decoding, including \" in ids). Responses are built
 * with GString and a JSON string escaper. If the lead later links
 * json-glib into bw_fake_wallet, swapping the extraction layer for a real
 * parser is a contained change; the state machine below would not move.
 *
 * Built-in deterministic dataset: balances/health below, two grants, a
 * similar-origin pending pair, one builtin dApp signing review, and a
 * 1000-entry history (10 outbox, 1 draft, 989 outputs).
 *
 * Optional override via BW_FIXTURE_FILE (bounded to 1 MiB): a JSON object
 * {"snapshot_result": "<raw snapshot-result JSON as a string>",
 *  "history_entries": [<raw entry objects>]}. Only snapshot and history
 * are overridden; grants/pending/reviews stay builtin and mutable. A
 * malformed fixture file falls back to the builtin dataset with a stderr
 * note. See fixtures/EVIDENCE.md for the format.
 */
#include <glib.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define FAKE_MAX_REQUEST_BYTES 65536
#define FAKE_MAX_FIXTURE_BYTES 1048576
#define FAKE_MAX_HISTORY_ENTRIES 2048
#define FAKE_HISTORY_LIMIT_MAX 200
#define FAKE_CLOCK_START_MS G_GINT64_CONSTANT(1700000000000)
#define FAKE_REVIEW_TTL_MS G_GINT64_CONSTANT(300000)
#define FAKE_MAX_MONEY_SATS G_GUINT64_CONSTANT(2100000000000000)
#define FAKE_OPERATOR_FEE_SATS "250"
#define FAKE_OPERATOR_CHANGE_SATS "99750"

typedef struct {
    gchar *ticket;
    gchar *kind;
    gchar *origin;
    gchar *source;
    gchar *fee_sats; /* nullable */
    gboolean no_send;
    gint64 expires_at_ms;
    gchar *outputs_json; /* raw JSON array, emitted verbatim */
    gchar *amount_sats;  /* operator sends only; NULL otherwise */
    gchar *script_hex;   /* operator sends only; NULL otherwise */
} fake_review;

typedef struct {
    gchar *txid;
    gchar *ticket;
    gchar *amount_sats;
    gchar *script_hex;
} fake_outbox_entry;

typedef struct {
    GPtrArray *grants;          /* gchar*, insertion order; emitted sorted */
    GPtrArray *pending_origins; /* gchar* */
    GPtrArray *reviews;         /* fake_review* */
    GPtrArray *extra_outbox;    /* fake_outbox_entry*, approved sends */
    gint64 now_ms;
    gint64 last_refresh_ms; /* -1 = none yet */
    guint send_counter;
    guint outbox_counter;
    gchar *fixture_snapshot_result; /* raw JSON result or NULL */
    GPtrArray *fixture_history;     /* gchar* raw entries, or NULL */
    gboolean has_fixture_history;
} fake_state;

/* ---- JSON output helpers ---- */

static void append_json_escaped(GString *out, const gchar *text) {
    g_string_append_c(out, '"');
    for (const guchar *p = (const guchar *)text; *p != '\0'; p++) {
        switch (*p) {
        case '"':
            g_string_append(out, "\\\"");
            break;
        case '\\':
            g_string_append(out, "\\\\");
            break;
        case '\b':
            g_string_append(out, "\\b");
            break;
        case '\f':
            g_string_append(out, "\\f");
            break;
        case '\n':
            g_string_append(out, "\\n");
            break;
        case '\r':
            g_string_append(out, "\\r");
            break;
        case '\t':
            g_string_append(out, "\\t");
            break;
        default:
            if (*p < 0x20)
                g_string_append_printf(out, "\\u%04x", (guint)*p);
            else
                g_string_append_c(out, (gchar)*p);
            break;
        }
    }
    g_string_append_c(out, '"');
}

static void append_json_string_or_null(GString *out, const gchar *text) {
    if (text == NULL)
        g_string_append(out, "null");
    else
        append_json_escaped(out, text);
}

/* id is a decoded string or NULL (emitted as JSON null). */
static void reply_ok(const gchar *id, const gchar *result_json) {
    GString *frame = g_string_new("{\"id\":");
    append_json_string_or_null(frame, id);
    g_string_append_printf(frame, ",\"ok\":true,\"result\":%s}\n", result_json);
    fputs(frame->str, stdout);
    fflush(stdout);
    g_string_free(frame, TRUE);
}

static void reply_error(const gchar *id, const gchar *code, const gchar *message) {
    GString *frame = g_string_new("{\"id\":");
    append_json_string_or_null(frame, id);
    g_string_append(frame, ",\"ok\":false,\"error\":{\"code\":");
    append_json_escaped(frame, code);
    g_string_append(frame, ",\"message\":");
    append_json_escaped(frame, message);
    g_string_append(frame, "}}\n");
    fputs(frame->str, stdout);
    fflush(stdout);
    g_string_free(frame, TRUE);
}

/* ---- minimal JSON extraction (request side) ---- */

/* Decodes one JSON string starting at *p == '"'. Returns NULL when the
 * string is unterminated. Handles the standard escapes and \uXXXX,
 * including surrogate pairs. */
static gchar *decode_json_string(const gchar *p) {
    if (*p != '"')
        return NULL;
    p++;
    GString *out = g_string_new("");
    while (*p != '\0' && *p != '"') {
        if (*p != '\\') {
            g_string_append_c(out, *p);
            p++;
            continue;
        }
        p++;
        switch (*p) {
        case '"':
            g_string_append_c(out, '"');
            p++;
            break;
        case '\\':
            g_string_append_c(out, '\\');
            p++;
            break;
        case '/':
            g_string_append_c(out, '/');
            p++;
            break;
        case 'b':
            g_string_append_c(out, '\b');
            p++;
            break;
        case 'f':
            g_string_append_c(out, '\f');
            p++;
            break;
        case 'n':
            g_string_append_c(out, '\n');
            p++;
            break;
        case 'r':
            g_string_append_c(out, '\r');
            p++;
            break;
        case 't':
            g_string_append_c(out, '\t');
            p++;
            break;
        case 'u': {
            guint code = 0;
            for (int i = 1; i <= 4; i++) {
                gchar c = p[i];
                code <<= 4;
                if (c >= '0' && c <= '9')
                    code |= (guint)(c - '0');
                else if (c >= 'a' && c <= 'f')
                    code |= (guint)(c - 'a' + 10);
                else if (c >= 'A' && c <= 'F')
                    code |= (guint)(c - 'A' + 10);
                else {
                    g_string_free(out, TRUE);
                    return NULL;
                }
            }
            p += 5;
            if (code >= 0xD800 && code <= 0xDBFF && p[0] == '\\' && p[1] == 'u') {
                guint low = 0;
                gboolean ok = TRUE;
                for (int i = 2; i <= 5; i++) {
                    gchar c = p[i];
                    low <<= 4;
                    if (c >= '0' && c <= '9')
                        low |= (guint)(c - '0');
                    else if (c >= 'a' && c <= 'f')
                        low |= (guint)(c - 'a' + 10);
                    else if (c >= 'A' && c <= 'F')
                        low |= (guint)(c - 'A' + 10);
                    else
                        ok = FALSE;
                }
                if (ok && low >= 0xDC00 && low <= 0xDFFF) {
                    code = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00);
                    p += 6;
                }
            }
            gchar utf8[8];
            gint len = g_unichar_to_utf8((gunichar)code, utf8);
            if (len > 0)
                g_string_append_len(out, utf8, (gsize)len);
            break;
        }
        default:
            g_string_free(out, TRUE);
            return NULL;
        }
    }
    if (*p != '"') {
        g_string_free(out, TRUE);
        return NULL;
    }
    return g_string_free(out, FALSE);
}

/* Pointer just past the ':' of "\"key\":" with whitespace skipped, or NULL.
 * First occurrence wins; keys inside string values are not distinguished
 * (sufficient for the flat client frames and the generated tests). */
static const gchar *find_value(const gchar *text, const gchar *key) {
    gchar *pattern = g_strdup_printf("\"%s\"", key);
    const gchar *p = strstr(text, pattern);
    g_free(pattern);
    if (p == NULL)
        return NULL;
    p = strchr(p, ':');
    if (p == NULL)
        return NULL;
    p++;
    while (*p == ' ' || *p == '\t')
        p++;
    return p;
}

static gchar *extract_string(const gchar *text, const gchar *key) {
    const gchar *value = find_value(text, key);
    if (value == NULL || *value != '"')
        return NULL;
    return decode_json_string(value);
}

static gboolean extract_int(const gchar *text, const gchar *key, gint64 *out) {
    const gchar *value = find_value(text, key);
    if (value == NULL)
        return FALSE;
    gboolean negative = FALSE;
    if (*value == '-') {
        negative = TRUE;
        value++;
    }
    if (*value < '0' || *value > '9')
        return FALSE;
    gint64 result = 0;
    while (*value >= '0' && *value <= '9') {
        result = result * 10 + (*value - '0');
        value++;
    }
    *out = negative ? -result : result;
    return TRUE;
}

static gboolean sats_parse_strict(const gchar *text, guint64 *out) {
    if (text == NULL || out == NULL || text[0] == '\0')
        return FALSE;
    guint64 value = 0;
    for (const gchar *p = text; *p != '\0'; p++) {
        if (*p < '0' || *p > '9')
            return FALSE;
        guint digit = (guint)(*p - '0');
        if (value > (FAKE_MAX_MONEY_SATS - digit) / 10)
            return FALSE;
        value = value * 10 + digit;
    }
    *out = value;
    return TRUE;
}

static gboolean hex_validate(const gchar *text) {
    if (text == NULL || text[0] == '\0')
        return FALSE;
    gsize len = strlen(text);
    if (len % 2 != 0)
        return FALSE;
    for (gsize i = 0; i < len; i++) {
        gchar c = text[i];
        gboolean digit = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        if (!digit)
            return FALSE;
    }
    return TRUE;
}

/* ---- deterministic dataset helpers ---- */

static gchar *make_script_hex(guint seed) {
    static const gchar hexdigits[] = "0123456789abcdef";
    GString *script = g_string_new("76a914");
    for (guint i = 0; i < 40; i++)
        g_string_append_c(script, hexdigits[(seed * 7 + i * 3) % 16]);
    g_string_append(script, "88ac");
    return g_string_free(script, FALSE);
}

static gchar *make_txid_hex(guint64 value) {
    gchar buffer[80];
    g_snprintf(buffer, sizeof buffer, "%064llx", (unsigned long long)value);
    return g_strdup(buffer);
}

static gchar *zero_script_hex(void) {
    GString *script = g_string_new("76a914");
    for (int i = 0; i < 40; i++)
        g_string_append_c(script, '0');
    g_string_append(script, "88ac");
    return g_string_free(script, FALSE);
}

/* ---- review storage ---- */

static void fake_review_free(fake_review *review) {
    if (review == NULL)
        return;
    g_free(review->ticket);
    g_free(review->kind);
    g_free(review->origin);
    g_free(review->source);
    g_free(review->fee_sats);
    g_free(review->outputs_json);
    g_free(review->amount_sats);
    g_free(review->script_hex);
    g_free(review);
}

static gchar *review_to_json(const fake_review *review) {
    GString *out = g_string_new("{");
    g_string_append(out, "\"ticket\":");
    append_json_escaped(out, review->ticket);
    g_string_append(out, ",\"kind\":");
    append_json_escaped(out, review->kind);
    g_string_append(out, ",\"origin\":");
    append_json_escaped(out, review->origin);
    g_string_append(out, ",\"source\":");
    append_json_escaped(out, review->source);
    g_string_append(out, ",\"fee_sats\":");
    append_json_string_or_null(out, review->fee_sats);
    g_string_append_printf(out, ",\"no_send\":%s,\"expires_at_ms\":%" G_GINT64_FORMAT,
                           review->no_send ? "true" : "false", review->expires_at_ms);
    g_string_append_printf(out, ",\"outputs\":%s,\"publications\":[],\"import_txid\":null}",
                           review->outputs_json);
    return g_string_free(out, FALSE);
}

static fake_review *find_review(fake_state *state, const gchar *ticket) {
    for (guint i = 0; i < state->reviews->len; i++) {
        fake_review *review = g_ptr_array_index(state->reviews, i);
        if (g_strcmp0(review->ticket, ticket) == 0)
            return review;
    }
    return NULL;
}

static void remove_review(fake_state *state, fake_review *review) {
    for (guint i = 0; i < state->reviews->len; i++) {
        if (g_ptr_array_index(state->reviews, i) == review) {
            g_ptr_array_remove_index(state->reviews, i);
            return;
        }
    }
}

/* ---- snapshot ---- */

static gint compare_strings(gconstpointer a, gconstpointer b) {
    return g_strcmp0(*(gchar *const *)a, *(gchar *const *)b);
}

static gchar *snapshot_json(fake_state *state) {
    if (state->fixture_snapshot_result != NULL)
        return g_strdup(state->fixture_snapshot_result);

    GString *out = g_string_new("{");
    g_string_append_printf(
        out,
        "\"protocol_version\":1,\"instance_id\":\"fixture-instance-1\","
        "\"generated_at_ms\":%" G_GINT64_FORMAT
        ",\"profile_name\":\"fixture-profile\",\"network\":\"mainnet\","
        "\"wallet_version\":\"fixture\",\"bridge_version\":\"operator/1\","
        "\"balances\":{\"available\":true,\"confirmed_sats\":\"123456\","
        "\"pending_sats\":\"5000\",\"spendable_sats\":\"128456\","
        "\"held_sats\":\"7000\",\"reserved_sats\":\"900\",\"output_count\":3},"
        "\"health\":{\"tip_height\":\"900123\","
        "\"tip_id\":\"900123ab900123ab900123ab900123ab900123ab900123ab900123ab900123ab\","
        "\"sync_state\":\"synced\"",
        state->now_ms);
    if (state->last_refresh_ms >= 0)
        g_string_append_printf(out, ",\"last_refresh_ms\":%" G_GINT64_FORMAT,
                               state->last_refresh_ms);
    else
        g_string_append(out, ",\"last_refresh_ms\":null");
    g_string_append(out, ",\"discovery_configured\":true,\"delivery_configured\":true},");

    g_string_append(out, "\"pending_origins\":[");
    for (guint i = 0; i < state->pending_origins->len; i++) {
        if (i > 0)
            g_string_append_c(out, ',');
        g_string_append(out, "{\"origin\":");
        append_json_escaped(out, g_ptr_array_index(state->pending_origins, i));
        g_string_append_printf(out, ",\"expires_at_ms\":%" G_GINT64_FORMAT "}",
                               FAKE_CLOCK_START_MS + FAKE_REVIEW_TTL_MS);
    }
    g_string_append(out, "],\"grants\":[");

    GPtrArray *sorted = g_ptr_array_new();
    for (guint i = 0; i < state->grants->len; i++)
        g_ptr_array_add(sorted, g_ptr_array_index(state->grants, i));
    g_ptr_array_sort(sorted, compare_strings);
    for (guint i = 0; i < sorted->len; i++) {
        if (i > 0)
            g_string_append_c(out, ',');
        append_json_escaped(out, g_ptr_array_index(sorted, i));
    }
    guint grants_total = sorted->len;
    g_ptr_array_free(sorted, TRUE);
    g_string_append_printf(out, "],\"grants_total\":%u,\"grants_truncated\":false,\"reviews\":[",
                           grants_total);
    for (guint i = 0; i < state->reviews->len; i++) {
        if (i > 0)
            g_string_append_c(out, ',');
        gchar *one = review_to_json(g_ptr_array_index(state->reviews, i));
        g_string_append(out, one);
        g_free(one);
    }
    g_string_append(out, "]}");
    return g_string_free(out, FALSE);
}

static gchar *grants_json(fake_state *state, guint64 offset, guint64 limit) {
    GString *out = g_string_new("{\"grants\":[");
    GPtrArray *sorted = g_ptr_array_new();
    for (guint i = 0; i < state->grants->len; i++)
        g_ptr_array_add(sorted, g_ptr_array_index(state->grants, i));
    g_ptr_array_sort(sorted, compare_strings);
    guint64 total = sorted->len;
    guint64 emitted = 0;
    for (guint64 i = offset; i < total && emitted < limit; i++, emitted++) {
        if (emitted > 0)
            g_string_append_c(out, ',');
        append_json_escaped(out, g_ptr_array_index(sorted, (guint)i));
    }
    g_ptr_array_free(sorted, TRUE);
    g_string_append_printf(out,
                           "],\"total\":%" G_GUINT64_FORMAT ",\"offset\":%" G_GUINT64_FORMAT
                           ",\"limit\":%" G_GUINT64_FORMAT ",\"truncated\":%s}",
                           total, offset, limit, (offset + emitted < total) ? "true" : "false");
    return g_string_free(out, FALSE);
}

/* ---- history ---- */

typedef struct {
    gchar *json;   /* owned */
    gchar *status; /* owned or NULL */
    gchar *txid;   /* owned or NULL */
} fake_history_row;

static void history_row_free(fake_history_row *row) {
    g_free(row->json);
    g_free(row->status);
    g_free(row->txid);
    g_free(row);
}

static gchar *builtin_entry_json(guint i, gchar **status_out, gchar **txid_out) {
    gchar *txid = make_txid_hex(i);
    gchar *script = make_script_hex(i + 1);
    const gchar *kind = NULL;
    const gchar *status = NULL;
    gchar *id = NULL;
    gchar *satoshis = NULL; /* NULL = JSON null */
    const gchar *basket = NULL;
    gboolean available = FALSE;
    gboolean held = FALSE;
    guint attempts = 0;
    gint64 retry_at = -1;
    const gchar *origin = NULL;
    const gchar *fee = NULL;
    gint64 vout = -1;

    if (i < 10) {
        static const gchar *const outbox_statuses[] = {"held", "queued", "retrying", "submitted"};
        kind = "outbox";
        status = outbox_statuses[i % 4];
        id = g_strdup_printf("outbox:%s", txid);
        satoshis = g_strdup_printf("%u", 1000U * (i + 1));
        attempts = i % 5;
        if (g_strcmp0(status, "queued") == 0 || g_strcmp0(status, "retrying") == 0)
            retry_at = G_GINT64_CONSTANT(1700000000) + (gint64)i;
        held = g_strcmp0(status, "held") == 0;
    } else if (i == 10) {
        kind = "draft";
        status = "draft";
        id = g_strdup_printf("draft:%s", txid);
        satoshis = g_strdup("5000");
        origin = "operator:local";
        fee = FAKE_OPERATOR_FEE_SATS;
    } else {
        static const gchar *const output_statuses[] = {"confirmed", "pending", "held", "reserved",
                                                       "spent"};
        kind = "output";
        status = output_statuses[i % 5];
        vout = (gint64)(i % 3);
        id = g_strdup_printf("output:%s:%" G_GINT64_FORMAT, txid, vout);
        if (i % 97 != 0)
            satoshis = g_strdup_printf("%u", (i * 7U) % 100000U);
        basket = (i % 2 == 0) ? "default" : NULL;
        available = g_strcmp0(status, "confirmed") == 0 || g_strcmp0(status, "pending") == 0;
        held = g_strcmp0(status, "held") == 0;
    }

    GString *out = g_string_new("{");
    g_string_append(out, "\"id\":");
    append_json_escaped(out, id);
    g_string_append_printf(out, ",\"kind\":\"%s\",\"txid\":", kind);
    append_json_escaped(out, txid);
    g_string_append_printf(out, ",\"vout\":%" G_GINT64_FORMAT ",\"status\":\"%s\"", vout, status);
    g_string_append(out, ",\"satoshis\":");
    append_json_string_or_null(out, satoshis);
    g_string_append(out, ",\"script_hex\":");
    append_json_escaped(out, script);
    g_string_append(out, ",\"basket\":");
    append_json_string_or_null(out, basket);
    g_string_append_printf(out, ",\"available\":%s,\"held\":%s,\"attempts\":%u,\"retry_at_unix\":",
                           available ? "true" : "false", held ? "true" : "false", attempts);
    if (retry_at >= 0)
        g_string_append_printf(out, "%" G_GINT64_FORMAT, retry_at);
    else
        g_string_append(out, "null");
    g_string_append(out, ",\"time_unix\":null,\"origin\":");
    append_json_string_or_null(out, origin);
    g_string_append(out, ",\"fee_sats\":");
    append_json_string_or_null(out, fee);
    g_string_append_c(out, '}');

    *status_out = g_strdup(status);
    *txid_out = g_strdup(txid);
    g_free(txid);
    g_free(script);
    g_free(id);
    g_free(satoshis);
    return g_string_free(out, FALSE);
}

static gchar *extra_entry_json(const fake_outbox_entry *entry, gchar **status_out,
                               gchar **txid_out) {
    GString *out = g_string_new("{");
    gchar *id = g_strdup_printf("outbox:%s", entry->txid);
    g_string_append(out, "\"id\":");
    append_json_escaped(out, id);
    g_string_append(out, ",\"kind\":\"outbox\",\"txid\":");
    append_json_escaped(out, entry->txid);
    g_string_append(out, ",\"vout\":-1,\"status\":\"queued\",\"satoshis\":");
    append_json_string_or_null(out, entry->amount_sats);
    g_string_append(out, ",\"script_hex\":");
    append_json_string_or_null(out, entry->script_hex);
    g_string_append(out,
                    ",\"basket\":null,\"available\":false,\"held\":false,"
                    "\"attempts\":0,\"retry_at_unix\":null,\"time_unix\":null,"
                    "\"origin\":\"operator:local\",\"fee_sats\":\"" FAKE_OPERATOR_FEE_SATS "\"}");
    g_free(id);
    *status_out = g_strdup("queued");
    *txid_out = g_strdup(entry->txid);
    return g_string_free(out, FALSE);
}

static GPtrArray *history_rows(fake_state *state) {
    GPtrArray *rows = g_ptr_array_new_with_free_func((GDestroyNotify)history_row_free);
    for (guint i = 0; i < state->extra_outbox->len; i++) {
        fake_outbox_entry *entry = g_ptr_array_index(state->extra_outbox, i);
        fake_history_row *row = g_new0(fake_history_row, 1);
        row->json = extra_entry_json(entry, &row->status, &row->txid);
        g_ptr_array_add(rows, row);
    }
    if (state->has_fixture_history) {
        for (guint i = 0; i < state->fixture_history->len; i++) {
            fake_history_row *row = g_new0(fake_history_row, 1);
            row->json = g_strdup(g_ptr_array_index(state->fixture_history, i));
            row->status = extract_string(row->json, "status");
            row->txid = extract_string(row->json, "txid");
            g_ptr_array_add(rows, row);
        }
        return rows;
    }
    for (guint i = 0; i < 1000; i++) {
        fake_history_row *row = g_new0(fake_history_row, 1);
        row->json = builtin_entry_json(i, &row->status, &row->txid);
        g_ptr_array_add(rows, row);
    }
    return rows;
}

static gboolean txid_contains_ci(const gchar *txid, const gchar *needle_lower) {
    if (txid == NULL || needle_lower == NULL || needle_lower[0] == '\0')
        return needle_lower == NULL || (needle_lower != NULL && needle_lower[0] == '\0');
    gsize txid_len = strlen(txid);
    gsize needle_len = strlen(needle_lower);
    if (needle_len > txid_len)
        return FALSE;
    for (gsize i = 0; i + needle_len <= txid_len; i++) {
        gboolean match = TRUE;
        for (gsize j = 0; j < needle_len; j++) {
            gchar c = txid[i + j];
            if (c >= 'A' && c <= 'Z')
                c = (gchar)(c - 'A' + 'a');
            if (c != needle_lower[j]) {
                match = FALSE;
                break;
            }
        }
        if (match)
            return TRUE;
    }
    return FALSE;
}

static gchar *history_json(fake_state *state, const gchar *line) {
    gint64 offset_value = 0;
    gint64 limit_value = 50;
    if (!extract_int(line, "offset", &offset_value))
        offset_value = 0;
    if (!extract_int(line, "limit", &limit_value))
        limit_value = 50;
    if (offset_value < 0)
        offset_value = 0;
    if (limit_value < 1)
        limit_value = 1;
    if (limit_value > FAKE_HISTORY_LIMIT_MAX)
        limit_value = FAKE_HISTORY_LIMIT_MAX;

    gchar *status_filter = extract_string(line, "status");
    gchar *txid_filter = extract_string(line, "txid");
    gchar *txid_lower = txid_filter != NULL ? g_ascii_strdown(txid_filter, -1) : NULL;

    GPtrArray *rows = history_rows(state);
    GPtrArray *filtered = g_ptr_array_new();
    for (guint i = 0; i < rows->len; i++) {
        fake_history_row *row = g_ptr_array_index(rows, i);
        if (status_filter != NULL && status_filter[0] != '\0' &&
            g_strcmp0(row->status, status_filter) != 0)
            continue;
        if (txid_lower != NULL && txid_lower[0] != '\0' && !txid_contains_ci(row->txid, txid_lower))
            continue;
        g_ptr_array_add(filtered, row);
    }
    guint total = filtered->len;
    gboolean truncated = total > FAKE_MAX_HISTORY_ENTRIES;
    guint usable = truncated ? FAKE_MAX_HISTORY_ENTRIES : total;

    GString *out = g_string_new("{");
    g_string_append_printf(out,
                           "\"total\":%u,\"offset\":%" G_GINT64_FORMAT
                           ",\"limit\":%" G_GINT64_FORMAT ",\"truncated\":%s,\"entries\":[",
                           total, offset_value, limit_value, truncated ? "true" : "false");
    guint emitted = 0;
    for (guint64 index = (guint64)offset_value; index < usable && emitted < (guint64)limit_value;
         index++, emitted++) {
        if (emitted > 0)
            g_string_append_c(out, ',');
        fake_history_row *row = g_ptr_array_index(filtered, (guint)index);
        g_string_append(out, row->json);
    }
    g_string_append(out, "]}");

    g_ptr_array_free(filtered, TRUE);
    g_ptr_array_free(rows, TRUE);
    g_free(status_filter);
    g_free(txid_filter);
    g_free(txid_lower);
    return g_string_free(out, FALSE);
}

/* ---- fixture file override ---- */

/* Balanced-bracket substring starting at text[start] == '[' or '{'.
 * String literals and escapes are honored. Returns NULL if unbalanced. */
static gchar *balanced_substring(const gchar *text, gsize start) {
    gchar open = text[start];
    gchar close = (open == '{') ? '}' : ']';
    gint depth = 0;
    gboolean in_string = FALSE;
    gboolean escaped = FALSE;
    for (gsize i = start; text[i] != '\0'; i++) {
        gchar c = text[i];
        if (in_string) {
            if (escaped)
                escaped = FALSE;
            else if (c == '\\')
                escaped = TRUE;
            else if (c == '"')
                in_string = FALSE;
            continue;
        }
        if (c == '"')
            in_string = TRUE;
        else if (c == open)
            depth++;
        else if (c == close) {
            depth--;
            if (depth == 0)
                return g_strndup(text + start, i - start + 1);
        }
    }
    return NULL;
}

/* Strips whitespace outside string literals so raw fixture bodies can be
 * emitted inside one NDJSON line even when the fixture file is pretty. */
static gchar *minify_json_text(const gchar *text) {
    GString *out = g_string_new("");
    gboolean in_string = FALSE;
    gboolean escaped = FALSE;
    for (const gchar *p = text; *p != '\0'; p++) {
        if (in_string) {
            g_string_append_c(out, *p);
            if (escaped)
                escaped = FALSE;
            else if (*p == '\\')
                escaped = TRUE;
            else if (*p == '"')
                in_string = FALSE;
            continue;
        }
        if (*p == '"') {
            in_string = TRUE;
            g_string_append_c(out, *p);
        } else if (*p != ' ' && *p != '\t' && *p != '\n' && *p != '\r') {
            g_string_append_c(out, *p);
        }
    }
    return g_string_free(out, FALSE);
}

static GPtrArray *split_array_objects(const gchar *array_text) {
    GPtrArray *objects = g_ptr_array_new_with_free_func(g_free);
    gboolean in_string = FALSE;
    gboolean escaped = FALSE;
    for (gsize i = 0; array_text[i] != '\0'; i++) {
        gchar c = array_text[i];
        if (in_string) {
            if (escaped)
                escaped = FALSE;
            else if (c == '\\')
                escaped = TRUE;
            else if (c == '"')
                in_string = FALSE;
            continue;
        }
        if (c == '"') {
            in_string = TRUE;
        } else if (c == '{') {
            gchar *object = balanced_substring(array_text, i);
            if (object == NULL) {
                g_ptr_array_free(objects, TRUE);
                return NULL;
            }
            gchar *minified = minify_json_text(object);
            gsize raw_len = strlen(object);
            g_free(object);
            g_ptr_array_add(objects, minified);
            i += raw_len - 1;
        }
    }
    return objects;
}

static void load_fixture_file(fake_state *state) {
    const gchar *path = g_getenv("BW_FIXTURE_FILE");
    if (path == NULL || path[0] == '\0')
        return;
    gchar *text = NULL;
    gsize length = 0;
    GError *error = NULL;
    if (!g_file_get_contents(path, &text, &length, &error)) {
        fprintf(stderr,
                "bw_fake_wallet: BW_FIXTURE_FILE '%s' unreadable (%s); using builtin dataset\n",
                path, error != NULL ? error->message : "unknown error");
        g_clear_error(&error);
        return;
    }
    if (length > FAKE_MAX_FIXTURE_BYTES) {
        fprintf(stderr, "bw_fake_wallet: BW_FIXTURE_FILE exceeds 1 MiB; using builtin dataset\n");
        g_free(text);
        return;
    }

    gchar *snapshot = extract_string(text, "snapshot_result");
    GPtrArray *history = NULL;
    gboolean has_history = FALSE;
    gboolean malformed = FALSE;

    const gchar *history_value = find_value(text, "history_entries");
    if (history_value != NULL) {
        if (*history_value != '[') {
            malformed = TRUE;
        } else {
            has_history = TRUE;
            gchar *array_text = balanced_substring(history_value, 0);
            if (array_text == NULL) {
                malformed = TRUE;
            } else {
                history = split_array_objects(array_text);
                g_free(array_text);
                if (history == NULL)
                    malformed = TRUE;
            }
        }
    }
    if (snapshot != NULL) {
        const gchar *p = snapshot;
        while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')
            p++;
        gsize trimmed_len = strlen(p);
        while (trimmed_len > 0 && (p[trimmed_len - 1] == ' ' || p[trimmed_len - 1] == '\t' ||
                                   p[trimmed_len - 1] == '\n' || p[trimmed_len - 1] == '\r'))
            trimmed_len--;
        if (p[0] != '{' || trimmed_len == 0 || p[trimmed_len - 1] != '}')
            malformed = TRUE;
    }
    if (find_value(text, "snapshot_result") != NULL && snapshot == NULL)
        malformed = TRUE;

    if (malformed) {
        fprintf(stderr, "bw_fake_wallet: BW_FIXTURE_FILE malformed; using builtin dataset\n");
        g_free(snapshot);
        if (history != NULL)
            g_ptr_array_free(history, TRUE);
        g_free(text);
        return;
    }
    state->fixture_snapshot_result = snapshot != NULL ? minify_json_text(snapshot) : NULL;
    g_free(snapshot);
    state->fixture_history = history;
    state->has_fixture_history = has_history;
    g_free(text);
}

/* ---- state setup/teardown ---- */

static void fake_outbox_entry_free(fake_outbox_entry *entry) {
    g_free(entry->txid);
    g_free(entry->ticket);
    g_free(entry->amount_sats);
    g_free(entry->script_hex);
    g_free(entry);
}

static fake_state *state_new(void) {
    fake_state *state = g_new0(fake_state, 1);
    state->now_ms = FAKE_CLOCK_START_MS;
    state->last_refresh_ms = -1;
    state->grants = g_ptr_array_new_with_free_func(g_free);
    state->pending_origins = g_ptr_array_new_with_free_func(g_free);
    state->reviews = g_ptr_array_new_with_free_func((GDestroyNotify)fake_review_free);
    state->extra_outbox = g_ptr_array_new_with_free_func((GDestroyNotify)fake_outbox_entry_free);
    state->fixture_history = NULL;
    state->has_fixture_history = FALSE;

    g_ptr_array_add(state->grants, g_strdup("https://app.example"));
    g_ptr_array_add(state->grants, g_strdup("http://localhost:3301"));
    g_ptr_array_add(state->pending_origins, g_strdup("https://app.example:8443"));
    g_ptr_array_add(state->pending_origins, g_strdup("http://app.example"));

    fake_review *builtin = g_new0(fake_review, 1);
    builtin->ticket = g_strdup("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    builtin->kind = g_strdup("signing");
    builtin->origin = g_strdup("https://app.example:8443");
    builtin->source = g_strdup("dapp");
    builtin->fee_sats = g_strdup("500");
    builtin->no_send = FALSE;
    builtin->expires_at_ms = FAKE_CLOCK_START_MS + FAKE_REVIEW_TTL_MS;
    gchar *script1 = make_script_hex(41);
    gchar *script2 = make_script_hex(42);
    builtin->outputs_json =
        g_strdup_printf("[{\"satoshis\":\"1000\",\"script_hex\":\"%s\",\"index\":0},"
                        "{\"satoshis\":\"2000\",\"script_hex\":\"%s\",\"index\":1}]",
                        script1, script2);
    g_free(script1);
    g_free(script2);
    g_ptr_array_add(state->reviews, builtin);
    return state;
}

static void state_free(fake_state *state) {
    g_ptr_array_free(state->grants, TRUE);
    g_ptr_array_free(state->pending_origins, TRUE);
    g_ptr_array_free(state->reviews, TRUE);
    g_ptr_array_free(state->extra_outbox, TRUE);
    if (state->fixture_history != NULL)
        g_ptr_array_free(state->fixture_history, TRUE);
    g_free(state->fixture_snapshot_result);
    g_free(state);
}

/* ---- portable line reader ---- */

static gchar *read_line_ex(FILE *input, gboolean *too_large) {
    GString *buffer = g_string_new("");
    char chunk[4096];
    *too_large = FALSE;
    gboolean saw_newline = FALSE;
    gboolean any = FALSE;
    gboolean over = FALSE;
    while (fgets(chunk, sizeof chunk, input) != NULL) {
        any = TRUE;
        gsize chunk_len = strlen(chunk);
        if (!over) {
            if (buffer->len + chunk_len > (gsize)FAKE_MAX_REQUEST_BYTES + 2)
                over = TRUE;
            else
                g_string_append_len(buffer, chunk, chunk_len);
        }
        if (chunk_len > 0 && chunk[chunk_len - 1] == '\n') {
            saw_newline = TRUE;
            break;
        }
    }
    if (!any || !saw_newline) {
        /* Clean EOF or a partial frame at EOF: discarded per contract. */
        g_string_free(buffer, TRUE);
        return NULL;
    }
    gsize len = buffer->len;
    if (len > 0 && buffer->str[len - 1] == '\n')
        g_string_truncate(buffer, len - 1);
    if (len > 0 && buffer->len > 0 && buffer->str[buffer->len - 1] == '\r')
        g_string_truncate(buffer, buffer->len - 1);
    *too_large = over || buffer->len > FAKE_MAX_REQUEST_BYTES;
    return g_string_free(buffer, FALSE);
}

static gboolean grants_contains(fake_state *state, const gchar *origin) {
    for (guint i = 0; i < state->grants->len; i++) {
        if (g_strcmp0(g_ptr_array_index(state->grants, i), origin) == 0)
            return TRUE;
    }
    return FALSE;
}

static gboolean origin_valid_for_grant(const gchar *origin) {
    return origin != NULL && origin[0] != '\0' && strstr(origin, "://") != NULL;
}

/* ---- main loop ---- */

int main(int argc, char **argv) {
    (void)argc;
    (void)argv;
    fprintf(stderr, "bw_fake_wallet (fixture double, not a wallet)\n");
    fflush(stderr);

    fake_state *state = state_new();
    load_fixture_file(state);

    gchar *line = NULL;
    gboolean too_large = FALSE;
    while ((line = read_line_ex(stdin, &too_large)) != NULL) {
        /* Whitespace-only lines carry no frame; ignore them. */
        const gchar *probe = line;
        while (*probe == ' ' || *probe == '\t' || *probe == '\r')
            probe++;
        if (*probe == '\0') {
            g_free(line);
            continue;
        }
        if (too_large) {
            reply_error(NULL, "frame_too_large", "request frame too large");
            g_free(line);
            continue;
        }
        gchar *id = extract_string(line, "id");
        gchar *op = extract_string(line, "op");
        if (id == NULL || op == NULL) {
            reply_error(id, "malformed", "request needs string id and op");
            g_free(id);
            g_free(op);
            g_free(line);
            continue;
        }
        const gchar *protocol_value = find_value(line, "protocol");
        if (protocol_value != NULL) {
            gint64 protocol = 0;
            if (!extract_int(line, "protocol", &protocol) || protocol != 1) {
                reply_error(id, "unsupported_version", "only protocol 1 is supported");
                g_free(id);
                g_free(op);
                g_free(line);
                continue;
            }
        }

        if (g_strcmp0(op, "hello") == 0) {
            reply_ok(id, "{\"protocol_version\":1,\"instance_id\":\"fixture-instance-1\","
                         "\"wallet_version\":\"fixture\",\"bridge_version\":\"operator/1\","
                         "\"network\":\"mainnet\",\"capabilities\":[\"hello\",\"snapshot\","
                         "\"refresh\",\"history\",\"grants\",\"grant\",\"revoke\","
                         "\"deny_origin\",\"approve_review\",\"reject_review\",\"send_draft\","
                         "\"send_result\","
                         "\"shutdown\"]}");
        } else if (g_strcmp0(op, "snapshot") == 0) {
            gchar *result = snapshot_json(state);
            reply_ok(id, result);
            g_free(result);
        } else if (g_strcmp0(op, "refresh") == 0) {
            state->now_ms += 1000;
            state->last_refresh_ms = state->now_ms;
            gchar *result = snapshot_json(state);
            if (state->fixture_snapshot_result != NULL) {
                /* Inject refreshed_at_ms before the closing brace. */
                GString *augmented = g_string_new(result);
                gsize len = augmented->len;
                while (len > 0 &&
                       (augmented->str[len - 1] == ' ' || augmented->str[len - 1] == '\t' ||
                        augmented->str[len - 1] == '\n' || augmented->str[len - 1] == '\r'))
                    len--;
                if (len > 0 && augmented->str[len - 1] == '}') {
                    g_string_truncate(augmented, len - 1);
                    g_string_append_printf(augmented, ",\"refreshed_at_ms\":%" G_GINT64_FORMAT "}",
                                           state->now_ms);
                }
                g_free(result);
                result = g_string_free(augmented, FALSE);
            } else {
                GString *augmented = g_string_new(result);
                gsize len = augmented->len;
                if (len > 0 && augmented->str[len - 1] == '}') {
                    g_string_truncate(augmented, len - 1);
                    g_string_append_printf(augmented, ",\"refreshed_at_ms\":%" G_GINT64_FORMAT "}",
                                           state->now_ms);
                }
                g_free(result);
                result = g_string_free(augmented, FALSE);
            }
            reply_ok(id, result);
            g_free(result);
        } else if (g_strcmp0(op, "history") == 0) {
            gchar *result = history_json(state, line);
            reply_ok(id, result);
            g_free(result);
        } else if (g_strcmp0(op, "grants") == 0) {
            gint64 offset_value = 0;
            gint64 limit_value = 200;
            if (!extract_int(line, "offset", &offset_value))
                offset_value = 0;
            if (!extract_int(line, "limit", &limit_value))
                limit_value = 200;
            if (offset_value < 0)
                offset_value = 0;
            if (limit_value < 1)
                limit_value = 1;
            if (limit_value > 500)
                limit_value = 500;
            gchar *result = grants_json(state, (guint64)offset_value, (guint64)limit_value);
            reply_ok(id, result);
            g_free(result);
        } else if (g_strcmp0(op, "grant") == 0) {
            gchar *origin = extract_string(line, "origin");
            if (!origin_valid_for_grant(origin)) {
                reply_error(id, "invalid_argument", "grant needs an origin containing ://");
            } else {
                if (!grants_contains(state, origin))
                    g_ptr_array_add(state->grants, g_strdup(origin));
                GString *result = g_string_new("{\"origin\":");
                append_json_escaped(result, origin);
                g_string_append(result, ",\"granted\":true}");
                reply_ok(id, result->str);
                g_string_free(result, TRUE);
            }
            g_free(origin);
        } else if (g_strcmp0(op, "revoke") == 0) {
            gchar *origin = extract_string(line, "origin");
            if (origin == NULL || origin[0] == '\0') {
                reply_error(id, "invalid_argument", "revoke needs an origin");
            } else {
                for (guint i = 0; i < state->grants->len; i++) {
                    if (g_strcmp0(g_ptr_array_index(state->grants, i), origin) == 0) {
                        g_ptr_array_remove_index(state->grants, i);
                        break;
                    }
                }
                GString *result = g_string_new("{\"origin\":");
                append_json_escaped(result, origin);
                g_string_append(result, ",\"revoked\":true}");
                reply_ok(id, result->str);
                g_string_free(result, TRUE);
            }
            g_free(origin);
        } else if (g_strcmp0(op, "deny_origin") == 0) {
            gchar *origin = extract_string(line, "origin");
            gboolean removed = FALSE;
            if (origin != NULL) {
                for (guint i = 0; i < state->pending_origins->len; i++) {
                    if (g_strcmp0(g_ptr_array_index(state->pending_origins, i), origin) == 0) {
                        g_ptr_array_remove_index(state->pending_origins, i);
                        removed = TRUE;
                        break;
                    }
                }
            }
            if (removed) {
                GString *result = g_string_new("{\"origin\":");
                append_json_escaped(result, origin);
                g_string_append(result, ",\"denied\":true}");
                reply_ok(id, result->str);
                g_string_free(result, TRUE);
            } else {
                reply_error(id, "not_pending", "no pending connection wait for this origin");
            }
            g_free(origin);
        } else if (g_strcmp0(op, "approve_review") == 0 || g_strcmp0(op, "reject_review") == 0) {
            gboolean approve = g_strcmp0(op, "approve_review") == 0;
            gchar *ticket = extract_string(line, "ticket");
            if (ticket == NULL || ticket[0] == '\0') {
                reply_error(id, "invalid_argument", "review decision needs a ticket");
            } else {
                fake_review *review = find_review(state, ticket);
                if (review == NULL) {
                    reply_error(id, "stale_review", "unknown or already-decided review ticket");
                } else {
                    gboolean is_operator = g_strcmp0(review->source, "operator") == 0;
                    gchar *txid = NULL;
                    if (approve && is_operator) {
                        state->outbox_counter++;
                        GString *txid_text = g_string_new("");
                        for (int i = 0; i < 60; i++)
                            g_string_append_c(txid_text, 'c');
                        g_string_append_printf(txid_text, "%04x", state->outbox_counter);
                        txid = g_string_free(txid_text, FALSE);
                        fake_outbox_entry *entry = g_new0(fake_outbox_entry, 1);
                        entry->txid = g_strdup(txid);
                        entry->ticket = g_strdup(ticket);
                        entry->amount_sats = g_strdup(review->amount_sats);
                        entry->script_hex = g_strdup(review->script_hex);
                        g_ptr_array_add(state->extra_outbox, entry);
                    }
                    GString *result = g_string_new("{\"ticket\":");
                    append_json_escaped(result, ticket);
                    g_string_append_printf(
                        result, ",\"target\":\"%s\",\"decision_recorded\":true,\"txid\":",
                        is_operator ? "operator" : "dapp");
                    append_json_string_or_null(result, txid);
                    g_string_append_c(result, '}');
                    remove_review(state, review);
                    reply_ok(id, result->str);
                    g_string_free(result, TRUE);
                    g_free(txid);
                }
            }
            g_free(ticket);
        } else if (g_strcmp0(op, "send_result") == 0) {
            gchar *ticket = extract_string(line, "ticket");
            if (ticket == NULL || strlen(ticket) != 36 ||
                strspn(ticket, "0123456789abcdef") != 36) {
                reply_error(id, "invalid_argument",
                            "A local send ticket must be 36 lowercase hex characters.");
            } else {
                const gchar *txid = NULL;
                for (guint i = 0; i < state->extra_outbox->len; ++i) {
                    const fake_outbox_entry *entry = g_ptr_array_index(state->extra_outbox, i);
                    if (g_strcmp0(entry->ticket, ticket) == 0) {
                        txid = entry->txid;
                        break;
                    }
                }
                GString *result = g_string_new("{\"ticket\":");
                append_json_escaped(result, ticket);
                g_string_append_printf(
                    result, ",\"target\":\"operator\",\"decision_recorded\":%s,\"txid\":",
                    txid != NULL ? "true" : "false");
                append_json_string_or_null(result, txid);
                g_string_append_c(result, '}');
                reply_ok(id, result->str);
                g_string_free(result, TRUE);
            }
            g_free(ticket);
        } else if (g_strcmp0(op, "send_draft") == 0) {
            gchar *script_hex = extract_string(line, "script_hex");
            gchar *amount = extract_string(line, "amount_sats");
            guint64 amount_value = 0;
            if (!hex_validate(script_hex) || amount == NULL ||
                !sats_parse_strict(amount, &amount_value) || amount_value == 0) {
                reply_error(id, "invalid_argument",
                            "send_draft needs even-length hex script_hex and a positive decimal "
                            "amount_sats");
            } else {
                state->send_counter++;
                fake_review *review = g_new0(fake_review, 1);
                gchar ticket_text[40];
                GString *ticket_builder = g_string_new("");
                for (int i = 0; i < 32; i++)
                    g_string_append_c(ticket_builder, 'b');
                gchar *ticket_hex = g_string_free(ticket_builder, FALSE);
                g_snprintf(ticket_text, sizeof ticket_text, "%s%04x", ticket_hex,
                           state->send_counter);
                g_free(ticket_hex);
                review->ticket = g_strdup(ticket_text);
                review->kind = g_strdup("send");
                review->origin = g_strdup("operator:local");
                review->source = g_strdup("operator");
                review->fee_sats = g_strdup(FAKE_OPERATOR_FEE_SATS);
                review->no_send = FALSE;
                review->expires_at_ms = state->now_ms + FAKE_REVIEW_TTL_MS;
                review->amount_sats = g_strdup(amount);
                review->script_hex = g_strdup(script_hex);
                gchar *change_script = zero_script_hex();
                GString *outputs = g_string_new("[{\"satoshis\":");
                append_json_escaped(outputs, amount);
                g_string_append(outputs, ",\"script_hex\":");
                append_json_escaped(outputs, script_hex);
                g_string_append(outputs, ",\"index\":0},{\"satoshis\":\"" FAKE_OPERATOR_CHANGE_SATS
                                         "\",\"script_hex\":");
                append_json_escaped(outputs, change_script);
                g_string_append(outputs, ",\"index\":1}]");
                review->outputs_json = g_string_free(outputs, FALSE);
                g_free(change_script);
                g_ptr_array_add(state->reviews, review);
                gchar *result = review_to_json(review);
                reply_ok(id, result);
                g_free(result);
            }
            g_free(script_hex);
            g_free(amount);
        } else if (g_strcmp0(op, "shutdown") == 0) {
            reply_ok(id, "{\"shutdown\":true}");
            g_free(id);
            g_free(op);
            g_free(line);
            line = NULL;
            break;
        } else {
            reply_error(id, "unknown_op", "unknown operator operation");
        }
        g_free(id);
        g_free(op);
        g_free(line);
        line = NULL;
    }

    g_free(line);
    state_free(state);
    return 0;
}
