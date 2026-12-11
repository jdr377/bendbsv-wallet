/* BendBSV desktop wallet UI — diagnostics and logs (lane 9, bsv-c8yt.4.3.9).
 *
 * Bounded, redacting log store behind bw_diagnostics_append(), plus a
 * runtime-info grid fed by hello/snapshot and an explicit, allowlist-only
 * support-bundle export.
 *
 * Redaction rules (bw_diag_redact_line / bw_log_redact_line, deterministic):
 *  1. Control bytes (< 0x20, including tab/CR/LF, and 0x7f) become one
 *     space each. Invalid UTF-8 is replaced via g_utf8_make_valid().
 *     '<' and '>' are kept as-is: every label here is created with
 *     gtk_label_new() + gtk_label_set_text() (markup interpretation off by
 *     construction, gtk_label_set_markup() is never called) and the log
 *     buffer is a plain GtkTextBuffer, so markup injection is impossible
 *     through these widgets. Export is a plain-text file.
 *  2. A value token following a secret keyword (secret, private, seed,
 *     mnemonic, password, passwd, token, api[-_ ]key, authorization,
 *     identity[._- ]key, plus privkey/privatekey) and optional
 *     spaces/:/=/quotes is replaced with "[REDACTED]". The value runs to
 *     the next whitespace or quote (a quoted value runs to its closing
 *     quote, spaces included). "Bearer <tok>"/"Basic <tok>" after
 *     authorization redacts the scheme and the credential token.
 *  3. A contiguous hex run of >= 128 chars becomes "[REDACTED-HEX]"
 *     (raw-transaction shaped; 64-char txids pass through unchanged).
 *  4. A token of >= 120 chars from [A-Za-z0-9+/=_-] containing lower,
 *     upper and digit becomes "[REDACTED]".
 * Output is capped at 4096 bytes on a UTF-8 boundary.
 *
 * Multi-word secrets: a keyword value followed by >= 4 more lowercase
 * words is redacted as a whole sequence (up to 24 words), and a bare run
 * of >= 8 consecutive lowercase words is redacted as mnemonic-shaped.
 *
 * Known gaps (deliberate): a bare private key with no keyword label is
 * not reliably detectable without large false-positive rates; rules 3/4
 * still catch long unlabeled hex/base64-shaped blobs. The support export
 * therefore contains NO log text at all — only structured per-event
 * metadata (sequence, byte length, redaction counts) plus allowlisted
 * version/health fields — so no unredacted remainder can ride along.
 *
 * Store bounds: max 200 lines and 65536 bytes total; oldest lines are
 * dropped and counted. Pause freezes the *view* only — lines keep being
 * stored and the pending count is shown. "Clear display" empties both the
 * view and the store (and resets the drop counter), which the status line
 * states explicitly so an export after clear is honestly empty.
 */
#include "bw_views.h"

#include <string.h>

#define BW_DIAG_MAX_LINE_BYTES 4096u
#define BW_DIAG_MAX_STORE_LINES 200u
#define BW_DIAG_MAX_STORE_BYTES 65536u
#define BW_DIAG_MAX_EXPORT_BYTES 131072u
#define BW_DIAG_MIN_HEX_REDACT 128u
#define BW_DIAG_MIN_B64_REDACT 120u

/* ------------------------------------------------------------------ */
/* Pure redaction helpers (non-static bw_diag_*; also unit-testable   */
/* without GTK initialization).                                       */
/* ------------------------------------------------------------------ */

static gboolean diag_is_ascii_alnum(guchar c) {
    return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

static gboolean diag_is_ascii_alpha(guchar c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

static guchar diag_ascii_lower(guchar c) {
    return (c >= 'A' && c <= 'Z') ? (guchar)(c + ('a' - 'A')) : c;
}

static gboolean diag_starts_with_ci(const gchar *text, const gchar *word) {
    gsize i = 0;
    while (word[i] != '\0') {
        if (text[i] == '\0' ||
            diag_ascii_lower((guchar)text[i]) != diag_ascii_lower((guchar)word[i]))
            return FALSE;
        i++;
    }
    return TRUE;
}

static gboolean diag_token_equals_ci(const gchar *text, gsize len, const gchar *word) {
    if (len != strlen(word))
        return FALSE;
    for (gsize i = 0; i < len; i++) {
        if (diag_ascii_lower((guchar)text[i]) != diag_ascii_lower((guchar)word[i]))
            return FALSE;
    }
    return TRUE;
}

static gboolean diag_is_hex_char(guchar c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

static gboolean diag_is_b64_char(guchar c) {
    return diag_is_ascii_alnum(c) || c == '+' || c == '/' || c == '=' || c == '_' || c == '-';
}

static gboolean diag_is_keyword_connector(guchar c) {
    return c == '_' || c == '-' || c == '.';
}

static gboolean diag_keyword_follow_ok(guchar c) {
    return c == '\0' || c == ' ' || c == ':' || c == '=' || c == '"' || c == '\'' ||
           diag_is_keyword_connector(c);
}

/* Length of a secret keyword phrase at @text, or 0. */
static gsize diag_keyword_length(const gchar *text) {
    static const gchar *const simple[] = {"authorization", "mnemonic", "password", "privatekey",
                                          "privkey",       "secret",   "private",  "passwd",
                                          "token",         "seed"};
    for (gsize i = 0; i < G_N_ELEMENTS(simple); i++) {
        gsize len = strlen(simple[i]);
        if (diag_starts_with_ci(text, simple[i]) && diag_keyword_follow_ok((guchar)text[len]))
            return len;
    }
    if (diag_starts_with_ci(text, "api")) {
        gsize i = 3;
        if (text[i] == '-' || text[i] == '_' || text[i] == ' ')
            i++;
        if (diag_starts_with_ci(text + i, "key") && diag_keyword_follow_ok((guchar)text[i + 3]))
            return i + 3;
    }
    if (diag_starts_with_ci(text, "identity")) {
        gsize i = 8;
        if (text[i] == '_' || text[i] == '.' || text[i] == '-' || text[i] == ' ')
            i++;
        if (diag_starts_with_ci(text + i, "key") && diag_keyword_follow_ok((guchar)text[i + 3]))
            return i + 3;
    }
    return 0;
}

static void diag_append_bounded(GString *out, const gchar *text, gsize len) {
    if (out->len >= BW_DIAG_MAX_LINE_BYTES)
        return;
    gsize avail = BW_DIAG_MAX_LINE_BYTES - out->len;
    if (len > avail)
        len = avail;
    g_string_append_len(out, text, (gssize)len);
}

gchar *bw_diag_redact_line(const gchar *line) {
    if (line == NULL)
        return g_strdup("");

    /* Phase 1: control bytes -> single space each; validate UTF-8. */
    GString *cleaned = g_string_sized_new(strlen(line));
    for (const gchar *p = line; *p != '\0'; p++) {
        guchar c = (guchar)*p;
        g_string_append_c(cleaned, (c < 32 || c == 127) ? ' ' : (char)c);
    }
    gchar *clean = g_utf8_make_valid(cleaned->str, cleaned->len);
    g_string_free(cleaned, TRUE);
    gsize len = strlen(clean);

    /* Phase 2: keyword / hex / base64-shaped redaction scan. */
    GString *out = g_string_sized_new(MIN(len + 1, BW_DIAG_MAX_LINE_BYTES));
    gsize i = 0;
    while (i < len && out->len < BW_DIAG_MAX_LINE_BYTES) {
        guchar c = (guchar)clean[i];
        gboolean word_start = (i == 0 || !diag_is_ascii_alnum((guchar)clean[i - 1]));

        if (word_start && clean[i] >= 'a' && clean[i] <= 'z') {
            /* Bare mnemonic-shaped run: >= 8 consecutive lowercase words
             * (2-10 chars each, single-space separated) is redacted as a
             * whole. Ordinary log sentences break the run with capitals,
             * digits or punctuation long before eight words. */
            gsize j = i;
            guint words = 0;
            gsize run_end = i;
            while (j < len) {
                gsize ws = j;
                while (j < len && clean[j] >= 'a' && clean[j] <= 'z')
                    j++;
                if (j - ws < 2 || j - ws > 10)
                    break;
                words++;
                run_end = j;
                if (j < len && clean[j] == ' ' && j + 1 < len && clean[j + 1] >= 'a' &&
                    clean[j + 1] <= 'z') {
                    j++;
                    continue;
                }
                break;
            }
            if (words >= 8) {
                diag_append_bounded(out, "[REDACTED]", strlen("[REDACTED]"));
                i = run_end;
                continue;
            }
        }

        if (word_start) {
            gsize klen = diag_keyword_length(clean + i);
            if (klen > 0) {
                gsize j = i + klen;
                /* Extend through "_word"/".word" identifier segments
                 * (private_key, seed_phrase). A segment containing a
                 * digit is treated as value-shaped, not extended. */
                while (j < len && (clean[j] == '_' || clean[j] == '.') && j + 1 < len &&
                       diag_is_ascii_alpha((guchar)clean[j + 1])) {
                    gsize seg = j + 1;
                    while (seg < len && diag_is_ascii_alpha((guchar)clean[seg]))
                        seg++;
                    if (seg < len && diag_is_ascii_alnum((guchar)clean[seg]))
                        break; /* digit follows: value-shaped segment */
                    j = seg;
                }
                gchar opening_quote = 0;
                while (j < len && (clean[j] == ' ' || clean[j] == ':' || clean[j] == '=' ||
                                   clean[j] == '"' || clean[j] == '\'')) {
                    if (clean[j] == '"' || clean[j] == '\'')
                        opening_quote = clean[j];
                    j++;
                }
                if (j < len) {
                    gsize vstart = j;
                    if (opening_quote != 0) {
                        /* Quoted value (e.g. JSON): runs to the closing
                         * quote, spaces included. */
                        while (j < len && clean[j] != opening_quote)
                            j++;
                    } else {
                        while (j < len && clean[j] != ' ' && clean[j] != '"' && clean[j] != '\'')
                            j++;
                    }
                    gsize vend = j;
                    if (opening_quote == 0 &&
                        (diag_token_equals_ci(clean + vstart, vend - vstart, "Bearer") ||
                         diag_token_equals_ci(clean + vstart, vend - vstart, "Basic"))) {
                        gsize k = vend;
                        while (k < len && clean[k] == ' ')
                            k++;
                        if (k < len && clean[k] != '"' && clean[k] != '\'') {
                            gsize e = k;
                            while (e < len && clean[e] != ' ' && clean[e] != '"' &&
                                   clean[e] != '\'')
                                e++;
                            if (e > k)
                                vend = e;
                        }
                    }
                    if (opening_quote == 0) {
                        /* Mnemonic tail: a keyword value followed by >= 4 more
                         * lowercase words is a multi-word secret — redact the
                         * whole sequence (up to 24 words), not just word one. */
                        gsize ext = vend;
                        guint extra = 0;
                        while (extra < 23 && ext < len && clean[ext] == ' ') {
                            gsize ws = ext + 1;
                            gsize we = ws;
                            while (we < len && clean[we] >= 'a' && clean[we] <= 'z')
                                we++;
                            if (we - ws < 2 || we - ws > 10)
                                break;
                            extra++;
                            ext = we;
                        }
                        if (extra >= 4)
                            vend = ext;
                    }
                    diag_append_bounded(out, clean + i, vstart - i);
                    diag_append_bounded(out, "[REDACTED]", strlen("[REDACTED]"));
                    i = vend;
                    continue;
                }
                diag_append_bounded(out, clean + i, j - i);
                i = j;
                continue;
            }
        }

        if (diag_is_b64_char(c) && (i == 0 || !diag_is_b64_char((guchar)clean[i - 1]))) {
            gsize run_end = i;
            while (run_end < len && diag_is_b64_char((guchar)clean[run_end]))
                run_end++;
            gsize hex_end = i;
            while (hex_end < len && diag_is_hex_char((guchar)clean[hex_end]))
                hex_end++;
            if (hex_end - i >= BW_DIAG_MIN_HEX_REDACT) {
                diag_append_bounded(out, "[REDACTED-HEX]", strlen("[REDACTED-HEX]"));
                i = hex_end;
                continue;
            }
            if (run_end - i >= BW_DIAG_MIN_B64_REDACT) {
                gboolean has_lower = FALSE, has_upper = FALSE, has_digit = FALSE;
                for (gsize k = i; k < run_end; k++) {
                    guchar ch = (guchar)clean[k];
                    if (ch >= 'a' && ch <= 'z')
                        has_lower = TRUE;
                    else if (ch >= 'A' && ch <= 'Z')
                        has_upper = TRUE;
                    else if (ch >= '0' && ch <= '9')
                        has_digit = TRUE;
                }
                if (has_lower && has_upper && has_digit) {
                    diag_append_bounded(out, "[REDACTED]", strlen("[REDACTED]"));
                    i = run_end;
                    continue;
                }
            }
        }

        diag_append_bounded(out, clean + i, 1);
        i++;
    }
    g_free(clean);

    if (out->len > BW_DIAG_MAX_LINE_BYTES)
        g_string_truncate(out, BW_DIAG_MAX_LINE_BYTES);
    while (out->len > 0 && !g_utf8_validate(out->str, out->len, NULL))
        g_string_truncate(out, out->len - 1);
    return g_string_free(out, FALSE);
}

gchar *bw_log_redact_line(const gchar *line) {
    return bw_diag_redact_line(line);
}

/* ------------------------------------------------------------------ */
/* Bounded store helpers (pure; adopted line ownership).              */
/* ------------------------------------------------------------------ */

void bw_diag_store_push(GQueue *store, gchar *redacted_line, gsize *total_bytes, guint64 *dropped) {
    if (redacted_line == NULL)
        return;
    if (store == NULL) {
        g_free(redacted_line);
        return;
    }
    gsize line_bytes = strlen(redacted_line) + 1; /* + newline */
    gsize total = (total_bytes != NULL) ? *total_bytes : 0;

    if (line_bytes > BW_DIAG_MAX_STORE_BYTES) {
        g_free(redacted_line);
        if (dropped != NULL)
            (*dropped)++;
        if (total_bytes != NULL)
            *total_bytes = total;
        return;
    }
    while (store->length >= BW_DIAG_MAX_STORE_LINES ||
           (store->length > 0 && total + line_bytes > BW_DIAG_MAX_STORE_BYTES)) {
        gchar *oldest = (gchar *)g_queue_pop_head(store);
        total -= strlen(oldest) + 1;
        g_free(oldest);
        if (dropped != NULL)
            (*dropped)++;
    }
    g_queue_push_tail(store, redacted_line);
    total += line_bytes;
    if (total_bytes != NULL)
        *total_bytes = total;
}

void bw_diag_store_clear(GQueue *store, gsize *total_bytes, guint64 *dropped) {
    if (store != NULL) {
        gchar *line;
        while ((line = (gchar *)g_queue_pop_head(store)) != NULL)
            g_free(line);
    }
    if (total_bytes != NULL)
        *total_bytes = 0;
    if (dropped != NULL)
        *dropped = 0;
}

/* Joined, optionally substring-filtered (case-insensitive) store text.
 * Each kept line is followed by '\n'. NULL/empty filter keeps all. */
gchar *bw_diag_store_filtered_text(const GQueue *store, const gchar *filter) {
    GString *out = g_string_new("");
    gchar *needle = NULL;
    if (filter != NULL && filter[0] != '\0')
        needle = g_utf8_casefold(filter, -1);

    if (store != NULL) {
        for (GList *link = store->head; link != NULL; link = link->next) {
            const gchar *line = (const gchar *)link->data;
            if (needle != NULL) {
                gchar *folded = g_utf8_casefold(line, -1);
                gboolean match = (folded != NULL && strstr(folded, needle) != NULL);
                g_free(folded);
                if (!match)
                    continue;
            }
            g_string_append(out, line);
            g_string_append_c(out, '\n');
        }
    }
    g_free(needle);
    return g_string_free(out, FALSE);
}

static guint diag_count_substr(const gchar *text, const gchar *needle) {
    guint count = 0;
    gsize nlen = strlen(needle);
    const gchar *p = text;
    while ((p = strstr(p, needle)) != NULL) {
        count++;
        p += nlen;
    }
    return count;
}

/* Structured allowlist bundle: caller-supplied header block (versions/
 * health fields only), then per-event METADATA derived from the stored
 * redacted lines (sequence, byte length, redaction counts). Log text
 * itself is NEVER exported: redaction is a display aid, not a secrecy
 * boundary, and arbitrary helper stderr (e.g. an unlabelled multi-word
 * mnemonic) must not be able to ride along in a support bundle. */
gchar *bw_diag_build_support_bundle(const gchar *header_block, const GQueue *store) {
    GString *out = g_string_sized_new(8192);

    if (header_block != NULL && header_block[0] != '\0') {
        gsize hlen = strlen(header_block);
        gsize allowed = BW_DIAG_MAX_EXPORT_BYTES - 512;
        if (hlen > allowed) {
            gsize cut = allowed;
            while (cut > 0 && !g_utf8_validate(header_block, cut, NULL))
                cut--;
            g_string_append_len(out, header_block, (gssize)cut);
            g_string_append(out, "\n[Header truncated]\n");
        } else {
            g_string_append(out, header_block);
        }
        if (out->len == 0 || out->str[out->len - 1] != '\n')
            g_string_append_c(out, '\n');
    }

    g_string_append(out, "--- BEGIN LOG METADATA (structured; log text is not exported) ---\n");
    gboolean truncated = FALSE;
    guint64 seq = 0, total_redactions = 0, total_hex = 0;
    gsize total_bytes = 0;
    if (store != NULL) {
        for (GList *link = store->head; link != NULL; link = link->next) {
            const gchar *line = (const gchar *)link->data;
            guint redactions = diag_count_substr(line, "[REDACTED]");
            guint hex_redactions = diag_count_substr(line, "[REDACTED-HEX]");
            char event_line[160];
            int event_len = g_snprintf(event_line, sizeof event_line,
                                       "event seq=%" G_GUINT64_FORMAT " bytes=%zu redactions=%u "
                                       "hex_redactions=%u\n",
                                       seq + 1, strlen(line), redactions, hex_redactions);
            if (event_len < 0 || out->len + (gsize)event_len + 256 > BW_DIAG_MAX_EXPORT_BYTES) {
                truncated = TRUE;
                break;
            }
            g_string_append(out, event_line);
            seq++;
            total_redactions += redactions;
            total_hex += hex_redactions;
            total_bytes += strlen(line);
        }
    }
    g_string_append_printf(out,
                           "events=%" G_GUINT64_FORMAT " redactions=%" G_GUINT64_FORMAT
                           " hex_redactions=%" G_GUINT64_FORMAT " stored_log_bytes=%zu\n",
                           seq, total_redactions, total_hex, total_bytes);
    if (truncated)
        g_string_append(out, "[Metadata truncated: support bundle capped at 131072 bytes]\n");
    g_string_append(out, "--- END LOG METADATA ---\n");

    if (out->len > BW_DIAG_MAX_EXPORT_BYTES)
        g_string_truncate(out, BW_DIAG_MAX_EXPORT_BYTES);
    while (out->len > 0 && !g_utf8_validate(out->str, out->len, NULL))
        g_string_truncate(out, out->len - 1);
    return g_string_free(out, FALSE);
}

/* ------------------------------------------------------------------ */
/* View state.                                                        */
/* ------------------------------------------------------------------ */

enum {
    DIAG_INFO_CONNECTION = 0,
    DIAG_INFO_WALLET_VERSION,
    DIAG_INFO_BRIDGE_VERSION,
    DIAG_INFO_PROTOCOL,
    DIAG_INFO_INSTANCE,
    DIAG_INFO_NETWORK,
    DIAG_INFO_TIP,
    DIAG_INFO_SYNC,
    DIAG_INFO_LAST_REFRESH,
    DIAG_INFO_DISCOVERY,
    DIAG_INFO_DELIVERY,
    DIAG_INFO_CAPABILITIES,
    DIAG_INFO_COUNT
};

typedef struct {
    GtkWidget *view;
    bw_client *client;
    GCancellable *inflight;
    guint generation;
    GtkWidget *info_values[DIAG_INFO_COUNT];
    GtkWidget *status_label;
    GtkWidget *log_view;
    GtkWidget *filter_entry;
    GtkWidget *pause_button;
    GQueue store; /* gchar* redacted lines, no trailing newline */
    gsize store_bytes;
    guint64 dropped;
    guint64 pending; /* lines stored while paused, not yet shown */
    gboolean paused;
    gboolean have_hello;
    gboolean have_snapshot;
    gchar *status_message; /* last action/error, already redacted */
    gchar *wallet_version;
    gchar *bridge_version;
    gchar *protocol_text;
    gchar *instance_text;
    gchar *network_text;
    gchar *tip_text;
    gchar *sync_text;
    gchar *last_refresh_text;
    gchar *discovery_text;
    gchar *delivery_text;
    gchar *capabilities_text;
} bw_diag_state;

typedef struct {
    GtkWidget *view; /* owned reference */
    GCancellable *cancellable;
    guint generation;
} bw_diag_refresh_ctx;

static bw_diag_state *diag_state(GtkWidget *view) {
    if (view == NULL)
        return NULL;
    return (bw_diag_state *)g_object_get_data(G_OBJECT(view), "bw-diag-state");
}

static void diag_set_string(gchar **dst, gchar *adopted) {
    g_free(*dst);
    *dst = adopted;
}

static void diag_set_status(bw_diag_state *state, gchar *adopted_message) {
    diag_set_string(&state->status_message, adopted_message);
}

static gchar *diag_dup_redacted(const gchar *text) {
    return (text != NULL) ? bw_diag_redact_line(text) : NULL;
}

static const gchar *diag_value_or_unknown(const gchar *text) {
    return (text != NULL && text[0] != '\0') ? text : "Unknown";
}

static const gchar *diag_connection_text(const bw_diag_state *state) {
    if (state->client == NULL)
        return "Not connected";
    if (state->have_hello || state->have_snapshot)
        return "Connected";
    return "Unknown";
}

static void diag_update_status(bw_diag_state *state) {
    if (state == NULL || state->status_label == NULL)
        return;
    GString *out = g_string_new("");
    if (state->status_message != NULL && state->status_message[0] != '\0') {
        g_string_append(out, state->status_message);
        g_string_append_c(out, '\n');
    }
    g_string_append_printf(out,
                           "%u stored lines, %zu bytes; %" G_GUINT64_FORMAT " older lines dropped.",
                           state->store.length, state->store_bytes, state->dropped);
    if (state->paused) {
        if (state->pending > 0)
            g_string_append_printf(
                out, " Paused — %" G_GUINT64_FORMAT " new line(s) stored but not shown.",
                state->pending);
        else
            g_string_append(out, " Paused.");
    }
    gtk_label_set_text(GTK_LABEL(state->status_label), out->str);
    g_string_free(out, TRUE);
}

static void diag_update_info_grid(bw_diag_state *state) {
    if (state == NULL)
        return;
    const gchar *values[DIAG_INFO_COUNT];
    values[DIAG_INFO_CONNECTION] = diag_connection_text(state);
    values[DIAG_INFO_WALLET_VERSION] = diag_value_or_unknown(state->wallet_version);
    values[DIAG_INFO_BRIDGE_VERSION] = diag_value_or_unknown(state->bridge_version);
    values[DIAG_INFO_PROTOCOL] = diag_value_or_unknown(state->protocol_text);
    values[DIAG_INFO_INSTANCE] = diag_value_or_unknown(state->instance_text);
    values[DIAG_INFO_NETWORK] = diag_value_or_unknown(state->network_text);
    values[DIAG_INFO_TIP] = diag_value_or_unknown(state->tip_text);
    values[DIAG_INFO_SYNC] = diag_value_or_unknown(state->sync_text);
    values[DIAG_INFO_LAST_REFRESH] = diag_value_or_unknown(state->last_refresh_text);
    values[DIAG_INFO_DISCOVERY] = diag_value_or_unknown(state->discovery_text);
    values[DIAG_INFO_DELIVERY] = diag_value_or_unknown(state->delivery_text);
    values[DIAG_INFO_CAPABILITIES] = diag_value_or_unknown(state->capabilities_text);
    for (int i = 0; i < DIAG_INFO_COUNT; i++) {
        if (state->info_values[i] != NULL)
            gtk_label_set_text(GTK_LABEL(state->info_values[i]), values[i]);
    }
}

static void diag_reset_info(bw_diag_state *state) {
    diag_set_string(&state->wallet_version, NULL);
    diag_set_string(&state->bridge_version, NULL);
    diag_set_string(&state->protocol_text, NULL);
    diag_set_string(&state->instance_text, NULL);
    diag_set_string(&state->network_text, NULL);
    diag_set_string(&state->tip_text, NULL);
    diag_set_string(&state->sync_text, NULL);
    diag_set_string(&state->last_refresh_text, NULL);
    diag_set_string(&state->discovery_text, NULL);
    diag_set_string(&state->delivery_text, NULL);
    diag_set_string(&state->capabilities_text, NULL);
    state->have_hello = FALSE;
    state->have_snapshot = FALSE;
}

static void diag_state_free(gpointer data) {
    bw_diag_state *state = (bw_diag_state *)data;
    if (state == NULL)
        return;
    if (state->inflight != NULL) {
        g_cancellable_cancel(state->inflight);
        g_clear_object(&state->inflight);
    }
    /* The queue is embedded in the heap state struct (g_queue_init), so
     * it must not be passed to g_queue_free(), which frees the struct. */
    bw_diag_store_clear(&state->store, NULL, NULL);
    diag_reset_info(state);
    g_free(state->status_message);
    g_free(state);
}

static void diag_repaint_logs(bw_diag_state *state) {
    if (state == NULL || state->log_view == NULL)
        return;
    const gchar *filter = NULL;
    if (state->filter_entry != NULL)
        filter = gtk_editable_get_text(GTK_EDITABLE(state->filter_entry));
    gchar *text = bw_diag_store_filtered_text(&state->store, filter);
    GtkTextBuffer *buffer = gtk_text_view_get_buffer(GTK_TEXT_VIEW(state->log_view));
    gtk_text_buffer_set_text(buffer, text, -1);
    if (text[0] != '\0') {
        GtkTextIter end;
        gtk_text_buffer_get_end_iter(buffer, &end);
        gtk_text_view_scroll_to_iter(GTK_TEXT_VIEW(state->log_view), &end, 0.0, FALSE, 0.0, 1.0);
    }
    g_free(text);
    diag_update_status(state);
}

/* ------------------------------------------------------------------ */
/* Info ingestion from hello / snapshot.                              */
/* ------------------------------------------------------------------ */

static gchar *diag_format_instance_short(const gchar *instance_id) {
    if (instance_id == NULL || instance_id[0] == '\0')
        return NULL;
    gchar *clean = bw_diag_redact_line(instance_id);
    const gchar *cut = g_utf8_offset_to_pointer(clean, 8);
    gchar *short_id = g_strndup(clean, (gsize)(cut - clean));
    if (g_utf8_find_next_char(cut, NULL) != NULL) {
        gchar *with_ellipsis = g_strconcat(short_id, "…", NULL);
        g_free(short_id);
        short_id = with_ellipsis;
    }
    g_free(clean);
    return short_id;
}

static gchar *diag_format_epoch_ms(gint64 ms) {
    if (ms < 0)
        return NULL;
    /* Only render ISO 8601 UTC for values in a plausible epoch-ms range;
     * anything else is shown as the raw millisecond count. */
    if (ms >= G_GINT64_CONSTANT(946684800000) && ms <= G_GINT64_CONSTANT(4102444800000)) {
        GDateTime *dt = g_date_time_new_from_unix_utc((time_t)(ms / 1000));
        if (dt != NULL) {
            gchar *text = g_date_time_format_iso8601(dt);
            g_date_time_unref(dt);
            if (text != NULL)
                return text;
        }
    }
    return g_strdup_printf("%" G_GINT64_FORMAT " ms", ms);
}

static void diag_apply_hello(bw_diag_state *state, const bw_hello *hello) {
    state->have_hello = TRUE;
    if (hello->wallet_version != NULL)
        diag_set_string(&state->wallet_version, diag_dup_redacted(hello->wallet_version));
    if (hello->bridge_version != NULL)
        diag_set_string(&state->bridge_version, diag_dup_redacted(hello->bridge_version));
    if (hello->protocol_version > 0)
        diag_set_string(&state->protocol_text, g_strdup_printf("%d", hello->protocol_version));
    if (hello->network != NULL)
        diag_set_string(&state->network_text, diag_dup_redacted(hello->network));
    if (hello->instance_id != NULL)
        diag_set_string(&state->instance_text, diag_format_instance_short(hello->instance_id));
    if (hello->capabilities != NULL) {
        if (hello->capabilities->len == 0) {
            diag_set_string(&state->capabilities_text, g_strdup("(none)"));
        } else {
            GString *joined = g_string_new("");
            for (guint i = 0; i < hello->capabilities->len; i++) {
                if (i > 0)
                    g_string_append(joined, ", ");
                gchar *clean =
                    diag_dup_redacted((const gchar *)g_ptr_array_index(hello->capabilities, i));
                if (clean != NULL) {
                    g_string_append(joined, clean);
                    g_free(clean);
                }
            }
            diag_set_string(&state->capabilities_text, bw_diag_redact_line(joined->str));
            g_string_free(joined, TRUE);
        }
    }
}

static void diag_apply_snapshot(bw_diag_state *state, const bw_snapshot *snapshot) {
    state->have_snapshot = TRUE;
    if (snapshot->wallet_version != NULL)
        diag_set_string(&state->wallet_version, diag_dup_redacted(snapshot->wallet_version));
    if (snapshot->bridge_version != NULL)
        diag_set_string(&state->bridge_version, diag_dup_redacted(snapshot->bridge_version));
    if (snapshot->protocol_version > 0)
        diag_set_string(&state->protocol_text, g_strdup_printf("%d", snapshot->protocol_version));
    if (snapshot->instance_id != NULL)
        diag_set_string(&state->instance_text, diag_format_instance_short(snapshot->instance_id));
    if (snapshot->network != NULL)
        diag_set_string(&state->network_text, diag_dup_redacted(snapshot->network));
    if (snapshot->sync_state != NULL)
        diag_set_string(&state->sync_text, diag_dup_redacted(snapshot->sync_state));

    if (snapshot->tip_available) {
        gchar *tip_id = diag_dup_redacted(snapshot->tip_id);
        if (tip_id != NULL && tip_id[0] != '\0')
            diag_set_string(&state->tip_text, g_strdup_printf("%" G_GUINT64_FORMAT " (%s)",
                                                              snapshot->tip_height, tip_id));
        else
            diag_set_string(&state->tip_text,
                            g_strdup_printf("%" G_GUINT64_FORMAT, snapshot->tip_height));
        g_free(tip_id);
    } else {
        diag_set_string(&state->tip_text, NULL);
    }
    diag_set_string(&state->last_refresh_text, diag_format_epoch_ms(snapshot->last_refresh_ms));
    diag_set_string(&state->discovery_text,
                    g_strdup(snapshot->discovery_configured ? "Yes" : "No"));
    diag_set_string(&state->delivery_text, g_strdup(snapshot->delivery_configured ? "Yes" : "No"));
}

static void diag_refresh_ctx_free(bw_diag_refresh_ctx *ctx) {
    if (ctx == NULL)
        return;
    g_clear_object(&ctx->cancellable);
    g_clear_object(&ctx->view);
    g_free(ctx);
}

static void diag_on_snapshot(bw_client *client, gboolean ok, const gchar *code,
                             const gchar *message, const bw_snapshot *snapshot, gpointer user);
static void diag_on_hello(bw_client *client, gboolean ok, const gchar *code, const gchar *message,
                          const bw_hello *hello, gpointer user) {
    (void)code;
    (void)message;
    bw_diag_refresh_ctx *ctx = (bw_diag_refresh_ctx *)user;
    if (ctx == NULL) {
        bw_hello_free((bw_hello *)hello); /* caller-owned payload */
        return;
    }
    bw_diag_state *state = diag_state(ctx->view);
    /* Generation + a live client identify a current request; the client
     * argument passed to the callback is not required to match (stub
     * clients may pass NULL). set_client() bumps the generation. */
    (void)client;
    gboolean current =
        (state != NULL && state->generation == ctx->generation && state->client != NULL);
    if (!current) {
        bw_hello_free((bw_hello *)hello); /* caller-owned payload */
        diag_refresh_ctx_free(ctx);
        return;
    }
    if (ok && hello != NULL) {
        diag_apply_hello(state, hello);
        diag_update_info_grid(state);
    }
    bw_hello_free((bw_hello *)hello); /* caller-owned payload */
    /* Snapshot is authoritative for health fields; hello failure alone
     * does not block it, and capabilities simply stay Unknown/retained. */
    bw_client_snapshot(state->client, ctx->cancellable, diag_on_snapshot, ctx);
}

static void diag_on_snapshot(bw_client *client, gboolean ok, const gchar *code,
                             const gchar *message, const bw_snapshot *snapshot, gpointer user) {
    (void)client;
    bw_diag_refresh_ctx *ctx = (bw_diag_refresh_ctx *)user;
    if (ctx == NULL) {
        bw_snapshot_free((bw_snapshot *)snapshot); /* caller-owned payload */
        return;
    }
    bw_diag_state *state = diag_state(ctx->view);
    gboolean current = (state != NULL && state->generation == ctx->generation);

    if (current) {
        if (ok && snapshot != NULL) {
            diag_apply_snapshot(state, snapshot);
            diag_set_status(state, NULL);
        } else {
            gchar *clean_code = bw_diag_redact_line(code != NULL ? code : "error");
            gchar *clean_msg = bw_diag_redact_line(message != NULL ? message : "Unknown error");
            diag_set_status(state,
                            g_strdup_printf("Diagnostics refresh failed (%s): %s — showing last "
                                            "known values.",
                                            clean_code, clean_msg));
            g_free(clean_code);
            g_free(clean_msg);
        }
        if (state->inflight == ctx->cancellable)
            g_clear_object(&state->inflight);
        diag_update_info_grid(state);
        diag_update_status(state);
    }
    bw_snapshot_free((bw_snapshot *)snapshot); /* caller-owned payload */
    diag_refresh_ctx_free(ctx);
}

static void diag_start_refresh(bw_diag_state *state) {
    if (state == NULL || state->view == NULL)
        return;
    if (state->client == NULL) {
        diag_set_status(state, g_strdup("Cannot refresh diagnostics: not connected."));
        diag_update_info_grid(state);
        diag_update_status(state);
        return;
    }
    state->generation++;
    if (state->inflight != NULL) {
        g_cancellable_cancel(state->inflight);
        g_clear_object(&state->inflight);
    }
    state->inflight = g_cancellable_new();

    bw_diag_refresh_ctx *ctx = g_new0(bw_diag_refresh_ctx, 1);
    ctx->view = GTK_WIDGET(g_object_ref(state->view));
    ctx->cancellable = G_CANCELLABLE(g_object_ref(state->inflight));
    ctx->generation = state->generation;
    bw_client_hello(state->client, ctx->cancellable, diag_on_hello, ctx);
}

/* ------------------------------------------------------------------ */
/* Controls.                                                          */
/* ------------------------------------------------------------------ */

static void diag_on_pause_clicked(GtkButton *button, gpointer user) {
    (void)button;
    bw_diag_state *state = diag_state(GTK_WIDGET(user));
    if (state == NULL)
        return;
    state->paused = !state->paused;
    gtk_button_set_label(GTK_BUTTON(state->pause_button), state->paused ? "Resume" : "Pause");
    gtk_widget_set_tooltip_text(state->pause_button,
                                state->paused ? "Resume live log updates"
                                              : "Pause live log updates (lines are still "
                                                "stored)");
    if (!state->paused) {
        state->pending = 0;
        diag_repaint_logs(state);
    } else {
        diag_update_status(state);
    }
}

static void diag_on_clear_clicked(GtkButton *button, gpointer user) {
    (void)button;
    bw_diag_state *state = diag_state(GTK_WIDGET(user));
    if (state == NULL)
        return;
    bw_diag_store_clear(&state->store, &state->store_bytes, &state->dropped);
    state->pending = 0;
    diag_set_status(state, g_strdup("Log display and stored buffer cleared. New lines will be "
                                    "captured from now on; an export now contains no log lines."));
    diag_repaint_logs(state);
}

static void diag_on_copy_clicked(GtkButton *button, gpointer user) {
    (void)button;
    bw_diag_state *state = diag_state(GTK_WIDGET(user));
    if (state == NULL || state->log_view == NULL)
        return;
    GtkTextBuffer *buffer = gtk_text_view_get_buffer(GTK_TEXT_VIEW(state->log_view));
    GtkTextIter start, end;
    gtk_text_buffer_get_bounds(buffer, &start, &end);
    gchar *text = gtk_text_buffer_get_text(buffer, &start, &end, FALSE);
    GdkDisplay *display = gtk_widget_get_display(state->view);
    GdkClipboard *clipboard = gdk_display_get_clipboard(display);
    gdk_clipboard_set_text(clipboard, text);
    diag_set_status(
        state, g_strdup_printf("Copied visible log text (%zu bytes) to clipboard.", strlen(text)));
    g_free(text);
    diag_update_status(state);
}

static void diag_on_refresh_clicked(GtkButton *button, gpointer user) {
    (void)button;
    bw_diag_state *state = diag_state(GTK_WIDGET(user));
    if (state != NULL)
        diag_start_refresh(state);
}

static void diag_on_filter_changed(GtkEditable *editable, gpointer user) {
    (void)editable;
    bw_diag_state *state = diag_state(GTK_WIDGET(user));
    if (state == NULL)
        return;
    /* Explicit filter change repaints even while paused; lines arriving
     * afterwards still accumulate as pending until resume. */
    state->pending = 0;
    diag_repaint_logs(state);
}

/* ------------------------------------------------------------------ */
/* Support-bundle export.                                             */
/* ------------------------------------------------------------------ */

static gchar *diag_build_header_block(bw_diag_state *state) {
    GString *out = g_string_new("");
    GDateTime *now = g_date_time_new_now_utc();
    gchar *exported = (now != NULL) ? g_date_time_format_iso8601(now) : NULL;
    if (now != NULL)
        g_date_time_unref(now);
    g_string_append_printf(
        out,
        "BendBSV Wallet — support bundle (structured diagnostics; no log text)\n"
        "Exported (UTC): %s\n"
        "Connection: %s\n"
        "Wallet version: %s\n"
        "Bridge version: %s\n"
        "Protocol: %s\n"
        "Instance (short): %s\n"
        "Network: %s\n"
        "Header tip: %s\n"
        "Sync state: %s\n"
        "Last refresh: %s\n"
        "Discovery configured: %s\n"
        "Delivery configured: %s\n"
        "Capabilities: %s\n"
        "Stored log lines: %u\n"
        "Stored log bytes: %zu\n"
        "Dropped older log lines: %" G_GUINT64_FORMAT "\n",
        exported != NULL ? exported : "Unknown", diag_connection_text(state),
        diag_value_or_unknown(state->wallet_version), diag_value_or_unknown(state->bridge_version),
        diag_value_or_unknown(state->protocol_text), diag_value_or_unknown(state->instance_text),
        diag_value_or_unknown(state->network_text), diag_value_or_unknown(state->tip_text),
        diag_value_or_unknown(state->sync_text), diag_value_or_unknown(state->last_refresh_text),
        diag_value_or_unknown(state->discovery_text), diag_value_or_unknown(state->delivery_text),
        diag_value_or_unknown(state->capabilities_text), state->store.length, state->store_bytes,
        state->dropped);
    g_free(exported);
    return g_string_free(out, FALSE);
}

typedef struct {
    GtkWidget *view; /* owned reference */
} bw_diag_export_ctx;

/* GtkFileDialog (GTK >= 4.10, within the frozen 4.14 minimum) replaces
 * the deprecated GtkFileChooserNative on GTK 4.14; the parent window is
 * the widget root. */
static void diag_on_export_save(GObject *source, GAsyncResult *result, gpointer user) {
    GtkFileDialog *dialog = GTK_FILE_DIALOG(source);
    bw_diag_export_ctx *ctx = (bw_diag_export_ctx *)user;
    GtkWidget *view = (ctx != NULL) ? ctx->view : NULL;
    bw_diag_state *state = (view != NULL) ? diag_state(view) : NULL;

    GError *error = NULL;
    GFile *file = gtk_file_dialog_save_finish(dialog, result, &error);
    if (state != NULL && file != NULL) {
        gchar *header = diag_build_header_block(state);
        gchar *bundle = bw_diag_build_support_bundle(header, &state->store);
        g_free(header);
        gsize bundle_len = strlen(bundle);
        GError *write_error = NULL;
        gboolean ok =
            g_file_replace_contents(file, bundle, bundle_len, NULL, FALSE,
                                    G_FILE_CREATE_REPLACE_DESTINATION, NULL, NULL, &write_error);
        gchar *basename = g_file_get_basename(file);
        if (ok) {
            diag_set_status(state,
                            g_strdup_printf("Support bundle exported to %s (%zu bytes).",
                                            basename != NULL ? basename : "file", bundle_len));
        } else {
            gchar *clean_err =
                bw_diag_redact_line(write_error != NULL ? write_error->message : "Unknown error");
            diag_set_status(state, g_strdup_printf("Support bundle export failed: %s", clean_err));
            g_free(clean_err);
        }
        g_free(basename);
        g_clear_error(&write_error);
        g_free(bundle);
    } else if (state != NULL) {
        if (error != NULL && g_error_matches(error, GTK_DIALOG_ERROR, GTK_DIALOG_ERROR_DISMISSED)) {
            diag_set_status(state, g_strdup("Support bundle export cancelled."));
        } else {
            gchar *clean_err =
                bw_diag_redact_line(error != NULL ? error->message : "Unknown error");
            diag_set_status(state, g_strdup_printf("Support bundle export failed: %s", clean_err));
            g_free(clean_err);
        }
    }
    g_clear_error(&error);
    if (file != NULL)
        g_object_unref(file);
    if (state != NULL)
        diag_update_status(state);

    if (ctx != NULL) {
        g_clear_object(&ctx->view);
        g_free(ctx);
    }
    g_object_unref(dialog);
}

static void diag_on_export_clicked(GtkButton *button, gpointer user) {
    (void)button;
    GtkWidget *view = GTK_WIDGET(user);
    bw_diag_state *state = diag_state(view);
    if (state == NULL)
        return;

    GtkWidget *root_widget = GTK_WIDGET(gtk_widget_get_root(view));
    GtkWindow *parent =
        (root_widget != NULL && GTK_IS_WINDOW(root_widget)) ? GTK_WINDOW(root_widget) : NULL;

    GtkFileDialog *dialog = gtk_file_dialog_new();
    gtk_file_dialog_set_title(dialog, "Export support bundle");
    gtk_file_dialog_set_accept_label(dialog, "_Save");
    gtk_file_dialog_set_modal(dialog, TRUE);
    gtk_file_dialog_set_initial_name(dialog, "bendbsv-support-bundle.txt");
    GtkFileFilter *filter = gtk_file_filter_new();
    gtk_file_filter_set_name(filter, "Text support bundle (*.txt)");
    gtk_file_filter_add_pattern(filter, "*.txt");
    GListStore *filters = g_list_store_new(GTK_TYPE_FILE_FILTER);
    g_list_store_append(filters, filter);
    gtk_file_dialog_set_filters(dialog, G_LIST_MODEL(filters));
    gtk_file_dialog_set_default_filter(dialog, filter);
    g_object_unref(filters);
    g_object_unref(filter);

    bw_diag_export_ctx *ctx = g_new0(bw_diag_export_ctx, 1);
    ctx->view = GTK_WIDGET(g_object_ref(view));
    gtk_file_dialog_save(dialog, parent, NULL, diag_on_export_save, ctx);
}

/* ------------------------------------------------------------------ */
/* Frozen view API.                                                   */
/* ------------------------------------------------------------------ */

GtkWidget *bw_diagnostics_view_new(bw_client *client) {
    bw_diag_state *state = g_new0(bw_diag_state, 1);
    g_queue_init(&state->store);
    state->client = client;

    GtkWidget *root = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    state->view = root;
    g_object_set_data_full(G_OBJECT(root), "bw-diag-state", state, diag_state_free);
    g_object_set_data(G_OBJECT(root), "bw-client", client);

    static const gchar *const row_labels[DIAG_INFO_COUNT] = {
        "Connection",          "Wallet version",
        "Bridge version",      "Protocol",
        "Instance (short)",    "Network",
        "Header tip",          "Sync state",
        "Last refresh",        "Discovery configured",
        "Delivery configured", "Capabilities",
    };

    GtkWidget *frame = gtk_frame_new("Runtime information");
    GtkWidget *grid = gtk_grid_new();
    gtk_grid_set_row_spacing(GTK_GRID(grid), 4);
    gtk_grid_set_column_spacing(GTK_GRID(grid), 12);
    for (int i = 0; i < DIAG_INFO_COUNT; i++) {
        GtkWidget *name = gtk_label_new(row_labels[i]);
        gtk_label_set_xalign(GTK_LABEL(name), 0.0f);
        GtkWidget *value = gtk_label_new("Unknown");
        gtk_label_set_xalign(GTK_LABEL(value), 0.0f);
        gtk_label_set_wrap(GTK_LABEL(value), TRUE);
        gtk_widget_set_hexpand(value, TRUE);
        state->info_values[i] = value;
        gtk_grid_attach(GTK_GRID(grid), name, 0, i, 1, 1);
        gtk_grid_attach(GTK_GRID(grid), value, 1, i, 1, 1);
    }
    gtk_frame_set_child(GTK_FRAME(frame), grid);
    gtk_box_append(GTK_BOX(root), frame);

    state->status_label = gtk_label_new("");
    gtk_label_set_xalign(GTK_LABEL(state->status_label), 0.0f);
    gtk_label_set_wrap(GTK_LABEL(state->status_label), TRUE);
    gtk_box_append(GTK_BOX(root), state->status_label);

    GtkWidget *controls = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);

    state->filter_entry = gtk_entry_new();
    gtk_entry_set_placeholder_text(GTK_ENTRY(state->filter_entry), "Filter logs (substring)");
    gtk_widget_set_hexpand(state->filter_entry, TRUE);
    gtk_box_append(GTK_BOX(controls), state->filter_entry);
    g_signal_connect(state->filter_entry, "changed", G_CALLBACK(diag_on_filter_changed), root);

    state->pause_button = gtk_button_new_with_label("Pause");
    gtk_widget_set_tooltip_text(state->pause_button,
                                "Pause live log updates (lines are still stored)");
    gtk_box_append(GTK_BOX(controls), state->pause_button);
    g_signal_connect(state->pause_button, "clicked", G_CALLBACK(diag_on_pause_clicked), root);

    GtkWidget *clear_button = gtk_button_new_with_label("Clear display");
    gtk_widget_set_tooltip_text(clear_button,
                                "Clear the display and the stored log buffer (export will "
                                "then contain no log lines)");
    gtk_box_append(GTK_BOX(controls), clear_button);
    g_signal_connect(clear_button, "clicked", G_CALLBACK(diag_on_clear_clicked), root);
    gtk_box_append(GTK_BOX(root), controls);

    GtkWidget *scrolled = gtk_scrolled_window_new();
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scrolled), GTK_POLICY_AUTOMATIC,
                                   GTK_POLICY_AUTOMATIC);
    gtk_widget_set_vexpand(scrolled, TRUE);

    state->log_view = gtk_text_view_new();
    gtk_text_view_set_wrap_mode(GTK_TEXT_VIEW(state->log_view), GTK_WRAP_NONE);
    gtk_text_view_set_editable(GTK_TEXT_VIEW(state->log_view), FALSE);
    gtk_text_view_set_cursor_visible(GTK_TEXT_VIEW(state->log_view), FALSE);
    gtk_widget_add_css_class(state->log_view, "monospace");
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scrolled), state->log_view);
    gtk_box_append(GTK_BOX(root), scrolled);

    GtkWidget *actions = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    GtkWidget *copy_button = gtk_button_new_with_label("Copy visible");
    gtk_widget_set_tooltip_text(copy_button, "Copy the currently visible log text");
    gtk_box_append(GTK_BOX(actions), copy_button);
    g_signal_connect(copy_button, "clicked", G_CALLBACK(diag_on_copy_clicked), root);

    GtkWidget *export_button = gtk_button_new_with_label("Export support bundle…");
    gtk_widget_set_tooltip_text(export_button,
                                "Export versions, health fields and structured log metadata "
                                "(no log text)");
    gtk_box_append(GTK_BOX(actions), export_button);
    g_signal_connect(export_button, "clicked", G_CALLBACK(diag_on_export_clicked), root);

    GtkWidget *refresh_button = gtk_button_new_with_label("Refresh info");
    gtk_box_append(GTK_BOX(actions), refresh_button);
    g_signal_connect(refresh_button, "clicked", G_CALLBACK(diag_on_refresh_clicked), root);
    gtk_box_append(GTK_BOX(root), actions);

    diag_update_info_grid(state);
    diag_update_status(state);
    return root;
}

void bw_diagnostics_view_set_client(GtkWidget *view, bw_client *client) {
    bw_diag_state *state = diag_state(view);
    if (state == NULL)
        return;
    if (state->client == client) {
        diag_update_info_grid(state);
        diag_update_status(state);
        return;
    }
    state->generation++;
    if (state->inflight != NULL) {
        g_cancellable_cancel(state->inflight);
        g_clear_object(&state->inflight);
    }
    state->client = client;
    g_object_set_data(G_OBJECT(view), "bw-client", client);
    diag_reset_info(state);
    diag_set_status(state,
                    g_strdup(client != NULL ? "Wallet client updated; diagnostics information "
                                              "reset."
                                            : "No wallet client connected."));
    diag_update_info_grid(state);
    diag_update_status(state);
}

void bw_diagnostics_view_refresh(GtkWidget *view) {
    bw_diag_state *state = diag_state(view);
    if (state != NULL)
        diag_start_refresh(state);
}

void bw_diagnostics_append(GtkWidget *view, const gchar *line) {
    if (view == NULL || line == NULL)
        return;
    bw_diag_state *state = diag_state(view);
    if (state == NULL)
        return;
    gchar *clean = bw_diag_redact_line(line);
    bw_diag_store_push(&state->store, clean, &state->store_bytes, &state->dropped);
    if (state->paused) {
        state->pending++;
        diag_update_status(state);
    } else {
        diag_repaint_logs(state);
    }
}
