/* BendBSV desktop wallet UI — transaction history (lane 6, bsv-c8yt.4.3.6).
 *
 * Paged wallet-local history with status/TXID filters and an inline detail
 * panel. Presentation only: entries are shown in the endpoint's stable
 * server order (never sorted here), unavailable fields render as "Unknown"
 * (never zero), and a row may exist before it has a TXID. The bw_history_
 * model_* helpers are pure (no GTK calls) so tests can exercise them
 * headlessly; they are non-static by design for test_history.c.
 */
#include "bw_views.h"

#include <string.h>

#define BW_HISTORY_PAGE_SIZE 50u

static const gchar *const bw_history_statuses[] = {"confirmed", "pending",   "held",
                                                   "reserved",  "spent",     "queued",
                                                   "retrying",  "submitted", "draft"};

/* ---- pure model helpers (headless-testable) ---- */

/* Grouped decimal ("1,000,000") with no locale dependence. */
static gchar *format_grouped_u64(guint64 value) {
    gchar digits[32];
    g_snprintf(digits, sizeof digits, "%" G_GUINT64_FORMAT, value);
    gsize len = strlen(digits);
    GString *out = g_string_sized_new(len + len / 3 + 1);
    for (gsize i = 0; i < len; i++) {
        if (i > 0 && (len - i) % 3 == 0)
            g_string_append_c(out, ',');
        g_string_append_c(out, digits[i]);
    }
    return g_string_free(out, FALSE);
}

/* Pages needed for `total` entries at `limit` per page. Always at least 1,
 * so an empty history is "Page 1 of 1"; limit 0 (no page size) also yields 1
 * rather than dividing by zero. */
guint bw_history_model_page_count(guint total, guint limit) {
    if (limit == 0 || total == 0)
        return 1;
    return (guint)(((guint64)total + limit - 1) / limit);
}

/* Clamp `offset` to a valid page start for `total`/`limit`: aligned down to
 * a page boundary, and never past the last page (0 when history is empty or
 * limit is 0). */
guint bw_history_model_clamp_offset(guint total, guint limit, guint offset) {
    if (limit == 0 || total == 0)
        return 0;
    guint pages = bw_history_model_page_count(total, limit);
    guint64 last = (guint64)(pages - 1) * limit;
    guint64 aligned = (guint64)(offset / limit) * limit;
    if (aligned > last)
        aligned = last;
    return (guint)aligned;
}

gchar *bw_history_model_format_amount(const bw_history_entry *entry) {
    if (entry == NULL || !entry->satoshis_available)
        return g_strdup("Unknown");
    return format_grouped_u64(entry->satoshis);
}

/* Exact status text passes through unchanged; missing status is "Unknown". */
const gchar *bw_history_model_status_label(const bw_history_entry *entry) {
    if (entry == NULL || entry->status == NULL || entry->status[0] == '\0')
        return "Unknown";
    return entry->status;
}

gchar *bw_history_model_txid_display(const bw_history_entry *entry) {
    if (entry == NULL || entry->txid == NULL || entry->txid[0] == '\0')
        return g_strdup("Unknown");
    return g_strdup(entry->txid);
}

gboolean bw_history_model_can_copy_txid(const bw_history_entry *entry) {
    return entry != NULL && entry->txid != NULL && entry->txid[0] != '\0';
}

/* ---- shared small helpers ---- */

static gchar *dup_or_null(const gchar *text) {
    return text != NULL ? g_strdup(text) : NULL;
}

static gchar *dup_or_unknown(const gchar *text) {
    return (text != NULL && text[0] != '\0') ? g_strdup(text) : g_strdup("Unknown");
}

static gchar *format_unix_utc(gint64 unix_seconds) {
    GDateTime *dt = g_date_time_new_from_unix_utc(unix_seconds);
    if (dt == NULL)
        return g_strdup_printf("%" G_GINT64_FORMAT, unix_seconds);
    gchar *text = g_date_time_format(dt, "%Y-%m-%d %H:%M:%S UTC");
    g_date_time_unref(dt);
    if (text == NULL)
        return g_strdup_printf("%" G_GINT64_FORMAT, unix_seconds);
    return text;
}

static gboolean status_is_known(const gchar *status) {
    if (status == NULL)
        return FALSE;
    for (gsize i = 0; i < G_N_ELEMENTS(bw_history_statuses); i++) {
        if (g_strcmp0(status, bw_history_statuses[i]) == 0)
            return TRUE;
    }
    return FALSE;
}

/* Removes any previous bw-status-* class, then adds the current one when the
 * status is a known token. The text label is always set regardless of CSS. */
static void set_status_class(GtkWidget *widget, const gchar *status) {
    for (gsize i = 0; i < G_N_ELEMENTS(bw_history_statuses); i++) {
        gchar *name = g_strdup_printf("bw-status-%s", bw_history_statuses[i]);
        gtk_widget_remove_css_class(widget, name);
        g_free(name);
    }
    if (status_is_known(status)) {
        gchar *name = g_strdup_printf("bw-status-%s", status);
        gtk_widget_add_css_class(widget, name);
        g_free(name);
    }
}

static bw_history_entry *history_entry_dup(const bw_history_entry *src) {
    if (src == NULL)
        return NULL;
    bw_history_entry *copy = g_new0(bw_history_entry, 1);
    copy->id = dup_or_null(src->id);
    copy->kind = dup_or_null(src->kind);
    copy->txid = dup_or_null(src->txid);
    copy->vout = src->vout;
    copy->status = dup_or_null(src->status);
    copy->satoshis_available = src->satoshis_available;
    copy->satoshis = src->satoshis;
    copy->script_hex = dup_or_null(src->script_hex);
    copy->basket = dup_or_null(src->basket);
    copy->available = src->available;
    copy->held = src->held;
    copy->attempts = src->attempts;
    copy->retry_available = src->retry_available;
    copy->retry_at_unix = src->retry_at_unix;
    copy->time_available = src->time_available;
    copy->time_unix = src->time_unix;
    copy->origin = dup_or_null(src->origin);
    copy->fee_available = src->fee_available;
    copy->fee = src->fee;
    return copy;
}

static bw_history_page *history_page_dup(const bw_history_page *src) {
    if (src == NULL)
        return NULL;
    bw_history_page *copy = g_new0(bw_history_page, 1);
    copy->total = src->total;
    copy->offset = src->offset;
    copy->limit = src->limit;
    copy->truncated = src->truncated;
    if (src->entries != NULL) {
        copy->entries = g_ptr_array_new();
        for (guint i = 0; i < src->entries->len; i++)
            g_ptr_array_add(
                copy->entries,
                history_entry_dup((const bw_history_entry *)g_ptr_array_index(src->entries, i)));
    }
    return copy;
}

/* ---- view state ---- */

typedef struct {
    GtkWidget *view;
    bw_client *client;
    GCancellable *cancellable;
    guint64 generation;
    gboolean disposed;
    gboolean updating_list;

    GtkWidget *status_combo;
    GtkWidget *txid_entry;
    GtkWidget *list_box;
    GtkWidget *page_label;
    GtkWidget *prev_button;
    GtkWidget *next_button;
    GtkWidget *error_label;
    GtkWidget *truncated_label;

    GtkWidget *detail_empty_label;
    GtkWidget *copy_txid_button;
    GtkWidget *copy_script_button;
    GtkWidget *d_id;
    GtkWidget *d_kind;
    GtkWidget *d_status;
    GtkWidget *d_txid;
    GtkWidget *d_vout;
    GtkWidget *d_sats;
    GtkWidget *d_script;
    GtkWidget *d_basket;
    GtkWidget *d_available;
    GtkWidget *d_held;
    GtkWidget *d_attempts;
    GtkWidget *d_retry;
    GtkWidget *d_time;
    GtkWidget *d_origin;
    GtkWidget *d_fee;
    gchar *detail_txid;   /* copyable TXID for the selected entry, or NULL */
    gchar *detail_script; /* copyable script hex for the selected entry, or NULL */

    bw_history_page *page; /* retained deep copy of the last successful page */
    gboolean has_page;
    guint offset;
    guint limit;
    guint total;
    gboolean truncated;

    gchar *filter_status; /* "" = all statuses */
    gchar *filter_txid;   /* "" = no TXID filter */
} BwHistoryState;

typedef struct {
    GtkWidget *view; /* referenced for the duration of the request */
    bw_client *client;
    guint64 generation;
} BwHistoryFetchCtx;

static BwHistoryState *state_from_view(GtkWidget *view) {
    if (view == NULL)
        return NULL;
    return (BwHistoryState *)g_object_get_data(G_OBJECT(view), "bw-history-state");
}

static void state_free(gpointer data) {
    BwHistoryState *state = (BwHistoryState *)data;
    if (state == NULL)
        return;
    if (state->cancellable != NULL) {
        g_cancellable_cancel(state->cancellable);
        g_clear_object(&state->cancellable);
    }
    bw_history_page_free(state->page);
    g_free(state->detail_txid);
    g_free(state->detail_script);
    g_free(state->filter_status);
    g_free(state->filter_txid);
    g_free(state);
}

static void set_error_text(BwHistoryState *state, const gchar *text) {
    if (text != NULL && text[0] != '\0') {
        gtk_label_set_text(GTK_LABEL(state->error_label), text);
        gtk_widget_set_visible(state->error_label, TRUE);
    } else {
        gtk_label_set_text(GTK_LABEL(state->error_label), "");
        gtk_widget_set_visible(state->error_label, FALSE);
    }
}

static void set_label_take(BwHistoryState *state, GtkWidget *label, gchar *text) {
    (void)state;
    gtk_label_set_text(GTK_LABEL(label), text != NULL ? text : "Unknown");
    g_free(text);
}

static void update_page_controls(BwHistoryState *state) {
    guint limit = state->limit > 0 ? state->limit : BW_HISTORY_PAGE_SIZE;
    guint pages = bw_history_model_page_count(state->total, limit);
    guint current = limit > 0 ? (state->offset / limit) + 1 : 1;
    if (current > pages)
        current = pages;
    if (current == 0)
        current = 1;
    gchar *text = g_strdup_printf("Page %u of %u — %u entries", current, pages, state->total);
    gtk_label_set_text(GTK_LABEL(state->page_label), text);
    g_free(text);
    gtk_widget_set_sensitive(state->prev_button, state->client != NULL && state->offset > 0);
    gtk_widget_set_sensitive(state->next_button,
                             state->client != NULL && state->has_page &&
                                 (guint64)state->offset + (guint64)limit < (guint64)state->total);
    gtk_widget_set_visible(state->truncated_label, state->has_page && state->truncated);
}

static void update_detail(BwHistoryState *state, const bw_history_entry *entry) {
    g_free(state->detail_txid);
    state->detail_txid = NULL;
    g_free(state->detail_script);
    state->detail_script = NULL;

    if (entry == NULL) {
        gtk_widget_set_visible(state->detail_empty_label, TRUE);
        gtk_label_set_text(GTK_LABEL(state->d_id), "Unknown");
        gtk_label_set_text(GTK_LABEL(state->d_kind), "Unknown");
        gtk_label_set_text(GTK_LABEL(state->d_status), "Unknown");
        gtk_label_set_text(GTK_LABEL(state->d_txid), "Unknown");
        gtk_label_set_text(GTK_LABEL(state->d_vout), "Unknown");
        gtk_label_set_text(GTK_LABEL(state->d_sats), "Unknown");
        gtk_label_set_text(GTK_LABEL(state->d_script), "Unknown");
        gtk_label_set_text(GTK_LABEL(state->d_basket), "Unknown");
        gtk_label_set_text(GTK_LABEL(state->d_available), "Unknown");
        gtk_label_set_text(GTK_LABEL(state->d_held), "Unknown");
        gtk_label_set_text(GTK_LABEL(state->d_attempts), "Unknown");
        gtk_label_set_text(GTK_LABEL(state->d_retry), "Unknown");
        gtk_label_set_text(GTK_LABEL(state->d_time), "Unknown");
        gtk_label_set_text(GTK_LABEL(state->d_origin), "Unknown");
        gtk_label_set_text(GTK_LABEL(state->d_fee), "Unknown");
        set_status_class(state->d_status, NULL);
        gtk_widget_set_sensitive(state->copy_txid_button, FALSE);
        gtk_widget_set_sensitive(state->copy_script_button, FALSE);
        return;
    }

    gtk_widget_set_visible(state->detail_empty_label, FALSE);
    set_label_take(state, state->d_id, dup_or_unknown(entry->id));
    set_label_take(state, state->d_kind, dup_or_unknown(entry->kind));
    gtk_label_set_text(GTK_LABEL(state->d_status), bw_history_model_status_label(entry));
    set_status_class(state->d_status, entry->status);
    set_label_take(state, state->d_txid, bw_history_model_txid_display(entry));
    if (bw_history_model_can_copy_txid(entry))
        state->detail_txid = g_strdup(entry->txid);
    set_label_take(state, state->d_vout,
                   entry->vout >= 0 ? g_strdup_printf("%" G_GINT64_FORMAT, entry->vout)
                                    : g_strdup("Unknown"));
    set_label_take(state, state->d_sats, bw_history_model_format_amount(entry));
    set_label_take(state, state->d_script, dup_or_unknown(entry->script_hex));
    if (entry->script_hex != NULL && entry->script_hex[0] != '\0')
        state->detail_script = g_strdup(entry->script_hex);
    set_label_take(state, state->d_basket, dup_or_unknown(entry->basket));
    gtk_label_set_text(GTK_LABEL(state->d_available), entry->available ? "Yes" : "No");
    gtk_label_set_text(GTK_LABEL(state->d_held), entry->held ? "Yes" : "No");
    set_label_take(state, state->d_attempts, g_strdup_printf("%u", entry->attempts));
    set_label_take(state, state->d_retry,
                   entry->retry_available ? format_unix_utc(entry->retry_at_unix)
                                          : g_strdup("Unknown"));
    set_label_take(state, state->d_time,
                   entry->time_available ? format_unix_utc(entry->time_unix) : g_strdup("Unknown"));
    set_label_take(state, state->d_origin, dup_or_unknown(entry->origin));
    set_label_take(state, state->d_fee,
                   entry->fee_available ? format_grouped_u64(entry->fee) : g_strdup("Unknown"));
    gtk_widget_set_sensitive(state->copy_txid_button, state->detail_txid != NULL);
    gtk_widget_set_sensitive(state->copy_script_button, state->detail_script != NULL);
}

static void clear_list_rows(BwHistoryState *state) {
    if (state == NULL || state->list_box == NULL)
        return;
    gboolean was_updating = state->updating_list;
    state->updating_list = TRUE;
    GtkListBoxRow *row = NULL;
    while ((row = gtk_list_box_get_row_at_index(GTK_LIST_BOX(state->list_box), 0)) != NULL)
        gtk_list_box_remove(GTK_LIST_BOX(state->list_box), GTK_WIDGET(row));
    state->updating_list = was_updating;
}

static void show_disconnected(BwHistoryState *state) {
    set_error_text(state, "Not connected - open a profile to load transaction history.");
    update_page_controls(state);
}

static void clear_retained_page(BwHistoryState *state) {
    bw_history_page_free(state->page);
    state->page = NULL;
    state->has_page = FALSE;
    state->total = 0;
    state->offset = 0;
    state->limit = BW_HISTORY_PAGE_SIZE;
    state->truncated = FALSE;
}

/* ---- fetch ---- */

static void on_history_result(bw_client *client, gboolean ok, const gchar *code,
                              const gchar *message, const bw_history_page *page, gpointer user) {
    (void)client;
    BwHistoryFetchCtx *ctx = (BwHistoryFetchCtx *)user;
    GtkWidget *view = ctx != NULL ? ctx->view : NULL;
    BwHistoryState *state = state_from_view(view);
    gboolean valid = state != NULL && ctx != NULL && !state->disposed &&
                     ctx->generation == state->generation && ctx->client == state->client;

    if (!valid) {
        /* Superseded, cancelled, client switched, or view gone: discard the
         * payload (ownership passes to this callback) without touching the
         * currently displayed page. */
        bw_history_page_free((bw_history_page *)page);
        if (ctx != NULL) {
            GtkWidget *held = ctx->view;
            g_free(ctx);
            g_object_unref(held);
        }
        return;
    }

    if (!ok || page == NULL) {
        /* Keep the previous page displayed; only report the failure. */
        gchar *text = NULL;
        if (page == NULL && ok)
            text = g_strdup("History request failed: empty response from wallet.");
        else
            text = g_strdup_printf(
                "History request failed (%s): %s", (code != NULL && code[0] != '\0') ? code : "io",
                (message != NULL && message[0] != '\0') ? message : "unknown error.");
        set_error_text(state, text);
        g_free(text);
        bw_history_page_free((bw_history_page *)page);
        update_page_controls(state);
    } else {
        /* Deep-copy first, then free the callback payload. */
        bw_history_page *copy = history_page_dup(page);
        bw_history_page_free(state->page);
        state->page = copy;
        state->has_page = copy != NULL;
        state->total = copy != NULL ? copy->total : 0;
        state->offset = copy != NULL ? copy->offset : state->offset;
        state->limit = (copy != NULL && copy->limit > 0) ? copy->limit : BW_HISTORY_PAGE_SIZE;
        state->truncated = copy != NULL ? copy->truncated : FALSE;
        set_error_text(state, NULL);

        gboolean was_updating = state->updating_list;
        state->updating_list = TRUE;
        clear_list_rows(state);
        if (copy != NULL && copy->entries != NULL) {
            for (guint i = 0; i < copy->entries->len; i++) {
                const bw_history_entry *entry =
                    (const bw_history_entry *)g_ptr_array_index(copy->entries, i);
                if (entry == NULL)
                    continue;
                GtkWidget *row = gtk_list_box_row_new();
                GtkBox *row_box = GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 10));
                gtk_widget_set_margin_start(GTK_WIDGET(row_box), 6);
                gtk_widget_set_margin_end(GTK_WIDGET(row_box), 6);
                gtk_widget_set_margin_top(GTK_WIDGET(row_box), 4);
                gtk_widget_set_margin_bottom(GTK_WIDGET(row_box), 4);

                GtkWidget *status_label = gtk_label_new(bw_history_model_status_label(entry));
                gtk_label_set_xalign(GTK_LABEL(status_label), 0.0f);
                set_status_class(status_label, entry->status);
                gtk_box_append(row_box, status_label);

                GtkWidget *kind_label = gtk_label_new(NULL);
                gchar *kind_text = dup_or_unknown(entry->kind);
                gtk_label_set_text(GTK_LABEL(kind_label), kind_text);
                g_free(kind_text);
                gtk_label_set_xalign(GTK_LABEL(kind_label), 0.0f);
                gtk_box_append(row_box, kind_label);

                GtkWidget *amount_label = gtk_label_new(NULL);
                gchar *amount_text = bw_history_model_format_amount(entry);
                gtk_label_set_text(GTK_LABEL(amount_label), amount_text);
                g_free(amount_text);
                gtk_label_set_xalign(GTK_LABEL(amount_label), 1.0f);
                gtk_box_append(row_box, amount_label);

                /* Row TXID is shortened visually (first 12 + last 6) only;
                 * the detail panel always carries the exact copyable TXID. */
                GtkWidget *txid_label = gtk_label_new(NULL);
                gchar *txid_text = NULL;
                if (bw_history_model_can_copy_txid(entry)) {
                    gsize len = strlen(entry->txid);
                    if (len <= 21)
                        txid_text = g_strdup(entry->txid);
                    else
                        txid_text = g_strdup_printf("%.12s\xe2\x80\xa6%s", entry->txid,
                                                    entry->txid + len - 6);
                } else {
                    txid_text = g_strdup("Unknown");
                }
                gtk_label_set_text(GTK_LABEL(txid_label), txid_text);
                g_free(txid_text);
                gtk_label_set_xalign(GTK_LABEL(txid_label), 0.0f);
                gtk_label_set_wrap(GTK_LABEL(txid_label), FALSE);
                gtk_label_set_ellipsize(GTK_LABEL(txid_label), PANGO_ELLIPSIZE_END);
                gtk_widget_add_css_class(txid_label, "monospace");
                gtk_widget_set_hexpand(txid_label, TRUE);
                gtk_box_append(row_box, txid_label);

                GtkWidget *time_label = gtk_label_new(NULL);
                gchar *time_text =
                    entry->time_available ? format_unix_utc(entry->time_unix) : g_strdup("Unknown");
                gtk_label_set_text(GTK_LABEL(time_label), time_text);
                g_free(time_text);
                gtk_label_set_xalign(GTK_LABEL(time_label), 1.0f);
                gtk_box_append(row_box, time_label);

                gtk_list_box_row_set_child(GTK_LIST_BOX_ROW(row), GTK_WIDGET(row_box));
                g_object_set_data(G_OBJECT(row), "bw-history-index", GINT_TO_POINTER((gint)i));
                gtk_list_box_append(GTK_LIST_BOX(state->list_box), row);
            }
        }
        gtk_list_box_unselect_all(GTK_LIST_BOX(state->list_box));
        state->updating_list = was_updating;

        /* Selection is cleared on a new page. */
        update_detail(state, NULL);
        update_page_controls(state);
        bw_history_page_free((bw_history_page *)page);
    }

    g_free(ctx);
    g_object_unref(view);
}

static void fetch_history(BwHistoryState *state) {
    if (state == NULL || state->disposed)
        return;
    if (state->client == NULL) {
        show_disconnected(state);
        return;
    }
    if (state->has_page)
        state->offset = bw_history_model_clamp_offset(state->total, state->limit, state->offset);
    if (state->cancellable != NULL) {
        g_cancellable_cancel(state->cancellable);
        g_clear_object(&state->cancellable);
    }
    state->cancellable = g_cancellable_new();
    state->generation++;
    BwHistoryFetchCtx *ctx = g_new0(BwHistoryFetchCtx, 1);
    ctx->view = GTK_WIDGET(g_object_ref(state->view));
    ctx->client = state->client;
    ctx->generation = state->generation;
    /* NOTE: a synchronous client may invoke the callback (freeing ctx)
     * before this call returns; nothing here may touch ctx afterwards. */
    bw_client_history(state->client, state->cancellable, state->offset, BW_HISTORY_PAGE_SIZE,
                      state->filter_status != NULL ? state->filter_status : "",
                      state->filter_txid != NULL ? state->filter_txid : "", on_history_result, ctx);
}

static void apply_filters(BwHistoryState *state) {
    if (state == NULL || state->disposed)
        return;
    /* GtkDropDown selection: index 0 is "All", the rest map onto the known
     * statuses in order. (GtkComboBoxText is deprecated in GTK 4.) */
    guint selected = gtk_drop_down_get_selected(GTK_DROP_DOWN(state->status_combo));
    const gchar *active_id = "";
    if (selected > 0 && selected - 1 < G_N_ELEMENTS(bw_history_statuses))
        active_id = bw_history_statuses[selected - 1];
    g_free(state->filter_status);
    state->filter_status = g_strdup(active_id);
    const gchar *text = gtk_editable_get_text(GTK_EDITABLE(state->txid_entry));
    g_free(state->filter_txid);
    state->filter_txid = g_strdup(text != NULL ? text : "");
    state->offset = 0;
    fetch_history(state);
}

/* ---- widget signal handlers ---- */

static void on_status_changed(GObject *object, GParamSpec *pspec, gpointer user) {
    (void)object;
    (void)pspec;
    apply_filters(state_from_view(GTK_WIDGET(user)));
}

static void on_txid_activate(GtkEntry *entry, gpointer user) {
    (void)entry;
    apply_filters(state_from_view(GTK_WIDGET(user)));
}

static void on_apply_clicked(GtkButton *button, gpointer user) {
    (void)button;
    apply_filters(state_from_view(GTK_WIDGET(user)));
}

static void on_refresh_clicked(GtkButton *button, gpointer user) {
    (void)button;
    BwHistoryState *state = state_from_view(GTK_WIDGET(user));
    if (state != NULL)
        fetch_history(state);
}

static void on_prev_clicked(GtkButton *button, gpointer user) {
    (void)button;
    BwHistoryState *state = state_from_view(GTK_WIDGET(user));
    if (state == NULL || state->offset == 0)
        return;
    guint limit = state->limit > 0 ? state->limit : BW_HISTORY_PAGE_SIZE;
    state->offset = state->offset >= limit ? state->offset - limit : 0;
    fetch_history(state);
}

static void on_next_clicked(GtkButton *button, gpointer user) {
    (void)button;
    BwHistoryState *state = state_from_view(GTK_WIDGET(user));
    if (state == NULL || !state->has_page)
        return;
    guint limit = state->limit > 0 ? state->limit : BW_HISTORY_PAGE_SIZE;
    if ((guint64)state->offset + (guint64)limit >= (guint64)state->total)
        return;
    state->offset += limit;
    fetch_history(state);
}

static void on_row_selected(GtkListBox *box, GtkListBoxRow *row, gpointer user) {
    (void)box;
    BwHistoryState *state = state_from_view(GTK_WIDGET(user));
    if (state == NULL || state->updating_list)
        return;
    if (row == NULL) {
        update_detail(state, NULL);
        return;
    }
    gint index = GPOINTER_TO_INT(g_object_get_data(G_OBJECT(row), "bw-history-index"));
    if (state->page == NULL || state->page->entries == NULL || index < 0 ||
        (guint)index >= state->page->entries->len) {
        update_detail(state, NULL);
        return;
    }
    update_detail(state,
                  (const bw_history_entry *)g_ptr_array_index(state->page->entries, (guint)index));
}

static void copy_text_to_clipboard(GtkWidget *widget, const gchar *text) {
    if (text == NULL || text[0] == '\0')
        return;
    GdkClipboard *clipboard = gtk_widget_get_clipboard(widget);
    if (clipboard != NULL)
        gdk_clipboard_set_text(clipboard, text);
}

static void on_copy_txid_clicked(GtkButton *button, gpointer user) {
    BwHistoryState *state = state_from_view(GTK_WIDGET(user));
    if (state == NULL)
        return;
    copy_text_to_clipboard(GTK_WIDGET(button), state->detail_txid);
}

static void on_copy_script_clicked(GtkButton *button, gpointer user) {
    BwHistoryState *state = state_from_view(GTK_WIDGET(user));
    if (state == NULL)
        return;
    copy_text_to_clipboard(GTK_WIDGET(button), state->detail_script);
}

static void on_view_destroy(GtkWidget *widget, gpointer user) {
    (void)user;
    BwHistoryState *state = state_from_view(widget);
    if (state == NULL)
        return;
    state->disposed = TRUE;
    state->generation++;
    if (state->cancellable != NULL)
        g_cancellable_cancel(state->cancellable);
    state->client = NULL;
}

/* ---- construction helpers ---- */

static GtkWidget *make_detail_row(GtkBox *parent, const gchar *name, gboolean mono, gboolean wrap,
                                  const gchar *button_text, GtkWidget **button_out) {
    GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    GtkWidget *name_label = gtk_label_new(name);
    gtk_label_set_xalign(GTK_LABEL(name_label), 0.0f);
    gtk_widget_set_size_request(name_label, 96, -1);
    gtk_box_append(GTK_BOX(row), name_label);

    GtkWidget *value = gtk_label_new("Unknown");
    gtk_label_set_xalign(GTK_LABEL(value), 0.0f);
    gtk_label_set_wrap(GTK_LABEL(value), wrap);
    if (wrap)
        gtk_label_set_wrap_mode(GTK_LABEL(value), PANGO_WRAP_WORD_CHAR);
    gtk_label_set_selectable(GTK_LABEL(value), TRUE);
    if (mono)
        gtk_widget_add_css_class(value, "monospace");
    gtk_widget_set_hexpand(value, TRUE);
    gtk_box_append(GTK_BOX(row), value);

    if (button_out != NULL)
        *button_out = NULL;
    if (button_text != NULL) {
        GtkWidget *button = gtk_button_new_with_label(button_text);
        gtk_widget_set_sensitive(button, FALSE);
        gtk_box_append(GTK_BOX(row), button);
        if (button_out != NULL)
            *button_out = button;
    }
    gtk_box_append(parent, row);
    return value;
}

GtkWidget *bw_history_view_new(bw_client *client) {
    BwHistoryState *state = g_new0(BwHistoryState, 1);
    state->limit = BW_HISTORY_PAGE_SIZE;
    state->filter_status = g_strdup("");
    state->filter_txid = g_strdup("");

    GtkWidget *view = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    state->view = view;
    state->client = client;
    g_object_set_data_full(G_OBJECT(view), "bw-history-state", state, state_free);
    gtk_widget_set_margin_start(view, 6);
    gtk_widget_set_margin_end(view, 6);
    gtk_widget_set_margin_top(view, 6);
    gtk_widget_set_margin_bottom(view, 6);

    /* Filters row. */
    GtkWidget *filters = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_box_append(GTK_BOX(view), filters);

    GtkWidget *status_caption = gtk_label_new("Status:");
    gtk_box_append(GTK_BOX(filters), status_caption);

    /* GtkDropDown replaces the deprecated GtkComboBoxText in GTK 4. */
    const gchar *status_items[G_N_ELEMENTS(bw_history_statuses) + 2];
    status_items[0] = "All";
    for (gsize i = 0; i < G_N_ELEMENTS(bw_history_statuses); i++)
        status_items[i + 1] = bw_history_statuses[i];
    status_items[G_N_ELEMENTS(bw_history_statuses) + 1] = NULL;
    GtkWidget *combo = gtk_drop_down_new_from_strings(status_items);
    gtk_drop_down_set_selected(GTK_DROP_DOWN(combo), 0);
    state->status_combo = combo;
    gtk_box_append(GTK_BOX(filters), combo);

    GtkWidget *txid_caption = gtk_label_new("TXID:");
    gtk_box_append(GTK_BOX(filters), txid_caption);

    GtkWidget *entry = gtk_entry_new();
    gtk_entry_set_placeholder_text(GTK_ENTRY(entry), "TXID substring (case-insensitive)");
    gtk_widget_set_hexpand(entry, TRUE);
    state->txid_entry = entry;
    gtk_box_append(GTK_BOX(filters), entry);

    GtkWidget *apply_button = gtk_button_new_with_label("Apply");
    gtk_box_append(GTK_BOX(filters), apply_button);

    GtkWidget *refresh_button = gtk_button_new_with_label("Refresh");
    gtk_box_append(GTK_BOX(filters), refresh_button);

    /* Error and truncation notices. */
    GtkWidget *error_label = gtk_label_new("");
    gtk_label_set_xalign(GTK_LABEL(error_label), 0.0f);
    gtk_label_set_wrap(GTK_LABEL(error_label), TRUE);
    gtk_widget_set_visible(error_label, FALSE);
    state->error_label = error_label;
    gtk_box_append(GTK_BOX(view), error_label);

    GtkWidget *truncated_label =
        gtk_label_new("History truncated - the wallet retained only part of its history; "
                      "older entries may be missing.");
    gtk_label_set_xalign(GTK_LABEL(truncated_label), 0.0f);
    gtk_label_set_wrap(GTK_LABEL(truncated_label), TRUE);
    gtk_widget_set_visible(truncated_label, FALSE);
    state->truncated_label = truncated_label;
    gtk_box_append(GTK_BOX(view), truncated_label);

    /* List (left) and inline detail (right) in a paned split. */
    GtkWidget *paned = gtk_paned_new(GTK_ORIENTATION_HORIZONTAL);
    gtk_paned_set_shrink_start_child(GTK_PANED(paned), FALSE);
    gtk_paned_set_shrink_end_child(GTK_PANED(paned), TRUE);
    gtk_widget_set_vexpand(paned, TRUE);
    gtk_box_append(GTK_BOX(view), paned);

    GtkWidget *left = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    gtk_paned_set_start_child(GTK_PANED(paned), left);

    GtkWidget *scrolled = gtk_scrolled_window_new();
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scrolled), GTK_POLICY_AUTOMATIC,
                                   GTK_POLICY_AUTOMATIC);
    gtk_widget_set_hexpand(scrolled, TRUE);
    gtk_widget_set_vexpand(scrolled, TRUE);
    gtk_box_append(GTK_BOX(left), scrolled);

    GtkWidget *list_box = gtk_list_box_new();
    gtk_list_box_set_selection_mode(GTK_LIST_BOX(list_box), GTK_SELECTION_SINGLE);
    state->list_box = list_box;
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scrolled), list_box);

    GtkWidget *page_row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_box_append(GTK_BOX(left), page_row);
    GtkWidget *prev_button = gtk_button_new_with_label("Prev");
    gtk_box_append(GTK_BOX(page_row), prev_button);
    state->prev_button = prev_button;
    GtkWidget *page_label = gtk_label_new("Page 1 of 1 — 0 entries");
    gtk_widget_set_hexpand(page_label, TRUE);
    gtk_label_set_xalign(GTK_LABEL(page_label), 0.5f);
    state->page_label = page_label;
    gtk_box_append(GTK_BOX(page_row), page_label);
    GtkWidget *next_button = gtk_button_new_with_label("Next");
    gtk_box_append(GTK_BOX(page_row), next_button);
    state->next_button = next_button;

    /* Detail panel. */
    GtkWidget *detail_scroll = gtk_scrolled_window_new();
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(detail_scroll), GTK_POLICY_NEVER,
                                   GTK_POLICY_AUTOMATIC);
    gtk_widget_set_vexpand(detail_scroll, TRUE);
    gtk_paned_set_end_child(GTK_PANED(paned), detail_scroll);
    gtk_paned_set_position(GTK_PANED(paned), 420);

    GtkWidget *detail = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4);
    gtk_widget_set_margin_start(detail, 6);
    gtk_widget_set_margin_end(detail, 6);
    gtk_widget_set_margin_top(detail, 6);
    gtk_widget_set_margin_bottom(detail, 6);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(detail_scroll), detail);

    GtkWidget *heading = gtk_label_new("Entry details");
    gtk_label_set_xalign(GTK_LABEL(heading), 0.0f);
    gtk_widget_add_css_class(heading, "title-4");
    gtk_box_append(GTK_BOX(detail), heading);

    GtkWidget *empty_label = gtk_label_new("Select an entry to see its details.");
    gtk_label_set_xalign(GTK_LABEL(empty_label), 0.0f);
    gtk_label_set_wrap(GTK_LABEL(empty_label), TRUE);
    state->detail_empty_label = empty_label;
    gtk_box_append(GTK_BOX(detail), empty_label);

    state->d_id = make_detail_row(GTK_BOX(detail), "ID", FALSE, FALSE, NULL, NULL);
    state->d_kind = make_detail_row(GTK_BOX(detail), "Kind", FALSE, FALSE, NULL, NULL);
    state->d_status = make_detail_row(GTK_BOX(detail), "Status", FALSE, FALSE, NULL, NULL);
    state->d_txid =
        make_detail_row(GTK_BOX(detail), "TXID", TRUE, TRUE, "Copy TXID", &state->copy_txid_button);
    state->d_vout = make_detail_row(GTK_BOX(detail), "Vout", FALSE, FALSE, NULL, NULL);
    state->d_sats = make_detail_row(GTK_BOX(detail), "Amount (sats)", FALSE, FALSE, NULL, NULL);
    state->d_script = make_detail_row(GTK_BOX(detail), "Script hex", TRUE, TRUE, "Copy script",
                                      &state->copy_script_button);
    state->d_basket = make_detail_row(GTK_BOX(detail), "Basket", FALSE, TRUE, NULL, NULL);
    state->d_available = make_detail_row(GTK_BOX(detail), "Available", FALSE, FALSE, NULL, NULL);
    state->d_held = make_detail_row(GTK_BOX(detail), "Held", FALSE, FALSE, NULL, NULL);
    state->d_attempts = make_detail_row(GTK_BOX(detail), "Attempts", FALSE, FALSE, NULL, NULL);
    state->d_retry = make_detail_row(GTK_BOX(detail), "Retry at", FALSE, FALSE, NULL, NULL);
    state->d_time = make_detail_row(GTK_BOX(detail), "Time", FALSE, FALSE, NULL, NULL);
    state->d_origin = make_detail_row(GTK_BOX(detail), "Origin", FALSE, TRUE, NULL, NULL);
    state->d_fee = make_detail_row(GTK_BOX(detail), "Fee (sats)", FALSE, FALSE, NULL, NULL);

    /* Signals (connected after initial widget state is set). */
    g_signal_connect(view, "destroy", G_CALLBACK(on_view_destroy), view);
    g_signal_connect(state->status_combo, "notify::selected", G_CALLBACK(on_status_changed), view);
    g_signal_connect(state->txid_entry, "activate", G_CALLBACK(on_txid_activate), view);
    g_signal_connect(apply_button, "clicked", G_CALLBACK(on_apply_clicked), view);
    g_signal_connect(refresh_button, "clicked", G_CALLBACK(on_refresh_clicked), view);
    g_signal_connect(state->prev_button, "clicked", G_CALLBACK(on_prev_clicked), view);
    g_signal_connect(state->next_button, "clicked", G_CALLBACK(on_next_clicked), view);
    g_signal_connect(state->list_box, "row-selected", G_CALLBACK(on_row_selected), view);
    g_signal_connect(state->copy_txid_button, "clicked", G_CALLBACK(on_copy_txid_clicked), view);
    g_signal_connect(state->copy_script_button, "clicked", G_CALLBACK(on_copy_script_clicked),
                     view);

    update_detail(state, NULL);
    update_page_controls(state);
    if (client != NULL)
        fetch_history(state);
    else
        show_disconnected(state);
    return view;
}

void bw_history_view_set_client(GtkWidget *view, bw_client *client) {
    BwHistoryState *state = state_from_view(view);
    if (state == NULL || state->disposed)
        return;
    gboolean changed = state->client != client;
    state->client = client;
    /* Cancel and invalidate any in-flight request from the old client. */
    if (state->cancellable != NULL)
        g_cancellable_cancel(state->cancellable);
    state->generation++;

    if (client == NULL) {
        clear_retained_page(state);
        clear_list_rows(state);
        update_detail(state, NULL);
        show_disconnected(state);
        return;
    }
    if (changed) {
        /* The retained page belongs to the previous wallet/instance. */
        clear_retained_page(state);
        clear_list_rows(state);
        update_detail(state, NULL);
        set_error_text(state, NULL);
        update_page_controls(state);
    }
    fetch_history(state);
}

void bw_history_view_refresh(GtkWidget *view) {
    BwHistoryState *state = state_from_view(view);
    if (state == NULL || state->disposed)
        return;
    if (state->client == NULL) {
        show_disconnected(state);
        return;
    }
    fetch_history(state);
}
