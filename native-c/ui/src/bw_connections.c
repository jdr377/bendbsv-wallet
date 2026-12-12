/* BendBSV desktop wallet UI — connections, native reviews, and outbox
 * (lane 7, bsv-c8yt.4.3.7).
 *
 * One scrollable view with three sections (Connections, Reviews, Outbox).
 * Every origin, ticket, txid, and script is rendered as plain text
 * (GtkLabel set_text semantics, use_markup disabled) and shown in full:
 * labels wrap instead of ellipsizing, and copyable fields carry a Copy
 * button. Decisions (grant/deny/revoke/approve/reject) require an explicit
 * confirmation dialog with Cancel as the default button; the wallet client
 * is only called after the user confirms, and snapshot state is re-fetched
 * after every decision. Async callbacks carry a heap context holding a
 * weak reference to the root widget plus the view generation, so a callback
 * firing after the widget is destroyed (or after set_client disconnects)
 * drops its payload instead of touching dead widgets.
 */
#include "bw_snapshot_views.h"

#include <inttypes.h>
#include <string.h>
#include <time.h>

/* ---- pure helpers (non-static, unit-testable later) ---- */

gboolean bw_connections_origin_equal(const gchar *a, const gchar *b) {
    if (a == b)
        return TRUE;
    if (a == NULL || b == NULL)
        return FALSE;
    return strcmp(a, b) == 0;
}

gboolean bw_connections_review_is_actionable(const bw_review *review, gint64 now_ms) {
    if (review == NULL || review->ticket == NULL || review->ticket[0] == '\0')
        return FALSE;
    if (review->expires_at_ms >= 0 && review->expires_at_ms <= now_ms)
        return FALSE;
    return TRUE;
}

gboolean bw_connections_entry_is_outbox(const bw_history_entry *entry) {
    return entry != NULL && entry->kind != NULL && strcmp(entry->kind, "outbox") == 0;
}

/* Borrowed string: a static label, or the input itself for unmapped
 * statuses (still owned by the caller, who must not free it). */
const gchar *bw_connections_outbox_status_label(const gchar *status) {
    if (status == NULL || status[0] == '\0')
        return "Unknown";
    if (strcmp(status, "held") == 0)
        return "Held";
    if (strcmp(status, "queued") == 0)
        return "Queued";
    if (strcmp(status, "retrying") == 0)
        return "Retrying";
    if (strcmp(status, "submitted") == 0)
        return "Submitted to broadcaster (not confirmed)";
    return status;
}

/* ---- internal state ---- */

typedef enum {
    BW_CONN_ACTION_NONE = 0,
    BW_CONN_ACTION_GRANT,
    BW_CONN_ACTION_DENY,
    BW_CONN_ACTION_REVOKE,
    BW_CONN_ACTION_APPROVE_REVIEW,
    BW_CONN_ACTION_REJECT_REVIEW,
} bw_conn_action;

#define BW_CONN_OUTBOX_PAGE_SIZE 200u
#define BW_CONN_OUTBOX_MAX_PAGES 3u
#define BW_CONN_OUTBOX_MAX_SCANNED 600u

typedef struct bw_conn_state bw_conn_state;

struct bw_conn_state {
    GtkWidget *root;
    bw_client *client;
    guint64 generation;
    GCancellable *snapshot_cancel;
    GCancellable *grants_cancel;
    gboolean grants_inflight;
    guint grants_total;
    gboolean grants_truncated;
    GCancellable *history_cancel;
    GCancellable *op_cancel;
    GCancellable *dialog_cancel;
    gboolean snapshot_inflight;
    gboolean history_inflight;
    gboolean op_inflight;
    gboolean dialog_open;
    gboolean building_reviews;
    gboolean has_snapshot;
    gint64 last_snapshot_ms;

    GtkWidget *status_label;
    GtkWidget *snapshot_error_label;
    GtkWidget *outbox_error_label;
    GtkWidget *pending_box;
    GtkWidget *grants_box;
    GtkWidget *reviews_list;
    GtkWidget *detail_box;
    GtkWidget *outbox_box;
    GtkWidget *approve_button; /* current detail buttons, may be NULL */
    GtkWidget *reject_button;

    GPtrArray *pending; /* bw_pending_origin* deep copies */
    GPtrArray *grants;  /* gchar* deep copies */
    GPtrArray *reviews; /* bw_review* deep copies */
    gchar *selected_ticket;
    GHashTable *decided_tickets; /* gchar* -> TRUE, lens of this view */
    GHashTable *decided_origins; /* gchar* origin -> TRUE, pruned per snapshot */
};

/* Async callback context: owns its strings; root is a weak reference. */
typedef struct {
    GtkWidget *root; /* NULL after the root widget is finalized */
    guint64 generation;
    bw_client *client;
    GCancellable *cancellable; /* borrowed from the owning state slot */
    bw_conn_action action;
    gchar *origin;
    gchar *ticket;
    GPtrArray *accum;        /* history chain: bw_history_entry* copies */
    GPtrArray *grants_accum; /* grants paging chain: gchar* copies */
    guint scanned;
    guint offset;
} bw_op_ctx;

static void start_grants_fetch(bw_conn_state *state);
static void internal_refresh(bw_conn_state *state, gboolean manual);
static void render_all_sections(bw_conn_state *state);
static void render_reviews_section(bw_conn_state *state);

static gint64 bw_now_ms(void) {
    return (gint64)(g_get_real_time() / 1000);
}

static bw_conn_state *state_of(GtkWidget *widget) {
    if (widget == NULL)
        return NULL;
    return (bw_conn_state *)g_object_get_data(G_OBJECT(widget), "bw-conn-state");
}

static void bw_conn_ptr_array_free_full(GPtrArray *array, GDestroyNotify free_func) {
    guint i;
    if (array == NULL)
        return;
    /* All arrays freed here are plain (no element destructor) so this
     * manual loop is the single release path. Never pass arrays created
     * with g_ptr_array_new_with_free_func (double-free). */
    if (free_func != NULL) {
        for (i = 0; i < array->len; i++)
            free_func(g_ptr_array_index(array, i));
    }
    g_ptr_array_free(array, TRUE);
}

static void ctx_on_root_dead(gpointer data, GObject *object) {
    (void)object;
    ((bw_op_ctx *)data)->root = NULL;
}

static bw_op_ctx *ctx_new(GtkWidget *root, bw_conn_state *state) {
    bw_op_ctx *ctx = g_new0(bw_op_ctx, 1);
    ctx->root = root;
    ctx->generation = state != NULL ? state->generation : 0;
    ctx->client = state != NULL ? state->client : NULL;
    if (root != NULL)
        g_object_weak_ref(G_OBJECT(root), ctx_on_root_dead, ctx);
    return ctx;
}

static void ctx_free(bw_op_ctx *ctx) {
    if (ctx == NULL)
        return;
    if (ctx->root != NULL)
        g_object_weak_unref(G_OBJECT(ctx->root), ctx_on_root_dead, ctx);
    g_free(ctx->origin);
    g_free(ctx->ticket);
    if (ctx->accum != NULL)
        bw_conn_ptr_array_free_full(ctx->accum, (GDestroyNotify)bw_history_entry_free);
    if (ctx->grants_accum != NULL)
        bw_conn_ptr_array_free_full(ctx->grants_accum, g_free);
    g_free(ctx);
}

/* Returns the live state for a callback context, or NULL when the callback
 * must be dropped (widget destroyed, generation superseded, client swapped). */
static bw_conn_state *ctx_state(bw_op_ctx *ctx) {
    bw_conn_state *state;
    if (ctx == NULL || ctx->root == NULL)
        return NULL;
    state = state_of(ctx->root);
    if (state == NULL || state->generation != ctx->generation || state->client != ctx->client)
        return NULL;
    return state;
}

static void state_free(gpointer data) {
    bw_conn_state *state = (bw_conn_state *)data;
    if (state == NULL)
        return;
    if (state->pending != NULL)
        bw_conn_ptr_array_free_full(state->pending, (GDestroyNotify)bw_pending_origin_free);
    if (state->grants != NULL)
        bw_conn_ptr_array_free_full(state->grants, g_free);
    if (state->reviews != NULL)
        bw_conn_ptr_array_free_full(state->reviews, (GDestroyNotify)bw_review_free);
    if (state->decided_tickets != NULL)
        g_hash_table_destroy(state->decided_tickets);
    if (state->decided_origins != NULL)
        g_hash_table_destroy(state->decided_origins);
    g_free(state->selected_ticket);
    g_clear_object(&state->snapshot_cancel);
    g_clear_object(&state->grants_cancel);
    g_clear_object(&state->history_cancel);
    g_clear_object(&state->op_cancel);
    g_clear_object(&state->dialog_cancel);
    g_free(state);
}

static void cancel_cancellable(GCancellable *cancellable) {
    if (cancellable != NULL)
        g_cancellable_cancel(cancellable);
}

/* ---- small widget helpers ---- */

static void clear_children(GtkWidget *box) {
    GtkWidget *child;
    if (box == NULL)
        return;
    while ((child = gtk_widget_get_first_child(box)) != NULL)
        gtk_widget_unparent(child);
}

/* GtkListBox has an internal child widget, so rows must be removed through
 * the list box API rather than by unparenting its first child. */
static void clear_list_box(GtkWidget *list_box) {
    GtkListBoxRow *row;
    if (list_box == NULL)
        return;
    while ((row = gtk_list_box_get_row_at_index(GTK_LIST_BOX(list_box), 0)) != NULL)
        gtk_list_box_remove(GTK_LIST_BOX(list_box), GTK_WIDGET(row));
}

static GtkWidget *make_label(const gchar *text, gboolean mono, gboolean wrap, gboolean selectable,
                             gboolean bold) {
    GtkWidget *label = gtk_label_new(NULL);
    PangoAttrList *attrs = NULL;

    gtk_label_set_use_markup(GTK_LABEL(label), FALSE);
    gtk_label_set_xalign(GTK_LABEL(label), 0.0f);
    gtk_label_set_text(GTK_LABEL(label), text != NULL ? text : "");
    if (wrap) {
        gtk_label_set_wrap(GTK_LABEL(label), TRUE);
        gtk_label_set_wrap_mode(GTK_LABEL(label), PANGO_WRAP_WORD_CHAR);
    }
    gtk_label_set_selectable(GTK_LABEL(label), selectable);
    if (mono) {
        attrs = pango_attr_list_new();
        pango_attr_list_insert(
            attrs, pango_attr_font_desc_new(pango_font_description_from_string("monospace")));
    }
    if (bold) {
        if (attrs == NULL)
            attrs = pango_attr_list_new();
        pango_attr_list_insert(attrs, pango_attr_weight_new(PANGO_WEIGHT_BOLD));
    }
    if (attrs != NULL) {
        gtk_label_set_attributes(GTK_LABEL(label), attrs);
        pango_attr_list_unref(attrs);
    }
    return label;
}

static void set_accessible_label(GtkWidget *widget, const gchar *text) {
    gtk_accessible_update_property(GTK_ACCESSIBLE(widget), GTK_ACCESSIBLE_PROPERTY_LABEL, text, -1);
}

static void on_copy_button_clicked(GtkButton *button, gpointer user) {
    const gchar *text = (const gchar *)g_object_get_data(G_OBJECT(user), "bw-copy-text");
    GdkClipboard *clipboard;
    (void)button;
    if (text == NULL)
        return;
    clipboard = gtk_widget_get_clipboard(GTK_WIDGET(user));
    if (clipboard != NULL)
        gdk_clipboard_set_text(clipboard, text);
}

static GtkWidget *make_copy_button(const gchar *text) {
    GtkWidget *button = gtk_button_new_with_label("Copy");
    gtk_widget_set_tooltip_text(button, "Copy the full text");
    set_accessible_label(button, "Copy full text");
    g_object_set_data_full(G_OBJECT(button), "bw-copy-text", g_strdup(text != NULL ? text : ""),
                           g_free);
    g_signal_connect(button, "clicked", G_CALLBACK(on_copy_button_clicked), button);
    return button;
}

static void set_label_text_visible(GtkWidget *label, const gchar *text) {
    if (label == NULL)
        return;
    if (text == NULL || text[0] == '\0') {
        gtk_label_set_text(GTK_LABEL(label), "");
        gtk_widget_set_visible(label, FALSE);
    } else {
        gtk_label_set_text(GTK_LABEL(label), text);
        gtk_widget_set_visible(label, TRUE);
    }
}

static void set_status(bw_conn_state *state, const gchar *text) {
    set_label_text_visible(state->status_label, text);
}

static void set_snapshot_error(bw_conn_state *state, const gchar *text) {
    set_label_text_visible(state->snapshot_error_label, text);
}

static void set_outbox_error(bw_conn_state *state, const gchar *text) {
    set_label_text_visible(state->outbox_error_label, text);
}

static gchar *format_request_error(const gchar *what, const gchar *code, const gchar *message) {
    if (code != NULL && message != NULL)
        return g_strdup_printf("%s failed (%s): %s", what, code, message);
    if (message != NULL)
        return g_strdup_printf("%s failed: %s", what, message);
    if (code != NULL)
        return g_strdup_printf("%s failed (%s)", what, code);
    return g_strdup_printf("%s failed", what);
}

static gchar *format_time_secs(gint64 secs) {
    time_t when = (time_t)secs;
    struct tm *local = localtime(&when);
    char buffer[64];
    if (local == NULL)
        return g_strdup("Unknown");
    if (strftime(buffer, sizeof(buffer), "%Y-%m-%d %H:%M:%S %Z", local) == 0)
        return g_strdup("Unknown");
    return g_strdup(buffer);
}

static gchar *format_time_ms(gint64 ms) {
    if (ms < 0)
        return g_strdup("Unknown");
    return format_time_secs(ms / 1000);
}

static gchar *expiry_text(gint64 expires_at_ms, gint64 now_ms) {
    gchar *when;
    gchar *text;
    if (expires_at_ms < 0)
        return g_strdup("Unknown");
    when = format_time_ms(expires_at_ms);
    if (expires_at_ms <= now_ms)
        text = g_strdup_printf("Expired (%s)", when);
    else
        text = g_strdup_printf("%s", when);
    g_free(when);
    return text;
}

static gchar *fee_text(const bw_review *review) {
    gchar *sats;
    if (review == NULL || !review->fee_available)
        return g_strdup("Unknown");
    sats = bw_sats_format(review->fee);
    return sats != NULL ? sats : g_strdup("Unknown");
}

static const gchar *review_source_display(const bw_review *review) {
    if (review == NULL || review->source == NULL || review->source[0] == '\0')
        return "Unknown";
    if (strcmp(review->source, "operator") == 0)
        return "Local operator";
    if (strcmp(review->source, "dapp") == 0)
        return "dApp";
    return review->source;
}

static gboolean hash_contains(GHashTable *table, const gchar *key) {
    return table != NULL && key != NULL && g_hash_table_contains(table, key);
}

static void add_heading(GtkWidget *box, const gchar *text) {
    GtkWidget *label = make_label(text, FALSE, TRUE, FALSE, TRUE);
    gtk_box_append(GTK_BOX(box), label);
}

static void add_kv(GtkWidget *box, const gchar *key, const gchar *value, gboolean mono) {
    GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    GtkWidget *key_label = make_label(key, FALSE, FALSE, FALSE, FALSE);
    GtkWidget *value_label = make_label(value, mono, TRUE, TRUE, FALSE);
    gtk_widget_set_hexpand(value_label, TRUE);
    gtk_box_append(GTK_BOX(row), key_label);
    gtk_box_append(GTK_BOX(row), value_label);
    gtk_box_append(GTK_BOX(box), row);
}

static void add_kv_copy(GtkWidget *box, const gchar *key, const gchar *value) {
    GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    GtkWidget *key_label = make_label(key, FALSE, FALSE, FALSE, FALSE);
    GtkWidget *value_label = make_label(value, TRUE, TRUE, TRUE, FALSE);
    gtk_widget_set_hexpand(value_label, TRUE);
    gtk_box_append(GTK_BOX(row), key_label);
    gtk_box_append(GTK_BOX(row), value_label);
    if (value != NULL)
        gtk_box_append(GTK_BOX(row), make_copy_button(value));
    gtk_box_append(GTK_BOX(box), row);
}

static const gchar *not_loaded_text(bw_conn_state *state) {
    return state->client != NULL ? "Not loaded yet — press Refresh." : "Not connected.";
}

/* ---- deep-copy helpers for retained state ---- */

static bw_pending_origin *pending_dup(const bw_pending_origin *pending) {
    bw_pending_origin *copy;
    if (pending == NULL)
        return NULL;
    copy = g_new0(bw_pending_origin, 1);
    copy->origin = g_strdup(pending->origin);
    copy->expires_at_ms = pending->expires_at_ms;
    return copy;
}

static bw_review_output *review_output_dup(const bw_review_output *output) {
    bw_review_output *copy;
    if (output == NULL)
        return NULL;
    copy = g_new0(bw_review_output, 1);
    copy->satoshis_available = output->satoshis_available;
    copy->satoshis = output->satoshis;
    copy->script_hex = g_strdup(output->script_hex);
    copy->index = output->index;
    return copy;
}

static bw_review *review_dup(const bw_review *review) {
    bw_review *copy;
    guint i;
    if (review == NULL)
        return NULL;
    copy = g_new0(bw_review, 1);
    copy->ticket = g_strdup(review->ticket);
    copy->kind = g_strdup(review->kind);
    copy->origin = g_strdup(review->origin);
    copy->source = g_strdup(review->source);
    copy->fee_available = review->fee_available;
    copy->fee = review->fee;
    copy->no_send = review->no_send;
    copy->expires_at_ms = review->expires_at_ms;
    copy->import_txid = g_strdup(review->import_txid);
    if (review->outputs != NULL) {
        copy->outputs = g_ptr_array_new() /* plain; released by bw_review_free's manual loop */;
        for (i = 0; i < review->outputs->len; i++)
            g_ptr_array_add(
                copy->outputs,
                review_output_dup((const bw_review_output *)g_ptr_array_index(review->outputs, i)));
    }
    if (review->publications != NULL) {
        copy->publications = g_ptr_array_new(); /* plain; see outputs note above */
        for (i = 0; i < review->publications->len; i++)
            g_ptr_array_add(copy->publications,
                            g_strdup((const gchar *)g_ptr_array_index(review->publications, i)));
    }
    return copy;
}

static bw_history_entry *history_entry_dup(const bw_history_entry *entry) {
    bw_history_entry *copy;
    if (entry == NULL)
        return NULL;
    copy = g_new0(bw_history_entry, 1);
    copy->id = g_strdup(entry->id);
    copy->kind = g_strdup(entry->kind);
    copy->txid = g_strdup(entry->txid);
    copy->vout = entry->vout;
    copy->status = g_strdup(entry->status);
    copy->satoshis_available = entry->satoshis_available;
    copy->satoshis = entry->satoshis;
    copy->script_hex = g_strdup(entry->script_hex);
    copy->basket = g_strdup(entry->basket);
    copy->available = entry->available;
    copy->held = entry->held;
    copy->attempts = entry->attempts;
    copy->retry_available = entry->retry_available;
    copy->retry_at_unix = entry->retry_at_unix;
    copy->time_available = entry->time_available;
    copy->time_unix = entry->time_unix;
    copy->origin = g_strdup(entry->origin);
    copy->fee_available = entry->fee_available;
    copy->fee = entry->fee;
    return copy;
}

static gint find_review_index(bw_conn_state *state, const gchar *ticket) {
    guint i;
    if (state == NULL || state->reviews == NULL || ticket == NULL)
        return -1;
    for (i = 0; i < state->reviews->len; i++) {
        const bw_review *review = (const bw_review *)g_ptr_array_index(state->reviews, i);
        if (review != NULL && g_strcmp0(review->ticket, ticket) == 0)
            return (gint)i;
    }
    return -1;
}

/* ---- section rendering (from retained state copies) ---- */

static gboolean decision_sensitive(bw_conn_state *state) {
    return state->client != NULL && !state->op_inflight && !state->dialog_open;
}

static GtkWidget *make_action_button(bw_conn_state *state, const gchar *label,
                                     const gchar *accessible, gboolean destructive,
                                     bw_conn_action action, const gchar *origin,
                                     const gchar *ticket, gboolean sensitive) {
    GtkWidget *button = gtk_button_new_with_label(label);
    set_accessible_label(button, accessible);
    if (destructive)
        gtk_widget_add_css_class(button, "destructive-action");
    g_object_set_data(G_OBJECT(button), "bw-action", GUINT_TO_POINTER((guint)action));
    if (origin != NULL)
        g_object_set_data_full(G_OBJECT(button), "bw-origin", g_strdup(origin), g_free);
    if (ticket != NULL)
        g_object_set_data_full(G_OBJECT(button), "bw-ticket", g_strdup(ticket), g_free);
    gtk_widget_set_sensitive(button, sensitive);
    (void)state;
    /* The clicked handler is connected by the make_*_button wrappers. */
    return button;
}

static void render_placeholder(GtkWidget *box, const gchar *text) {
    GtkWidget *label = make_label(text, FALSE, TRUE, FALSE, FALSE);
    gtk_box_append(GTK_BOX(box), label);
}

static void on_origin_action_clicked(GtkButton *button, gpointer user);
static void on_review_action_clicked(GtkButton *button, gpointer user);

static GtkWidget *make_origin_button(bw_conn_state *state, const gchar *label,
                                     const gchar *accessible, gboolean destructive,
                                     bw_conn_action action, const gchar *origin,
                                     gboolean sensitive) {
    GtkWidget *button =
        make_action_button(state, label, accessible, destructive, action, origin, NULL, sensitive);
    g_signal_connect(button, "clicked", G_CALLBACK(on_origin_action_clicked), state->root);
    return button;
}

static GtkWidget *make_review_button(bw_conn_state *state, const gchar *label,
                                     const gchar *accessible, gboolean destructive,
                                     bw_conn_action action, const gchar *ticket,
                                     gboolean sensitive) {
    GtkWidget *button =
        make_action_button(state, label, accessible, destructive, action, NULL, ticket, sensitive);
    g_signal_connect(button, "clicked", G_CALLBACK(on_review_action_clicked), state->root);
    return button;
}

static void render_pending_section(bw_conn_state *state) {
    guint i;
    gint64 now = bw_now_ms();
    clear_children(state->pending_box);
    if (!state->has_snapshot) {
        render_placeholder(state->pending_box, not_loaded_text(state));
        return;
    }
    if (state->pending == NULL || state->pending->len == 0) {
        render_placeholder(state->pending_box, "No pending connection requests.");
        return;
    }
    for (i = 0; i < state->pending->len; i++) {
        const bw_pending_origin *pending =
            (const bw_pending_origin *)g_ptr_array_index(state->pending, i);
        const gchar *origin = pending != NULL && pending->origin != NULL ? pending->origin : "";
        gboolean expired =
            pending != NULL && pending->expires_at_ms >= 0 && pending->expires_at_ms <= now;
        gboolean sensitive =
            decision_sensitive(state) && !expired && !hash_contains(state->decided_origins, origin);
        gchar *expiry = expiry_text(pending != NULL ? pending->expires_at_ms : -1, now);
        gchar *expiry_label_text = g_strdup_printf("Expires: %s", expiry);
        gchar *approve_accessible =
            g_strdup_printf("Approve connection request for origin %s", origin);
        gchar *deny_accessible = g_strdup_printf("Deny connection request for origin %s", origin);
        GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
        GtkWidget *origin_label = make_label(origin, TRUE, TRUE, TRUE, FALSE);
        GtkWidget *expiry_label = make_label(expiry_label_text, FALSE, TRUE, FALSE, FALSE);
        gtk_widget_set_hexpand(origin_label, TRUE);
        gtk_box_append(GTK_BOX(row), origin_label);
        gtk_box_append(GTK_BOX(row), expiry_label);
        gtk_box_append(GTK_BOX(row), make_origin_button(state, "Approve", approve_accessible, FALSE,
                                                        BW_CONN_ACTION_GRANT, origin, sensitive));
        gtk_box_append(GTK_BOX(row), make_origin_button(state, "Deny", deny_accessible, TRUE,
                                                        BW_CONN_ACTION_DENY, origin, sensitive));
        gtk_box_append(GTK_BOX(state->pending_box), row);
        g_free(expiry);
        g_free(expiry_label_text);
        g_free(approve_accessible);
        g_free(deny_accessible);
    }
}

static void render_grants_section(bw_conn_state *state) {
    guint i;
    clear_children(state->grants_box);
    if (!state->has_snapshot) {
        render_placeholder(state->grants_box, not_loaded_text(state));
        return;
    }
    if (state->grants_truncated) {
        gchar *note =
            g_strdup_printf("Showing first %u of %u saved grants (wallet paged the "
                            "list)%s.",
                            state->grants != NULL ? state->grants->len : 0, state->grants_total,
                            state->grants_inflight ? " — loading the rest" : "");
        GtkWidget *note_label = gtk_label_new(note);
        gtk_label_set_xalign(GTK_LABEL(note_label), 0.0f);
        gtk_label_set_wrap(GTK_LABEL(note_label), TRUE);
        gtk_box_append(GTK_BOX(state->grants_box), note_label);
        g_free(note);
    }
    if (state->grants == NULL || state->grants->len == 0) {
        render_placeholder(state->grants_box, "No saved grants.");
        return;
    }
    for (i = 0; i < state->grants->len; i++) {
        const gchar *origin = (const gchar *)g_ptr_array_index(state->grants, i);
        gboolean sensitive = decision_sensitive(state) &&
                             !hash_contains(state->decided_origins, origin != NULL ? origin : "");
        gchar *accessible =
            g_strdup_printf("Revoke saved grant for origin %s", origin != NULL ? origin : "");
        GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
        GtkWidget *origin_label = make_label(origin, TRUE, TRUE, TRUE, FALSE);
        gtk_widget_set_hexpand(origin_label, TRUE);
        gtk_box_append(GTK_BOX(row), origin_label);
        gtk_box_append(GTK_BOX(row),
                       make_origin_button(state, "Revoke", accessible, TRUE, BW_CONN_ACTION_REVOKE,
                                          origin != NULL ? origin : "", sensitive));
        gtk_box_append(GTK_BOX(state->grants_box), row);
        g_free(accessible);
    }
}

static void render_review_detail(bw_conn_state *state, const bw_review *review,
                                 const gchar *placeholder) {
    clear_children(state->detail_box);
    state->approve_button = NULL;
    state->reject_button = NULL;
    if (review == NULL) {
        render_placeholder(state->detail_box,
                           placeholder != NULL ? placeholder : "Select a review to inspect it.");
        return;
    }
    {
        gint64 now = bw_now_ms();
        gboolean decided = hash_contains(state->decided_tickets, review->ticket);
        gboolean actionable = bw_connections_review_is_actionable(review, now);
        gboolean sensitive = decision_sensitive(state) && actionable && !decided;
        gchar *fee = fee_text(review);
        gchar *expiry = format_time_ms(review->expires_at_ms);
        gchar *title =
            g_strdup_printf("Review — %s", review->kind != NULL ? review->kind : "Unknown");
        gchar *approve_accessible = g_strdup_printf("Approve review ticket %s",
                                                    review->ticket != NULL ? review->ticket : "");
        gchar *reject_accessible = g_strdup_printf("Reject review ticket %s",
                                                   review->ticket != NULL ? review->ticket : "");
        GtkWidget *buttons = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
        guint i;

        add_heading(state->detail_box, title);
        add_kv(state->detail_box, "Ticket:", review->ticket, TRUE);
        add_kv(state->detail_box, "Kind:", review->kind, FALSE);
        add_kv(state->detail_box, "Source:", review_source_display(review), FALSE);
        add_kv(state->detail_box, "Origin:", review->origin, TRUE);
        add_kv(state->detail_box, "Fee (sats):", fee, TRUE);
        add_kv(state->detail_box, "No-send held:", review->no_send ? "Yes — held, not sent" : "No",
               FALSE);
        add_kv(state->detail_box, "Expiry:", expiry, FALSE);
        if (review->import_txid != NULL && review->import_txid[0] != '\0')
            add_kv_copy(state->detail_box, "Import TXID:", review->import_txid);
        if (decided)
            render_placeholder(state->detail_box,
                               "Decision recorded — awaiting updated wallet state.");
        else if (!actionable)
            render_placeholder(state->detail_box,
                               "This review is expired or has no ticket and cannot be decided.");

        add_heading(state->detail_box, "Publications:");
        if (review->publications == NULL || review->publications->len == 0) {
            render_placeholder(state->detail_box, "None on this review.");
        } else {
            for (i = 0; i < review->publications->len; i++) {
                const gchar *txid = (const gchar *)g_ptr_array_index(review->publications, i);
                GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
                GtkWidget *txid_label = make_label(txid, TRUE, TRUE, TRUE, FALSE);
                gtk_widget_set_hexpand(txid_label, TRUE);
                gtk_box_append(GTK_BOX(row), txid_label);
                if (txid != NULL)
                    gtk_box_append(GTK_BOX(row), make_copy_button(txid));
                gtk_box_append(GTK_BOX(state->detail_box), row);
            }
        }

        add_heading(state->detail_box, "Outputs (every output supplied by the wallet):");
        if (review->outputs == NULL || review->outputs->len == 0) {
            render_placeholder(state->detail_box, "None on this review.");
        } else {
            for (i = 0; i < review->outputs->len; i++) {
                const bw_review_output *output =
                    (const bw_review_output *)g_ptr_array_index(review->outputs, i);
                GtkWidget *block = gtk_box_new(GTK_ORIENTATION_VERTICAL, 2);
                gchar *heading;
                gchar *sats;
                if (output != NULL && output->index >= 0)
                    heading = g_strdup_printf("Output %" G_GUINT32_FORMAT " (index %" PRId64 "):",
                                              (guint32)(i + 1), output->index);
                else
                    heading = g_strdup_printf("Output %" G_GUINT32_FORMAT " (index Unknown):",
                                              (guint32)(i + 1));
                if (output != NULL && output->satoshis_available) {
                    gchar *amount = bw_sats_format(output->satoshis);
                    sats = g_strdup_printf("%s sats", amount != NULL ? amount : "Unknown");
                    g_free(amount);
                } else {
                    sats = g_strdup("Unknown");
                }
                add_heading(block, heading);
                add_kv(block, "Satoshis:", sats, TRUE);
                if (output != NULL && output->script_hex != NULL)
                    add_kv_copy(block, "Script:", output->script_hex);
                else
                    add_kv(block, "Script:", "Unknown", TRUE);
                gtk_box_append(GTK_BOX(state->detail_box), block);
                g_free(heading);
                g_free(sats);
            }
        }

        state->approve_button =
            make_review_button(state, "Approve review", approve_accessible, FALSE,
                               BW_CONN_ACTION_APPROVE_REVIEW, review->ticket, sensitive);
        state->reject_button =
            make_review_button(state, "Reject review", reject_accessible, TRUE,
                               BW_CONN_ACTION_REJECT_REVIEW, review->ticket, sensitive);
        gtk_box_append(GTK_BOX(buttons), state->approve_button);
        gtk_box_append(GTK_BOX(buttons), state->reject_button);
        gtk_box_append(GTK_BOX(state->detail_box), buttons);

        g_free(fee);
        g_free(expiry);
        g_free(title);
        g_free(approve_accessible);
        g_free(reject_accessible);
    }
}

static void on_reviews_row_selected(GtkListBox *list_box, GtkListBoxRow *row, gpointer user) {
    bw_conn_state *state = state_of(GTK_WIDGET(user));
    gpointer index_data;
    guint index;
    const bw_review *review;
    (void)list_box;
    if (state == NULL || row == NULL || state->building_reviews)
        return;
    index_data = g_object_get_data(G_OBJECT(row), "bw-review-index");
    if (index_data == NULL)
        return;
    index = GPOINTER_TO_UINT(index_data);
    if (state->reviews == NULL || index >= state->reviews->len)
        return;
    review = (const bw_review *)g_ptr_array_index(state->reviews, index);
    g_free(state->selected_ticket);
    state->selected_ticket = g_strdup(review != NULL ? review->ticket : NULL);
    render_review_detail(state, review, NULL);
}

static void render_reviews_section(bw_conn_state *state) {
    guint i;
    gint64 now = bw_now_ms();
    GtkListBoxRow *selected_row = NULL;
    gint selected_index = -1;

    state->building_reviews = TRUE;
    clear_list_box(state->reviews_list);
    if (!state->has_snapshot || state->reviews == NULL || state->reviews->len == 0) {
        GtkWidget *row = gtk_list_box_row_new();
        const gchar *text =
            !state->has_snapshot ? not_loaded_text(state) : "No pending native reviews.";
        GtkWidget *label = make_label(text, FALSE, TRUE, FALSE, FALSE);
        gtk_list_box_row_set_selectable(GTK_LIST_BOX_ROW(row), FALSE);
        gtk_list_box_row_set_child(GTK_LIST_BOX_ROW(row), label);
        gtk_list_box_append(GTK_LIST_BOX(state->reviews_list), row);
        state->building_reviews = FALSE;
        if (!state->has_snapshot)
            render_review_detail(state, NULL, not_loaded_text(state));
        else
            render_review_detail(state, NULL, "No pending native reviews.");
        return;
    }

    if (state->selected_ticket != NULL)
        selected_index = find_review_index(state, state->selected_ticket);

    for (i = 0; i < state->reviews->len; i++) {
        const bw_review *review = (const bw_review *)g_ptr_array_index(state->reviews, i);
        GtkWidget *row = gtk_list_box_row_new();
        GtkWidget *child = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
        gchar *fee = fee_text(review);
        const gchar *origin_display;
        gchar *suffix = g_strdup("");
        gchar *text;
        GtkWidget *label;
        if (review != NULL && review->source != NULL && strcmp(review->source, "operator") == 0)
            origin_display = "Local operator";
        else if (review != NULL && review->origin != NULL)
            origin_display = review->origin;
        else
            origin_display = "Unknown";
        if (review != NULL && hash_contains(state->decided_tickets, review->ticket)) {
            g_free(suffix);
            suffix = g_strdup(" · decision recorded");
        } else if (review != NULL && !bw_connections_review_is_actionable(review, now)) {
            g_free(suffix);
            suffix = g_strdup(" · expired or no ticket");
        }
        text = g_strdup_printf("%s · %s · %s · Fee: %s sats%s",
                               review != NULL && review->kind != NULL ? review->kind : "Unknown",
                               review_source_display(review), origin_display, fee, suffix);
        label = make_label(text, TRUE, TRUE, TRUE, FALSE);
        gtk_widget_set_hexpand(label, TRUE);
        gtk_box_append(GTK_BOX(child), label);
        gtk_list_box_row_set_child(GTK_LIST_BOX_ROW(row), child);
        g_object_set_data(G_OBJECT(row), "bw-review-index", GUINT_TO_POINTER(i));
        gtk_list_box_append(GTK_LIST_BOX(state->reviews_list), row);
        if ((gint)i == selected_index)
            selected_row = GTK_LIST_BOX_ROW(row);
        g_free(fee);
        g_free(suffix);
        g_free(text);
    }

    if (selected_row != NULL)
        gtk_list_box_select_row(GTK_LIST_BOX(state->reviews_list), GTK_LIST_BOX_ROW(selected_row));
    state->building_reviews = FALSE;

    if (selected_index >= 0 && (guint)selected_index < state->reviews->len)
        render_review_detail(
            state, (const bw_review *)g_ptr_array_index(state->reviews, (guint)selected_index),
            NULL);
    else
        render_review_detail(state, NULL, "Select a review to inspect it.");
}

static void render_all_sections(bw_conn_state *state) {
    render_pending_section(state);
    render_grants_section(state);
    render_reviews_section(state);
}

static void render_outbox_placeholder(bw_conn_state *state, const gchar *text) {
    clear_children(state->outbox_box);
    render_placeholder(state->outbox_box, text);
}

static void render_outbox_entries(bw_conn_state *state, GPtrArray *entries) {
    guint i;
    clear_children(state->outbox_box);
    if (entries == NULL || entries->len == 0) {
        render_placeholder(state->outbox_box,
                           "No outbox entries found in the first 600 history entries scanned.");
        return;
    }
    for (i = 0; i < entries->len; i++) {
        const bw_history_entry *entry = (const bw_history_entry *)g_ptr_array_index(entries, i);
        GtkWidget *block = gtk_box_new(GTK_ORIENTATION_VERTICAL, 2);
        gchar *retry;
        gchar *amount;
        gchar *meta;
        if (entry != NULL && entry->txid != NULL) {
            GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
            GtkWidget *txid_label = make_label(entry->txid, TRUE, TRUE, TRUE, FALSE);
            gtk_widget_set_hexpand(txid_label, TRUE);
            gtk_box_append(GTK_BOX(row), txid_label);
            gtk_box_append(GTK_BOX(row), make_copy_button(entry->txid));
            gtk_box_append(GTK_BOX(block), row);
        } else {
            add_kv(block, "TXID:", "Unknown", TRUE);
        }
        if (entry != NULL && entry->retry_available)
            retry = format_time_secs(entry->retry_at_unix);
        else
            retry = g_strdup("Unknown");
        if (entry != NULL && entry->satoshis_available) {
            gchar *sats = bw_sats_format(entry->satoshis);
            amount = g_strdup_printf("%s sats", sats != NULL ? sats : "Unknown");
            g_free(sats);
        } else {
            amount = g_strdup("Unknown");
        }
        meta = g_strdup_printf(
            "Status: %s · Attempts: %u · Retry: %s · Satoshis: %s",
            bw_connections_outbox_status_label(entry != NULL ? entry->status : NULL),
            entry != NULL ? entry->attempts : 0u, retry, amount);
        gtk_box_append(GTK_BOX(block), make_label(meta, FALSE, TRUE, TRUE, FALSE));
        gtk_box_append(GTK_BOX(state->outbox_box), block);
        g_free(retry);
        g_free(amount);
        g_free(meta);
    }
}

/* ---- confirmation dialog ---- */

static gchar *build_origin_dialog_detail(bw_conn_action action, const gchar *origin) {
    const gchar *verb;
    const gchar *explanation;
    switch (action) {
    case BW_CONN_ACTION_GRANT:
        verb = "Grant this exact origin?";
        explanation = "Approving grants this exact origin, scheme and port included. "
                      "No other origin is granted.";
        break;
    case BW_CONN_ACTION_DENY:
        verb = "Deny this connection request?";
        explanation = "Denying fails the currently pending connection request for this "
                      "exact origin.";
        break;
    case BW_CONN_ACTION_REVOKE:
        verb = "Revoke this saved grant?";
        explanation = "Revoking removes this exact origin from the saved grants.";
        break;
    default:
        verb = "Confirm this action?";
        explanation = "This applies to the exact origin shown.";
        break;
    }
    return g_strdup_printf("%s\n\nExact origin:\n%s\n\n%s", verb,
                           origin != NULL ? origin : "Unknown", explanation);
}

static gchar *build_review_summary(bw_conn_state *state, const bw_review *review) {
    GString *summary = g_string_new(NULL);
    gchar *fee = fee_text(review);
    gchar *expiry = format_time_ms(review != NULL ? review->expires_at_ms : -1);
    guint i;
    g_string_append_printf(summary, "Ticket: %s\n",
                           review != NULL && review->ticket != NULL ? review->ticket : "Unknown");
    g_string_append_printf(summary, "Kind: %s\n",
                           review != NULL && review->kind != NULL ? review->kind : "Unknown");
    g_string_append_printf(summary, "Source: %s\n", review_source_display(review));
    g_string_append_printf(summary, "Origin: %s\n",
                           review != NULL && review->origin != NULL ? review->origin : "Unknown");
    g_string_append_printf(summary, "Fee: %s sats\n", fee);
    g_string_append_printf(summary, "No-send held: %s\n",
                           review != NULL && review->no_send ? "Yes — held, not sent" : "No");
    g_string_append_printf(summary, "Expiry: %s\n", expiry);
    if (review != NULL && review->import_txid != NULL && review->import_txid[0] != '\0')
        g_string_append_printf(summary, "Import TXID: %s\n", review->import_txid);
    if (review != NULL && review->publications != NULL && review->publications->len > 0) {
        g_string_append_printf(summary, "Publications (%u):\n", review->publications->len);
        for (i = 0; i < review->publications->len; i++) {
            const gchar *txid = (const gchar *)g_ptr_array_index(review->publications, i);
            g_string_append_printf(summary, "  %s\n", txid != NULL ? txid : "Unknown");
        }
    }
    if (review != NULL && review->outputs != NULL && review->outputs->len > 0) {
        g_string_append_printf(summary, "Outputs (%u):\n", review->outputs->len);
        for (i = 0; i < review->outputs->len; i++) {
            const bw_review_output *output =
                (const bw_review_output *)g_ptr_array_index(review->outputs, i);
            gchar *sats;
            const gchar *index_text;
            gchar *index_value = NULL;
            if (output != NULL && output->satoshis_available) {
                gchar *amount = bw_sats_format(output->satoshis);
                sats = g_strdup_printf("%s sats", amount != NULL ? amount : "Unknown");
                g_free(amount);
            } else {
                sats = g_strdup("Unknown");
            }
            if (output != NULL && output->index >= 0) {
                index_value = g_strdup_printf("%" PRId64, output->index);
                index_text = index_value;
            } else {
                index_text = "Unknown";
            }
            g_string_append_printf(summary, "  Output %" G_GUINT32_FORMAT " (index %s): %s\n",
                                   (guint32)(i + 1), index_text, sats);
            g_string_append_printf(summary, "    Script: %s\n",
                                   output != NULL && output->script_hex != NULL ? output->script_hex
                                                                                : "Unknown");
            g_free(sats);
            g_free(index_value);
        }
    } else {
        g_string_append(summary, "Outputs: none on this review\n");
    }
    (void)state;
    g_free(fee);
    g_free(expiry);
    return g_string_free(summary, FALSE);
}

static const gchar *confirm_label_for(bw_conn_action action) {
    switch (action) {
    case BW_CONN_ACTION_GRANT:
        return "Approve";
    case BW_CONN_ACTION_DENY:
        return "Deny";
    case BW_CONN_ACTION_REVOKE:
        return "Revoke";
    case BW_CONN_ACTION_APPROVE_REVIEW:
        return "Approve";
    case BW_CONN_ACTION_REJECT_REVIEW:
        return "Reject";
    default:
        return "Confirm";
    }
}

static const gchar *dialog_title_for(bw_conn_action action) {
    switch (action) {
    case BW_CONN_ACTION_GRANT:
        return "Approve connection request";
    case BW_CONN_ACTION_DENY:
        return "Deny connection request";
    case BW_CONN_ACTION_REVOKE:
        return "Revoke saved grant";
    case BW_CONN_ACTION_APPROVE_REVIEW:
        return "Approve review";
    case BW_CONN_ACTION_REJECT_REVIEW:
        return "Reject review";
    default:
        return "Confirm action";
    }
}

static void perform_op(bw_conn_state *state, bw_conn_action action, const gchar *origin,
                       const gchar *ticket);

static void on_dialog_choose(GObject *source, GAsyncResult *result, gpointer user) {
    bw_op_ctx *ctx = (bw_op_ctx *)user;
    bw_conn_state *state = ctx_state(ctx);
    GError *error = NULL;
    gint button = gtk_alert_dialog_choose_finish(GTK_ALERT_DIALOG(source), result, &error);
    bw_conn_action action;
    gchar *origin;
    gchar *ticket;
    g_clear_error(&error);
    if (ctx == NULL)
        return;
    action = ctx->action;
    origin = g_strdup(ctx->origin);
    ticket = g_strdup(ctx->ticket);
    if (state != NULL)
        state->dialog_open = FALSE;
    ctx_free(ctx);
    if (state == NULL || button != 1) {
        g_free(origin);
        g_free(ticket);
        return;
    }
    perform_op(state, action, origin, ticket);
    g_free(origin);
    g_free(ticket);
}

static void open_confirm_dialog(bw_conn_state *state, bw_conn_action action, const gchar *origin,
                                const gchar *ticket) {
    GtkAlertDialog *dialog;
    const gchar *buttons[3];
    gchar *detail;
    bw_op_ctx *ctx;
    GtkWindow *parent;
    GtkRoot *root_window;

    if (state == NULL || state->dialog_open || state->client == NULL)
        return;
    if (action == BW_CONN_ACTION_APPROVE_REVIEW || action == BW_CONN_ACTION_REJECT_REVIEW) {
        gint index = find_review_index(state, ticket);
        const bw_review *review =
            index >= 0 ? (const bw_review *)g_ptr_array_index(state->reviews, (guint)index) : NULL;
        detail = review != NULL ? build_review_summary(state, review)
                                : g_strdup_printf("Ticket: %s\n\nThis ticket is no longer in the "
                                                  "loaded reviews; refresh before deciding.",
                                                  ticket != NULL ? ticket : "Unknown");
    } else {
        detail = build_origin_dialog_detail(action, origin);
    }

    dialog = gtk_alert_dialog_new("%s", dialog_title_for(action));
    gtk_alert_dialog_set_detail(dialog, detail);
    buttons[0] = "Cancel";
    buttons[1] = confirm_label_for(action);
    buttons[2] = NULL;
    gtk_alert_dialog_set_buttons(dialog, buttons);
    gtk_alert_dialog_set_default_button(dialog, 0); /* Cancel is the safe default */

    ctx = ctx_new(state->root, state);
    ctx->action = action;
    ctx->origin = g_strdup(origin);
    ctx->ticket = g_strdup(ticket);
    g_clear_object(&state->dialog_cancel);
    state->dialog_cancel = g_cancellable_new();
    ctx->cancellable = state->dialog_cancel;
    state->dialog_open = TRUE;

    root_window = gtk_widget_get_root(state->root);
    parent = root_window != NULL && GTK_IS_WINDOW(root_window) ? GTK_WINDOW(root_window) : NULL;
    gtk_alert_dialog_choose(dialog, parent, state->dialog_cancel, on_dialog_choose, ctx);
    g_object_unref(dialog);
    g_free(detail);
}

/* ---- button handlers ---- */

static void on_origin_action_clicked(GtkButton *button, gpointer user) {
    bw_conn_state *state = state_of(GTK_WIDGET(user));
    const gchar *origin;
    guint action_value;
    (void)button;
    if (state == NULL || state->client == NULL || state->op_inflight || state->dialog_open)
        return;
    origin = (const gchar *)g_object_get_data(G_OBJECT(button), "bw-origin");
    action_value = GPOINTER_TO_UINT(g_object_get_data(G_OBJECT(button), "bw-action"));
    if (origin == NULL || action_value == (guint)BW_CONN_ACTION_NONE)
        return;
    open_confirm_dialog(state, (bw_conn_action)action_value, origin, NULL);
}

static void on_review_action_clicked(GtkButton *button, gpointer user) {
    bw_conn_state *state = state_of(GTK_WIDGET(user));
    const gchar *ticket;
    guint action_value;
    gint index;
    const bw_review *review;
    (void)button;
    if (state == NULL || state->client == NULL || state->op_inflight || state->dialog_open)
        return;
    ticket = (const gchar *)g_object_get_data(G_OBJECT(button), "bw-ticket");
    action_value = GPOINTER_TO_UINT(g_object_get_data(G_OBJECT(button), "bw-action"));
    if (ticket == NULL || action_value == (guint)BW_CONN_ACTION_NONE)
        return;
    index = find_review_index(state, ticket);
    if (index < 0)
        return;
    review = (const bw_review *)g_ptr_array_index(state->reviews, (guint)index);
    if (!bw_connections_review_is_actionable(review, bw_now_ms()) ||
        hash_contains(state->decided_tickets, ticket))
        return;
    open_confirm_dialog(state, (bw_conn_action)action_value, NULL, ticket);
}

static void on_refresh_clicked(GtkButton *button, gpointer user) {
    (void)button;
    bw_connections_view_refresh(GTK_WIDGET(user));
}

/* ---- client operations ---- */

static void on_op_result(bw_client *client, gboolean ok, const gchar *code, const gchar *message,
                         const bw_op_result *result, gpointer user) {
    bw_op_ctx *ctx = (bw_op_ctx *)user;
    bw_conn_state *state = ctx_state(ctx);
    bw_conn_action action;
    gchar *origin;
    gchar *ticket;
    gchar *success_text = NULL;
    gchar *error_text = NULL;
    (void)client;
    if (state == NULL) {
        bw_op_result_free((bw_op_result *)result);
        ctx_free(ctx);
        return;
    }
    state->op_inflight = FALSE;
    action = ctx->action;
    origin = g_strdup(ctx->origin);
    ticket = g_strdup(ctx->ticket);

    if (ok) {
        switch (action) {
        case BW_CONN_ACTION_GRANT:
            success_text =
                g_strdup_printf("Origin granted: %s", origin != NULL ? origin : "Unknown");
            break;
        case BW_CONN_ACTION_DENY:
            success_text = g_strdup_printf("Connection request denied: %s",
                                           origin != NULL ? origin : "Unknown");
            break;
        case BW_CONN_ACTION_REVOKE:
            success_text =
                g_strdup_printf("Grant revoked: %s", origin != NULL ? origin : "Unknown");
            break;
        case BW_CONN_ACTION_APPROVE_REVIEW:
            if (result != NULL && result->txid != NULL)
                success_text = g_strdup_printf("Review approved. TXID: %s", result->txid);
            else
                success_text = g_strdup_printf("Decision recorded for ticket %s",
                                               ticket != NULL ? ticket : "Unknown");
            break;
        case BW_CONN_ACTION_REJECT_REVIEW:
            success_text =
                g_strdup_printf("Review rejected: ticket %s", ticket != NULL ? ticket : "Unknown");
            break;
        default:
            success_text = g_strdup("Decision recorded.");
            break;
        }
        set_status(state, success_text);
    } else {
        if (code != NULL && strcmp(code, "stale_review") == 0) {
            error_text = g_strdup_printf(
                "Stale review — ticket %s is no longer live. Refreshing wallet state.",
                ticket != NULL ? ticket : "Unknown");
        } else {
            error_text = format_request_error("Decision", code, message);
        }
        set_status(state, error_text);
        /* Origin decisions that the endpoint rejected are safe to offer
         * again after the re-fetch renders fresh state. Review tickets are
         * never re-offered locally after a decision click. */
        if (action != BW_CONN_ACTION_APPROVE_REVIEW && action != BW_CONN_ACTION_REJECT_REVIEW &&
            origin != NULL)
            g_hash_table_remove(state->decided_origins, origin);
    }

    bw_op_result_free((bw_op_result *)result);
    ctx_free(ctx);
    g_free(success_text);
    g_free(error_text);
    g_free(origin);
    g_free(ticket);
    internal_refresh(state, FALSE);
}

static void perform_op(bw_conn_state *state, bw_conn_action action, const gchar *origin,
                       const gchar *ticket) {
    bw_op_ctx *ctx;
    if (state == NULL || state->client == NULL || state->op_inflight)
        return;
    ctx = ctx_new(state->root, state);
    ctx->action = action;
    ctx->origin = g_strdup(origin);
    ctx->ticket = g_strdup(ticket);
    g_clear_object(&state->op_cancel);
    state->op_cancel = g_cancellable_new();
    ctx->cancellable = state->op_cancel;
    state->op_inflight = TRUE;

    /* Never re-offer the decided origin/ticket locally: disable it now and
     * let the post-decision re-fetch replace the row. */
    if (action == BW_CONN_ACTION_APPROVE_REVIEW || action == BW_CONN_ACTION_REJECT_REVIEW) {
        if (ticket != NULL)
            g_hash_table_insert(state->decided_tickets, g_strdup(ticket), GINT_TO_POINTER(1));
        render_reviews_section(state);
    } else {
        if (origin != NULL)
            g_hash_table_insert(state->decided_origins, g_strdup(origin), GINT_TO_POINTER(1));
        render_pending_section(state);
        render_grants_section(state);
    }

    switch (action) {
    case BW_CONN_ACTION_GRANT:
        bw_client_grant(state->client, state->op_cancel, origin, on_op_result, ctx);
        break;
    case BW_CONN_ACTION_DENY:
        bw_client_deny_origin(state->client, state->op_cancel, origin, on_op_result, ctx);
        break;
    case BW_CONN_ACTION_REVOKE:
        bw_client_revoke(state->client, state->op_cancel, origin, on_op_result, ctx);
        break;
    case BW_CONN_ACTION_APPROVE_REVIEW:
        bw_client_approve_review(state->client, state->op_cancel, ticket, on_op_result, ctx);
        break;
    case BW_CONN_ACTION_REJECT_REVIEW:
        bw_client_reject_review(state->client, state->op_cancel, ticket, on_op_result, ctx);
        break;
    default:
        state->op_inflight = FALSE;
        ctx_free(ctx);
        break;
    }
}

/* ---- snapshot fetch ---- */

static void prune_decided_origins(bw_conn_state *state) {
    GList *keys;
    GList *node;
    if (state->decided_origins == NULL)
        return;
    keys = g_hash_table_get_keys(state->decided_origins);
    for (node = keys; node != NULL; node = node->next) {
        gchar *origin = g_strdup((const gchar *)node->data);
        gboolean present = FALSE;
        guint i;
        if (state->pending != NULL) {
            for (i = 0; !present && i < state->pending->len; i++) {
                const bw_pending_origin *pending =
                    (const bw_pending_origin *)g_ptr_array_index(state->pending, i);
                present = pending != NULL && bw_connections_origin_equal(pending->origin, origin);
            }
        }
        if (!present && state->grants != NULL) {
            for (i = 0; !present && i < state->grants->len; i++) {
                const gchar *grant = (const gchar *)g_ptr_array_index(state->grants, i);
                present = bw_connections_origin_equal(grant, origin);
            }
        }
        if (!present)
            g_hash_table_remove(state->decided_origins, origin);
        g_free(origin);
    }
    g_list_free(keys);
}

static void start_outbox_fetch(bw_conn_state *state);

/* A periodic poll must not restart a long page fetch on every tick. */
static gboolean same_grants_page(const bw_conn_state *state, const bw_snapshot *snapshot) {
    if (!snapshot->grants_truncated || state->grants_total != snapshot->grants_total ||
        state->grants == NULL || snapshot->grants == NULL ||
        state->grants->len != snapshot->grants->len)
        return FALSE;
    for (guint i = 0; i < state->grants->len; i++)
        if (g_strcmp0(g_ptr_array_index(state->grants, i),
                      g_ptr_array_index(snapshot->grants, i)) != 0)
            return FALSE;
    return TRUE;
}

void bw_connections_view_apply_snapshot(GtkWidget *view, const bw_snapshot *snapshot,
                                        gboolean refresh_outbox) {
    bw_conn_state *state = state_of(view);
    guint i;
    if (state == NULL || snapshot == NULL ||
        (state->has_snapshot && snapshot->generated_at_ms < state->last_snapshot_ms))
        return;
    state->last_snapshot_ms = snapshot->generated_at_ms;
    if (state->grants_inflight && !same_grants_page(state, snapshot)) {
        GCancellable *previous = g_steal_pointer(&state->grants_cancel);
        state->grants_inflight = FALSE;
        cancel_cancellable(previous);
        g_clear_object(&previous);
    }
    if (state->pending != NULL)
        bw_conn_ptr_array_free_full(state->pending, (GDestroyNotify)bw_pending_origin_free);
    state->pending = g_ptr_array_new() /* plain; freed via bw_conn_ptr_array_free_full */;
    if (snapshot->pending_origins != NULL) {
        for (i = 0; i < snapshot->pending_origins->len; i++) {
            bw_pending_origin *copy = pending_dup(
                (const bw_pending_origin *)g_ptr_array_index(snapshot->pending_origins, i));
            if (copy != NULL)
                g_ptr_array_add(state->pending, copy);
        }
    }
    if (state->grants != NULL)
        bw_conn_ptr_array_free_full(state->grants, g_free);
    state->grants = g_ptr_array_new(); /* plain; freed via bw_conn_ptr_array_free_full */
    if (snapshot->grants != NULL) {
        for (i = 0; i < snapshot->grants->len; i++)
            g_ptr_array_add(state->grants,
                            g_strdup((const gchar *)g_ptr_array_index(snapshot->grants, i)));
    }
    if (state->reviews != NULL)
        bw_conn_ptr_array_free_full(state->reviews, (GDestroyNotify)bw_review_free);
    state->reviews = g_ptr_array_new() /* plain; freed via bw_conn_ptr_array_free_full */;
    if (snapshot->reviews != NULL) {
        for (i = 0; i < snapshot->reviews->len; i++) {
            bw_review *copy =
                review_dup((const bw_review *)g_ptr_array_index(snapshot->reviews, i));
            if (copy != NULL)
                g_ptr_array_add(state->reviews, copy);
        }
    }
    state->grants_total = snapshot->grants_total;
    state->grants_truncated = snapshot->grants_truncated;
    state->has_snapshot = TRUE;
    if (state->selected_ticket != NULL && find_review_index(state, state->selected_ticket) < 0) {
        g_free(state->selected_ticket);
        state->selected_ticket = NULL;
    }
    prune_decided_origins(state);
    set_snapshot_error(state, NULL);
    render_all_sections(state);
    /* Paged grants: fetch the remaining pages into the same section
     * instead of leaving the first page looking complete. */
    start_grants_fetch(state);
    if (refresh_outbox)
        start_outbox_fetch(state);
}

static void on_snapshot(bw_client *client, gboolean ok, const gchar *code, const gchar *message,
                        const bw_snapshot *snapshot, gpointer user) {
    bw_op_ctx *ctx = (bw_op_ctx *)user;
    bw_conn_state *state = ctx_state(ctx);
    (void)client;
    if (state == NULL) {
        bw_snapshot_free((bw_snapshot *)snapshot);
        ctx_free(ctx);
        return;
    }
    state->snapshot_inflight = FALSE;
    if (!ok || snapshot == NULL) {
        gchar *error = format_request_error("Snapshot", code, message);
        set_snapshot_error(state, error); /* last good sections stay rendered */
        g_free(error);
        bw_snapshot_free((bw_snapshot *)snapshot);
        ctx_free(ctx);
        return;
    }

    bw_connections_view_apply_snapshot(state->root, snapshot, FALSE);

    bw_snapshot_free((bw_snapshot *)snapshot);
    ctx_free(ctx);
}

/* ---- paged grants fetch (snapshot grants may be byte-budget truncated) ---- */

static void on_grants_page(bw_client *client, gboolean ok, const gchar *code, const gchar *message,
                           const bw_grants_page *page, gpointer user) {
    bw_op_ctx *ctx = (bw_op_ctx *)user;
    bw_conn_state *state = ctx_state(ctx);
    guint i;
    (void)client;
    (void)code;
    (void)message;
    if (state == NULL || ctx->cancellable != state->grants_cancel) {
        bw_grants_page_free((bw_grants_page *)page);
        ctx_free(ctx);
        return;
    }
    if (!ok || page == NULL) {
        state->grants_inflight = FALSE; /* snapshot first page stays shown */
        bw_grants_page_free((bw_grants_page *)page);
        ctx_free(ctx);
        return;
    }
    if (ctx->grants_accum == NULL)
        ctx->grants_accum = g_ptr_array_new();
    if (page->grants != NULL) {
        for (i = 0; i < page->grants->len; i++)
            g_ptr_array_add(ctx->grants_accum,
                            g_strdup((const gchar *)g_ptr_array_index(page->grants, i)));
    }
    gboolean more = page->truncated && page->grants != NULL && page->grants->len > 0 &&
                    ctx->grants_accum->len < page->total && ctx->grants_accum->len < 20000;
    guint total = page->total;
    bw_grants_page_free((bw_grants_page *)page);
    if (more) {
        bw_op_ctx *next = ctx_new(state->root, state);
        next->grants_accum = g_steal_pointer(&ctx->grants_accum);
        g_clear_object(&state->grants_cancel);
        state->grants_cancel = g_cancellable_new();
        next->cancellable = state->grants_cancel;
        guint offset = next->grants_accum->len;
        ctx_free(ctx);
        bw_client_grants(state->client, state->grants_cancel, offset, 500, on_grants_page, next);
        return;
    }
    state->grants_inflight = FALSE;
    if (ctx->grants_accum != NULL) {
        if (state->grants != NULL)
            bw_conn_ptr_array_free_full(state->grants, g_free);
        state->grants = g_steal_pointer(&ctx->grants_accum);
    }
    state->grants_total = total;
    state->grants_truncated = FALSE;
    render_grants_section(state);
    ctx_free(ctx);
}

static void start_grants_fetch(bw_conn_state *state) {
    bw_op_ctx *ctx;
    guint i;
    if (state == NULL || state->client == NULL || state->grants_inflight ||
        !state->grants_truncated)
        return;
    ctx = ctx_new(state->root, state);
    ctx->grants_accum = g_ptr_array_new();
    if (state->grants != NULL) {
        for (i = 0; i < state->grants->len; i++)
            g_ptr_array_add(ctx->grants_accum,
                            g_strdup((const gchar *)g_ptr_array_index(state->grants, i)));
    }
    g_clear_object(&state->grants_cancel);
    state->grants_cancel = g_cancellable_new();
    ctx->cancellable = state->grants_cancel;
    state->grants_inflight = TRUE;
    bw_client_grants(state->client, state->grants_cancel, ctx->grants_accum->len, 500,
                     on_grants_page, ctx);
}

static void start_snapshot_fetch(bw_conn_state *state) {
    bw_op_ctx *ctx;
    if (state == NULL || state->client == NULL || state->snapshot_inflight)
        return;
    ctx = ctx_new(state->root, state);
    g_clear_object(&state->snapshot_cancel);
    state->snapshot_cancel = g_cancellable_new();
    ctx->cancellable = state->snapshot_cancel;
    state->snapshot_inflight = TRUE;
    bw_client_snapshot(state->client, state->snapshot_cancel, on_snapshot, ctx);
    /* A synchronous client may already have run (and freed) ctx. */
}

/* ---- outbox fetch (history has no kind filter; scan bounded pages) ---- */


static void on_history_page(bw_client *client, gboolean ok, const gchar *code, const gchar *message,
                            const bw_history_page *page, gpointer user) {
    bw_op_ctx *ctx = (bw_op_ctx *)user;
    bw_conn_state *state = ctx_state(ctx);
    guint page_len = 0;
    guint scanned = 0;
    guint offset = 0;
    guint total = 0;
    gboolean more = FALSE;
    guint i;
    (void)client;
    if (state == NULL) {
        bw_history_page_free((bw_history_page *)page);
        ctx_free(ctx);
        return;
    }
    if (!ok || page == NULL) {
        gchar *error = format_request_error("Outbox history", code, message);
        state->history_inflight = FALSE;
        set_outbox_error(state, error); /* previously rendered rows stay */
        g_free(error);
        bw_history_page_free((bw_history_page *)page);
        ctx_free(ctx);
        return;
    }

    if (page->entries != NULL)
        page_len = page->entries->len;
    scanned = ctx->scanned + page_len;
    offset = ctx->offset;
    total = page->total;
    if (ctx->accum == NULL)
        ctx->accum = g_ptr_array_new() /* plain; freed via bw_conn_ptr_array_free_full */;
    if (page->entries != NULL) {
        for (i = 0; i < page->entries->len; i++) {
            const bw_history_entry *entry =
                (const bw_history_entry *)g_ptr_array_index(page->entries, i);
            if (bw_connections_entry_is_outbox(entry)) {
                bw_history_entry *copy = history_entry_dup(entry);
                if (copy != NULL)
                    g_ptr_array_add(ctx->accum, copy);
            }
        }
    }
    more = page_len >= BW_CONN_OUTBOX_PAGE_SIZE && scanned < BW_CONN_OUTBOX_MAX_SCANNED &&
           (total == 0 || offset + page_len < total);
    bw_history_page_free((bw_history_page *)page);

    if (more) {
        bw_op_ctx *next = ctx_new(state->root, state);
        next->accum = g_steal_pointer(&ctx->accum);
        next->scanned = scanned;
        next->offset = offset + page_len;
        g_clear_object(&state->history_cancel);
        state->history_cancel = g_cancellable_new();
        next->cancellable = state->history_cancel;
        ctx_free(ctx);
        /* state->history_inflight stays TRUE across the chain. */
        bw_client_history(state->client, state->history_cancel, next->offset,
                          BW_CONN_OUTBOX_PAGE_SIZE, NULL, NULL, on_history_page, next);
        return;
    }

    state->history_inflight = FALSE;
    set_outbox_error(state, NULL);
    render_outbox_entries(state, ctx->accum);
    ctx_free(ctx);
}

static void start_outbox_fetch(bw_conn_state *state) {
    bw_op_ctx *ctx;
    if (state == NULL || state->client == NULL || state->history_inflight)
        return;
    ctx = ctx_new(state->root, state);
    ctx->accum = g_ptr_array_new() /* plain; freed via bw_conn_ptr_array_free_full */;
    ctx->scanned = 0;
    ctx->offset = 0;
    g_clear_object(&state->history_cancel);
    state->history_cancel = g_cancellable_new();
    ctx->cancellable = state->history_cancel;
    state->history_inflight = TRUE;
    bw_client_history(state->client, state->history_cancel, 0, BW_CONN_OUTBOX_PAGE_SIZE, NULL, NULL,
                      on_history_page, ctx);
    /* A synchronous client may already have chained/freed ctx. */
}

static void internal_refresh(bw_conn_state *state, gboolean manual) {
    if (state == NULL)
        return;
    if (manual && state->decided_origins != NULL)
        g_hash_table_remove_all(state->decided_origins);
    if (state->client == NULL) {
        set_snapshot_error(state, "Not connected.");
        set_outbox_error(state, "Not connected.");
        set_status(state, "Not connected.");
        return;
    }
    start_snapshot_fetch(state);
    start_outbox_fetch(state);
}

/* ---- view lifecycle ---- */

static void on_root_destroy(GtkWidget *widget, gpointer user) {
    bw_conn_state *state = (bw_conn_state *)user;
    (void)widget;
    if (state == NULL)
        return;
    state->generation++;
    cancel_cancellable(state->snapshot_cancel);
    cancel_cancellable(state->grants_cancel);
    state->grants_inflight = FALSE;
    cancel_cancellable(state->history_cancel);
    cancel_cancellable(state->op_cancel);
    cancel_cancellable(state->dialog_cancel);
    state->snapshot_inflight = FALSE;
    state->history_inflight = FALSE;
    state->op_inflight = FALSE;
    state->dialog_open = FALSE;
    state->root = NULL;
}

static GtkWidget *make_refresh_button(bw_conn_state *state, const gchar *accessible) {
    GtkWidget *button = gtk_button_new_with_label("Refresh");
    set_accessible_label(button, accessible);
    g_signal_connect(button, "clicked", G_CALLBACK(on_refresh_clicked), state->root);
    return button;
}

GtkWidget *bw_connections_view_new(bw_client *client) {
    bw_conn_state *state = g_new0(bw_conn_state, 1);
    GtkWidget *root;
    GtkWidget *scrolled;
    GtkWidget *content;
    GtkWidget *connections_expander;
    GtkWidget *connections_box;
    GtkWidget *reviews_expander;
    GtkWidget *reviews_box;
    GtkWidget *outbox_expander;
    GtkWidget *outbox_box;

    state->client = client;
    state->generation = 1;
    state->decided_tickets = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
    state->decided_origins = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);

    root = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    state->root = root;
    g_object_set_data_full(G_OBJECT(root), "bw-conn-state", state, state_free);
    g_signal_connect(root, "destroy", G_CALLBACK(on_root_destroy), state);

    {
        GtkWidget *heading = make_label("Connections, Reviews & Outbox", FALSE, FALSE, FALSE, TRUE);
        gtk_box_append(GTK_BOX(root), heading);
    }
    state->status_label =
        make_label(client != NULL ? "Not loaded — press Refresh." : "Not connected.", FALSE, TRUE,
                   TRUE, FALSE);
    gtk_box_append(GTK_BOX(root), state->status_label);

    scrolled = gtk_scrolled_window_new();
    gtk_widget_set_vexpand(scrolled, TRUE);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scrolled), GTK_POLICY_NEVER,
                                   GTK_POLICY_AUTOMATIC);
    gtk_box_append(GTK_BOX(root), scrolled);

    content = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
    gtk_widget_set_margin_start(content, 8);
    gtk_widget_set_margin_end(content, 8);
    gtk_widget_set_margin_top(content, 8);
    gtk_widget_set_margin_bottom(content, 8);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scrolled), content);

    /* Connections section: pending requests + saved grants. */
    connections_expander = gtk_expander_new("Connections");
    gtk_expander_set_expanded(GTK_EXPANDER(connections_expander), TRUE);
    connections_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    gtk_expander_set_child(GTK_EXPANDER(connections_expander), connections_box);
    gtk_box_append(GTK_BOX(content), connections_expander);

    {
        GtkWidget *refresh_row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
        gtk_box_append(GTK_BOX(refresh_row),
                       make_refresh_button(state, "Refresh connections and reviews"));
        gtk_box_append(GTK_BOX(connections_box), refresh_row);
    }
    state->snapshot_error_label = make_label(NULL, FALSE, TRUE, TRUE, FALSE);
    gtk_widget_set_visible(state->snapshot_error_label, FALSE);
    gtk_box_append(GTK_BOX(connections_box), state->snapshot_error_label);
    add_heading(connections_box, "Connection requests");
    state->pending_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    gtk_box_append(GTK_BOX(connections_box), state->pending_box);
    gtk_box_append(GTK_BOX(connections_box), gtk_separator_new(GTK_ORIENTATION_HORIZONTAL));
    add_heading(connections_box, "Saved grants");
    state->grants_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    gtk_box_append(GTK_BOX(connections_box), state->grants_box);

    /* Reviews section: ticket list + exact detail panel. */
    reviews_expander = gtk_expander_new("Native reviews");
    gtk_expander_set_expanded(GTK_EXPANDER(reviews_expander), TRUE);
    reviews_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    gtk_expander_set_child(GTK_EXPANDER(reviews_expander), reviews_box);
    gtk_box_append(GTK_BOX(content), reviews_expander);
    {
        GtkWidget *refresh_row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
        gtk_box_append(GTK_BOX(refresh_row), make_refresh_button(state, "Refresh reviews"));
        gtk_box_append(GTK_BOX(reviews_box), refresh_row);
    }
    state->reviews_list = gtk_list_box_new();
    gtk_list_box_set_selection_mode(GTK_LIST_BOX(state->reviews_list), GTK_SELECTION_SINGLE);
    g_signal_connect(state->reviews_list, "row-selected", G_CALLBACK(on_reviews_row_selected),
                     root);
    gtk_box_append(GTK_BOX(reviews_box), state->reviews_list);
    add_heading(reviews_box, "Review details");
    state->detail_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4);
    gtk_box_append(GTK_BOX(reviews_box), state->detail_box);

    /* Outbox section: bounded history scan filtered to outbox records. */
    outbox_expander = gtk_expander_new("Outbox");
    gtk_expander_set_expanded(GTK_EXPANDER(outbox_expander), TRUE);
    outbox_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    gtk_expander_set_child(GTK_EXPANDER(outbox_expander), outbox_box);
    gtk_box_append(GTK_BOX(content), outbox_expander);
    {
        GtkWidget *note =
            make_label("Showing outbox records from the first 600 history entries scanned "
                       "(3 pages of 200). Submitted means acknowledged by the broadcaster, "
                       "not confirmed on chain.",
                       FALSE, TRUE, FALSE, FALSE);
        GtkWidget *refresh_row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
        gtk_box_append(GTK_BOX(outbox_box), note);
        gtk_box_append(GTK_BOX(refresh_row), make_refresh_button(state, "Refresh outbox"));
        gtk_box_append(GTK_BOX(outbox_box), refresh_row);
    }
    state->outbox_error_label = make_label(NULL, FALSE, TRUE, TRUE, FALSE);
    gtk_widget_set_visible(state->outbox_error_label, FALSE);
    gtk_box_append(GTK_BOX(outbox_box), state->outbox_error_label);
    state->outbox_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    gtk_box_append(GTK_BOX(outbox_box), state->outbox_box);

    render_all_sections(state);
    render_outbox_placeholder(state, not_loaded_text(state));
    return root;
}

void bw_connections_view_set_client(GtkWidget *view, bw_client *client) {
    bw_conn_state *state = state_of(view);
    gboolean changed;
    if (state == NULL)
        return;
    changed = state->client != client;
    state->generation++;
    cancel_cancellable(state->snapshot_cancel);
    cancel_cancellable(state->grants_cancel);
    state->grants_inflight = FALSE;
    cancel_cancellable(state->history_cancel);
    cancel_cancellable(state->op_cancel);
    cancel_cancellable(state->dialog_cancel);
    state->snapshot_inflight = FALSE;
    state->history_inflight = FALSE;
    state->op_inflight = FALSE;
    state->dialog_open = FALSE;
    state->client = client;

    if (changed) {
        /* Never show one profile's grants/reviews under another client. */
        if (state->pending != NULL)
            bw_conn_ptr_array_free_full(state->pending, (GDestroyNotify)bw_pending_origin_free);
        state->pending = NULL;
        if (state->grants != NULL)
            bw_conn_ptr_array_free_full(state->grants, g_free);
        state->grants = NULL;
        state->grants_total = 0;
        state->grants_truncated = FALSE;
        if (state->reviews != NULL)
            bw_conn_ptr_array_free_full(state->reviews, (GDestroyNotify)bw_review_free);
        state->reviews = NULL;
        state->has_snapshot = FALSE;
        g_free(state->selected_ticket);
        state->selected_ticket = NULL;
        g_hash_table_remove_all(state->decided_tickets);
        g_hash_table_remove_all(state->decided_origins);
        set_snapshot_error(state, NULL);
        set_outbox_error(state, NULL);
        render_outbox_placeholder(state, not_loaded_text(state));
    }
    render_all_sections(state);
    if (client == NULL) {
        set_status(state, state->has_snapshot ? "Not connected — showing last loaded data."
                                              : "Not connected.");
        if (state->has_snapshot)
            set_snapshot_error(state, "Not connected — showing last loaded data.");
        else
            set_snapshot_error(state, "Not connected.");
    } else if (changed) {
        set_status(state, "Not loaded — press Refresh.");
    }
}

void bw_connections_view_refresh(GtkWidget *view) {
    bw_conn_state *state = state_of(view);
    if (state == NULL)
        return;
    internal_refresh(state, TRUE);
}
