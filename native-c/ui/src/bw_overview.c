/* BendBSV desktop wallet UI — overview: balances, health, freshness and
 * coalesced refresh (lane 5, bsv-c8yt.4.3.5).
 *
 * The wallet endpoint (via bw_client) is the sole authority for balances
 * and health. This view only renders snapshot-derived plain-text strings:
 * unavailable balances render as "Unknown" (never a fabricated zero) and
 * a real zero renders as "0". Failed, stale-instance, or older snapshots
 * never overwrite the last good values for the bound instance.
 */
#include "bw_snapshot_views.h"

#include <string.h>

/* ------------------------------------------------------------------ */
/* Pure helpers (non-static so lane 10 / the lead can extern-declare   */
/* and test them without a display).                                  */
/* ------------------------------------------------------------------ */

gchar *bw_overview_format_sats(guint64 sats) {
    gchar *digits = g_strdup_printf("%" G_GUINT64_FORMAT, sats);
    gsize len = strlen(digits);
    GString *out = g_string_sized_new(len + (len / 3) + 1);
    gsize first = len % 3;

    if (first == 0)
        first = 3;
    if (first > 0)
        g_string_append_len(out, digits, first);
    for (gsize i = first; i < len; i += 3) {
        g_string_append_c(out, ',');
        g_string_append_len(out, digits + i, 3);
    }
    g_free(digits);
    return g_string_free(out, FALSE);
}

gchar *bw_overview_balance_text(gboolean available, guint64 sats) {
    if (!available)
        return g_strdup("Unknown");
    return bw_overview_format_sats(sats);
}

gchar *bw_overview_output_count_text(gboolean balances_available, guint output_count) {
    if (!balances_available)
        return g_strdup("Unknown");
    return g_strdup_printf("%u", output_count);
}

gchar *bw_overview_format_time_ms(gint64 ms) {
    if (ms < 0)
        return g_strdup("Unknown");
    GDateTime *dt = g_date_time_new_from_unix_local((gint64)(ms / 1000));
    if (dt == NULL)
        return g_strdup("Unknown");
    gchar *text = g_date_time_format(dt, "%Y-%m-%d %H:%M:%S");
    g_date_time_unref(dt);
    return text != NULL ? text : g_strdup("Unknown");
}

gchar *bw_overview_short_id(const gchar *id) {
    if (id == NULL || id[0] == '\0')
        return g_strdup("Unknown");
    if (strlen(id) <= 8)
        return g_strdup(id);
    GString *out = g_string_sized_new(16);
    g_string_append_len(out, id, 8);
    g_string_append(out, "…");
    return g_string_free(out, FALSE);
}

gchar *bw_overview_format_tip(gboolean tip_available, guint64 tip_height, const gchar *tip_id) {
    if (!tip_available)
        return g_strdup("Unknown");
    if (tip_id == NULL || tip_id[0] == '\0')
        return g_strdup_printf("%" G_GUINT64_FORMAT, tip_height);
    gchar *short_id = bw_overview_short_id(tip_id);
    gchar *text = g_strdup_printf("%" G_GUINT64_FORMAT " (%s)", tip_height, short_id);
    g_free(short_id);
    return text;
}

gboolean bw_overview_is_fixture_instance(const gchar *instance_id) {
    if (instance_id == NULL || instance_id[0] == '\0')
        return FALSE;
    return strstr(instance_id, "fixture") != NULL;
}

gchar *bw_overview_freshness_text(gboolean has_data, gint64 generated_at_ms,
                                  const gchar *instance_id, gboolean fixture_mode) {
    gboolean fixture = fixture_mode || bw_overview_is_fixture_instance(instance_id);

    if (!has_data) {
        if (fixture)
            return g_strdup("Not updated yet (fixture instance)");
        return g_strdup("Not updated yet");
    }

    gchar *time_text =
        generated_at_ms > 0 ? bw_overview_format_time_ms(generated_at_ms) : g_strdup("Unknown");
    gchar *text = NULL;
    if (fixture && instance_id != NULL && instance_id[0] != '\0')
        text = g_strdup_printf("Updated %s (fixture instance: %s)", time_text, instance_id);
    else if (fixture)
        text = g_strdup_printf("Updated %s (fixture instance)", time_text);
    else if (instance_id != NULL && instance_id[0] != '\0')
        text = g_strdup_printf("Updated %s (instance: %s)", time_text, instance_id);
    else
        text = g_strdup_printf("Updated %s", time_text);
    g_free(time_text);
    return text;
}

gboolean bw_overview_is_stale_snapshot(gboolean has_last_good, const gchar *last_instance_id,
                                       gint64 last_generated_at_ms,
                                       const gchar *incoming_instance_id,
                                       gint64 incoming_generated_at_ms) {
    if (!has_last_good)
        return FALSE;
    if (last_instance_id != NULL && incoming_instance_id != NULL &&
        g_strcmp0(last_instance_id, incoming_instance_id) != 0)
        return TRUE;
    if (incoming_generated_at_ms < last_generated_at_ms)
        return TRUE;
    return FALSE;
}

gchar *bw_overview_pending_counts_text(gboolean has_data, guint reviews_count,
                                       guint connection_requests_count) {
    if (!has_data)
        return g_strdup("Reviews to review: Unknown · Connection requests: Unknown");
    return g_strdup_printf("Reviews to review: %u · Connection requests: %u", reviews_count,
                           connection_requests_count);
}

gchar *bw_overview_health_text(gboolean has_data, gboolean tip_available, guint64 tip_height,
                               const gchar *tip_id, const gchar *sync_state,
                               gboolean discovery_configured, gboolean delivery_configured,
                               gint64 last_refresh_ms) {
    if (!has_data)
        return g_strdup("Tip: Unknown · Sync: Unknown · Discovery: Unknown · "
                        "Delivery: Unknown · Last refresh: Unknown");

    gchar *tip = bw_overview_format_tip(tip_available, tip_height, tip_id);
    const gchar *sync = (sync_state != NULL && sync_state[0] != '\0') ? sync_state : "Unknown";
    gchar *last_refresh =
        last_refresh_ms > 0 ? bw_overview_format_time_ms(last_refresh_ms) : g_strdup("Unknown");
    gchar *text =
        g_strdup_printf("Tip: %s · Sync: %s · Discovery: %s · Delivery: %s · "
                        "Last refresh: %s",
                        tip, sync, discovery_configured ? "configured" : "not configured",
                        delivery_configured ? "configured" : "not configured", last_refresh);
    g_free(tip);
    g_free(last_refresh);
    return text;
}

/* ------------------------------------------------------------------ */
/* Per-view state                                                      */
/* ------------------------------------------------------------------ */

typedef struct {
    gboolean has;
    gchar *instance_id;
    gint64 generated_at_ms;
    gchar *profile_network;
    gchar *freshness;
    gchar *confirmed;
    gchar *pending;
    gchar *spendable;
    gchar *held;
    gchar *reserved;
    gchar *output_count;
    gchar *health;
    gchar *pending_counts;
} BwOverviewLastGood;

typedef struct BwOverviewRequest BwOverviewRequest;
struct BwOverviewRequest {
    GWeakRef view_ref;
    bw_client *client;         /* borrowed; compared against the view's client */
    GCancellable *cancellable; /* owned by the request */
    gboolean is_refresh;
};

typedef struct {
    GtkWidget *view;   /* borrowed; the state is stored on this widget */
    bw_client *client; /* borrowed */
    BwOverviewRequest *in_flight;
    GCancellable *cancellable; /* borrowed from in_flight; NULL when idle */

    GtkWidget *profile_label;
    GtkWidget *freshness_label;
    GtkWidget *error_label;
    GtkWidget *refresh_button;
    GtkWidget *confirmed_label;
    GtkWidget *pending_label;
    GtkWidget *spendable_label;
    GtkWidget *held_label;
    GtkWidget *reserved_label;
    GtkWidget *output_count_label;
    GtkWidget *health_label;
    GtkWidget *pending_counts_label;

    BwOverviewLastGood last_good;
} BwOverviewState;

static void last_good_clear(BwOverviewLastGood *good) {
    if (good == NULL)
        return;
    g_free(good->instance_id);
    g_free(good->profile_network);
    g_free(good->freshness);
    g_free(good->confirmed);
    g_free(good->pending);
    g_free(good->spendable);
    g_free(good->held);
    g_free(good->reserved);
    g_free(good->output_count);
    g_free(good->health);
    g_free(good->pending_counts);
    memset(good, 0, sizeof *good);
    good->generated_at_ms = -1;
}

static void overview_state_free(gpointer data) {
    BwOverviewState *state = (BwOverviewState *)data;
    if (state == NULL)
        return;
    /* The cancellable is owned by the outstanding request context (if
     * any); cancelling here ensures its callback, when it arrives, is
     * treated as superseded. Do not unref the borrowed pointer. */
    if (state->cancellable != NULL)
        g_cancellable_cancel(state->cancellable);
    last_good_clear(&state->last_good);
    g_free(state);
}

static void request_free(BwOverviewRequest *request) {
    if (request == NULL)
        return;
    g_weak_ref_clear(&request->view_ref);
    if (request->cancellable != NULL)
        g_object_unref(request->cancellable);
    g_free(request);
}

static gboolean fixture_from_env(void) {
    return g_strcmp0(g_getenv("BW_FIXTURE"), "1") == 0;
}

static void set_accessible_label(GtkWidget *widget, const gchar *label) {
    if (widget == NULL || label == NULL)
        return;
    GValue values[1];
    memset(values, 0, sizeof values);
    g_value_init(&values[0], G_TYPE_STRING);
    g_value_set_string(&values[0], label);
    GtkAccessibleProperty properties[1] = {GTK_ACCESSIBLE_PROPERTY_LABEL};
    gtk_accessible_update_property_value(GTK_ACCESSIBLE(widget), 1, properties, values);
    g_value_unset(&values[0]);
}

static void update_refresh_button(BwOverviewState *state) {
    if (state == NULL || state->refresh_button == NULL)
        return;
    if (state->in_flight != NULL) {
        gtk_widget_set_sensitive(state->refresh_button, FALSE);
        gtk_button_set_label(GTK_BUTTON(state->refresh_button), "Refreshing…");
    } else {
        gtk_widget_set_sensitive(state->refresh_button, state->client != NULL);
        gtk_button_set_label(GTK_BUTTON(state->refresh_button), "Refresh");
    }
}

static void set_status_text(BwOverviewState *state, const gchar *text) {
    if (state == NULL || state->error_label == NULL)
        return;
    gtk_label_set_text(GTK_LABEL(state->error_label), text != NULL ? text : "");
    gtk_widget_set_visible(state->error_label, text != NULL && text[0] != '\0');
}

static void cancel_outstanding(BwOverviewState *state) {
    if (state == NULL)
        return;
    if (state->cancellable != NULL)
        g_cancellable_cancel(state->cancellable);
    /* The request context itself is freed by its callback, which will
     * observe that it is no longer the view's in-flight request. */
    state->in_flight = NULL;
    state->cancellable = NULL;
}

static const gchar *or_unknown(const gchar *text) {
    return (text != NULL && text[0] != '\0') ? text : "Unknown";
}

static void render_no_data(BwOverviewState *state) {
    last_good_clear(&state->last_good);

    if (state->profile_label != NULL)
        gtk_label_set_text(GTK_LABEL(state->profile_label),
                           state->client != NULL ? "Profile: Unknown · Network: Unknown"
                                                 : "Profile: Not connected · Network: Unknown");

    gchar *freshness = bw_overview_freshness_text(FALSE, -1, NULL, fixture_from_env());
    if (state->freshness_label != NULL)
        gtk_label_set_text(GTK_LABEL(state->freshness_label), freshness);
    g_free(freshness);

    GtkWidget *balance_labels[] = {state->confirmed_label, state->pending_label,
                                   state->spendable_label, state->held_label,
                                   state->reserved_label,  state->output_count_label};
    for (gsize i = 0; i < G_N_ELEMENTS(balance_labels); i++) {
        if (balance_labels[i] != NULL)
            gtk_label_set_text(GTK_LABEL(balance_labels[i]), "Unknown");
    }

    gchar *health = bw_overview_health_text(FALSE, FALSE, 0, NULL, NULL, FALSE, FALSE, -1);
    if (state->health_label != NULL)
        gtk_label_set_text(GTK_LABEL(state->health_label), health);
    g_free(health);

    gchar *counts = bw_overview_pending_counts_text(FALSE, 0, 0);
    if (state->pending_counts_label != NULL)
        gtk_label_set_text(GTK_LABEL(state->pending_counts_label), counts);
    g_free(counts);

    set_status_text(state, NULL);
    update_refresh_button(state);
}

static void apply_last_good(BwOverviewState *state) {
    BwOverviewLastGood *good = &state->last_good;
    struct {
        GtkWidget *label;
        const gchar *text;
    } const rows[] = {
        {state->profile_label, good->profile_network},
        {state->freshness_label, good->freshness},
        {state->confirmed_label, good->confirmed},
        {state->pending_label, good->pending},
        {state->spendable_label, good->spendable},
        {state->held_label, good->held},
        {state->reserved_label, good->reserved},
        {state->output_count_label, good->output_count},
        {state->health_label, good->health},
        {state->pending_counts_label, good->pending_counts},
    };
    for (gsize i = 0; i < G_N_ELEMENTS(rows); i++) {
        if (rows[i].label != NULL)
            gtk_label_set_text(GTK_LABEL(rows[i].label),
                               rows[i].text != NULL ? rows[i].text : "Unknown");
    }
}

static void build_last_good(const bw_snapshot *snapshot, BwOverviewLastGood *out) {
    memset(out, 0, sizeof *out);
    out->has = TRUE;
    out->generated_at_ms = snapshot->generated_at_ms;
    out->instance_id = g_strdup(snapshot->instance_id);

    out->profile_network =
        g_strdup_printf("Profile: %s · Network: %s", or_unknown(snapshot->profile_name),
                        or_unknown(snapshot->network));
    out->freshness = bw_overview_freshness_text(TRUE, snapshot->generated_at_ms,
                                                snapshot->instance_id, fixture_from_env());
    out->confirmed =
        bw_overview_balance_text(snapshot->balances_available, snapshot->confirmed_sats);
    out->pending = bw_overview_balance_text(snapshot->balances_available, snapshot->pending_sats);
    out->spendable =
        bw_overview_balance_text(snapshot->balances_available, snapshot->spendable_sats);
    out->held = bw_overview_balance_text(snapshot->balances_available, snapshot->held_sats);
    out->reserved = bw_overview_balance_text(snapshot->balances_available, snapshot->reserved_sats);
    out->output_count =
        bw_overview_output_count_text(snapshot->balances_available, snapshot->output_count);
    out->health = bw_overview_health_text(
        TRUE, snapshot->tip_available, snapshot->tip_height, snapshot->tip_id, snapshot->sync_state,
        snapshot->discovery_configured, snapshot->delivery_configured, snapshot->last_refresh_ms);
    guint reviews_count = snapshot->reviews != NULL ? snapshot->reviews->len : 0;
    guint requests_count = snapshot->pending_origins != NULL ? snapshot->pending_origins->len : 0;
    out->pending_counts = bw_overview_pending_counts_text(TRUE, reviews_count, requests_count);
}

/* ------------------------------------------------------------------ */
/* Snapshot / refresh completion                                       */
/* ------------------------------------------------------------------ */

void bw_overview_view_apply_snapshot(GtkWidget *view, const bw_snapshot *snapshot) {
    BwOverviewState *state = g_object_get_data(G_OBJECT(view), "bw-overview-state");
    if (state == NULL || snapshot == NULL)
        return;
    if (bw_overview_is_stale_snapshot(state->last_good.has, state->last_good.instance_id,
                                             state->last_good.generated_at_ms,
                                             snapshot->instance_id, snapshot->generated_at_ms)) {
        set_status_text(state, "Stale response ignored — different or older wallet instance; "
                               "keeping the last good data.");
    } else {
        BwOverviewLastGood fresh;
        build_last_good(snapshot, &fresh);
        last_good_clear(&state->last_good);
        state->last_good = fresh;
        apply_last_good(state);
        set_status_text(state, NULL);
    }
}

static void overview_snapshot_cb(bw_client *client, gboolean ok, const gchar *code,
                                 const gchar *message, const bw_snapshot *snapshot, gpointer user) {
    (void)client;
    BwOverviewRequest *request = (BwOverviewRequest *)user;

    if (request == NULL) {
        if (ok && snapshot != NULL)
            bw_snapshot_free((bw_snapshot *)snapshot);
        return;
    }

    GtkWidget *view = (GtkWidget *)g_weak_ref_get(&request->view_ref);
    if (view == NULL) {
        /* View was destroyed while the request was outstanding; the
         * payload is still ours to release. */
        if (ok && snapshot != NULL)
            bw_snapshot_free((bw_snapshot *)snapshot);
        request_free(request);
        return;
    }

    BwOverviewState *state =
        (BwOverviewState *)g_object_get_data(G_OBJECT(view), "bw-overview-state");
    gboolean current =
        state != NULL && state->in_flight == request && state->client == request->client;

    if (!current) {
        /* Cancelled, superseded, or the client was switched. */
        if (ok && snapshot != NULL)
            bw_snapshot_free((bw_snapshot *)snapshot);
        request_free(request);
        g_object_unref(view);
        return;
    }

    /* This request is completing. Clear the borrowed pointers before
     * releasing the request (which owns the cancellable). */
    state->in_flight = NULL;
    state->cancellable = NULL;

    if (!ok || snapshot == NULL) {
        /* Retain the last good values for this instance untouched. */
        if (!ok) {
            const gchar *code_text = (code != NULL && code[0] != '\0') ? code : "unknown";
            const gchar *message_text =
                (message != NULL && message[0] != '\0') ? message : "request failed";
            gchar *error = g_strdup_printf("Refresh failed: %s — %s", code_text, message_text);
            set_status_text(state, error);
            g_free(error);
        } else {
            set_status_text(state, "Refresh failed: bad_response — wallet returned no snapshot");
        }
    } else {
        bw_overview_view_apply_snapshot(view, snapshot);
    }

    if (snapshot != NULL)
        bw_snapshot_free((bw_snapshot *)snapshot);

    update_refresh_button(state);
    request_free(request);
    g_object_unref(view);
}

static void start_request(BwOverviewState *state, gboolean is_refresh) {
    if (state == NULL || state->client == NULL || state->in_flight != NULL)
        return;

    BwOverviewRequest *request = g_new0(BwOverviewRequest, 1);
    g_weak_ref_init(&request->view_ref, G_OBJECT(state->view));
    request->client = state->client;
    request->is_refresh = is_refresh;
    request->cancellable = g_cancellable_new();

    state->in_flight = request;
    state->cancellable = request->cancellable;
    set_status_text(state, NULL);
    update_refresh_button(state);

    /* The client may invoke the callback synchronously (the lane 3 stub
     * does); the callback frees the request, so touch nothing of it
     * after this call. Client-side refresh coalescing additionally
     * covers callers outside this view. */
    if (is_refresh)
        bw_client_refresh(state->client, request->cancellable, overview_snapshot_cb, request);
    else
        bw_client_snapshot(state->client, request->cancellable, overview_snapshot_cb, request);
}

static void on_refresh_clicked(GtkButton *button, gpointer user) {
    (void)button;
    start_request((BwOverviewState *)user, TRUE);
}

/* ------------------------------------------------------------------ */
/* Widget construction                                                 */
/* ------------------------------------------------------------------ */

static GtkWidget *make_label(const gchar *text, const gchar *accessible_label,
                             gboolean selectable) {
    GtkWidget *label = gtk_label_new(text);
    gtk_label_set_xalign(GTK_LABEL(label), 0.0f);
    gtk_label_set_wrap(GTK_LABEL(label), TRUE);
    gtk_label_set_selectable(GTK_LABEL(label), selectable);
    if (accessible_label != NULL)
        set_accessible_label(label, accessible_label);
    return label;
}

static GtkWidget *make_heading(const gchar *text) {
    GtkWidget *label = make_label(text, text, FALSE);
    gtk_label_set_wrap(GTK_LABEL(label), FALSE);
    return label;
}

static void add_balance_row(GtkGrid *grid, guint row, const gchar *name, GtkWidget **value_slot) {
    GtkWidget *name_label = make_label(name, name, FALSE);
    gtk_grid_attach(grid, name_label, 0, (int)row, 1, 1);
    GtkWidget *value_label = make_label("Unknown", NULL, TRUE);
    gtk_grid_attach(grid, value_label, 1, (int)row, 1, 1);
    *value_slot = value_label;
}

GtkWidget *bw_overview_view_new(bw_client *client) {
    GtkWidget *root = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
    gtk_widget_set_margin_start(root, 12);
    gtk_widget_set_margin_end(root, 12);
    gtk_widget_set_margin_top(root, 12);
    gtk_widget_set_margin_bottom(root, 12);

    BwOverviewState *state = g_new0(BwOverviewState, 1);
    state->view = root;
    state->client = client;
    state->last_good.generated_at_ms = -1;
    g_object_set_data_full(G_OBJECT(root), "bw-overview-state", state, overview_state_free);
    g_object_set_data(G_OBJECT(root), "bw-client", client);

    state->profile_label =
        make_label("Profile: Unknown · Network: Unknown", "Profile and network", TRUE);
    gtk_box_append(GTK_BOX(root), state->profile_label);

    state->freshness_label = make_label("Not updated yet", "Last updated", TRUE);
    gtk_box_append(GTK_BOX(root), state->freshness_label);

    state->error_label = make_label("", "Refresh status", TRUE);
    gtk_widget_set_visible(state->error_label, FALSE);
    gtk_box_append(GTK_BOX(root), state->error_label);

    state->refresh_button = gtk_button_new_with_label("Refresh");
    gtk_widget_set_halign(state->refresh_button, GTK_ALIGN_START);
    set_accessible_label(state->refresh_button, "Refresh balances");
    gtk_widget_set_tooltip_text(state->refresh_button, "Refresh balances and wallet health");
    gtk_box_append(GTK_BOX(root), state->refresh_button);
    g_signal_connect(state->refresh_button, "clicked", G_CALLBACK(on_refresh_clicked), state);

    gtk_box_append(GTK_BOX(root), make_heading("Balances"));

    GtkWidget *grid = gtk_grid_new();
    gtk_grid_set_row_spacing(GTK_GRID(grid), 6);
    gtk_grid_set_column_spacing(GTK_GRID(grid), 18);
    gtk_box_append(GTK_BOX(root), grid);
    add_balance_row(GTK_GRID(grid), 0, "Confirmed", &state->confirmed_label);
    add_balance_row(GTK_GRID(grid), 1, "Pending (unconfirmed)", &state->pending_label);
    add_balance_row(GTK_GRID(grid), 2, "Spendable", &state->spendable_label);
    add_balance_row(GTK_GRID(grid), 3, "Held", &state->held_label);
    add_balance_row(GTK_GRID(grid), 4, "Reserved", &state->reserved_label);
    add_balance_row(GTK_GRID(grid), 5, "Output count", &state->output_count_label);

    gtk_box_append(GTK_BOX(root), make_heading("Health"));

    state->health_label = make_label("Tip: Unknown · Sync: Unknown", "Wallet health", TRUE);
    gtk_box_append(GTK_BOX(root), state->health_label);

    gtk_box_append(GTK_BOX(root), make_heading("Pending items"));

    state->pending_counts_label =
        make_label("Reviews to review: Unknown · Connection requests: Unknown",
                   "Reviews and connection requests", TRUE);
    gtk_box_append(GTK_BOX(root), state->pending_counts_label);

    render_no_data(state);
    return root;
}

void bw_overview_view_set_client(GtkWidget *view, bw_client *client) {
    if (view == NULL)
        return;
    BwOverviewState *state =
        (BwOverviewState *)g_object_get_data(G_OBJECT(view), "bw-overview-state");
    if (state == NULL)
        return;
    g_object_set_data(G_OBJECT(view), "bw-client", client);
    if (state->client == client)
        return;

    /* Switching or clearing the client abandons any outstanding request
     * and drops the previous instance's last good data, so a snapshot
     * from the new instance is not mistaken for a stale one. */
    cancel_outstanding(state);
    state->client = client;
    render_no_data(state);
}

void bw_overview_view_refresh(GtkWidget *view) {
    if (view == NULL)
        return;
    BwOverviewState *state =
        (BwOverviewState *)g_object_get_data(G_OBJECT(view), "bw-overview-state");
    if (state == NULL)
        return;
    start_request(state, FALSE);
}
