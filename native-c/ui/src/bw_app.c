/* BendBSV desktop wallet UI — application shell (lane 4, bsv-c8yt.4.3.4).
 *
 * One GtkApplication window: fixture badge, top bar (connection status,
 * profile, network, Refresh), a pending-reviews banner, a view switcher,
 * and the five frozen views from bw_views.h in a GtkStack. The shell polls
 * the attached client and shares each successful snapshot with the overview
 * and connections views. The shell never owns the attached client:
 * callers stop/free clients they created (see bw_app.h). */
#include "bw_app.h"
#include "bw_snapshot_views.h"

#define BW_APP_STATE_KEY "bw-app-state"
#define BW_POLL_INTERVAL_SECONDS 4

static const gchar *const bw_page_names[] = {
    "overview", "history", "connections", "profile", "diagnostics",
};

static const gchar bw_theme_css[] = "window.bw-shell-window {\n"
                                    "  background-color: #1c1515;\n"
                                    "  color: #f2eded;\n"
                                    "}\n"
                                    ".bw-shell {\n"
                                    "  background-color: #1c1515;\n"
                                    "  color: #f2eded;\n"
                                    "}\n"
                                    ".bw-dim {\n"
                                    "  color: #c9bfbf;\n"
                                    "}\n"
                                    ".bw-mono {\n"
                                    "  font-family: monospace;\n"
                                    "}\n"
                                    ".bw-fixture-badge {\n"
                                    "  background-image: none;\n"
                                    "  background-color: #700c0c;\n"
                                    "  color: #f2eded;\n"
                                    "  font-weight: bold;\n"
                                    "  padding: 4px 10px;\n"
                                    "  border-bottom: 1px solid #727070;\n"
                                    "}\n"
                                    ".bw-topbar {\n"
                                    "  background-color: #1c1515;\n"
                                    "  border-bottom: 1px solid #727070;\n"
                                    "}\n"
                                    ".bw-banner {\n"
                                    "  background-image: none;\n"
                                    "  background-color: #700c0c;\n"
                                    "  color: #f2eded;\n"
                                    "  font-weight: bold;\n"
                                    "  border: 1px solid #727070;\n"
                                    "  border-radius: 0;\n"
                                    "  padding: 6px 10px;\n"
                                    "}\n"
                                    ".bw-banner:hover {\n"
                                    "  background-image: none;\n"
                                    "  background-color: #5a0303;\n"
                                    "}\n"
                                    ".bw-banner label {\n"
                                    "  color: #f2eded;\n"
                                    "}\n"
                                    ".bw-primary {\n"
                                    "  background-image: none;\n"
                                    "  background-color: #700c0c;\n"
                                    "  color: #f2eded;\n"
                                    "  border: 1px solid #727070;\n"
                                    "  border-radius: 4px;\n"
                                    "  padding: 4px 12px;\n"
                                    "}\n"
                                    ".bw-primary:hover {\n"
                                    "  background-image: none;\n"
                                    "  background-color: #5a0303;\n"
                                    "}\n"
                                    ".bw-primary:active {\n"
                                    "  background-image: none;\n"
                                    "  background-color: #5a0303;\n"
                                    "}\n"
                                    ".bw-primary:disabled {\n"
                                    "  background-color: #1c1515;\n"
                                    "  color: #c9bfbf;\n"
                                    "  border-color: #615f5f;\n"
                                    "}\n"
                                    ".bw-switcher {\n"
                                    "  background-color: #1c1515;\n"
                                    "  border-bottom: 1px solid #615f5f;\n"
                                    "}\n"
                                    ".bw-switcher button {\n"
                                    "  background-image: none;\n"
                                    "  background-color: transparent;\n"
                                    "  color: #c9bfbf;\n"
                                    "  border: 1px solid transparent;\n"
                                    "  border-radius: 4px;\n"
                                    "  padding: 4px 10px;\n"
                                    "}\n"
                                    ".bw-switcher button:hover {\n"
                                    "  color: #f2eded;\n"
                                    "}\n"
                                    ".bw-switcher button:checked {\n"
                                    "  background-image: none;\n"
                                    "  background-color: #700c0c;\n"
                                    "  color: #f2eded;\n"
                                    "  border-color: #727070;\n"
                                    "}\n"
                                    "*:focus-visible {\n"
                                    "  outline: 2px solid #f2eded;\n"
                                    "  outline-offset: 1px;\n"
                                    "}\n";

typedef struct bw_app_state bw_app_state;

struct bw_app_state {
    GtkWidget *window;
    GtkWidget *fixture_badge;
    GtkWidget *status_label;
    GtkWidget *profile_label;
    GtkWidget *network_label;
    GtkWidget *refresh_button;
    GtkWidget *banner;
    GtkWidget *stack;
    GtkWidget *switcher;
    GtkWidget *overview_view;
    GtkWidget *history_view;
    GtkWidget *connections_view;
    GtkWidget *profile_send_view;
    GtkWidget *diagnostics_view;
    bw_client *client; /* borrowed; never stopped/freed by the shell */
    GCancellable *cancellable;
    guint generation;
    guint poll_source_id;
    gboolean in_flight;
    gboolean has_connected;
    gboolean client_exited;
    gboolean fixture_mode;
    gchar *instance_id;  /* last known hello/snapshot instance */
    gchar *profile_name; /* last good snapshot value */
    gchar *network_name; /* last good hello/snapshot value */
};

/* One outstanding shell request. Holds a reference to the window so a late
 * callback can never dereference freed shell state; the generation counter
 * plus client identity decide whether the result is still current. */
typedef struct {
    GtkWidget *window;
    bw_client *client;
    GCancellable *cancellable;
    guint generation;
    gboolean is_refresh;
} bw_req_ctx;

static void issue_snapshot_req(bw_app_state *state, gboolean is_refresh);

static bw_app_state *state_of(GtkWidget *window) {
    if (window == NULL)
        return NULL;
    return (bw_app_state *)g_object_get_data(G_OBJECT(window), BW_APP_STATE_KEY);
}

static void replace_string(gchar **target, const gchar *value) {
    gchar *copy = g_strdup(value);
    g_free(*target);
    *target = copy;
}

static void free_state(bw_app_state *state) {
    if (state == NULL)
        return;
    if (state->poll_source_id != 0)
        g_source_remove(state->poll_source_id);
    g_clear_object(&state->cancellable);
    g_free(state->instance_id);
    g_free(state->profile_name);
    g_free(state->network_name);
    g_free(state);
}

static void stop_polling(bw_app_state *state) {
    if (state->poll_source_id != 0) {
        g_source_remove(state->poll_source_id);
        state->poll_source_id = 0;
    }
}

/* Intentionally a no-op: gtk_accessible_update_property() with
 * GTK_ACCESSIBLE_PROPERTY_LABEL is mis-collected by the GTK runtime in
 * both tested builds (Linux 4.14.5 and MSYS2/Windows 4.24.2): the LABEL
 * enum value is treated as AUTOCOMPLETE, producing Gtk-CRITICAL spam that
 * aborts under G_DEBUG=fatal-warnings (probe-verified on both platforms).
 * Accessible names still come from the widgets' own text (label text and
 * button labels), which is what AT-SPI/Windows accessibility uses. */
static void set_accessible_label(GtkWidget *widget, const gchar *text) {
    (void)widget;
    (void)text;
}

static void set_status_text(bw_app_state *state, const gchar *text) {
    const gchar *safe = text != NULL ? text : "Not connected";
    gtk_label_set_text(GTK_LABEL(state->status_label), safe);
    set_accessible_label(state->status_label, safe);
}

static void set_status_error(bw_app_state *state, const gchar *code, gboolean is_refresh) {
    const gchar *code_text = code != NULL ? code : "unknown";
    gchar *text = NULL;
    if (state->has_connected && is_refresh) {
        text = g_strdup_printf("Refresh failed — showing last data (error: %s)", code_text);
    } else if (state->has_connected) {
        text = g_strdup_printf("Connection lost — showing last data (error: %s)", code_text);
    } else if (state->fixture_mode) {
        text = g_strdup_printf("Fixture — not connected (error: %s)", code_text);
    } else {
        text = g_strdup_printf("Not connected (error: %s)", code_text);
    }
    set_status_text(state, text);
    g_free(text);
}

static void update_profile_network_labels(bw_app_state *state) {
    gchar *profile = g_strdup_printf("Profile: %s",
                                     state->profile_name != NULL ? state->profile_name : "Unknown");
    gchar *network = g_strdup_printf("Network: %s",
                                     state->network_name != NULL ? state->network_name : "Unknown");
    gtk_label_set_text(GTK_LABEL(state->profile_label), profile);
    gtk_label_set_text(GTK_LABEL(state->network_label), network);
    g_free(profile);
    g_free(network);
}

/* N counts every item needing attention on the Connections page: live
 * reviews plus live connection requests. */
static void update_banner(bw_app_state *state, guint reviews, guint pending_origins) {
    guint total = reviews + pending_origins;
    if (total == 0) {
        gtk_widget_set_visible(state->banner, FALSE);
        return;
    }
    gchar *text = g_strdup_printf("Reviews pending: %u", total);
    gtk_button_set_label(GTK_BUTTON(state->banner), text);
    set_accessible_label(state->banner, text);
    gtk_widget_set_visible(state->banner, TRUE);
    g_free(text);
}

static bw_req_ctx *req_ctx_begin(bw_app_state *state, gboolean is_refresh) {
    bw_req_ctx *ctx = g_new0(bw_req_ctx, 1);
    ctx->window = GTK_WIDGET(g_object_ref(state->window));
    ctx->client = state->client;
    ctx->generation = state->generation;
    ctx->is_refresh = is_refresh;
    ctx->cancellable = g_cancellable_new();
    g_clear_object(&state->cancellable);
    state->cancellable = g_object_ref(ctx->cancellable);
    state->in_flight = TRUE;
    return ctx;
}

static void req_ctx_finish(bw_req_ctx *ctx, bw_app_state *state) {
    if (ctx == NULL)
        return;
    if (state != NULL && state->cancellable == ctx->cancellable)
        g_clear_object(&state->cancellable);
    g_clear_object(&ctx->cancellable);
    g_object_unref(ctx->window);
    g_free(ctx);
}

static gboolean req_is_current(bw_app_state *state, bw_req_ctx *ctx, bw_client *client) {
    /* Identity is pinned by the context captured at issue time. The client
     * argument is only a cross-check when present: the lane 3 stub client
     * passes NULL, so treating NULL as a mismatch would discard errors. */
    return state != NULL && ctx != NULL && state->client == ctx->client &&
           state->generation == ctx->generation && (client == NULL || client == ctx->client);
}

static void snapshot_cb(bw_client *client, gboolean ok, const gchar *code, const gchar *message,
                        const bw_snapshot *snapshot, gpointer user) {
    (void)message;
    bw_req_ctx *ctx = (bw_req_ctx *)user;
    bw_app_state *state = ctx != NULL ? state_of(ctx->window) : NULL;
    if (req_is_current(state, ctx, client)) {
        state->in_flight = FALSE;
        if (ok && snapshot != NULL) {
            state->has_connected = TRUE;
            if (snapshot->instance_id != NULL)
                replace_string(&state->instance_id, snapshot->instance_id);
            if (snapshot->profile_name != NULL)
                replace_string(&state->profile_name, snapshot->profile_name);
            if (snapshot->network != NULL)
                replace_string(&state->network_name, snapshot->network);
            update_profile_network_labels(state);
            guint reviews = snapshot->reviews != NULL ? snapshot->reviews->len : 0;
            guint pending = snapshot->pending_origins != NULL ? snapshot->pending_origins->len : 0;
            update_banner(state, reviews, pending);
            bw_overview_view_apply_snapshot(state->overview_view, snapshot);
            bw_connections_view_apply_snapshot(state->connections_view, snapshot, ctx->is_refresh);
            if (ctx->is_refresh)
                bw_history_view_refresh(state->history_view);
            set_status_text(state, state->fixture_mode ? "Connected (fixture data)" : "Connected");
        } else {
            set_status_error(state, code, ctx->is_refresh);
        }
    }
    bw_snapshot_free((bw_snapshot *)snapshot); /* caller-owned payload */
    req_ctx_finish(ctx, state);
}

static void hello_cb(bw_client *client, gboolean ok, const gchar *code, const gchar *message,
                     const bw_hello *hello, gpointer user) {
    (void)message;
    bw_req_ctx *ctx = (bw_req_ctx *)user;
    bw_app_state *state = ctx != NULL ? state_of(ctx->window) : NULL;
    gboolean current = req_is_current(state, ctx, client);
    if (current) {
        state->in_flight = FALSE;
        if (ok && hello != NULL) {
            if (hello->instance_id != NULL)
                replace_string(&state->instance_id, hello->instance_id);
            if (hello->network != NULL) {
                replace_string(&state->network_name, hello->network);
                update_profile_network_labels(state);
            }
        } else {
            set_status_error(state, code, FALSE);
        }
        /* Views never wait on hello; the first snapshot follows it so the
         * chrome labels reflect the hello instance when one is known. */
        issue_snapshot_req(state, FALSE);
    }
    bw_hello_free((bw_hello *)hello); /* caller-owned payload */
    req_ctx_finish(ctx, state);
}

static void issue_snapshot_req(bw_app_state *state, gboolean is_refresh) {
    if (state == NULL || state->client == NULL || state->client_exited || state->in_flight)
        return;
    bw_req_ctx *ctx = req_ctx_begin(state, is_refresh);
    if (is_refresh) {
        /* The client coalesces concurrent refreshes; the shell additionally
         * guards with its in-flight flag above. */
        bw_client_refresh(ctx->client, ctx->cancellable, snapshot_cb, ctx);
    } else {
        bw_client_snapshot(ctx->client, ctx->cancellable, snapshot_cb, ctx);
    }
}

static void issue_hello_req(bw_app_state *state) {
    if (state == NULL || state->client == NULL || state->client_exited || state->in_flight)
        return;
    bw_req_ctx *ctx = req_ctx_begin(state, FALSE);
    bw_client_hello(ctx->client, ctx->cancellable, hello_cb, ctx);
}

static gboolean poll_tick(gpointer user) {
    GtkWidget *window = GTK_WIDGET(user);
    bw_app_state *state = state_of(window);
    if (state == NULL || state->client == NULL || state->client_exited)
        return FALSE;
    if (!gtk_widget_get_mapped(window))
        return TRUE;
    issue_snapshot_req(state, FALSE);
    return TRUE;
}

static void start_polling(bw_app_state *state) {
    if (state->poll_source_id != 0)
        return;
    state->poll_source_id =
        g_timeout_add_seconds(BW_POLL_INTERVAL_SECONDS, poll_tick, state->window);
}

static void client_log_line(const gchar *line, gpointer user) {
    bw_app_state *state = state_of(GTK_WIDGET(user));
    if (state == NULL || state->diagnostics_view == NULL || line == NULL)
        return;
    bw_diagnostics_append(state->diagnostics_view, line);
}

static void client_exited(gint exit_status, gpointer user) {
    bw_app_state *state = state_of(GTK_WIDGET(user));
    if (state == NULL || state->client == NULL)
        return;
    state->generation++;
    stop_polling(state);
    if (state->cancellable != NULL)
        g_cancellable_cancel(state->cancellable);
    state->in_flight = FALSE;
    state->client_exited = TRUE;
    gtk_widget_set_visible(state->banner, FALSE);
    gtk_widget_set_sensitive(state->refresh_button, FALSE);
    gchar *text = g_strdup_printf("Wallet exited (code %d)", exit_status);
    set_status_text(state, text);
    g_free(text);
}

static void on_refresh_clicked(GtkButton *button, gpointer user) {
    (void)button;
    bw_app_state *state = state_of(GTK_WIDGET(user));
    if (state != NULL)
        issue_snapshot_req(state, TRUE);
}

static void on_banner_clicked(GtkButton *button, gpointer user) {
    (void)button;
    bw_app_state *state = state_of(GTK_WIDGET(user));
    if (state != NULL)
        gtk_stack_set_visible_child_name(GTK_STACK(state->stack), "connections");
}

static gboolean cycle_pages(bw_app_state *state, gint delta) {
    if (state == NULL || state->stack == NULL)
        return FALSE;
    const gchar *current = gtk_stack_get_visible_child_name(GTK_STACK(state->stack));
    guint index = 0;
    for (guint i = 0; i < G_N_ELEMENTS(bw_page_names); i++) {
        if (g_strcmp0(current, bw_page_names[i]) == 0)
            index = i;
    }
    guint count = G_N_ELEMENTS(bw_page_names);
    guint next = (guint)(((gint)index + delta + (gint)count) % (gint)count);
    gtk_stack_set_visible_child_name(GTK_STACK(state->stack), bw_page_names[next]);
    return TRUE;
}

static gboolean shortcut_refresh(GtkWidget *widget, GVariant *args, gpointer user_data) {
    (void)widget;
    (void)args;
    bw_app_state *state = state_of(GTK_WIDGET(user_data));
    if (state == NULL)
        return FALSE;
    issue_snapshot_req(state, TRUE);
    return TRUE;
}

static gboolean shortcut_next_page(GtkWidget *widget, GVariant *args, gpointer user_data) {
    (void)widget;
    (void)args;
    return cycle_pages(state_of(GTK_WIDGET(user_data)), 1);
}

static gboolean shortcut_prev_page(GtkWidget *widget, GVariant *args, gpointer user_data) {
    (void)widget;
    (void)args;
    return cycle_pages(state_of(GTK_WIDGET(user_data)), -1);
}

static void add_window_shortcuts(GtkWidget *window) {
    GtkEventController *controller = gtk_shortcut_controller_new();
    gtk_shortcut_controller_set_scope(GTK_SHORTCUT_CONTROLLER(controller),
                                      GTK_SHORTCUT_SCOPE_MANAGED);

    struct {
        const gchar *trigger;
        GtkShortcutFunc func;
    } const shortcuts[] = {
        {"<Control>r", shortcut_refresh},
        {"<Control>Tab", shortcut_next_page},
        {"<Control><Shift>Tab", shortcut_prev_page},
    };
    for (gsize i = 0; i < G_N_ELEMENTS(shortcuts); i++) {
        GtkShortcut *shortcut =
            gtk_shortcut_new(gtk_shortcut_trigger_parse_string(shortcuts[i].trigger),
                             gtk_callback_action_new(shortcuts[i].func, window, NULL));
        gtk_shortcut_controller_add_shortcut(GTK_SHORTCUT_CONTROLLER(controller), shortcut);
        /* Do not unref the shortcut: GTK sinks/handles it in the controller
         * list (verified on GTK 4.14.5; unref-ing segfaults on attach). */
    }
    /* gtk_widget_add_controller() takes ownership of the controller. */
    gtk_widget_add_controller(window, controller);
}

static void on_window_destroy(GtkWidget *widget, gpointer user) {
    (void)user;
    bw_app_state *state = state_of(widget);
    if (state == NULL)
        return;
    state->generation++;
    stop_polling(state);
    if (state->cancellable != NULL)
        g_cancellable_cancel(state->cancellable);
    if (state->client != NULL)
        bw_client_set_events(state->client, NULL);
    state->in_flight = FALSE;
}

static void load_theme(GtkWidget *window) {
    GdkDisplay *display = gtk_widget_get_display(window);
    if (display == NULL)
        return;
    if (g_object_get_data(G_OBJECT(display), "bw-shell-theme-loaded") != NULL)
        return;
    GtkCssProvider *provider = gtk_css_provider_new();
    gtk_css_provider_load_from_string(provider, bw_theme_css);
    gtk_style_context_add_provider_for_display(display, GTK_STYLE_PROVIDER(provider),
                                               GTK_STYLE_PROVIDER_PRIORITY_APPLICATION);
    g_object_unref(provider);
    g_object_set_data(G_OBJECT(display), "bw-shell-theme-loaded", GINT_TO_POINTER(1));
}

static GtkWidget *make_label(const gchar *text, const gchar *css_class) {
    GtkWidget *label = gtk_label_new(text);
    gtk_label_set_xalign(GTK_LABEL(label), 0.0f);
    gtk_label_set_ellipsize(GTK_LABEL(label), PANGO_ELLIPSIZE_END);
    if (css_class != NULL)
        gtk_widget_add_css_class(label, css_class);
    return label;
}

GtkWidget *bw_app_window_new(GtkApplication *app, bw_client *client, gboolean fixture_mode) {
    GtkWidget *window = gtk_application_window_new(app);
    gtk_window_set_title(GTK_WINDOW(window), "BendBSV Native Wallet");
    gtk_window_set_default_size(GTK_WINDOW(window), 1280, 800);
    gtk_widget_add_css_class(window, "bw-shell-window");

    bw_app_state *state = g_new0(bw_app_state, 1);
    state->window = window;
    state->fixture_mode = fixture_mode;
    g_object_set_data_full(G_OBJECT(window), BW_APP_STATE_KEY, state, (GDestroyNotify)free_state);

    load_theme(window);

    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    gtk_widget_add_css_class(box, "bw-shell");
    /* Minimum window size: the stack below may shrink to a zero minimum
     * height, so top bar, banner and switcher stay reachable at 720x540. */
    gtk_widget_set_size_request(box, 720, 540);
    gtk_window_set_child(GTK_WINDOW(window), box);

    state->fixture_badge = make_label("FIXTURE DATA — not a live wallet", "bw-fixture-badge");
    gtk_label_set_xalign(GTK_LABEL(state->fixture_badge), 0.5f);
    set_accessible_label(state->fixture_badge, "FIXTURE DATA — not a live wallet");
    gtk_widget_set_visible(state->fixture_badge, fixture_mode);
    gtk_box_append(GTK_BOX(box), state->fixture_badge);

    GtkWidget *topbar = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 12);
    gtk_widget_add_css_class(topbar, "bw-topbar");
    gtk_widget_set_margin_start(topbar, 12);
    gtk_widget_set_margin_end(topbar, 12);
    gtk_widget_set_margin_top(topbar, 6);
    gtk_widget_set_margin_bottom(topbar, 6);
    gtk_box_append(GTK_BOX(box), topbar);

    state->status_label = make_label("Not connected", NULL);
    /* Status text carries error codes and missing-variable names: wrap it
     * (capped) instead of ellipsizing the tail away at narrow widths. */
    gtk_label_set_ellipsize(GTK_LABEL(state->status_label), PANGO_ELLIPSIZE_NONE);
    gtk_label_set_wrap(GTK_LABEL(state->status_label), TRUE);
    gtk_label_set_wrap_mode(GTK_LABEL(state->status_label), PANGO_WRAP_WORD_CHAR);
    gtk_label_set_max_width_chars(GTK_LABEL(state->status_label), 40);
    gtk_widget_set_hexpand(state->status_label, TRUE);
    gtk_box_append(GTK_BOX(topbar), state->status_label);

    state->profile_label = make_label("Profile: Unknown", "bw-dim");
    gtk_box_append(GTK_BOX(topbar), state->profile_label);

    state->network_label = make_label("Network: Unknown", "bw-dim");
    gtk_box_append(GTK_BOX(topbar), state->network_label);

    GtkWidget *spacer = gtk_label_new("");
    gtk_widget_set_hexpand(spacer, TRUE);
    gtk_box_append(GTK_BOX(topbar), spacer);

    state->refresh_button = gtk_button_new_with_label("Refresh");
    gtk_widget_add_css_class(state->refresh_button, "bw-primary");
    gtk_widget_set_tooltip_text(state->refresh_button, "Refresh wallet snapshot (Ctrl+R)");
    set_accessible_label(state->refresh_button, "Refresh wallet snapshot");
    g_signal_connect(state->refresh_button, "clicked", G_CALLBACK(on_refresh_clicked), window);
    gtk_box_append(GTK_BOX(topbar), state->refresh_button);

    state->banner = gtk_button_new_with_label("Reviews pending: 0");
    gtk_widget_add_css_class(state->banner, "bw-banner");
    gtk_widget_set_margin_start(state->banner, 12);
    gtk_widget_set_margin_end(state->banner, 12);
    gtk_widget_set_margin_top(state->banner, 8);
    set_accessible_label(state->banner,
                         "Reviews pending: 0. Activate to open the Connections page.");
    g_signal_connect(state->banner, "clicked", G_CALLBACK(on_banner_clicked), window);
    gtk_widget_set_visible(state->banner, FALSE);
    gtk_box_append(GTK_BOX(box), state->banner);

    state->stack = gtk_stack_new();
    gtk_stack_set_transition_type(GTK_STACK(state->stack), GTK_STACK_TRANSITION_TYPE_NONE);
    gtk_stack_set_hhomogeneous(GTK_STACK(state->stack), FALSE);
    gtk_stack_set_vhomogeneous(GTK_STACK(state->stack), FALSE);
    gtk_widget_set_vexpand(state->stack, TRUE);
    gtk_widget_set_hexpand(state->stack, TRUE);
    gtk_widget_set_size_request(state->stack, -1, 0);

    state->switcher = gtk_stack_switcher_new();
    gtk_widget_add_css_class(state->switcher, "bw-switcher");
    gtk_stack_switcher_set_stack(GTK_STACK_SWITCHER(state->switcher), GTK_STACK(state->stack));
    gtk_widget_set_margin_start(state->switcher, 12);
    gtk_widget_set_margin_end(state->switcher, 12);
    gtk_widget_set_margin_top(state->switcher, 8);
    gtk_widget_set_margin_bottom(state->switcher, 8);
    set_accessible_label(state->switcher, "Wallet views");
    /* Switcher sits under the top bar so it is reached right after the top
     * bar controls in tab order, and stays visible above the stack. */
    gtk_box_append(GTK_BOX(box), state->switcher);
    gtk_box_append(GTK_BOX(box), state->stack);

    state->overview_view = bw_overview_view_new(client);
    state->history_view = bw_history_view_new(client);
    state->connections_view = bw_connections_view_new(client);
    state->profile_send_view = bw_profile_send_view_new(client);
    state->diagnostics_view = bw_diagnostics_view_new(client);

    struct {
        GtkWidget *view;
        const gchar *name;
        const gchar *title;
    } const pages[] = {
        {state->overview_view, "overview", "Overview"},
        {state->history_view, "history", "Activity"},
        {state->connections_view, "connections", "Connections"},
        {state->profile_send_view, "profile", "Profile & Send"},
        {state->diagnostics_view, "diagnostics", "Diagnostics"},
    };
    for (gsize i = 0; i < G_N_ELEMENTS(pages); i++) {
        g_object_set_data(G_OBJECT(pages[i].view), "bw-view-kind", (gpointer)pages[i].name);
        gtk_widget_set_vexpand(pages[i].view, TRUE);
        gtk_widget_set_hexpand(pages[i].view, TRUE);
        gtk_stack_add_titled(GTK_STACK(state->stack), pages[i].view, pages[i].name, pages[i].title);
    }

    add_window_shortcuts(window);
    g_signal_connect(window, "destroy", G_CALLBACK(on_window_destroy), NULL);

    bw_app_attach_client(window, client);
    return window;
}

bw_client *bw_app_attached_client(GtkWidget *window) {
    bw_app_state *state = state_of(window);
    return state != NULL ? state->client : NULL;
}

void bw_app_attach_client(GtkWidget *window, bw_client *client) {
    if (window == NULL || !GTK_IS_WINDOW(window))
        return;
    bw_app_state *state = state_of(window);
    if (state == NULL)
        return;

    state->generation++;
    stop_polling(state);
    if (state->cancellable != NULL)
        g_cancellable_cancel(state->cancellable);
    g_clear_object(&state->cancellable);
    if (state->client != NULL)
        bw_client_set_events(state->client, NULL);

    state->client = client;
    state->in_flight = FALSE;
    state->has_connected = FALSE;
    state->client_exited = FALSE;
    replace_string(&state->instance_id, NULL);
    replace_string(&state->profile_name, NULL);
    replace_string(&state->network_name, NULL);
    update_profile_network_labels(state);
    gtk_widget_set_visible(state->banner, FALSE);
    gtk_widget_set_sensitive(state->refresh_button, client != NULL);
    if (client != NULL) {
        set_status_text(state, state->fixture_mode ? "Fixture — connecting…" : "Connecting…");
    } else {
        set_status_text(state, state->fixture_mode ? "Fixture — not connected" : "Not connected");
    }

    bw_overview_view_set_client(state->overview_view, client);
    bw_overview_view_refresh(state->overview_view);
    bw_history_view_set_client(state->history_view, client);
    bw_history_view_refresh(state->history_view);
    bw_connections_view_set_client(state->connections_view, client);
    bw_connections_view_refresh(state->connections_view);
    bw_profile_send_view_set_client(state->profile_send_view, client);
    bw_profile_send_view_refresh(state->profile_send_view);
    bw_diagnostics_view_set_client(state->diagnostics_view, client);
    bw_diagnostics_view_refresh(state->diagnostics_view);

    if (client != NULL) {
        bw_client_events events = {client_log_line, client_exited, window};
        bw_client_set_events(client, &events);
        issue_hello_req(state);
        start_polling(state);
    }
}

void bw_app_set_status_message(GtkWidget *window, const gchar *message) {
    bw_app_state *state = state_of(window);
    if (state == NULL)
        return;
    set_status_text(state, message != NULL && message[0] != '\0' ? message : "Not connected");
}
