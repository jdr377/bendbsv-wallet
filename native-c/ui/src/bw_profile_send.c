/* BendBSV desktop wallet UI — profile setup & local send (lane 8, bsv-c8yt.4.3.8).
 *
 * Two sections in one GtkBox:
 *  - Profile setup: create a native profile through bw_client_init_profile()
 *    (native `init`; never overwrites) or open one by starting the managed
 *    wallet child (bw_client_new/start) and attaching it to the shell.
 *  - Local send: an explicitly labelled P2PKH locking-script (hex) send.
 *    There is no canonical address-to-script consumer API (see
 *    adapters/consumer/bendbsv.h: no address/base58 entry point exists), so
 *    address entry is not offered in this alpha. A draft reserves nothing
 *    pre-approval (OPERATOR.md send_draft): rejecting leaves the wallet
 *    unchanged; approving signs and queues the durable outbox entry.
 *
 * All untrusted text (wallet errors, stderr tails, scripts, origins) is
 * rendered as plain text via gtk_label_set_text / GtkEntry only.
 */
#include "bw_app.h"
#include "bw_views.h"

#include <string.h>

/* Pure validation for the local-send inputs. Returns TRUE when the inputs
 * may be sent. On return *out_warn / *out_err (if non-NULL) hold a newly
 * allocated string the caller must free, or NULL when there is nothing to
 * report. Warnings are non-fatal: a script that is not the canonical
 * 25-byte P2PKH shape (76a914...88ac) is still allowed, but warned about,
 * because the alpha send flow takes the locking script as written.
 * *out_sats (if non-NULL) receives the parsed amount on success. */
gboolean bw_profile_send_validate(const gchar *script_hex, const gchar *amount_text,
                                  guint64 *out_sats, gchar **out_warn, gchar **out_err);

/* Pure helper: strip control characters to spaces and keep only the last
 * max_chars characters (UTF-8 safe). Caller frees. NULL input yields "". */
gchar *bw_profile_sanitize_tail(const gchar *text, gsize max_chars);

gboolean bw_profile_send_validate(const gchar *script_hex, const gchar *amount_text,
                                  guint64 *out_sats, gchar **out_warn, gchar **out_err) {
    gchar *warn = NULL;
    gchar *err = NULL;
    guint64 sats = 0;

    if (out_sats != NULL)
        *out_sats = 0;

    if (script_hex == NULL || script_hex[0] == '\0') {
        err = g_strdup("Locking script is empty.");
        goto done;
    }
    gsize hex_len = strlen(script_hex);
    if ((hex_len % 2u) != 0u) {
        err = g_strdup("Locking script hex must have an even number of digits.");
        goto done;
    }
    if (hex_len / 2u > 10000u) {
        err = g_strdup("Locking script is too long (maximum 10000 bytes).");
        goto done;
    }
    for (gsize i = 0; i < hex_len; i++) {
        gchar c = script_hex[i];
        gboolean hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        if (!hex) {
            err = g_strdup("Locking script must contain only hex digits (0-9, a-f).");
            goto done;
        }
    }

    if (!bw_sats_parse(amount_text, &sats)) {
        err = g_strdup("Amount must be a whole number of satoshis (digits only).");
        goto done;
    }
    if (sats == 0) {
        err = g_strdup("Amount must be greater than zero.");
        goto done;
    }

    /* Canonical P2PKH: 25 bytes, hex 76a914 <20-byte hash160> 88ac. */
    gboolean is_p2pkh = hex_len == 50u && g_ascii_strncasecmp(script_hex, "76a914", 6) == 0 &&
                        g_ascii_strncasecmp(script_hex + 46, "88ac", 4) == 0;
    if (!is_p2pkh) {
        warn = g_strdup("Warning: this is not a 25-byte P2PKH locking script "
                        "(76a914...88ac); it will be sent as written.");
    }
    if (out_sats != NULL)
        *out_sats = sats;

done:
    if (out_warn != NULL)
        *out_warn = warn;
    else
        g_free(warn);
    if (out_err != NULL)
        *out_err = err;
    else
        g_free(err);
    return err == NULL;
}

gchar *bw_profile_sanitize_tail(const gchar *text, gsize max_chars) {
    if (text == NULL)
        return g_strdup("");
    GString *clean = g_string_new("");
    for (const gchar *p = text; *p != '\0'; p++) {
        unsigned char c = (unsigned char)*p;
        if (c >= 32 && c != 127)
            g_string_append_c(clean, (char)c);
        else
            g_string_append_c(clean, ' ');
    }
    gchar *result = g_string_free(clean, FALSE);
    gsize total = (gsize)g_utf8_strlen(result, -1);
    if (max_chars == 0 || total <= max_chars) {
        gchar *stripped = g_strstrip(result);
        gchar *copy = g_strdup(stripped);
        g_free(result);
        return copy;
    }
    const gchar *tail = g_utf8_offset_to_pointer(result, (glong)(total - max_chars));
    gchar *copy = g_strdup(tail);
    g_free(result);
    gchar *stripped = g_strstrip(copy);
    gchar *out = g_strdup(stripped);
    g_free(copy);
    return out;
}

/* ------------------------------------------------------------------ */

typedef struct bw_profile_send_state bw_profile_send_state;

typedef enum {
    BW_PROFILE_ACTION_CREATE = 0,
    BW_PROFILE_ACTION_OPEN = 1,
    BW_PROFILE_ACTION_APPROVE = 2,
    BW_PROFILE_ACTION_REJECT = 3,
    BW_PROFILE_ACTION_BASELINE_SCAN = 4,
    BW_PROFILE_ACTION_RECOVERY_SCAN = 5,
} bw_profile_action;

/* Heap context handed to async client callbacks and alert dialogs. Holds a
 * reference on the state (and on the operation's GCancellable) so a late
 * callback can never touch freed memory; the generation guards against
 * rendering results for a profile the view has since switched away from. */
typedef struct {
    bw_profile_send_state *state;
    guint generation;
    bw_profile_action action;
    GCancellable *cancellable; /* owned by the context */
    GHashTable *scan_txids;    /* outbox scan chain: gchar* txid -> TRUE, or NULL */
    guint scan_offset;
} bw_profile_op_ctx;

struct bw_profile_send_state {
    gint ref_count;
    GtkWidget *view; /* borrowed; NULL after the weak notify */
    gboolean dead;
    guint generation;
    bw_client *client; /* borrowed from the shell/main; never freed here */

    GCancellable *snapshot_cancellable; /* borrowed from its op context */
    GCancellable *hello_cancellable;
    GCancellable *init_cancellable;
    GCancellable *draft_cancellable;
    GCancellable *decision_cancellable;
    GCancellable *scan_cancellable;
    gboolean baseline_ready;
    gboolean send_blocked_unknown; /* Send stays disabled until a recovery reload finishes */
    gboolean recovery_in_flight;
    gchar *recovery_code;        /* original approve error code while recovering */
    gchar *reject_ticket;        /* ticket awaiting reject-recovery snapshot check */
    GHashTable *baseline_outbox; /* gchar* txid -> TRUE, captured at draft time */
    gboolean snapshot_in_flight;
    gboolean hello_in_flight;
    gboolean init_in_flight;
    gboolean draft_in_flight;
    gboolean decision_in_flight;

    /* Last good snapshot identity, for the active-profile line. */
    gchar *snap_profile_name;
    gchar *snap_network;
    gchar *snap_instance;
    gchar *snap_error_code;
    gboolean has_snapshot;

    bw_review *draft_review; /* owned copy of the live send review, or NULL */

    GtkWidget *active_label;
    GtkWidget *config_paths_label;
    GtkWidget *profile_status;
    GtkWidget *platform_combo;
    GtkWidget *wsl_row;
    GtkWidget *wsl_entry;
    GtkWidget *wallet_entry;
    GtkWidget *profile_entry;
    GtkWidget *worker_entry;
    GtkWidget *archive_tool_entry;
    GtkWidget *archive_dir_entry;
    GtkWidget *port_entry;
    GtkWidget *broadcaster_entry;
    GtkWidget *spend_entry;
    GtkWidget *create_button;
    GtkWidget *open_button;

    GtkWidget *script_entry;
    GtkWidget *amount_entry;
    GtkWidget *amount_sats_label;
    GtkWidget *validation_label;
    GtkWidget *send_button;
    GtkWidget *send_status;
    GtkWidget *review_details;
    GtkWidget *approve_button;
    GtkWidget *reject_button;
};

static bw_profile_send_state *state_ref(bw_profile_send_state *state) {
    state->ref_count++;
    return state;
}

static void state_unref(gpointer data) {
    bw_profile_send_state *state = (bw_profile_send_state *)data;
    if (state == NULL)
        return;
    if (--state->ref_count > 0)
        return;
    g_clear_object(&state->snapshot_cancellable);
    g_clear_object(&state->hello_cancellable);
    g_clear_object(&state->init_cancellable);
    g_clear_object(&state->draft_cancellable);
    g_clear_object(&state->decision_cancellable);
    g_clear_object(&state->scan_cancellable);
    if (state->baseline_outbox != NULL)
        g_hash_table_destroy(state->baseline_outbox);
    g_free(state->recovery_code);
    g_free(state->reject_ticket);
    g_free(state->snap_profile_name);
    g_free(state->snap_network);
    g_free(state->snap_instance);
    g_free(state->snap_error_code);
    if (state->draft_review != NULL)
        bw_review_free(state->draft_review);
    g_free(state);
}

static bw_profile_send_state *view_state(GtkWidget *view) {
    if (view == NULL)
        return NULL;
    return (bw_profile_send_state *)g_object_get_data(G_OBJECT(view), "bw-profile-send-state");
}

static void cancel_one(GCancellable **slot) {
    if (*slot != NULL) {
        g_cancellable_cancel(*slot);
        *slot = NULL; /* the op context owns the reference until its callback */
    }
}

/* Disconnect / client switch: abandon every in-flight operation. Pending
 * callbacks still fire (with their op context) but the generation bump
 * makes them no-ops for rendering. */
static void cancel_all_ops(bw_profile_send_state *state) {
    state->generation++;
    cancel_one(&state->snapshot_cancellable);
    cancel_one(&state->hello_cancellable);
    cancel_one(&state->init_cancellable);
    cancel_one(&state->draft_cancellable);
    cancel_one(&state->decision_cancellable);
    cancel_one(&state->scan_cancellable);
    state->recovery_in_flight = FALSE;
    state->snapshot_in_flight = FALSE;
    state->hello_in_flight = FALSE;
    state->init_in_flight = FALSE;
    state->draft_in_flight = FALSE;
    state->decision_in_flight = FALSE;
}

static void view_weak_notify(gpointer data, GObject *where_the_object_was) {
    (void)where_the_object_was;
    bw_profile_send_state *state = (bw_profile_send_state *)data;
    state->view = NULL;
    state->dead = TRUE;
    cancel_all_ops(state);
    state_unref(state); /* releases the weak-reference hold */
}

static void state_widget_destroy(gpointer data) {
    bw_profile_send_state *state = (bw_profile_send_state *)data;
    state->view = NULL;
    state->dead = TRUE;
    cancel_all_ops(state);
    state_unref(state); /* releases the widget-data hold */
}

static bw_profile_op_ctx *op_ctx_new(bw_profile_send_state *state, bw_profile_action action) {
    bw_profile_op_ctx *ctx = g_new0(bw_profile_op_ctx, 1);
    ctx->state = state_ref(state);
    ctx->generation = state->generation;
    ctx->action = action;
    ctx->cancellable = g_cancellable_new();
    return ctx;
}

static void op_ctx_free(bw_profile_op_ctx *ctx) {
    if (ctx == NULL)
        return;
    if (ctx->scan_txids != NULL)
        g_hash_table_destroy(ctx->scan_txids);
    g_clear_object(&ctx->cancellable);
    state_unref(ctx->state);
    g_free(ctx);
}

static gboolean op_ctx_valid(const bw_profile_op_ctx *ctx) {
    const bw_profile_send_state *state = ctx->state;
    return !state->dead && state->view != NULL && ctx->generation == state->generation;
}

static void set_label_text(GtkWidget *label, const gchar *text) {
    if (label != NULL)
        gtk_label_set_text(GTK_LABEL(label), text != NULL ? text : "");
}

static void set_profile_status(bw_profile_send_state *state, const gchar *text) {
    if (!state->dead && state->view != NULL)
        set_label_text(state->profile_status, text);
}

static void set_send_status(bw_profile_send_state *state, const gchar *text) {
    if (!state->dead && state->view != NULL)
        set_label_text(state->send_status, text);
}

static gchar *dup_or_null_if_empty(const gchar *text) {
    return (text != NULL && text[0] != '\0') ? g_strdup(text) : NULL;
}

static const gchar *entry_text(GtkWidget *entry) {
    return gtk_editable_get_text(GTK_EDITABLE(entry));
}

static void set_entry_text(GtkWidget *entry, const gchar *text) {
    gtk_editable_set_text(GTK_EDITABLE(entry), text != NULL ? text : "");
}

static gchar *basename_or_unknown(const gchar *path) {
    if (path == NULL || path[0] == '\0')
        return g_strdup("Unknown");
    gchar *base = g_path_get_basename(path);
    if (base == NULL || base[0] == '\0') {
        g_free(base);
        return g_strdup("Unknown");
    }
    return base;
}

static const gchar *or_unknown(const gchar *text) {
    return (text != NULL && text[0] != '\0') ? text : "Unknown";
}

/* ------------------------------------------------------------------ */
/* Active-profile line + config paths                                  */

static void update_active_line(bw_profile_send_state *state) {
    if (state->client == NULL) {
        set_label_text(state->active_label, "No profile open");
        gtk_widget_set_visible(state->config_paths_label, FALSE);
        return;
    }
    gtk_widget_set_visible(state->config_paths_label, TRUE);
    if (state->has_snapshot) {
        gchar *text = g_strdup_printf(
            "Active profile: %s · network: %s · instance: %s", or_unknown(state->snap_profile_name),
            or_unknown(state->snap_network), or_unknown(state->snap_instance));
        set_label_text(state->active_label, text);
        g_free(text);
        return;
    }
    const bw_launch_config *config = bw_client_config(state->client);
    gchar *base = basename_or_unknown(config != NULL ? config->profile_dir : NULL);
    gchar *text = NULL;
    if (state->snap_error_code != NULL) {
        text = g_strdup_printf("Active profile: %s · network: awaiting snapshot (%s)", base,
                               state->snap_error_code);
    } else {
        text = g_strdup_printf("Active profile: %s · network: awaiting snapshot", base);
    }
    g_free(base);
    set_label_text(state->active_label, text);
    g_free(text);
}

static void update_config_paths_label(bw_profile_send_state *state) {
    if (state->client == NULL) {
        gtk_widget_set_visible(state->config_paths_label, FALSE);
        return;
    }
    const bw_launch_config *config = bw_client_config(state->client);
    gchar *text = g_strdup_printf("Profile directory: %s\nWallet executable: %s",
                                  config != NULL ? or_unknown(config->profile_dir) : "Unknown",
                                  config != NULL ? or_unknown(config->wallet_exe) : "Unknown");
    set_label_text(state->config_paths_label, text);
    g_free(text);
    gtk_widget_set_visible(state->config_paths_label, TRUE);
}

/* ------------------------------------------------------------------ */
/* Config entries: prefill, platform row, build + validate             */

static void prefill_from_config(bw_profile_send_state *state, const bw_launch_config *config) {
    if (config == NULL)
        return;
    gtk_drop_down_set_selected(GTK_DROP_DOWN(state->platform_combo),
                               config->platform == BW_PLATFORM_WINDOWS_WSL ? 1u : 0u);
    set_entry_text(state->wsl_entry, config->wsl_distro);
    set_entry_text(state->wallet_entry, config->wallet_exe);
    set_entry_text(state->profile_entry, config->profile_dir);
    set_entry_text(state->worker_entry, config->worker);
    set_entry_text(state->archive_tool_entry, config->archive_tool);
    set_entry_text(state->archive_dir_entry, config->archive_dir);
    if (config->port != 0) {
        gchar *port = g_strdup_printf("%u", config->port);
        set_entry_text(state->port_entry, port);
        g_free(port);
    } else {
        set_entry_text(state->port_entry, "");
    }
    set_entry_text(state->broadcaster_entry, config->broadcaster);
    set_entry_text(state->spend_entry, config->spend_source);
}

static void fill_config_from_env(bw_launch_config *config) {
    bw_launch_config_init(config);
#ifdef _WIN32
    config->platform = BW_PLATFORM_WINDOWS_WSL;
#else
    config->platform = BW_PLATFORM_LINUX;
#endif
    const gchar *value = NULL;
    value = g_getenv("BW_WALLET_EXE");
    config->wallet_exe = value != NULL ? g_strdup(value) : NULL;
    value = g_getenv("BW_WSL_DISTRO");
    config->wsl_distro = value != NULL ? g_strdup(value) : NULL;
    value = g_getenv("BW_PROFILE_DIR");
    config->profile_dir = value != NULL ? g_strdup(value) : NULL;
    value = g_getenv("BW_WORKER");
    config->worker = value != NULL ? g_strdup(value) : NULL;
    value = g_getenv("BW_ARCHIVE_TOOL");
    config->archive_tool = value != NULL ? g_strdup(value) : NULL;
    value = g_getenv("BW_ARCHIVE_DIR");
    config->archive_dir = value != NULL ? g_strdup(value) : NULL;
    value = g_getenv("BW_PORT");
    config->port = 0;
    if (value != NULL && value[0] != '\0') {
        gchar *end = NULL;
        guint64 parsed = g_ascii_strtoull(value, &end, 10);
        if (end != value && *end == '\0' && parsed <= 65535UL)
            config->port = (guint)parsed;
    }
    value = g_getenv("BW_BROADCASTER");
    config->broadcaster = value != NULL ? g_strdup(value) : NULL;
    value = g_getenv("BW_SPEND_SOURCE");
    config->spend_source = value != NULL ? g_strdup(value) : NULL;
}

static void update_platform_row(bw_profile_send_state *state) {
    gboolean wsl = gtk_drop_down_get_selected(GTK_DROP_DOWN(state->platform_combo)) == 1u;
    gtk_widget_set_visible(state->wsl_row, wsl);
    gtk_widget_set_sensitive(state->wsl_entry, wsl);
}

static void on_platform_changed(GtkDropDown *combo, GParamSpec *spec, gpointer user) {
    (void)combo;
    (void)spec;
    update_platform_row((bw_profile_send_state *)user);
}

/* Build a launch config from the entries and validate it. On failure the
 * first problem is returned in *error (caller frees) and FALSE returned. */
static gboolean build_config(bw_profile_send_state *state, bw_launch_config *config,
                             gchar **error) {
    bw_launch_config_init(config);
    config->platform = gtk_drop_down_get_selected(GTK_DROP_DOWN(state->platform_combo)) == 1u
                           ? BW_PLATFORM_WINDOWS_WSL
                           : BW_PLATFORM_LINUX;
    config->wallet_exe = dup_or_null_if_empty(entry_text(state->wallet_entry));
    config->profile_dir = dup_or_null_if_empty(entry_text(state->profile_entry));
    config->worker = dup_or_null_if_empty(entry_text(state->worker_entry));
    config->archive_tool = dup_or_null_if_empty(entry_text(state->archive_tool_entry));
    config->archive_dir = dup_or_null_if_empty(entry_text(state->archive_dir_entry));
    config->broadcaster = dup_or_null_if_empty(entry_text(state->broadcaster_entry));
    config->spend_source = dup_or_null_if_empty(entry_text(state->spend_entry));
    /* The WSL distro only applies (and is only sent) in WSL mode. */
    config->wsl_distro = config->platform == BW_PLATFORM_WINDOWS_WSL
                             ? dup_or_null_if_empty(entry_text(state->wsl_entry))
                             : NULL;

    const gchar *port_text = entry_text(state->port_entry);
    config->port = 0;
    if (port_text[0] != '\0') {
        gchar *end = NULL;
        guint64 parsed = g_ascii_strtoull(port_text, &end, 10);
        if (end == port_text || *end != '\0' || parsed > 65535u) {
            if (error != NULL)
                *error = g_strdup("Port must be a whole number between 0 and 65535.");
            bw_launch_config_clear(config);
            return FALSE;
        }
        config->port = (guint)parsed;
    }
    if (!bw_launch_config_validate(config, error)) {
        bw_launch_config_clear(config);
        return FALSE;
    }
    return TRUE;
}

/* ------------------------------------------------------------------ */
/* Snapshot fetch (active line only)                                   */

static void refresh_send_validation(bw_profile_send_state *state);
static void start_outbox_scan(bw_profile_send_state *state, bw_profile_action action);
static void clear_draft_display(bw_profile_send_state *state, const gchar *placeholder);
static void update_review_buttons(bw_profile_send_state *state);

static void snapshot_cb(bw_client *client, gboolean ok, const gchar *code, const gchar *message,
                        const bw_snapshot *snapshot, gpointer user) {
    (void)client;
    (void)message;
    bw_profile_op_ctx *ctx = (bw_profile_op_ctx *)user;
    bw_profile_send_state *state = ctx->state;
    if (op_ctx_valid(ctx)) {
        if (state->snapshot_cancellable == ctx->cancellable)
            state->snapshot_cancellable = NULL;
        state->snapshot_in_flight = FALSE;
        if (ok && snapshot != NULL) {
            g_free(state->snap_profile_name);
            g_free(state->snap_network);
            g_free(state->snap_instance);
            g_free(state->snap_error_code);
            state->snap_profile_name = dup_or_null_if_empty(snapshot->profile_name);
            state->snap_network = dup_or_null_if_empty(snapshot->network);
            state->snap_instance = dup_or_null_if_empty(snapshot->instance_id);
            state->snap_error_code = NULL;
            state->has_snapshot = TRUE;
            update_active_line(state);
            /* Reject recovery: if the snapshot no longer lists our operator
             * ticket, the lost response hid a successful dismissal. */
            if (state->reject_ticket != NULL) {
                gboolean still_live = FALSE;
                if (snapshot->reviews != NULL) {
                    for (guint ri = 0; ri < snapshot->reviews->len; ri++) {
                        const bw_review *review =
                            (const bw_review *)g_ptr_array_index(snapshot->reviews, ri);
                        if (review != NULL && review->ticket != NULL &&
                            g_strcmp0(review->ticket, state->reject_ticket) == 0)
                            still_live = TRUE;
                    }
                }
                if (!still_live) {
                    clear_draft_display(state, "No draft review.");
                    set_send_status(state,
                                    "Draft dismissed (recovered after lost response); wallet "
                                    "unchanged.");
                } else {
                    set_send_status(state,
                                    "Reject did not take effect — the draft is still live in the "
                                    "wallet.");
                }
                g_clear_pointer(&state->reject_ticket, g_free);
                update_review_buttons(state);
                refresh_send_validation(state);
            }
            /* Retry a missing baseline / recovery scan after a reload. */
            if (state->draft_review != NULL && !state->baseline_ready &&
                !state->recovery_in_flight && state->scan_cancellable == NULL)
                start_outbox_scan(state, BW_PROFILE_ACTION_BASELINE_SCAN);
            else if (state->send_blocked_unknown && !state->recovery_in_flight &&
                     state->scan_cancellable == NULL)
                start_outbox_scan(state, BW_PROFILE_ACTION_RECOVERY_SCAN);
        } else if (!state->has_snapshot) {
            g_free(state->snap_error_code);
            state->snap_error_code = g_strdup(code != NULL ? code : "error");
            update_active_line(state);
        }
    }
    if (snapshot != NULL)
        bw_snapshot_free((bw_snapshot *)snapshot);
    op_ctx_free(ctx);
}

static void fetch_snapshot(bw_profile_send_state *state) {
    if (state->dead || state->view == NULL || state->client == NULL || state->snapshot_in_flight)
        return;
    bw_profile_op_ctx *ctx = op_ctx_new(state, BW_PROFILE_ACTION_OPEN);
    state->snapshot_cancellable = ctx->cancellable;
    state->snapshot_in_flight = TRUE;
    bw_client_snapshot(state->client, ctx->cancellable, snapshot_cb, ctx);
}

/* ------------------------------------------------------------------ */
/* Review rendering                                                    */

static bw_review *copy_review(const bw_review *review) {
    if (review == NULL)
        return NULL;
    bw_review *copy = g_new0(bw_review, 1);
    copy->ticket = dup_or_null_if_empty(review->ticket);
    copy->kind = dup_or_null_if_empty(review->kind);
    copy->origin = dup_or_null_if_empty(review->origin);
    copy->source = dup_or_null_if_empty(review->source);
    copy->fee_available = review->fee_available;
    copy->fee = review->fee;
    copy->no_send = review->no_send;
    copy->expires_at_ms = review->expires_at_ms;
    copy->import_txid = dup_or_null_if_empty(review->import_txid);
    if (review->outputs != NULL) {
        copy->outputs = g_ptr_array_new();
        for (guint i = 0; i < review->outputs->len; i++) {
            const bw_review_output *out =
                (const bw_review_output *)g_ptr_array_index(review->outputs, i);
            bw_review_output *oc = g_new0(bw_review_output, 1);
            oc->satoshis_available = out->satoshis_available;
            oc->satoshis = out->satoshis;
            oc->script_hex = dup_or_null_if_empty(out->script_hex);
            oc->index = out->index;
            g_ptr_array_add(copy->outputs, oc);
        }
    }
    if (review->publications != NULL) {
        copy->publications = g_ptr_array_new();
        for (guint i = 0; i < review->publications->len; i++)
            g_ptr_array_add(copy->publications,
                            g_strdup((const gchar *)g_ptr_array_index(review->publications, i)));
    }
    return copy;
}

static void clear_review_details(bw_profile_send_state *state) {
    GtkWidget *child = gtk_widget_get_first_child(state->review_details);
    while (child != NULL) {
        GtkWidget *next = gtk_widget_get_next_sibling(child);
        gtk_widget_unparent(child);
        child = next;
    }
}

static GtkWidget *add_detail_label(GtkWidget *parent, const gchar *text, gboolean selectable,
                                   gboolean mono) {
    GtkWidget *label = gtk_label_new(text);
    gtk_label_set_xalign(GTK_LABEL(label), 0.0f);
    gtk_label_set_wrap(GTK_LABEL(label), TRUE);
    gtk_label_set_selectable(GTK_LABEL(label), selectable);
    if (mono)
        gtk_widget_add_css_class(label, "monospace");
    gtk_box_append(GTK_BOX(parent), label);
    return label;
}

static void on_copy_clicked(GtkButton *button, gpointer user) {
    (void)user;
    const gchar *text = (const gchar *)g_object_get_data(G_OBJECT(button), "bw-copy-text");
    if (text == NULL)
        return;
    GdkClipboard *clipboard = gtk_widget_get_clipboard(GTK_WIDGET(button));
    if (clipboard != NULL)
        gdk_clipboard_set_text(clipboard, text);
}

static GtkWidget *add_copy_button(GtkWidget *parent, const gchar *text) {
    GtkWidget *button = gtk_button_new_with_label("Copy");
    g_object_set_data_full(G_OBJECT(button), "bw-copy-text", g_strdup(text != NULL ? text : ""),
                           g_free);
    g_signal_connect(button, "clicked", G_CALLBACK(on_copy_clicked), NULL);
    gtk_box_append(GTK_BOX(parent), button);
    return button;
}

static void update_review_buttons(bw_profile_send_state *state) {
    /* Approve/Reject require a completed outbox baseline and no pending
     * outcome recovery: a ticket whose outcome is unknown is never
     * re-offered for another decision click. */
    gboolean sensitive = state->draft_review != NULL && !state->decision_in_flight &&
                         state->baseline_ready && state->reject_ticket == NULL &&
                         !state->send_blocked_unknown && !state->recovery_in_flight;
    gboolean visible = state->draft_review != NULL;
    gtk_widget_set_visible(state->approve_button, visible);
    gtk_widget_set_visible(state->reject_button, visible);
    gtk_widget_set_sensitive(state->approve_button, sensitive);
    gtk_widget_set_sensitive(state->reject_button, sensitive);
}

static void clear_draft_display(bw_profile_send_state *state, const gchar *placeholder) {
    if (state->draft_review != NULL) {
        bw_review_free(state->draft_review);
        state->draft_review = NULL;
    }
    clear_review_details(state);
    add_detail_label(state->review_details, placeholder != NULL ? placeholder : "No draft review.",
                     FALSE, FALSE);
    update_review_buttons(state);
}

static void update_profile_buttons(bw_profile_send_state *state) {
    gtk_widget_set_sensitive(state->create_button, !state->init_in_flight);
    gtk_widget_set_sensitive(state->open_button, !state->init_in_flight);
}

static void refresh_send_validation(bw_profile_send_state *state);

static void render_review(bw_profile_send_state *state) {
    clear_review_details(state);
    const bw_review *review = state->draft_review;
    if (review == NULL) {
        add_detail_label(state->review_details, "No draft review.", FALSE, FALSE);
        update_review_buttons(state);
        return;
    }
    gchar *text = NULL;
    text = g_strdup_printf("Ticket: %s", or_unknown(review->ticket));
    GtkWidget *ticket_label = add_detail_label(state->review_details, text, TRUE, TRUE);
    (void)ticket_label;
    g_free(text);

    if (review->fee_available) {
        gchar *fee = bw_sats_format(review->fee);
        text = g_strdup_printf("Fee: %s sats", fee);
        g_free(fee);
    } else {
        text = g_strdup("Fee: Unknown");
    }
    add_detail_label(state->review_details, text, TRUE, FALSE);
    g_free(text);

    add_detail_label(state->review_details, review->no_send ? "no_send: yes" : "no_send: no", TRUE,
                     FALSE);

    if (review->expires_at_ms >= 0) {
        text = g_strdup_printf("Expires (epoch ms): %" G_GINT64_FORMAT, review->expires_at_ms);
    } else {
        text = g_strdup("Expires: Unknown");
    }
    add_detail_label(state->review_details, text, TRUE, FALSE);
    g_free(text);

    text = g_strdup_printf("Kind: %s · Source: %s · Origin: %s", or_unknown(review->kind),
                           or_unknown(review->source), or_unknown(review->origin));
    add_detail_label(state->review_details, text, TRUE, TRUE);
    g_free(text);

    add_detail_label(state->review_details, "Outputs:", FALSE, FALSE);
    if (review->outputs == NULL || review->outputs->len == 0) {
        add_detail_label(state->review_details, "Unknown (none supplied)", TRUE, FALSE);
    } else {
        for (guint i = 0; i < review->outputs->len; i++) {
            const bw_review_output *out =
                (const bw_review_output *)g_ptr_array_index(review->outputs, i);
            GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
            gtk_box_append(GTK_BOX(state->review_details), row);
            gchar *amount_text = NULL;
            if (out->satoshis_available) {
                gchar *amount = bw_sats_format(out->satoshis);
                amount_text = g_strdup_printf("#%u: %s sats", i, amount);
                g_free(amount);
            } else {
                amount_text = g_strdup_printf("#%u: Unknown sats", i);
            }
            GtkWidget *amount_label = gtk_label_new(amount_text);
            gtk_label_set_xalign(GTK_LABEL(amount_label), 0.0f);
            gtk_box_append(GTK_BOX(row), amount_label);
            g_free(amount_text);
            GtkWidget *script_label =
                gtk_label_new(out->script_hex != NULL ? out->script_hex : "Unknown");
            gtk_label_set_xalign(GTK_LABEL(script_label), 0.0f);
            gtk_label_set_selectable(GTK_LABEL(script_label), TRUE);
            gtk_widget_add_css_class(script_label, "monospace");
            gtk_widget_set_hexpand(script_label, TRUE);
            gtk_box_append(GTK_BOX(row), script_label);
            add_copy_button(row, out->script_hex != NULL ? out->script_hex : "");
        }
    }
    if (review->publications != NULL) {
        for (guint i = 0; i < review->publications->len; i++) {
            const gchar *txid = (const gchar *)g_ptr_array_index(review->publications, i);
            text = g_strdup_printf("Publication: %s", or_unknown(txid));
            add_detail_label(state->review_details, text, TRUE, TRUE);
            g_free(text);
        }
    }
    if (review->import_txid != NULL) {
        text = g_strdup_printf("Import txid: %s", review->import_txid);
        add_detail_label(state->review_details, text, TRUE, TRUE);
        g_free(text);
    }
    update_review_buttons(state);
    refresh_send_validation(state);
}

static void render_result_txid(bw_profile_send_state *state, const gchar *txid) {
    clear_review_details(state);
    if (txid == NULL || txid[0] == '\0') {
        add_detail_label(state->review_details, "Approved — no transaction id was supplied.", FALSE,
                         FALSE);
        return;
    }
    GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_box_append(GTK_BOX(state->review_details), row);
    gchar *text = g_strdup_printf("TxID: %s", txid);
    GtkWidget *label = gtk_label_new(text);
    g_free(text);
    gtk_label_set_xalign(GTK_LABEL(label), 0.0f);
    gtk_label_set_selectable(GTK_LABEL(label), TRUE);
    gtk_widget_add_css_class(label, "monospace");
    gtk_widget_set_hexpand(label, TRUE);
    gtk_box_append(GTK_BOX(row), label);
    add_copy_button(row, txid);
}

static gchar *build_review_detail_text(const bw_review *review) {
    GString *out = g_string_new("");
    if (review == NULL) {
        g_string_append(out, "No draft review.");
        return g_string_free(out, FALSE);
    }
    g_string_append_printf(out, "Ticket: %s\n", or_unknown(review->ticket));
    if (review->fee_available) {
        gchar *fee = bw_sats_format(review->fee);
        g_string_append_printf(out, "Fee: %s sats\n", fee);
        g_free(fee);
    } else {
        g_string_append(out, "Fee: Unknown\n");
    }
    g_string_append_printf(out, "no_send: %s\n", review->no_send ? "yes" : "no");
    if (review->expires_at_ms >= 0)
        g_string_append_printf(out, "Expires (epoch ms): %" G_GINT64_FORMAT "\n",
                               review->expires_at_ms);
    else
        g_string_append(out, "Expires: Unknown\n");
    g_string_append(out, "Outputs:\n");
    if (review->outputs == NULL || review->outputs->len == 0) {
        g_string_append(out, "Unknown (none supplied)\n");
    } else {
        for (guint i = 0; i < review->outputs->len; i++) {
            const bw_review_output *output =
                (const bw_review_output *)g_ptr_array_index(review->outputs, i);
            if (output->satoshis_available) {
                gchar *amount = bw_sats_format(output->satoshis);
                g_string_append_printf(out, "#%u: %s sats, script %s\n", i, amount,
                                       or_unknown(output->script_hex));
                g_free(amount);
            } else {
                g_string_append_printf(out, "#%u: Unknown sats, script %s\n", i,
                                       or_unknown(output->script_hex));
            }
        }
    }
    return g_string_free(out, FALSE);
}

/* ------------------------------------------------------------------ */
/* Local send validation wiring                                        */

static void refresh_send_validation(bw_profile_send_state *state) {
    if (state->dead || state->view == NULL)
        return;
    const gchar *script = entry_text(state->script_entry);
    const gchar *amount_text = entry_text(state->amount_entry);
    guint64 sats = 0;
    gchar *warn = NULL;
    gchar *err = NULL;
    gboolean valid = bw_profile_send_validate(script, amount_text, &sats, &warn, &err);

    guint64 parsed = 0;
    if (bw_sats_parse(amount_text, &parsed) && parsed > 0) {
        gchar *formatted = bw_sats_format(parsed);
        gchar *label = g_strdup_printf("%s sats", formatted);
        g_free(formatted);
        set_label_text(state->amount_sats_label, label);
        g_free(label);
    } else {
        set_label_text(state->amount_sats_label, "— sats");
    }

    if (err != NULL)
        set_label_text(state->validation_label, err);
    else if (warn != NULL)
        set_label_text(state->validation_label, warn);
    else
        set_label_text(state->validation_label, "");
    g_free(warn);
    g_free(err);

    gboolean sensitive = state->client != NULL && valid && !state->draft_in_flight &&
                         !state->decision_in_flight && state->draft_review == NULL &&
                         !state->send_blocked_unknown && !state->recovery_in_flight;
    gtk_widget_set_sensitive(state->send_button, sensitive);
}

static void on_send_input_changed(GtkEntry *entry, gpointer user) {
    (void)entry;
    refresh_send_validation((bw_profile_send_state *)user);
}

/* ------------------------------------------------------------------ */
/* Async callbacks: init, hello, send_draft, approve/reject            */

static void init_cb(gboolean ok, const gchar *code, const gchar *message, gint exit_code,
                    const gchar *stderr_tail, gpointer user) {
    (void)exit_code;
    bw_profile_op_ctx *ctx = (bw_profile_op_ctx *)user;
    bw_profile_send_state *state = ctx->state;
    if (op_ctx_valid(ctx)) {
        if (state->init_cancellable == ctx->cancellable)
            state->init_cancellable = NULL;
        state->init_in_flight = FALSE;
        update_profile_buttons(state);
        if (ok) {
            set_profile_status(state, "Profile created. Use Open profile to start the wallet "
                                      "for it.");
        } else {
            gchar *tail = bw_profile_sanitize_tail(stderr_tail, 500);
            GString *text = g_string_new("");
            if (code != NULL || message != NULL) {
                g_string_append_printf(text, "Profile creation failed (%s): %s",
                                       code != NULL ? code : "error",
                                       message != NULL ? message : "no details");
            } else {
                g_string_append(text, "Profile creation failed.");
            }
            if (tail[0] != '\0')
                g_string_append_printf(text, "\n%s", tail);
            set_profile_status(state, text->str);
            g_string_free(text, TRUE);
            g_free(tail);
        }
    }
    op_ctx_free(ctx);
}

static void hello_cb(bw_client *client, gboolean ok, const gchar *code, const gchar *message,
                     const bw_hello *hello, gpointer user) {
    (void)client;
    bw_profile_op_ctx *ctx = (bw_profile_op_ctx *)user;
    bw_profile_send_state *state = ctx->state;
    if (op_ctx_valid(ctx)) {
        if (state->hello_cancellable == ctx->cancellable)
            state->hello_cancellable = NULL;
        state->hello_in_flight = FALSE;
        if (ok) {
            gchar *text =
                g_strdup_printf("Handshake OK — network: %s (instance %s)",
                                hello != NULL ? or_unknown(hello->network) : "Unknown",
                                hello != NULL ? or_unknown(hello->instance_id) : "Unknown");
            set_profile_status(state, text);
            g_free(text);
            fetch_snapshot(state);
        } else {
            /* Leave the profile attached: the shell status reflects the
             * failure and the user can retry or open another profile.
             * Never auto-kill the child from here. */
            gchar *text = g_strdup_printf("Handshake failed (%s): %s. Profile left attached.",
                                          code != NULL ? code : "error",
                                          message != NULL ? message : "no details");
            set_profile_status(state, text);
            g_free(text);
        }
    }
    if (hello != NULL)
        bw_hello_free((bw_hello *)hello);
    op_ctx_free(ctx);
}

/* ---- outbox scans: baseline capture and lost-response recovery ----
 *
 * The endpoint's history lists outbox records first, so paging from
 * offset 0 finds every outbox entry. Scans are capped at 5000 entries;
 * beyond that the diff is best-effort and the status text says so via
 * the unknown-outcome wording. */

static void scan_cb(bw_client *client, gboolean ok, const gchar *code, const gchar *message,
                    const bw_history_page *page, gpointer user) {
    (void)client;
    (void)message;
    bw_profile_op_ctx *ctx = (bw_profile_op_ctx *)user;
    bw_profile_send_state *state = ctx->state;
    if (op_ctx_valid(ctx)) {
        if (state->scan_cancellable == ctx->cancellable)
            state->scan_cancellable = NULL;
        if (!ok || page == NULL) {
            if (ctx->action == BW_PROFILE_ACTION_RECOVERY_SCAN) {
                state->recovery_in_flight = FALSE;
                gchar *text =
                    g_strdup_printf("Outcome unknown and the recovery reload failed (%s) — check "
                                    "Connections/Outbox before sending again.",
                                    code != NULL ? code : "error");
                set_send_status(state, text);
                g_free(text);
            } else {
                state->baseline_ready = FALSE;
                gchar *text = g_strdup_printf(
                    "Draft created but the outbox baseline could not be loaded (%s) — "
                    "approving is disabled until it loads. Press Refresh to retry.",
                    code != NULL ? code : "error");
                set_send_status(state, text);
                g_free(text);
            }
            update_review_buttons(state);
            refresh_send_validation(state);
        } else {
            guint i;
            if (page->entries != NULL) {
                for (i = 0; i < page->entries->len; i++) {
                    const bw_history_entry *entry =
                        (const bw_history_entry *)g_ptr_array_index(page->entries, i);
                    if (entry != NULL && entry->kind != NULL &&
                        g_strcmp0(entry->kind, "outbox") == 0 && entry->txid != NULL &&
                        entry->txid[0] != '\0')
                        g_hash_table_add(ctx->scan_txids, g_strdup(entry->txid));
                }
            }
            guint page_len = page->entries != NULL ? page->entries->len : 0;
            gboolean more = page_len > 0 && ctx->scan_offset + page_len < page->total &&
                            ctx->scan_offset < 5000;
            guint next_offset = ctx->scan_offset + page_len;
            bw_history_page_free((bw_history_page *)page);
            if (more) {
                ctx->scan_offset = next_offset;
                state->scan_cancellable = ctx->cancellable;
                bw_client_history(state->client, ctx->cancellable, (guint)next_offset, 200, "", "",
                                  scan_cb, ctx);
                return; /* ctx (and its scan set) carries to the next page */
            }
            if (ctx->action == BW_PROFILE_ACTION_BASELINE_SCAN) {
                if (state->baseline_outbox != NULL)
                    g_hash_table_destroy(state->baseline_outbox);
                state->baseline_outbox = g_steal_pointer(&ctx->scan_txids);
                state->baseline_ready = TRUE;
                if (state->draft_review != NULL)
                    set_send_status(state, "Draft created — review it before approving.");
            } else {
                /* Recovery: any outbox txid not in the baseline was
                 * committed by the approval whose response was lost. */
                gchar *new_txid = NULL;
                GHashTableIter iter;
                gpointer key;
                g_hash_table_iter_init(&iter, ctx->scan_txids);
                while (!new_txid && g_hash_table_iter_next(&iter, &key, NULL)) {
                    const gchar *txid = (const gchar *)key;
                    if (state->baseline_outbox == NULL ||
                        !g_hash_table_contains(state->baseline_outbox, txid))
                        new_txid = g_strdup(txid);
                }
                gboolean was_stale = state->recovery_code != NULL &&
                                     g_strcmp0(state->recovery_code, "stale_review") == 0;
                state->recovery_in_flight = FALSE;
                state->send_blocked_unknown = FALSE;
                if (state->baseline_outbox != NULL)
                    g_hash_table_destroy(state->baseline_outbox);
                state->baseline_outbox = g_steal_pointer(&ctx->scan_txids);
                state->baseline_ready = TRUE;
                g_clear_pointer(&state->recovery_code, g_free);
                if (new_txid != NULL) {
                    clear_draft_display(state, "No draft review.");
                    render_result_txid(state, new_txid);
                    gchar *text = g_strdup_printf(
                        "Send was recorded in the outbox (the approval response was lost or "
                        "its ticket had already been consumed). TxID: %s — queued in outbox; "
                        "broadcaster acknowledgement is not confirmation.",
                        new_txid);
                    set_send_status(state, text);
                    g_free(text);
                } else {
                    clear_draft_display(state, "No draft review.");
                    set_send_status(
                        state, was_stale ? "Review expired or was superseded before any "
                                           "commitment; no new outbox entry found after reloading "
                                           "wallet state. Draft cleared."
                                         : "Outcome unknown: the approval response was lost and "
                                           "no new outbox entry was found after reloading wallet "
                                           "and outbox state. Check Connections/Outbox before "
                                           "sending again.");
                }
                g_free(new_txid);
            }
            update_review_buttons(state);
            refresh_send_validation(state);
            op_ctx_free(ctx);
            return;
        }
    }
    if (page != NULL)
        bw_history_page_free((bw_history_page *)page);
    op_ctx_free(ctx);
}

static void start_outbox_scan(bw_profile_send_state *state, bw_profile_action action) {
    bw_profile_op_ctx *ctx;
    if (state->dead || state->view == NULL || state->client == NULL ||
        state->scan_cancellable != NULL)
        return;
    ctx = op_ctx_new(state, action);
    ctx->scan_txids = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
    ctx->scan_offset = 0;
    state->scan_cancellable = ctx->cancellable;
    if (action == BW_PROFILE_ACTION_RECOVERY_SCAN)
        state->recovery_in_flight = TRUE;
    bw_client_history(state->client, ctx->cancellable, 0, 200, "", "", scan_cb, ctx);
}

static void draft_cb(bw_client *client, gboolean ok, const gchar *code, const gchar *message,
                     const bw_review *review, gpointer user) {
    (void)client;
    bw_profile_op_ctx *ctx = (bw_profile_op_ctx *)user;
    bw_profile_send_state *state = ctx->state;
    if (op_ctx_valid(ctx)) {
        if (state->draft_cancellable == ctx->cancellable)
            state->draft_cancellable = NULL;
        state->draft_in_flight = FALSE;
        if (ok && review != NULL) {
            if (state->draft_review != NULL)
                bw_review_free(state->draft_review);
            state->draft_review = copy_review(review);
            /* Capture the pre-send outbox set now: if the approval response
             * is ever lost, recovery diffs against this baseline instead of
             * guessing. Approving stays disabled until the baseline lands. */
            if (state->baseline_outbox != NULL) {
                g_hash_table_destroy(state->baseline_outbox);
                state->baseline_outbox = NULL;
            }
            state->baseline_ready = FALSE;
            render_review(state);
            set_send_status(state, "Draft created — loading outbox baseline…");
            start_outbox_scan(state, BW_PROFILE_ACTION_BASELINE_SCAN);
            refresh_send_validation(state);
        } else {
            clear_draft_display(state, "No draft review.");
            if (code != NULL && g_strcmp0(code, "stale_review") == 0) {
                set_send_status(state,
                                "Draft creation was rejected as stale; no draft was created.");
            } else {
                gchar *text = g_strdup_printf("Send failed (%s): %s", code != NULL ? code : "error",
                                              message != NULL ? message : "no details");
                set_send_status(state, text);
                g_free(text);
            }
            refresh_send_validation(state);
        }
    }
    if (review != NULL)
        bw_review_free((bw_review *)review);
    op_ctx_free(ctx);
}

static void decision_cb_common(gboolean ok, const gchar *code, const gchar *message,
                               const bw_op_result *result, bw_profile_op_ctx *ctx,
                               gboolean approve) {
    (void)message; /* outcomes are recovered from wallet state, not error text */
    bw_profile_send_state *state = ctx->state;
    if (op_ctx_valid(ctx)) {
        if (state->decision_cancellable == ctx->cancellable)
            state->decision_cancellable = NULL;
        state->decision_in_flight = FALSE;
        if (ok) {
            gchar *txid = result != NULL ? dup_or_null_if_empty(result->txid) : NULL;
            clear_draft_display(state, "No draft review.");
            if (approve) {
                render_result_txid(state, txid);
                gtk_widget_set_visible(state->approve_button, FALSE);
                gtk_widget_set_visible(state->reject_button, FALSE);
                const gchar *phrase = "queued in outbox — see Connections/Outbox; broadcaster "
                                      "acknowledgement is not confirmation";
                gchar *text = NULL;
                if (txid != NULL)
                    text = g_strdup_printf("Approved and %s. TxID: %s", phrase, txid);
                else
                    text = g_strdup_printf("Approved and %s.", phrase);
                set_send_status(state, text);
                g_free(text);
                g_free(txid);
                fetch_snapshot(state);
            } else {
                g_free(txid);
                set_send_status(state, "Draft rejected; wallet unchanged.");
            }
            refresh_send_validation(state);
        } else if (approve) {
            /* Any approve failure can hide a commit: a lost response leaves
             * the client with timeout/io, and a retry on the consumed ticket
             * then returns stale_review even though the send committed.
             * Never re-offer this ticket and never claim the wallet is
             * unchanged: clear the draft, block Send, and reload wallet +
             * outbox state to recover the true outcome first. */
            g_free(state->recovery_code);
            state->recovery_code = g_strdup(code != NULL ? code : "wallet_error");
            clear_draft_display(state, "No draft review.");
            state->send_blocked_unknown = TRUE;
            state->recovery_in_flight = TRUE;
            set_send_status(state, "Approval outcome unknown — reloading wallet and outbox "
                                   "state…");
            fetch_snapshot(state);
            start_outbox_scan(state, BW_PROFILE_ACTION_RECOVERY_SCAN);
            refresh_send_validation(state);
        } else {
            /* Reject commits nothing in the endpoint either way; a lost
             * response means the ticket is already gone. Verify via a
             * snapshot reload instead of guessing (snapshot_cb resolves
             * state->reject_ticket). */
            g_free(state->reject_ticket);
            state->reject_ticket =
                g_strdup(state->draft_review != NULL && state->draft_review->ticket != NULL
                             ? state->draft_review->ticket
                             : "");
            set_send_status(state, "Reject outcome unknown — reloading wallet state…");
            update_review_buttons(state);
            fetch_snapshot(state);
            refresh_send_validation(state);
        }
    }
    if (result != NULL)
        bw_op_result_free((bw_op_result *)result);
    op_ctx_free(ctx);
}

static void approve_cb(bw_client *client, gboolean ok, const gchar *code, const gchar *message,
                       const bw_op_result *result, gpointer user) {
    (void)client;
    decision_cb_common(ok, code, message, result, (bw_profile_op_ctx *)user, TRUE);
}

static void reject_cb(bw_client *client, gboolean ok, const gchar *code, const gchar *message,
                      const bw_op_result *result, gpointer user) {
    (void)client;
    decision_cb_common(ok, code, message, result, (bw_profile_op_ctx *)user, FALSE);
}

/* ------------------------------------------------------------------ */
/* Confirm dialogs (GtkAlertDialog; Cancel is the default button)      */

static void do_create_profile(bw_profile_send_state *state);
static void do_open_profile(bw_profile_send_state *state);
static void do_decision(bw_profile_send_state *state, gboolean approve);

static void on_alert_chosen(GObject *source, GAsyncResult *result, gpointer user) {
    bw_profile_op_ctx *ctx = (bw_profile_op_ctx *)user;
    bw_profile_send_state *state = ctx->state;
    GError *error = NULL;
    gint response = gtk_alert_dialog_choose_finish(GTK_ALERT_DIALOG(source), result, &error);
    g_clear_error(&error);
    bw_profile_action action = ctx->action;
    gboolean valid = op_ctx_valid(ctx);
    if (valid && response == 0) {
        switch (action) {
        case BW_PROFILE_ACTION_CREATE:
            do_create_profile(state);
            break;
        case BW_PROFILE_ACTION_OPEN:
            do_open_profile(state);
            break;
        case BW_PROFILE_ACTION_APPROVE:
            do_decision(state, TRUE);
            break;
        case BW_PROFILE_ACTION_REJECT:
            do_decision(state, FALSE);
            break;
        case BW_PROFILE_ACTION_BASELINE_SCAN:
        case BW_PROFILE_ACTION_RECOVERY_SCAN:
            break; /* scan actions never own an alert dialog */
        }
    }
    op_ctx_free(ctx);
}

/* Show a confirm dialog. Buttons are {confirm, Cancel}; Cancel (index 1)
 * is both the default and the cancel button, so it takes initial focus. */
static void confirm_action(bw_profile_send_state *state, bw_profile_action action,
                           const gchar *confirm_label, const gchar *heading, const gchar *detail) {
    GtkAlertDialog *dialog = gtk_alert_dialog_new("%s", heading != NULL ? heading : "Confirm");
    const gchar *buttons[] = {confirm_label, "Cancel", NULL};
    gtk_alert_dialog_set_buttons(dialog, buttons);
    gtk_alert_dialog_set_default_button(dialog, 1);
    gtk_alert_dialog_set_cancel_button(dialog, 1);
    if (detail != NULL)
        gtk_alert_dialog_set_detail(dialog, detail);

    GtkWidget *root = state->view != NULL ? (GtkWidget *)gtk_widget_get_root(state->view) : NULL;
    GtkWindow *parent = (root != NULL && GTK_IS_WINDOW(root)) ? GTK_WINDOW(root) : NULL;
    bw_profile_op_ctx *ctx = op_ctx_new(state, action);
    /* The dialog does not need the op cancellable; drop ours so the dialog
     * context's lifetime is only the state reference. */
    g_clear_object(&ctx->cancellable);
    gtk_alert_dialog_choose(dialog, parent, NULL, on_alert_chosen, ctx);
    g_object_unref(dialog);
}

static void on_create_clicked(GtkButton *button, gpointer user) {
    (void)button;
    bw_profile_send_state *state = (bw_profile_send_state *)user;
    if (state->dead || state->view == NULL || state->init_in_flight)
        return;
    /* Confirm first; the config is built and validated after the user
     * confirms, and the first validation error aborts the action. */
    gchar *detail = g_strdup_printf(
        "This runs the native wallet init for the profile directory below. It will NOT "
        "overwrite an existing profile.\n\nProfile directory: %s\nWallet executable: %s",
        or_unknown(entry_text(state->profile_entry)), or_unknown(entry_text(state->wallet_entry)));
    confirm_action(state, BW_PROFILE_ACTION_CREATE, "Create profile", "Create profile?", detail);
    g_free(detail);
}

static void on_open_clicked(GtkButton *button, gpointer user) {
    (void)button;
    bw_profile_send_state *state = (bw_profile_send_state *)user;
    if (state->dead || state->view == NULL || state->init_in_flight)
        return;
    /* Confirm first; the config is built and validated after the user
     * confirms, and the first validation error aborts the action. */
    gchar *detail = g_strdup_printf(
        "This starts the wallet child process for the selected profile.\n\n"
        "Profile directory: %s\nWallet executable: %s\nPort: %s",
        or_unknown(entry_text(state->profile_entry)), or_unknown(entry_text(state->wallet_entry)),
        or_unknown(entry_text(state->port_entry)));
    confirm_action(state, BW_PROFILE_ACTION_OPEN, "Open profile", "Open profile?", detail);
    g_free(detail);
}

static void do_create_profile(bw_profile_send_state *state) {
    if (state->dead || state->view == NULL || state->init_in_flight)
        return;
    bw_launch_config config;
    gchar *error = NULL;
    if (!build_config(state, &config, &error)) {
        set_profile_status(state, error != NULL ? error : "Invalid profile configuration.");
        g_free(error);
        return;
    }
    bw_profile_op_ctx *ctx = op_ctx_new(state, BW_PROFILE_ACTION_CREATE);
    state->init_cancellable = ctx->cancellable;
    state->init_in_flight = TRUE;
    update_profile_buttons(state);
    set_profile_status(state, "Creating profile…");
    bw_client_init_profile(&config, ctx->cancellable, init_cb, ctx);
    bw_launch_config_clear(&config);
}

static void do_open_profile(bw_profile_send_state *state) {
    if (state->dead || state->view == NULL)
        return;
    bw_launch_config config;
    gchar *error = NULL;
    if (!build_config(state, &config, &error)) {
        set_profile_status(state, error != NULL ? error : "Invalid profile configuration.");
        g_free(error);
        return;
    }
    bw_client *client = bw_client_new(&config);
    bw_client_set_events(client, NULL);
    gchar *start_error = NULL;
    if (!bw_client_start(client, &start_error)) {
        set_profile_status(state,
                           start_error != NULL ? start_error : "Failed to start the wallet child.");
        g_free(start_error);
        bw_client_free(client);
        bw_launch_config_clear(&config);
        return;
    }
    bw_launch_config_clear(&config);

    /* Ownership of `client` transfers to the shell/main from here on: the
     * shell stores it and frees it on shutdown. Do NOT free it after
     * attaching (this view only borrows the pointer). */
    GtkWidget *root = (GtkWidget *)gtk_widget_get_root(state->view);
    bw_profile_send_view_set_client(state->view, client);
    if (root != NULL && GTK_IS_WINDOW(root)) {
        bw_app_attach_client(root, client);
    } else {
        /* Nowhere to transfer ownership to; do not leak the child. */
        bw_client_stop(client);
        bw_client_free(client);
        bw_profile_send_view_set_client(state->view, NULL);
        set_profile_status(state, "Cannot attach profile: this view is not in a window.");
        return;
    }

    set_profile_status(state, "Profile opened; confirming handshake…");
    if (!state->hello_in_flight) {
        bw_profile_op_ctx *ctx = op_ctx_new(state, BW_PROFILE_ACTION_OPEN);
        state->hello_cancellable = ctx->cancellable;
        state->hello_in_flight = TRUE;
        bw_client_hello(client, ctx->cancellable, hello_cb, ctx);
    }
}

static void on_send_clicked(GtkButton *button, gpointer user) {
    (void)button;
    bw_profile_send_state *state = (bw_profile_send_state *)user;
    if (state->dead || state->view == NULL || state->client == NULL || state->draft_in_flight ||
        state->decision_in_flight || state->draft_review != NULL)
        return;
    guint64 sats = 0;
    gchar *warn = NULL;
    gchar *err = NULL;
    if (!bw_profile_send_validate(entry_text(state->script_entry), entry_text(state->amount_entry),
                                  &sats, &warn, &err)) {
        set_label_text(state->validation_label, err != NULL ? err : "");
        g_free(warn);
        g_free(err);
        return;
    }
    g_free(warn);
    g_free(err);

    gchar *script = g_strdup(entry_text(state->script_entry));
    gchar *amount = bw_sats_format(sats);
    clear_draft_display(state, "Creating draft…");
    bw_profile_op_ctx *ctx = op_ctx_new(state, BW_PROFILE_ACTION_APPROVE);
    state->draft_cancellable = ctx->cancellable;
    state->draft_in_flight = TRUE;
    refresh_send_validation(state);
    set_send_status(state, "Creating draft…");
    bw_client_send_draft(state->client, ctx->cancellable, script, amount, draft_cb, ctx);
    g_free(script);
    g_free(amount);
}

static void do_decision(bw_profile_send_state *state, gboolean approve) {
    if (state->dead || state->view == NULL || state->client == NULL ||
        state->draft_review == NULL || state->draft_review->ticket == NULL ||
        state->decision_in_flight)
        return;
    gchar *ticket = g_strdup(state->draft_review->ticket);
    bw_profile_op_ctx *ctx =
        op_ctx_new(state, approve ? BW_PROFILE_ACTION_APPROVE : BW_PROFILE_ACTION_REJECT);
    state->decision_cancellable = ctx->cancellable;
    state->decision_in_flight = TRUE;
    update_review_buttons(state);
    refresh_send_validation(state);
    set_send_status(state, approve ? "Approving…" : "Rejecting…");
    if (approve) {
        bw_client_approve_review(state->client, ctx->cancellable, ticket, approve_cb, ctx);
    } else {
        bw_client_reject_review(state->client, ctx->cancellable, ticket, reject_cb, ctx);
    }
    g_free(ticket);
}

static void on_approve_clicked(GtkButton *button, gpointer user) {
    (void)button;
    bw_profile_send_state *state = (bw_profile_send_state *)user;
    if (state->dead || state->view == NULL || state->draft_review == NULL ||
        state->decision_in_flight)
        return;
    gchar *review_text = build_review_detail_text(state->draft_review);
    GString *detail = g_string_new("Approve this send? Approval signs it and queues it in the "
                                   "durable outbox. Broadcaster acknowledgement is not "
                                   "confirmation.\n\n");
    g_string_append(detail, review_text);
    g_free(review_text);
    confirm_action(state, BW_PROFILE_ACTION_APPROVE, "Approve", "Approve send?", detail->str);
    g_string_free(detail, TRUE);
}

static void on_reject_clicked(GtkButton *button, gpointer user) {
    (void)button;
    bw_profile_send_state *state = (bw_profile_send_state *)user;
    if (state->dead || state->view == NULL || state->draft_review == NULL ||
        state->decision_in_flight)
        return;
    gchar *review_text = build_review_detail_text(state->draft_review);
    GString *detail =
        g_string_new("Reject this draft? The draft will be discarded and the wallet will be "
                     "unchanged.\n\n");
    g_string_append(detail, review_text);
    g_free(review_text);
    confirm_action(state, BW_PROFILE_ACTION_REJECT, "Reject draft", "Reject draft?", detail->str);
    g_string_free(detail, TRUE);
}

/* ------------------------------------------------------------------ */
/* Construction                                                        */

static GtkWidget *add_config_entry_row(GtkBox *parent, const gchar *label_text,
                                       const gchar *placeholder, GtkWidget **entry_out) {
    GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    GtkWidget *label = gtk_label_new(label_text);
    gtk_label_set_xalign(GTK_LABEL(label), 0.0f);
    gtk_box_append(GTK_BOX(row), label);

    GtkWidget *entry = gtk_entry_new();
    gtk_widget_set_hexpand(entry, TRUE);
    gtk_widget_add_css_class(entry, "monospace");
    if (placeholder != NULL)
        gtk_entry_set_placeholder_text(GTK_ENTRY(entry), placeholder);
    gtk_box_append(GTK_BOX(row), entry);
    gtk_box_append(parent, row);
    *entry_out = entry;
    return row;
}

static GtkWidget *add_heading(GtkBox *parent, const gchar *text) {
    GtkWidget *label = gtk_label_new(text);
    gtk_label_set_xalign(GTK_LABEL(label), 0.0f);
    gtk_widget_add_css_class(label, "title-3");
    gtk_box_append(parent, label);
    return label;
}

GtkWidget *bw_profile_send_view_new(bw_client *client) {
    bw_profile_send_state *state = g_new0(bw_profile_send_state, 1);
    /* Two holds: one released by the widget data-full destroy, one by the
     * weak notify, so neither callback can outlive the state. */
    state->ref_count = 2;
    state->client = client;

    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
    gtk_widget_set_margin_start(box, 12);
    gtk_widget_set_margin_end(box, 12);
    gtk_widget_set_margin_top(box, 12);
    gtk_widget_set_margin_bottom(box, 12);
    state->view = box;
    g_object_set_data_full(G_OBJECT(box), "bw-profile-send-state", state, state_widget_destroy);
    g_object_weak_ref(G_OBJECT(box), view_weak_notify, state);
    g_object_set_data(G_OBJECT(box), "bw-client", client);

    /* ---- Profile setup ---- */
    add_heading(GTK_BOX(box), "Profile setup");

    state->active_label = gtk_label_new("No profile open");
    gtk_label_set_xalign(GTK_LABEL(state->active_label), 0.0f);
    gtk_label_set_wrap(GTK_LABEL(state->active_label), TRUE);
    gtk_label_set_selectable(GTK_LABEL(state->active_label), TRUE);
    gtk_box_append(GTK_BOX(box), state->active_label);

    state->config_paths_label = gtk_label_new("");
    gtk_label_set_xalign(GTK_LABEL(state->config_paths_label), 0.0f);
    gtk_label_set_wrap(GTK_LABEL(state->config_paths_label), TRUE);
    gtk_label_set_selectable(GTK_LABEL(state->config_paths_label), TRUE);
    gtk_widget_add_css_class(state->config_paths_label, "monospace");
    gtk_box_append(GTK_BOX(box), state->config_paths_label);

    GtkWidget *env_note = gtk_label_new("Initial values come from the attached profile, or "
                                        "from BW_* environment variables when no profile is "
                                        "open (see README). Values are never guessed.");
    gtk_label_set_xalign(GTK_LABEL(env_note), 0.0f);
    gtk_label_set_wrap(GTK_LABEL(env_note), TRUE);
    gtk_box_append(GTK_BOX(box), env_note);

    GtkWidget *platform_row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    GtkWidget *platform_label = gtk_label_new("Platform");
    gtk_label_set_xalign(GTK_LABEL(platform_label), 0.0f);
    gtk_box_append(GTK_BOX(platform_row), platform_label);
    const gchar *platforms[] = {"Linux direct", "Windows via WSL2", NULL};
    state->platform_combo = gtk_drop_down_new_from_strings(platforms);
    gtk_widget_set_hexpand(state->platform_combo, TRUE);
    gtk_box_append(GTK_BOX(platform_row), state->platform_combo);
    gtk_box_append(GTK_BOX(box), platform_row);
    g_signal_connect(state->platform_combo, "notify::selected", G_CALLBACK(on_platform_changed),
                     state);

    state->wsl_row = add_config_entry_row(GTK_BOX(box), "WSL distro", "Ubuntu", &state->wsl_entry);
    add_config_entry_row(GTK_BOX(box), "Wallet executable", "/absolute/path/to/wallet_endpoint",
                         &state->wallet_entry);
    add_config_entry_row(GTK_BOX(box), "Profile directory", "/absolute/path/to/profile",
                         &state->profile_entry);
    add_config_entry_row(GTK_BOX(box), "Bend worker", "/absolute/path/to/bendbsv-worker",
                         &state->worker_entry);
    add_config_entry_row(GTK_BOX(box), "Header archive tool", "/absolute/path/to/header_archive",
                         &state->archive_tool_entry);
    add_config_entry_row(GTK_BOX(box), "Header archive directory", "/absolute/path/to/archive",
                         &state->archive_dir_entry);
    add_config_entry_row(GTK_BOX(box), "Port", "3301", &state->port_entry);
    add_config_entry_row(GTK_BOX(box), "Broadcaster (optional)", "", &state->broadcaster_entry);
    add_config_entry_row(GTK_BOX(box), "Spend source (optional)", "", &state->spend_entry);

    GtkWidget *profile_buttons = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    state->create_button = gtk_button_new_with_label("Create profile");
    g_signal_connect(state->create_button, "clicked", G_CALLBACK(on_create_clicked), state);
    gtk_box_append(GTK_BOX(profile_buttons), state->create_button);
    state->open_button = gtk_button_new_with_label("Open profile");
    g_signal_connect(state->open_button, "clicked", G_CALLBACK(on_open_clicked), state);
    gtk_box_append(GTK_BOX(profile_buttons), state->open_button);
    gtk_box_append(GTK_BOX(box), profile_buttons);

    state->profile_status = gtk_label_new("");
    gtk_label_set_xalign(GTK_LABEL(state->profile_status), 0.0f);
    gtk_label_set_wrap(GTK_LABEL(state->profile_status), TRUE);
    gtk_label_set_selectable(GTK_LABEL(state->profile_status), TRUE);
    gtk_box_append(GTK_BOX(box), state->profile_status);

    GtkWidget *separator = gtk_separator_new(GTK_ORIENTATION_HORIZONTAL);
    gtk_box_append(GTK_BOX(box), separator);

    /* ---- Local send ---- */
    add_heading(GTK_BOX(box), "Send");

    GtkWidget *script_label = gtk_label_new("P2PKH locking script (hex). Address entry is not "
                                            "supported in this alpha — paste the locking "
                                            "script.");
    gtk_label_set_xalign(GTK_LABEL(script_label), 0.0f);
    gtk_label_set_wrap(GTK_LABEL(script_label), TRUE);
    gtk_box_append(GTK_BOX(box), script_label);

    state->script_entry = gtk_entry_new();
    gtk_widget_set_hexpand(state->script_entry, TRUE);
    gtk_widget_add_css_class(state->script_entry, "monospace");
    gtk_box_append(GTK_BOX(box), state->script_entry);
    g_signal_connect(state->script_entry, "changed", G_CALLBACK(on_send_input_changed), state);

    GtkWidget *amount_row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    GtkWidget *amount_label = gtk_label_new("Amount (satoshs, integer)");
    gtk_label_set_xalign(GTK_LABEL(amount_label), 0.0f);
    gtk_box_append(GTK_BOX(amount_row), amount_label);
    state->amount_entry = gtk_entry_new();
    gtk_widget_set_hexpand(state->amount_entry, TRUE);
    gtk_widget_add_css_class(state->amount_entry, "monospace");
    gtk_box_append(GTK_BOX(amount_row), state->amount_entry);
    state->amount_sats_label = gtk_label_new("— sats");
    gtk_box_append(GTK_BOX(amount_row), state->amount_sats_label);
    gtk_box_append(GTK_BOX(box), amount_row);
    g_signal_connect(state->amount_entry, "changed", G_CALLBACK(on_send_input_changed), state);

    state->validation_label = gtk_label_new("");
    gtk_label_set_xalign(GTK_LABEL(state->validation_label), 0.0f);
    gtk_label_set_wrap(GTK_LABEL(state->validation_label), TRUE);
    gtk_box_append(GTK_BOX(box), state->validation_label);

    state->send_button = gtk_button_new_with_label("Send");
    gtk_widget_set_halign(state->send_button, GTK_ALIGN_START);
    g_signal_connect(state->send_button, "clicked", G_CALLBACK(on_send_clicked), state);
    gtk_box_append(GTK_BOX(box), state->send_button);

    state->send_status = gtk_label_new("");
    gtk_label_set_xalign(GTK_LABEL(state->send_status), 0.0f);
    gtk_label_set_wrap(GTK_LABEL(state->send_status), TRUE);
    gtk_label_set_selectable(GTK_LABEL(state->send_status), TRUE);
    gtk_box_append(GTK_BOX(box), state->send_status);

    state->review_details = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    gtk_box_append(GTK_BOX(box), state->review_details);
    add_detail_label(state->review_details, "No draft review.", FALSE, FALSE);

    GtkWidget *decision_buttons = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    state->approve_button = gtk_button_new_with_label("Approve");
    g_signal_connect(state->approve_button, "clicked", G_CALLBACK(on_approve_clicked), state);
    gtk_box_append(GTK_BOX(decision_buttons), state->approve_button);
    state->reject_button = gtk_button_new_with_label("Reject");
    g_signal_connect(state->reject_button, "clicked", G_CALLBACK(on_reject_clicked), state);
    gtk_box_append(GTK_BOX(decision_buttons), state->reject_button);
    gtk_box_append(GTK_BOX(box), decision_buttons);

    /* Prefill: attached client config if any, else BW_* environment. */
    if (client != NULL && bw_client_config(client) != NULL) {
        prefill_from_config(state, bw_client_config(client));
    } else {
        bw_launch_config env_config;
        fill_config_from_env(&env_config);
        prefill_from_config(state, &env_config);
        bw_launch_config_clear(&env_config);
    }
    update_platform_row(state);
    update_active_line(state);
    update_config_paths_label(state);
    update_review_buttons(state);
    refresh_send_validation(state);

    if (client != NULL)
        fetch_snapshot(state);

    return box;
}

void bw_profile_send_view_set_client(GtkWidget *view, bw_client *client) {
    bw_profile_send_state *state = view_state(view);
    if (state == NULL || state->dead)
        return;
    if (state->client == client) {
        /* Idempotent re-attach (open flow calls set_client, then the shell
         * attach calls it again): do not cancel or overwrite anything. */
        update_active_line(state);
        update_config_paths_label(state);
        refresh_send_validation(state);
        return;
    }
    /* Disconnect: cancel init/draft/snapshot/hello/decision operations. */
    cancel_all_ops(state);
    g_free(state->snap_profile_name);
    g_free(state->snap_network);
    g_free(state->snap_instance);
    g_free(state->snap_error_code);
    state->snap_profile_name = NULL;
    state->snap_network = NULL;
    state->snap_instance = NULL;
    state->snap_error_code = NULL;
    state->has_snapshot = FALSE;
    if (state->baseline_outbox != NULL) {
        g_hash_table_destroy(state->baseline_outbox);
        state->baseline_outbox = NULL;
    }
    state->baseline_ready = FALSE;
    state->send_blocked_unknown = FALSE;
    state->recovery_in_flight = FALSE;
    g_clear_pointer(&state->recovery_code, g_free);
    g_clear_pointer(&state->reject_ticket, g_free);
    state->client = client;
    g_object_set_data(G_OBJECT(view), "bw-client", client);
    clear_draft_display(state, "No draft review.");
    set_send_status(state, "");
    set_profile_status(state, "");
    if (client != NULL && bw_client_config(client) != NULL)
        prefill_from_config(state, bw_client_config(client));
    update_platform_row(state);
    update_active_line(state);
    update_config_paths_label(state);
    refresh_send_validation(state);
}

void bw_profile_send_view_refresh(GtkWidget *view) {
    bw_profile_send_state *state = view_state(view);
    if (state == NULL || state->dead)
        return;
    /* Refresh updates the active status line only; it never touches the
     * config or send entries the user may be editing. */
    if (state->client == NULL) {
        update_active_line(state);
        return;
    }
    fetch_snapshot(state);
}
