/* BendBSV desktop wallet UI — cross-platform operator process client
 * (lane 3, bsv-c8yt.4.3.3).
 *
 * Implements the frozen client rules in OPERATOR.md against bw_operator.h:
 * structured-argv GSubprocess launch (Linux direct; Windows via the
 * configured wsl.exe distribution, never a shell), bounded newline framing
 * on stdout, bounded control-stripped stderr forwarding, per-request
 * deadlines and GCancellable abandonment, refresh coalescing, and typed
 * json-glib parsing with strict satoshi handling. GTK-free (glib/gio/
 * json-glib only) so the test runs headless.
 *
 * Threading: like the rest of the UI this client is bound to the thread
 * that owns the default GMainContext. All callbacks fire from that context
 * (synchronously only for pre-flight failures such as an already-cancelled
 * cancellable, not-running, or invalid local arguments).
 *
 * Lifetime: the client is reference counted internally. Async reads, the
 * child watch, in-flight writes and stop timers each hold a reference, so
 * bw_client_free() may be called from inside any callback; the structure
 * is released once those operations have drained.
 */
#include "bw_client.h"

#include <json-glib/json-glib.h>

#include <string.h>

#define BW_STDIN_CHUNK_BYTES 8192
#define BW_STDERR_MAX_LINE_BYTES 4096
#define BW_INIT_STDERR_TAIL_BYTES 8192
#define BW_OVERFLOW_PREFIX_BYTES 4096
#define BW_DEFAULT_TIMEOUT_SECONDS 10
#define BW_LONG_TIMEOUT_SECONDS 30
#define BW_STOP_GRACE_MS 2000
#define BW_EXIT_DEDUPE_MS 500

typedef enum {
    BW_OP_HELLO = 0,
    BW_OP_SNAPSHOT,
    BW_OP_REFRESH,
    BW_OP_HISTORY,
    BW_OP_GRANTS,
    BW_OP_GRANT,
    BW_OP_REVOKE,
    BW_OP_DENY_ORIGIN,
    BW_OP_APPROVE_REVIEW,
    BW_OP_REJECT_REVIEW,
    BW_OP_SEND_RESULT,
    BW_OP_SEND_DRAFT,
    BW_OP_SHUTDOWN
} bw_op_kind;

typedef struct bw_pending bw_pending;
typedef struct bw_waiter bw_waiter;

/* Typed callback storage: keeps function-pointer handling pedantic-clean
 * instead of punning through void*. Only the member matching the waiter's
 * kind is ever read. */
typedef union {
    bw_hello_cb hello;
    bw_snapshot_cb snapshot;
    bw_history_cb history;
    bw_grants_cb grants;
    bw_op_result_cb op_result;
    bw_review_cb review;
} bw_any_callback;

static bw_any_callback any_cb_hello(bw_hello_cb callback) {
    bw_any_callback result;
    result.hello = callback;
    return result;
}

static bw_any_callback any_cb_snapshot(bw_snapshot_cb callback) {
    bw_any_callback result;
    result.snapshot = callback;
    return result;
}

static bw_any_callback any_cb_history(bw_history_cb callback) {
    bw_any_callback result;
    result.history = callback;
    return result;
}

static bw_any_callback any_cb_grants(bw_grants_cb callback) {
    bw_any_callback result;
    result.grants = callback;
    return result;
}

static bw_any_callback any_cb_op_result(bw_op_result_cb callback) {
    bw_any_callback result;
    result.op_result = callback;
    return result;
}

static bw_any_callback any_cb_review(bw_review_cb callback) {
    bw_any_callback result;
    result.review = callback;
    return result;
}

struct bw_pending {
    gchar *id;
    gchar *op;
    bw_op_kind kind;
    GList *waiters; /* bw_waiter*, oldest first */
    guint64 sequence;
};

struct bw_waiter {
    bw_client *client;
    bw_pending *pending; /* NULL once detached */
    bw_op_kind kind;
    bw_any_callback callback;
    gpointer user;
    GCancellable *cancellable; /* referenced, may be NULL */
    gulong cancel_handler_id;
    guint timeout_id;
    gboolean done;
};

typedef struct {
    bw_client *client;
    GOutputStream *stream; /* referenced */
    gchar *line;
} bw_write_op;

typedef struct {
    bw_client *client;
    GInputStream *stream; /* referenced */
    gchar *buffer;
} bw_read_op;

struct bw_client {
    bw_launch_config config;
    bw_client_events events;

    gint ref_count;
    gboolean finalizing;
    gboolean free_requested;

    gboolean running;
    gboolean stopping;
    gboolean run_finishing;
    gboolean exited_fired;
    gboolean wait_done;
    gint wait_status;
    gboolean stdout_done;
    gboolean stderr_done;

    GSubprocess *subprocess;
    GOutputStream *out_stream;
    GInputStream *in_stream;
    GInputStream *err_stream;
    GCancellable *read_cancellable; /* per run, for both pipes */

    gchar *instance_id; /* bound from a successful hello only */

    GHashTable *pending_by_id; /* id -> bw_pending (pending owns the value) */
    GList *pending_order;      /* bw_pending*, wire order */
    bw_pending *refresh_pending;
    guint64 next_sequence;

    GQueue *write_queue; /* gchar* request lines, newline included */
    gboolean write_busy;

    GByteArray *in_buffer;
    gboolean in_overflow;
    GString *in_prefix;
    GByteArray *err_buffer;
    gboolean err_overflow;

    guint stop_timer_id;
    guint defer_timer_id;
};

/* ---- forward declarations ---- */
static bw_client *bw_client_ref(bw_client *client);
static void bw_client_unref(bw_client *client);
static void bw_client_finalize(bw_client *client);
static void client_log_line(bw_client *client, const gchar *line);
static void detach_pending(bw_client *client, bw_pending *pending);
static void free_pending(bw_pending *pending);
static void invoke_waiter_detached(bw_waiter *waiter, gboolean ok, const gchar *code,
                                   const gchar *message, JsonNode *result_node);
static void complete_pending(bw_client *client, bw_pending *pending, gboolean ok, const gchar *code,
                             const gchar *message, JsonNode *result_node);
static void fail_all_pending(bw_client *client, const gchar *code, const gchar *message);
static void finalize_exit_if_ready(bw_client *client);
static void pump_writes(bw_client *client);
static void arm_stdout_read(bw_client *client);
static void arm_stderr_read(bw_client *client);
static bw_pending *submit_request(bw_client *client, bw_op_kind kind, const gchar *op,
                                  JsonObject *params, guint timeout_seconds,
                                  bw_any_callback callback, gpointer user,
                                  GCancellable *cancellable);
static void invoke_callback_simple(bw_op_kind kind, bw_client *client, bw_any_callback callback,
                                   gpointer user, const gchar *code, const gchar *message);
static gint subprocess_exit_status(GSubprocess *subprocess);

/* ---- small helpers ---- */

static gboolean non_empty(const gchar *text) {
    return text != NULL && text[0] != '\0';
}

static bw_client *bw_client_ref(bw_client *client) {
    if (client == NULL || client->finalizing)
        return client;
    client->ref_count++;
    return client;
}

static void bw_client_unref(bw_client *client) {
    if (client == NULL || client->finalizing)
        return;
    client->ref_count--;
    if (client->ref_count <= 0)
        bw_client_finalize(client);
}

static gchar *sanitize_bytes(const gchar *data, gsize length, gsize max_bytes) {
    GString *filtered = g_string_new("");
    for (gsize i = 0; i < length; i++) {
        guchar c = (guchar)data[i];
        if (c == '\t')
            g_string_append_c(filtered, ' ');
        else if (c >= 0x20 && c != 0x7f)
            g_string_append_c(filtered, (gchar)c);
    }
    if (filtered->len > max_bytes)
        g_string_truncate(filtered, max_bytes);
    gchar *valid = g_utf8_make_valid(filtered->str, (gssize)filtered->len);
    g_string_free(filtered, TRUE);
    return valid;
}

static void client_log_line(bw_client *client, const gchar *line) {
    if (client == NULL || client->events.log_line == NULL || line == NULL)
        return;
    bw_client_log_fn fn = client->events.log_line;
    gpointer user = client->events.user;
    gchar *clean = sanitize_bytes(line, strlen(line), BW_STDERR_MAX_LINE_BYTES);
    if (clean[0] != '\0')
        fn(clean, user);
    g_free(clean);
}

static void remove_timer(guint *timer_id) {
    if (timer_id != NULL && *timer_id != 0) {
        g_source_remove(*timer_id);
        *timer_id = 0;
    }
}

static gint subprocess_exit_status(GSubprocess *subprocess) {
    if (subprocess == NULL)
        return -1;
    if (g_subprocess_get_if_exited(subprocess))
        return g_subprocess_get_exit_status(subprocess);
    if (g_subprocess_get_if_signaled(subprocess))
        return 128 + g_subprocess_get_term_sig(subprocess);
    return -1;
}

/* ---- launch argv ---- */

/* On a Windows host a direct (non-WSL) spawn needs a Win32 path, but launch
 * validation requires a leading '/'. Accept the MSYS2-style /c:/... form for
 * the direct-spawn executable and canonicalise it for GSubprocess. WSL-wrapped
 * executables are Linux paths inside the distro and pass through untouched. */
static gchar *dup_direct_wallet_exe(const bw_launch_config *config) {
#if defined(G_OS_WIN32)
    const gchar *exe = config->wallet_exe;
    if (config->platform == BW_PLATFORM_LINUX && non_empty(exe) && exe[0] == '/' &&
        g_ascii_isalpha((gchar)exe[1]) && exe[2] == '/') {
        return g_strdup_printf("%c:%s", (gchar)g_ascii_toupper((gchar)exe[1]), exe + 2);
    }
#endif
    return g_strdup(config->wallet_exe != NULL ? config->wallet_exe : "");
}

static void argv_push(GPtrArray *argv, const gchar *text) {
    g_ptr_array_add(argv, g_strdup(text != NULL ? text : ""));
}

static GPtrArray *build_argv(const bw_launch_config *config, gboolean init_mode) {
    GPtrArray *argv = g_ptr_array_new_with_free_func(g_free);
    gchar *exe = dup_direct_wallet_exe(config);
    if (config->platform == BW_PLATFORM_WINDOWS_WSL) {
        argv_push(argv, "wsl.exe");
        argv_push(argv, "-d");
        argv_push(argv, config->wsl_distro);
        argv_push(argv, "--exec");
    }
    argv_push(argv, exe);
    g_free(exe);
    argv_push(argv, init_mode ? "init" : "serve-operator");
    argv_push(argv, config->profile_dir);
    if (!init_mode) {
        gchar *port = g_strdup_printf("%u", config->port != 0 ? config->port : 3301u);
        argv_push(argv, config->worker);
        argv_push(argv, config->archive_tool);
        argv_push(argv, config->archive_dir);
        argv_push(argv, port);
        g_free(port);
        if (non_empty(config->broadcaster))
            argv_push(argv, config->broadcaster);
        else if (non_empty(config->spend_source))
            argv_push(argv, "-");
        if (non_empty(config->spend_source))
            argv_push(argv, config->spend_source);
    }
    g_ptr_array_add(argv, NULL);
    return argv;
}

static GSubprocess *spawn_from_config(const bw_launch_config *config, gboolean init_mode,
                                      GError **error) {
    GPtrArray *argv = build_argv(config, init_mode);
    /* GSubprocessFlags is a flags enum: combining valid flag values is
     * the intended argument (see the clang-tidy exclusions in
     * scripts/check.sh for the opt-in enum-cast check). */
    GSubprocessLauncher *launcher =
        g_subprocess_launcher_new(G_SUBPROCESS_FLAGS_STDIN_PIPE | G_SUBPROCESS_FLAGS_STDOUT_PIPE |
                                  G_SUBPROCESS_FLAGS_STDERR_PIPE);
    /* Environment is inherited by default; nothing is cleared or set here. */
    GSubprocess *child =
        g_subprocess_launcher_spawnv(launcher, (const gchar *const *)argv->pdata, error);
    g_object_unref(launcher);
    g_ptr_array_free(argv, TRUE);
    return child;
}

/* ---- JSON field helpers ---- */

static JsonNode *member_node(JsonObject *object, const gchar *name) {
    if (object == NULL)
        return NULL;
    return json_object_get_member(object, name);
}

static gboolean node_is_string(JsonNode *node) {
    return node != NULL && json_node_get_node_type(node) == JSON_NODE_VALUE &&
           json_node_get_value_type(node) == G_TYPE_STRING;
}

static gboolean node_is_bool(JsonNode *node) {
    return node != NULL && json_node_get_node_type(node) == JSON_NODE_VALUE &&
           json_node_get_value_type(node) == G_TYPE_BOOLEAN;
}

static gboolean node_is_int(JsonNode *node) {
    return node != NULL && json_node_get_node_type(node) == JSON_NODE_VALUE &&
           json_node_get_value_type(node) == G_TYPE_INT64;
}

static gboolean node_is_null(JsonNode *node) {
    return node != NULL && json_node_get_node_type(node) == JSON_NODE_NULL;
}

static gboolean req_string(JsonObject *object, const gchar *name, gchar **out) {
    JsonNode *node = member_node(object, name);
    if (!node_is_string(node))
        return FALSE;
    *out = g_strdup(json_node_get_string(node));
    return TRUE;
}

/* Nullable string: absent or null both mean "not supplied". */
static gboolean opt_string(JsonObject *object, const gchar *name, gchar **out) {
    JsonNode *node = member_node(object, name);
    *out = NULL;
    if (node == NULL || node_is_null(node))
        return TRUE;
    if (!node_is_string(node))
        return FALSE;
    *out = g_strdup(json_node_get_string(node));
    return TRUE;
}

static gboolean req_bool(JsonObject *object, const gchar *name, gboolean *out) {
    JsonNode *node = member_node(object, name);
    if (!node_is_bool(node))
        return FALSE;
    *out = json_node_get_boolean(node);
    return TRUE;
}

static gboolean req_int64(JsonObject *object, const gchar *name, gint64 *out) {
    JsonNode *node = member_node(object, name);
    if (!node_is_int(node))
        return FALSE;
    *out = json_node_get_int(node);
    return TRUE;
}

/* Nullable integer (endpoint clock / expiry fields): absent or null -> -1. */
static gboolean opt_int64(JsonObject *object, const gchar *name, gint64 *out) {
    JsonNode *node = member_node(object, name);
    *out = -1;
    if (node == NULL || node_is_null(node))
        return TRUE;
    if (!node_is_int(node))
        return FALSE;
    *out = json_node_get_int(node);
    return TRUE;
}

static JsonObject *req_object(JsonObject *object, const gchar *name) {
    JsonNode *node = member_node(object, name);
    if (node == NULL || json_node_get_node_type(node) != JSON_NODE_OBJECT)
        return NULL;
    return json_node_get_object(node);
}

static JsonArray *req_array(JsonObject *object, const gchar *name) {
    JsonNode *node = member_node(object, name);
    if (node == NULL || json_node_get_node_type(node) != JSON_NODE_ARRAY)
        return NULL;
    return json_node_get_array(node);
}

static gboolean req_sats(JsonObject *object, const gchar *name, guint64 *out) {
    JsonNode *node = member_node(object, name);
    if (!node_is_string(node))
        return FALSE;
    return bw_sats_parse(json_node_get_string(node), out);
}

/* Nullable satoshi string: absent or null -> unavailable, anything else must
 * be a strict satoshi decimal. */
static gboolean opt_sats(JsonObject *object, const gchar *name, gboolean *available, guint64 *out) {
    JsonNode *node = member_node(object, name);
    *available = FALSE;
    *out = 0;
    if (node == NULL || node_is_null(node))
        return TRUE;
    if (!node_is_string(node))
        return FALSE;
    if (!bw_sats_parse(json_node_get_string(node), out))
        return FALSE;
    *available = TRUE;
    return TRUE;
}

static gboolean req_uint(JsonObject *object, const gchar *name, guint *out) {
    gint64 value = 0;
    if (!req_int64(object, name, &value) || value < 0 || value > (gint64)G_MAXUINT)
        return FALSE;
    *out = (guint)value;
    return TRUE;
}

/* Payload arrays are plain GPtrArrays (no free func): the lead *_free()
 * helpers in bw_operator.c release the elements themselves. */
static gboolean parse_string_array(JsonArray *array, GPtrArray **out) {
    GPtrArray *result = g_ptr_array_new();
    for (guint i = 0; i < json_array_get_length(array); i++) {
        JsonNode *node = json_array_get_element(array, i);
        if (!node_is_string(node)) {
            for (guint j = 0; j < result->len; j++)
                g_free(g_ptr_array_index(result, j));
            g_ptr_array_free(result, TRUE);
            return FALSE;
        }
        g_ptr_array_add(result, g_strdup(json_node_get_string(node)));
    }
    *out = result;
    return TRUE;
}

/* ---- typed result parsers (strict; extra fields tolerated) ---- */

static gboolean parse_hello_result(JsonObject *object, bw_hello **out) {
    bw_hello *hello = g_new0(bw_hello, 1);
    gint64 protocol = 0;
    JsonArray *caps = req_array(object, "capabilities");
    gboolean ok = req_int64(object, "protocol_version", &protocol) && protocol == 1 &&
                  protocol >= G_MININT && protocol <= G_MAXINT &&
                  req_string(object, "instance_id", &hello->instance_id) &&
                  req_string(object, "wallet_version", &hello->wallet_version) &&
                  req_string(object, "bridge_version", &hello->bridge_version) &&
                  req_string(object, "network", &hello->network) && caps != NULL &&
                  parse_string_array(caps, &hello->capabilities);
    if (!ok) {
        bw_hello_free(hello);
        return FALSE;
    }
    hello->protocol_version = (gint)protocol;
    *out = hello;
    return TRUE;
}

static gboolean parse_review_output(JsonNode *node, bw_review_output **out) {
    if (node == NULL || json_node_get_node_type(node) != JSON_NODE_OBJECT)
        return FALSE;
    JsonObject *object = json_node_get_object(node);
    bw_review_output *output = g_new0(bw_review_output, 1);
    gboolean avail = FALSE;
    guint64 sats = 0;
    gboolean ok = opt_sats(object, "satoshis", &avail, &sats) &&
                  opt_string(object, "script_hex", &output->script_hex) &&
                  req_int64(object, "index", &output->index);
    if (!ok) {
        bw_review_output_free(output);
        return FALSE;
    }
    output->satoshis_available = avail;
    output->satoshis = sats;
    *out = output;
    return TRUE;
}

static gboolean parse_review_object(JsonObject *object, bw_review **out) {
    bw_review *review = g_new0(bw_review, 1);
    JsonArray *outputs = req_array(object, "outputs");
    JsonArray *publications = req_array(object, "publications");
    gboolean fee_avail = FALSE;
    guint64 fee = 0;
    gint64 expires = -1;
    gboolean ok = req_string(object, "ticket", &review->ticket) &&
                  req_string(object, "kind", &review->kind) &&
                  req_string(object, "origin", &review->origin) &&
                  req_string(object, "source", &review->source) &&
                  opt_sats(object, "fee_sats", &fee_avail, &fee) &&
                  req_bool(object, "no_send", &review->no_send) &&
                  opt_int64(object, "expires_at_ms", &expires) &&
                  opt_string(object, "import_txid", &review->import_txid) && outputs != NULL &&
                  publications != NULL && parse_string_array(publications, &review->publications);
    if (!ok) {
        bw_review_free(review);
        return FALSE;
    }
    review->fee_available = fee_avail;
    review->fee = fee;
    review->expires_at_ms = expires;
    review->outputs = g_ptr_array_new();
    for (guint i = 0; i < json_array_get_length(outputs); i++) {
        bw_review_output *output = NULL;
        if (!parse_review_output(json_array_get_element(outputs, i), &output)) {
            bw_review_free(review);
            return FALSE;
        }
        g_ptr_array_add(review->outputs, output);
    }
    *out = review;
    return TRUE;
}

static gboolean parse_pending_origin(JsonNode *node, bw_pending_origin **out) {
    if (node == NULL || json_node_get_node_type(node) != JSON_NODE_OBJECT)
        return FALSE;
    JsonObject *object = json_node_get_object(node);
    bw_pending_origin *pending = g_new0(bw_pending_origin, 1);
    gint64 expires = -1;
    gboolean ok = req_string(object, "origin", &pending->origin) &&
                  opt_int64(object, "expires_at_ms", &expires);
    if (!ok) {
        bw_pending_origin_free(pending);
        return FALSE;
    }
    pending->expires_at_ms = expires;
    *out = pending;
    return TRUE;
}

/* Balance buckets: required strict sats when available; when the endpoint
 * reports balances unavailable the bucket strings may be null/absent. */
static gboolean parse_balances(JsonObject *object, bw_snapshot *snapshot) {
    JsonObject *balances = req_object(object, "balances");
    if (balances == NULL)
        return FALSE;
    if (!req_bool(balances, "available", &snapshot->balances_available))
        return FALSE;
    if (snapshot->balances_available) {
        return req_sats(balances, "confirmed_sats", &snapshot->confirmed_sats) &&
               req_sats(balances, "pending_sats", &snapshot->pending_sats) &&
               req_sats(balances, "spendable_sats", &snapshot->spendable_sats) &&
               req_sats(balances, "held_sats", &snapshot->held_sats) &&
               req_sats(balances, "reserved_sats", &snapshot->reserved_sats) &&
               req_uint(balances, "output_count", &snapshot->output_count);
    }
    gboolean avail = FALSE;
    gboolean ok = opt_sats(balances, "confirmed_sats", &avail, &snapshot->confirmed_sats) &&
                  opt_sats(balances, "pending_sats", &avail, &snapshot->pending_sats) &&
                  opt_sats(balances, "spendable_sats", &avail, &snapshot->spendable_sats) &&
                  opt_sats(balances, "held_sats", &avail, &snapshot->held_sats) &&
                  opt_sats(balances, "reserved_sats", &avail, &snapshot->reserved_sats);
    if (!ok)
        return FALSE;
    JsonNode *count = member_node(balances, "output_count");
    if (count == NULL || node_is_null(count)) {
        snapshot->output_count = 0;
        return TRUE;
    }
    return req_uint(balances, "output_count", &snapshot->output_count);
}

static gboolean parse_health(JsonObject *object, bw_snapshot *snapshot) {
    JsonObject *health = req_object(object, "health");
    if (health == NULL)
        return FALSE;
    /* tip_height is a decimal string (or null) on the wire; tolerate a JSON
     * integer too, since it is not a satoshi amount. */
    JsonNode *tip = member_node(health, "tip_height");
    snapshot->tip_available = FALSE;
    snapshot->tip_height = 0;
    if (tip != NULL && !node_is_null(tip)) {
        if (node_is_string(tip)) {
            if (!bw_sats_parse(json_node_get_string(tip), &snapshot->tip_height))
                return FALSE;
        } else if (node_is_int(tip)) {
            gint64 height = json_node_get_int(tip);
            if (height < 0)
                return FALSE;
            snapshot->tip_height = (guint64)height;
        } else {
            return FALSE;
        }
        snapshot->tip_available = TRUE;
    }
    return opt_string(health, "tip_id", &snapshot->tip_id) &&
           req_string(health, "sync_state", &snapshot->sync_state) &&
           opt_int64(health, "last_refresh_ms", &snapshot->last_refresh_ms) &&
           req_bool(health, "discovery_configured", &snapshot->discovery_configured) &&
           req_bool(health, "delivery_configured", &snapshot->delivery_configured);
}

static gboolean parse_snapshot_result(JsonObject *object, bw_snapshot **out) {
    bw_snapshot *snapshot = g_new0(bw_snapshot, 1);
    gint64 protocol = 0;
    JsonArray *pending = req_array(object, "pending_origins");
    JsonArray *grants = req_array(object, "grants");
    JsonArray *reviews = req_array(object, "reviews");
    gboolean ok = req_int64(object, "protocol_version", &protocol) && protocol == 1 &&
                  req_string(object, "instance_id", &snapshot->instance_id) &&
                  req_int64(object, "generated_at_ms", &snapshot->generated_at_ms) &&
                  req_string(object, "profile_name", &snapshot->profile_name) &&
                  req_string(object, "network", &snapshot->network) &&
                  req_string(object, "wallet_version", &snapshot->wallet_version) &&
                  req_string(object, "bridge_version", &snapshot->bridge_version) &&
                  pending != NULL && grants != NULL && reviews != NULL &&
                  parse_string_array(grants, &snapshot->grants) &&
                  parse_balances(object, snapshot) && parse_health(object, snapshot);
    if (!ok) {
        bw_snapshot_free(snapshot);
        return FALSE;
    }
    /* Optional paging fields (absent in older endpoints/fakes). */
    snapshot->grants_total = snapshot->grants != NULL ? snapshot->grants->len : 0;
    snapshot->grants_truncated = FALSE;
    {
        JsonNode *total_node = member_node(object, "grants_total");
        JsonNode *trunc_node = member_node(object, "grants_truncated");
        if (total_node != NULL) {
            if (!node_is_int(total_node) || json_node_get_int(total_node) < 0) {
                bw_snapshot_free(snapshot);
                return FALSE;
            }
            snapshot->grants_total = (guint)json_node_get_int(total_node);
        }
        if (trunc_node != NULL) {
            if (!node_is_bool(trunc_node)) {
                bw_snapshot_free(snapshot);
                return FALSE;
            }
            snapshot->grants_truncated = json_node_get_boolean(trunc_node);
        }
    }
    snapshot->protocol_version = (gint)protocol;
    snapshot->pending_origins = g_ptr_array_new();
    for (guint i = 0; i < json_array_get_length(pending); i++) {
        bw_pending_origin *origin = NULL;
        if (!parse_pending_origin(json_array_get_element(pending, i), &origin)) {
            bw_snapshot_free(snapshot);
            return FALSE;
        }
        g_ptr_array_add(snapshot->pending_origins, origin);
    }
    snapshot->reviews = g_ptr_array_new();
    for (guint i = 0; i < json_array_get_length(reviews); i++) {
        JsonNode *node = json_array_get_element(reviews, i);
        bw_review *review = NULL;
        if (node == NULL || json_node_get_node_type(node) != JSON_NODE_OBJECT ||
            !parse_review_object(json_node_get_object(node), &review)) {
            bw_snapshot_free(snapshot);
            return FALSE;
        }
        g_ptr_array_add(snapshot->reviews, review);
    }
    *out = snapshot;
    return TRUE;
}

static gboolean parse_history_entry(JsonNode *node, bw_history_entry **out) {
    if (node == NULL || json_node_get_node_type(node) != JSON_NODE_OBJECT)
        return FALSE;
    JsonObject *object = json_node_get_object(node);
    bw_history_entry *entry = g_new0(bw_history_entry, 1);
    guint attempts = 0;
    gboolean retry_avail = FALSE;
    gboolean time_avail = FALSE;
    gint64 retry_at = -1;
    gint64 time_at = -1;
    gboolean sats_avail = FALSE;
    gboolean fee_avail = FALSE;
    JsonNode *retry_node = member_node(object, "retry_at_unix");
    JsonNode *time_node = member_node(object, "time_unix");
    if (retry_node != NULL && !node_is_null(retry_node)) {
        if (!node_is_int(retry_node)) {
            bw_history_entry_free(entry);
            return FALSE;
        }
        retry_at = json_node_get_int(retry_node);
        retry_avail = TRUE;
    }
    if (time_node != NULL && !node_is_null(time_node)) {
        if (!node_is_int(time_node)) {
            bw_history_entry_free(entry);
            return FALSE;
        }
        time_at = json_node_get_int(time_node);
        time_avail = TRUE;
    }
    gboolean ok =
        req_string(object, "id", &entry->id) && req_string(object, "kind", &entry->kind) &&
        opt_string(object, "txid", &entry->txid) && req_int64(object, "vout", &entry->vout) &&
        req_string(object, "status", &entry->status) &&
        opt_sats(object, "satoshis", &sats_avail, &entry->satoshis) &&
        opt_string(object, "script_hex", &entry->script_hex) &&
        opt_string(object, "basket", &entry->basket) &&
        req_bool(object, "available", &entry->available) &&
        req_bool(object, "held", &entry->held) && req_uint(object, "attempts", &attempts) &&
        opt_string(object, "origin", &entry->origin) &&
        opt_sats(object, "fee_sats", &fee_avail, &entry->fee);
    if (!ok) {
        bw_history_entry_free(entry);
        return FALSE;
    }
    entry->attempts = attempts;
    entry->satoshis_available = sats_avail;
    entry->fee_available = fee_avail;
    entry->retry_available = retry_avail;
    entry->retry_at_unix = retry_at;
    entry->time_available = time_avail;
    entry->time_unix = time_at;
    *out = entry;
    return TRUE;
}

static gboolean parse_history_result(JsonObject *object, bw_history_page **out) {
    bw_history_page *page = g_new0(bw_history_page, 1);
    JsonArray *entries = req_array(object, "entries");
    gboolean ok = req_uint(object, "total", &page->total) &&
                  req_uint(object, "offset", &page->offset) &&
                  req_uint(object, "limit", &page->limit) &&
                  req_bool(object, "truncated", &page->truncated) && entries != NULL;
    if (!ok) {
        bw_history_page_free(page);
        return FALSE;
    }
    page->entries = g_ptr_array_new();
    for (guint i = 0; i < json_array_get_length(entries); i++) {
        bw_history_entry *entry = NULL;
        if (!parse_history_entry(json_array_get_element(entries, i), &entry)) {
            bw_history_page_free(page);
            return FALSE;
        }
        g_ptr_array_add(page->entries, entry);
    }
    *out = page;
    return TRUE;
}

static gboolean parse_grants_result(JsonObject *object, bw_grants_page **out) {
    bw_grants_page *page = g_new0(bw_grants_page, 1);
    JsonArray *grants = req_array(object, "grants");
    gboolean ok = req_uint(object, "total", &page->total) &&
                  req_uint(object, "offset", &page->offset) &&
                  req_uint(object, "limit", &page->limit) &&
                  req_bool(object, "truncated", &page->truncated) && grants != NULL &&
                  parse_string_array(grants, &page->grants);
    if (!ok) {
        bw_grants_page_free(page);
        return FALSE;
    }
    *out = page;
    return TRUE;
}

static gboolean parse_op_result(JsonObject *object, bw_op_kind kind, bw_op_result **out) {
    bw_op_result *result = g_new0(bw_op_result, 1);
    const gchar *flag_name = NULL;
    gboolean need_origin = FALSE;
    gboolean need_ticket = FALSE;
    switch (kind) {
    case BW_OP_GRANT:
        flag_name = "granted";
        need_origin = TRUE;
        break;
    case BW_OP_REVOKE:
        flag_name = "revoked";
        need_origin = TRUE;
        break;
    case BW_OP_DENY_ORIGIN:
        flag_name = "denied";
        need_origin = TRUE;
        break;
    case BW_OP_APPROVE_REVIEW:
    case BW_OP_REJECT_REVIEW:
    case BW_OP_SEND_RESULT:
        flag_name = "decision_recorded";
        need_ticket = TRUE;
        break;
    case BW_OP_SHUTDOWN:
        flag_name = "shutdown";
        break;
    default:
        break;
    }
    gboolean ok = flag_name != NULL && req_bool(object, flag_name, &result->flag);
    if (ok && need_origin)
        ok = req_string(object, "origin", &result->origin);
    else if (ok)
        ok = opt_string(object, "origin", &result->origin);
    if (ok && need_ticket)
        ok = req_string(object, "ticket", &result->ticket);
    else if (ok)
        ok = opt_string(object, "ticket", &result->ticket);
    if (ok)
        ok = opt_string(object, "target", &result->target) &&
             opt_string(object, "txid", &result->txid);
    if (!ok) {
        bw_op_result_free(result);
        return FALSE;
    }
    *out = result;
    return TRUE;
}

/* Version / instance gate applied before full parsing. Returns FALSE with a
 * client-level error code that must replace the callback result. */
static gboolean result_precheck(bw_client *client, bw_op_kind kind, JsonObject *result,
                                const gchar **code, const gchar **message) {
    if (kind == BW_OP_HELLO || kind == BW_OP_SNAPSHOT || kind == BW_OP_REFRESH) {
        JsonNode *protocol = member_node(result, "protocol_version");
        if (protocol != NULL) {
            if (!node_is_int(protocol)) {
                *code = "bad_response";
                *message = "protocol_version has the wrong type";
                return FALSE;
            }
            if (json_node_get_int(protocol) != BW_OP_PROTOCOL_VERSION) {
                *code = "version_mismatch";
                *message = "wallet process speaks a different operator protocol version";
                return FALSE;
            }
        }
    }
    /* Instance binding: only a successful hello binds (see invoke below).
     * A snapshot/history that arrives before any hello still parses here but
     * deliberately does not bind the client. A later mismatch (profile
     * switch / reconnect) fails only that callback; the client stays usable. */
    if ((kind == BW_OP_SNAPSHOT || kind == BW_OP_REFRESH || kind == BW_OP_HISTORY) &&
        client != NULL && client->instance_id != NULL) {
        JsonNode *instance = member_node(result, "instance_id");
        if (instance != NULL && !node_is_null(instance)) {
            if (!node_is_string(instance)) {
                *code = "bad_response";
                *message = "instance_id has the wrong type";
                return FALSE;
            }
            if (g_strcmp0(json_node_get_string(instance), client->instance_id) != 0) {
                *code = "version_mismatch";
                *message = "response belongs to a different wallet process instance";
                return FALSE;
            }
        }
    }
    return TRUE;
}

/* ---- pending requests, waiters, callbacks ---- */

static void waiter_cleanup_resources(bw_waiter *waiter) {
    if (waiter->timeout_id != 0) {
        g_source_remove(waiter->timeout_id);
        waiter->timeout_id = 0;
    }
    if (waiter->cancel_handler_id != 0 && waiter->cancellable != NULL) {
        gulong handler = waiter->cancel_handler_id;
        waiter->cancel_handler_id = 0;
        g_signal_handler_disconnect(waiter->cancellable, handler);
    }
    g_clear_object(&waiter->cancellable);
}

static void free_pending(bw_pending *pending) {
    if (pending == NULL)
        return;
    g_list_free(pending->waiters);
    g_free(pending->id);
    g_free(pending->op);
    g_free(pending);
}

static void detach_pending(bw_client *client, bw_pending *pending) {
    if (client == NULL || pending == NULL)
        return;
    if (pending->id != NULL)
        g_hash_table_remove(client->pending_by_id, pending->id);
    client->pending_order = g_list_remove(client->pending_order, pending);
    if (client->refresh_pending == pending)
        client->refresh_pending = NULL;
}

static void invoke_callback_simple(bw_op_kind kind, bw_client *client, bw_any_callback callback,
                                   gpointer user, const gchar *code, const gchar *message) {
    switch (kind) {
    case BW_OP_HELLO:
        if (callback.hello != NULL)
            callback.hello(client, FALSE, code, message, NULL, user);
        break;
    case BW_OP_SNAPSHOT:
    case BW_OP_REFRESH:
        if (callback.snapshot != NULL)
            callback.snapshot(client, FALSE, code, message, NULL, user);
        break;
    case BW_OP_HISTORY:
        if (callback.history != NULL)
            callback.history(client, FALSE, code, message, NULL, user);
        break;
    case BW_OP_GRANTS:
        if (callback.grants != NULL)
            callback.grants(client, FALSE, code, message, NULL, user);
        break;
    case BW_OP_SEND_DRAFT:
        if (callback.review != NULL)
            callback.review(client, FALSE, code, message, NULL, user);
        break;
    default:
        if (callback.op_result != NULL)
            callback.op_result(client, FALSE, code, message, NULL, user);
        break;
    }
}

/* Invoke one detached waiter exactly once. The waiter is freed before the
 * user callback runs (its callback/user/kind are copied out); a freshly
 * parsed payload is handed to the callback OWNED BY THE CALLER, per the
 * bw_operator.h ownership rule (the caller frees it with the matching
 * bw_*_free after rendering/copying). The client frees the payload only
 * when no callback was registered to take ownership. */
static void invoke_waiter_detached(bw_waiter *waiter, gboolean ok, const gchar *code,
                                   const gchar *message, JsonNode *result_node) {
    bw_client *client = waiter->client;
    bw_op_kind kind = waiter->kind;
    bw_any_callback callback = waiter->callback;
    gpointer user = waiter->user;

    gboolean final_ok = ok;
    const gchar *final_code = code;
    const gchar *final_message = message;
    gpointer payload = NULL;

    if (ok) {
        JsonObject *result = NULL;
        if (result_node == NULL || json_node_get_node_type(result_node) != JSON_NODE_OBJECT) {
            final_ok = FALSE;
            final_code = "bad_response";
            final_message = "wallet process returned no result object";
        } else {
            result = json_node_get_object(result_node);
            const gchar *pre_code = NULL;
            const gchar *pre_message = NULL;
            if (!result_precheck(client, kind, result, &pre_code, &pre_message)) {
                final_ok = FALSE;
                final_code = pre_code;
                final_message = pre_message;
            } else {
                gboolean parsed = FALSE;
                switch (kind) {
                case BW_OP_HELLO: {
                    bw_hello *hello = NULL;
                    parsed = parse_hello_result(result, &hello);
                    payload = hello;
                    break;
                }
                case BW_OP_SNAPSHOT:
                case BW_OP_REFRESH: {
                    bw_snapshot *snapshot = NULL;
                    parsed = parse_snapshot_result(result, &snapshot);
                    payload = snapshot;
                    break;
                }
                case BW_OP_HISTORY: {
                    bw_history_page *page = NULL;
                    parsed = parse_history_result(result, &page);
                    payload = page;
                    break;
                }
                case BW_OP_GRANTS: {
                    bw_grants_page *page = NULL;
                    parsed = parse_grants_result(result, &page);
                    payload = page;
                    break;
                }
                case BW_OP_SEND_DRAFT: {
                    bw_review *review = NULL;
                    parsed = parse_review_object(result, &review);
                    payload = review;
                    break;
                }
                default: {
                    bw_op_result *op_result = NULL;
                    parsed = parse_op_result(result, kind, &op_result);
                    payload = op_result;
                    break;
                }
                }
                if (!parsed) {
                    final_ok = FALSE;
                    final_code = "bad_response";
                    final_message = "wallet process returned a malformed or incomplete result";
                    payload = NULL;
                }
            }
        }
    }
    if (!final_ok && final_code == NULL)
        final_code = "wallet_error";
    if (!final_ok && final_message == NULL)
        final_message = "";
    if (final_ok) {
        final_code = NULL;
        final_message = NULL;
        if (kind == BW_OP_HELLO && payload != NULL) {
            bw_hello *hello = (bw_hello *)payload;
            g_free(client->instance_id);
            client->instance_id = g_strdup(hello->instance_id);
        }
    }

    waiter_cleanup_resources(waiter);
    g_free(waiter);

    gboolean invoked = FALSE;
    switch (kind) {
    case BW_OP_HELLO:
        if (callback.hello != NULL) {
            invoked = TRUE;
            callback.hello(client, final_ok, final_code, final_message, (const bw_hello *)payload,
                           user);
        }
        break;
    case BW_OP_SNAPSHOT:
    case BW_OP_REFRESH:
        if (callback.snapshot != NULL) {
            invoked = TRUE;
            callback.snapshot(client, final_ok, final_code, final_message,
                              (const bw_snapshot *)payload, user);
        }
        break;
    case BW_OP_HISTORY:
        if (callback.history != NULL) {
            invoked = TRUE;
            callback.history(client, final_ok, final_code, final_message,
                             (const bw_history_page *)payload, user);
        }
        break;
    case BW_OP_GRANTS:
        if (callback.grants != NULL) {
            invoked = TRUE;
            callback.grants(client, final_ok, final_code, final_message,
                            (const bw_grants_page *)payload, user);
        }
        break;
    case BW_OP_SEND_DRAFT:
        if (callback.review != NULL) {
            invoked = TRUE;
            callback.review(client, final_ok, final_code, final_message, (const bw_review *)payload,
                            user);
        }
        break;
    default:
        if (callback.op_result != NULL) {
            invoked = TRUE;
            callback.op_result(client, final_ok, final_code, final_message,
                               (const bw_op_result *)payload, user);
        }
        break;
    }

    /* Caller-owned payload: freed by the callback. Only when nobody was
     * invoked to take ownership does the client free it here. */
    if (!invoked && payload != NULL) {
        switch (kind) {
        case BW_OP_HELLO:
            bw_hello_free((bw_hello *)payload);
            break;
        case BW_OP_SNAPSHOT:
        case BW_OP_REFRESH:
            bw_snapshot_free((bw_snapshot *)payload);
            break;
        case BW_OP_HISTORY:
            bw_history_page_free((bw_history_page *)payload);
            break;
        case BW_OP_GRANTS:
            bw_grants_page_free((bw_grants_page *)payload);
            break;
        case BW_OP_SEND_DRAFT:
            bw_review_free((bw_review *)payload);
            break;
        default:
            bw_op_result_free((bw_op_result *)payload);
            break;
        }
    }
}

static void complete_pending(bw_client *client, bw_pending *pending, gboolean ok, const gchar *code,
                             const gchar *message, JsonNode *result_node) {
    detach_pending(client, pending);
    while (pending->waiters != NULL) {
        bw_waiter *waiter = (bw_waiter *)pending->waiters->data;
        pending->waiters = g_list_remove(pending->waiters, waiter);
        waiter->pending = NULL;
        waiter->done = TRUE;
        invoke_waiter_detached(waiter, ok, code, message, result_node);
    }
    free_pending(pending);
}

/* Complete the oldest outstanding wire request (FIFO). Used when a frame
 * carries no usable id (malformed line, discarded oversized frame): the
 * endpoint processes requests serially, so the head of the queue is the
 * request such a frame belongs to. */
static void complete_oldest_pending(bw_client *client, const gchar *code, const gchar *message) {
    if (client == NULL || client->pending_order == NULL) {
        client_log_line(client, "response frame with no matching request dropped");
        return;
    }
    bw_pending *pending = (bw_pending *)client->pending_order->data;
    complete_pending(client, pending, FALSE, code, message, NULL);
}

static void fail_all_pending(bw_client *client, const gchar *code, const gchar *message) {
    if (client == NULL)
        return;
    while (client->pending_order != NULL) {
        bw_pending *pending = (bw_pending *)client->pending_order->data;
        complete_pending(client, pending, FALSE, code, message, NULL);
    }
}

/* Detach and fail a single waiter (timeout / cancellation). Other waiters
 * coalesced onto the same wire request keep waiting for the response. */
static void detach_waiter_and_fail(bw_waiter *waiter, const gchar *code, const gchar *message) {
    bw_client *client = waiter->client;
    bw_client_ref(client);
    bw_pending *pending = waiter->pending;
    gboolean pending_gone = FALSE;
    if (pending != NULL) {
        pending->waiters = g_list_remove(pending->waiters, waiter);
        waiter->pending = NULL;
        if (pending->waiters == NULL) {
            detach_pending(client, pending);
            pending_gone = TRUE;
        }
    }
    invoke_waiter_detached(waiter, FALSE, code, message, NULL);
    if (pending_gone)
        free_pending(pending);
    bw_client_unref(client);
}

static gboolean on_waiter_timeout(gpointer user_data) {
    bw_waiter *waiter = (bw_waiter *)user_data;
    if (waiter == NULL || waiter->done)
        return FALSE;
    waiter->done = TRUE;
    waiter->timeout_id = 0; /* this source is already firing */
    detach_waiter_and_fail(waiter, "timeout", "wallet process did not answer in time");
    return FALSE;
}

static void on_waiter_cancelled(GCancellable *cancellable, gpointer user_data) {
    (void)cancellable;
    bw_waiter *waiter = (bw_waiter *)user_data;
    if (waiter == NULL || waiter->done)
        return;
    waiter->done = TRUE;
    detach_waiter_and_fail(waiter, "cancelled", "request cancelled");
}

static bw_waiter *waiter_new(bw_client *client, bw_pending *pending, bw_op_kind kind,
                             bw_any_callback callback, gpointer user, GCancellable *cancellable,
                             guint timeout_seconds) {
    bw_waiter *waiter = g_new0(bw_waiter, 1);
    waiter->client = client;
    waiter->pending = pending;
    waiter->kind = kind;
    waiter->callback = callback;
    waiter->user = user;
    if (cancellable != NULL) {
        waiter->cancellable = g_object_ref(cancellable);
        waiter->cancel_handler_id =
            g_cancellable_connect(cancellable, G_CALLBACK(on_waiter_cancelled), waiter, NULL);
    }
    pending->waiters = g_list_append(pending->waiters, waiter);
    waiter->timeout_id = g_timeout_add_seconds(timeout_seconds, on_waiter_timeout, waiter);
    return waiter;
}

/* ---- serialized writes ---- */

static void on_write_done(GObject *source, GAsyncResult *result, gpointer user_data) {
    (void)source;
    bw_write_op *op = (bw_write_op *)user_data;
    bw_client *client = op->client;
    GError *error = NULL;
    gssize written = g_output_stream_write_finish(op->stream, result, &error);
    if (written < 0) {
        gchar *message = g_strdup_printf("writing to the wallet process failed: %s",
                                         error != NULL ? error->message : "unknown error");
        client_log_line(client, message);
        g_free(message);
    }
    g_clear_error(&error);
    if (client->write_busy && client->out_stream == op->stream) {
        client->write_busy = FALSE;
        pump_writes(client);
    }
    g_object_unref(op->stream);
    g_free(op->line);
    g_free(op);
    bw_client_unref(client);
}

static void pump_writes(bw_client *client) {
    if (client == NULL || client->finalizing || client->write_busy)
        return;
    if (client->write_queue->length == 0)
        return;
    if (client->out_stream == NULL) {
        gchar *line;
        while ((line = (gchar *)g_queue_pop_head(client->write_queue)) != NULL)
            g_free(line);
        return;
    }
    gchar *line = (gchar *)g_queue_pop_head(client->write_queue);
    bw_write_op *op = g_new0(bw_write_op, 1);
    op->client = bw_client_ref(client);
    op->stream = g_object_ref(client->out_stream);
    op->line = line;
    client->write_busy = TRUE;
    g_output_stream_write_async(op->stream, line, strlen(line), G_PRIORITY_DEFAULT, NULL,
                                on_write_done, op);
}

static void clear_write_queue(bw_client *client) {
    gchar *line;
    while ((line = (gchar *)g_queue_pop_head(client->write_queue)) != NULL)
        g_free(line);
}

/* ---- stdout framing and dispatch ---- */

static gchar *extract_id_from_prefix(const gchar *prefix) {
    const gchar *p = strstr(prefix, "\"id\"");
    if (p == NULL)
        return NULL;
    p = strchr(p, ':');
    if (p == NULL)
        return NULL;
    p++;
    while (*p == ' ' || *p == '\t')
        p++;
    if (*p != '"')
        return NULL;
    p++;
    const gchar *end = strchr(p, '"');
    if (end == NULL)
        return NULL;
    return g_strndup(p, (gsize)(end - p));
}

static void process_oversized_frame(bw_client *client, const gchar *prefix) {
    client_log_line(client, "oversized response frame from wallet process discarded");
    gchar *id = prefix != NULL ? extract_id_from_prefix(prefix) : NULL;
    bw_pending *pending = NULL;
    if (id != NULL && client->pending_by_id != NULL)
        pending = (bw_pending *)g_hash_table_lookup(client->pending_by_id, id);
    g_free(id);
    if (pending != NULL) {
        complete_pending(client, pending, FALSE, "frame_too_large",
                         "wallet process response exceeded the maximum frame size", NULL);
    } else {
        complete_oldest_pending(client, "frame_too_large",
                                "wallet process response exceeded the maximum frame size");
    }
}

static void process_response_line(bw_client *client, const gchar *line) {
    if (line == NULL)
        return;
    /* Skip blank lines; they carry no frame. */
    const gchar *p = line;
    while (*p == ' ' || *p == '\t' || *p == '\r')
        p++;
    if (*p == '\0')
        return;

    JsonParser *parser = json_parser_new();
    GError *error = NULL;
    if (!json_parser_load_from_data(parser, line, -1, &error)) {
        g_clear_error(&error);
        g_object_unref(parser);
        client_log_line(client, "malformed response frame from wallet process");
        complete_oldest_pending(client, "bad_response",
                                "wallet process returned a malformed response");
        return;
    }
    JsonNode *root = json_parser_get_root(parser);
    if (root == NULL || json_node_get_node_type(root) != JSON_NODE_OBJECT) {
        g_object_unref(parser);
        client_log_line(client, "non-object response frame from wallet process");
        complete_oldest_pending(client, "bad_response",
                                "wallet process returned a malformed response");
        return;
    }
    JsonObject *object = json_node_get_object(root);
    JsonNode *id_node = member_node(object, "id");
    if (!node_is_string(id_node)) {
        g_object_unref(parser);
        client_log_line(client, "response frame without a usable id");
        complete_oldest_pending(client, "bad_response",
                                "wallet process returned a response without an id");
        return;
    }
    const gchar *id = json_node_get_string(id_node);
    bw_pending *pending = client->pending_by_id != NULL
                              ? (bw_pending *)g_hash_table_lookup(client->pending_by_id, id)
                              : NULL;
    if (pending == NULL) {
        gchar *message = g_strdup_printf("unknown or duplicate response id dropped");
        client_log_line(client, message);
        g_free(message);
        g_object_unref(parser);
        return;
    }

    JsonNode *ok_node = member_node(object, "ok");
    if (!node_is_bool(ok_node)) {
        g_object_unref(parser);
        complete_pending(client, pending, FALSE, "bad_response",
                         "wallet process response is missing its ok flag", NULL);
        return;
    }
    if (!json_node_get_boolean(ok_node)) {
        JsonObject *error_object = req_object(object, "error");
        gchar *code = NULL;
        gchar *message = NULL;
        gboolean have_code = error_object != NULL && req_string(error_object, "code", &code);
        if (have_code)
            (void)opt_string(error_object, "message", &message);
        if (!have_code) {
            g_free(code);
            g_free(message);
            g_object_unref(parser);
            complete_pending(client, pending, FALSE, "bad_response",
                             "wallet process returned a malformed error frame", NULL);
            return;
        }
        /* Copy code/message: the parser dies with this stack frame, and the
         * waiters' callbacks run during complete_pending. */
        complete_pending(client, pending, FALSE, code, message != NULL ? message : "", NULL);
        g_free(code);
        g_free(message);
        g_object_unref(parser);
        return;
    }

    JsonNode *result_node = member_node(object, "result");
    if (result_node == NULL) {
        g_object_unref(parser);
        complete_pending(client, pending, FALSE, "bad_response",
                         "wallet process response is missing its result", NULL);
        return;
    }
    /* The parser (and therefore result_node) must outlive every waiter
     * callback for this frame; refresh waiters each re-parse from it, which
     * is how coalesced callers each get their own payload copy. */
    complete_pending(client, pending, TRUE, NULL, NULL, result_node);
    g_object_unref(parser);
}

static void prefix_append(GString *prefix, const gchar *data, gsize length) {
    gsize room = BW_OVERFLOW_PREFIX_BYTES - prefix->len;
    if (room == 0)
        return;
    g_string_append_len(prefix, data, MIN(length, room));
}

static void overflow_complete(bw_client *client) {
    gchar *prefix = g_strdup(client->in_prefix->str);
    g_string_truncate(client->in_prefix, 0);
    client->in_overflow = FALSE;
    process_oversized_frame(client, prefix);
    g_free(prefix);
}

/* Feed raw stdout bytes into the bounded line buffer. Oversized frames are
 * discarded up to the next newline (bounded prefix retained for the id),
 * then framing resynchronises on the following line. */
static void process_stdout_bytes(bw_client *client, const gchar *data, gsize length) {
    gsize offset = 0;
    while (offset < length) {
        const gchar *chunk = data + offset;
        gsize remaining = length - offset;
        const gchar *newline = memchr(chunk, '\n', remaining);
        gsize segment = newline != NULL ? (gsize)(newline - chunk) + 1 : remaining;
        if (client->in_overflow) {
            prefix_append(client->in_prefix, chunk, segment);
            offset += segment;
            if (newline != NULL)
                overflow_complete(client);
            continue;
        }
        if (client->in_buffer->len + segment > BW_OP_MAX_RESPONSE_BYTES) {
            prefix_append(client->in_prefix, (const gchar *)client->in_buffer->data,
                          client->in_buffer->len);
            prefix_append(client->in_prefix, chunk, segment);
            g_byte_array_set_size(client->in_buffer, 0);
            client->in_overflow = TRUE;
            offset += segment;
            if (newline != NULL)
                overflow_complete(client);
            continue;
        }
        g_byte_array_append(client->in_buffer, (const guint8 *)chunk, segment);
        offset += segment;
        if (newline != NULL) {
            /* in_buffer holds exactly one line including the newline. */
            gsize line_length = client->in_buffer->len - 1;
            gchar *line = g_strndup((const gchar *)client->in_buffer->data, line_length);
            g_byte_array_set_size(client->in_buffer, 0);
            process_response_line(client, line);
            g_free(line);
        }
    }
}

/* ---- async pipe reads ---- */

static void on_stdout_read(GObject *source, GAsyncResult *result, gpointer user_data) {
    (void)source;
    bw_read_op *op = (bw_read_op *)user_data;
    bw_client *client = op->client;
    GError *error = NULL;
    gssize read_bytes = g_input_stream_read_finish(op->stream, result, &error);
    gboolean stale = client->in_stream != op->stream;
    if (!stale) {
        if (read_bytes <= 0) {
            /* EOF (or a read error): a partial line is discarded and every
             * outstanding request fails as process_exited. */
            client->stdout_done = TRUE;
            client->running = FALSE;
            g_byte_array_set_size(client->in_buffer, 0);
            g_string_truncate(client->in_prefix, 0);
            client->in_overflow = FALSE;
            if (error != NULL)
                client_log_line(client, "reading wallet process output failed");
            fail_all_pending(client, "process_exited", "wallet process exited");
            finalize_exit_if_ready(client);
        } else {
            process_stdout_bytes(client, op->buffer, (gsize)read_bytes);
            if (!stale && client->in_stream == op->stream && !client->stdout_done &&
                !client->finalizing)
                arm_stdout_read(client);
        }
    }
    g_clear_error(&error);
    g_object_unref(op->stream);
    g_free(op->buffer);
    g_free(op);
    bw_client_unref(client);
}

static void arm_stdout_read(bw_client *client) {
    if (client == NULL || client->in_stream == NULL || client->stdout_done || client->finalizing)
        return;
    bw_read_op *op = g_new0(bw_read_op, 1);
    op->client = bw_client_ref(client);
    op->stream = g_object_ref(client->in_stream);
    op->buffer = g_new(gchar, BW_STDIN_CHUNK_BYTES);
    g_input_stream_read_async(op->stream, op->buffer, BW_STDIN_CHUNK_BYTES, G_PRIORITY_DEFAULT,
                              client->read_cancellable, on_stdout_read, op);
}

static void stderr_forward_buffer(bw_client *client) {
    gchar *clean = sanitize_bytes((const gchar *)client->err_buffer->data, client->err_buffer->len,
                                  BW_STDERR_MAX_LINE_BYTES);
    if (clean[0] != '\0' && client->events.log_line != NULL) {
        bw_client_log_fn fn = client->events.log_line;
        gpointer user = client->events.user;
        fn(clean, user);
    }
    g_free(clean);
    g_byte_array_set_size(client->err_buffer, 0);
    client->err_overflow = FALSE;
}

/* Bounded stderr lines: each forwarded line is capped (control characters
 * stripped) and an over-long line is truncated at the cap, never buffered
 * without bound. Storage/retention bounds belong to the diagnostics lane. */
static void process_stderr_bytes(bw_client *client, const gchar *data, gsize length) {
    gsize offset = 0;
    while (offset < length) {
        const gchar *chunk = data + offset;
        gsize remaining = length - offset;
        const gchar *newline = memchr(chunk, '\n', remaining);
        gsize segment = newline != NULL ? (gsize)(newline - chunk) : remaining;
        if (!client->err_overflow) {
            gsize room = BW_STDERR_MAX_LINE_BYTES > client->err_buffer->len
                             ? BW_STDERR_MAX_LINE_BYTES - client->err_buffer->len
                             : 0;
            if (segment > room)
                client->err_overflow = TRUE;
            g_byte_array_append(client->err_buffer, (const guint8 *)chunk, MIN(segment, room));
        }
        offset += segment + (newline != NULL ? 1 : 0);
        if (newline != NULL)
            stderr_forward_buffer(client);
    }
}

static void on_stderr_read(GObject *source, GAsyncResult *result, gpointer user_data) {
    (void)source;
    bw_read_op *op = (bw_read_op *)user_data;
    bw_client *client = op->client;
    GError *error = NULL;
    gssize read_bytes = g_input_stream_read_finish(op->stream, result, &error);
    gboolean stale = client->err_stream != op->stream;
    if (!stale) {
        if (read_bytes <= 0) {
            client->stderr_done = TRUE;
            /* Forward a final unterminated stderr line (bounded); stdout
             * partial frames, by contrast, are discarded per the contract. */
            if (client->err_buffer->len > 0)
                stderr_forward_buffer(client);
            client->err_overflow = FALSE;
        } else {
            process_stderr_bytes(client, op->buffer, (gsize)read_bytes);
            if (client->err_stream == op->stream && !client->stderr_done && !client->finalizing)
                arm_stderr_read(client);
        }
    }
    g_clear_error(&error);
    g_object_unref(op->stream);
    g_free(op->buffer);
    g_free(op);
    bw_client_unref(client);
}

static void arm_stderr_read(bw_client *client) {
    if (client == NULL || client->err_stream == NULL || client->stderr_done || client->finalizing)
        return;
    bw_read_op *op = g_new0(bw_read_op, 1);
    op->client = bw_client_ref(client);
    op->stream = g_object_ref(client->err_stream);
    op->buffer = g_new(gchar, BW_STDIN_CHUNK_BYTES);
    g_input_stream_read_async(op->stream, op->buffer, BW_STDIN_CHUNK_BYTES, G_PRIORITY_DEFAULT,
                              client->read_cancellable, on_stderr_read, op);
}

/* ---- exit finalisation ---- */

static guint schedule_client_timer(bw_client *client, guint milliseconds, GSourceFunc callback) {
    return g_timeout_add_full(G_PRIORITY_DEFAULT, milliseconds, callback, bw_client_ref(client),
                              (GDestroyNotify)bw_client_unref);
}

static gboolean on_defer_exit_timeout(gpointer user_data) {
    bw_client *client = (bw_client *)user_data;
    if (client == NULL || client->exited_fired || !client->wait_done)
        return FALSE;
    /* The child is gone but stdout never reached EOF (e.g. a grandchild
     * inherited the pipe). Cancel the reads so their callbacks drain as
     * stale, then run the same finalisation EOF would have triggered. */
    if (client->read_cancellable != NULL)
        g_cancellable_cancel(client->read_cancellable);
    client->stdout_done = TRUE;
    finalize_exit_if_ready(client);
    return FALSE;
}

static gboolean on_stop_force_timeout(gpointer user_data) {
    bw_client *client = (bw_client *)user_data;
    if (client != NULL && client->subprocess != NULL && !client->wait_done)
        g_subprocess_force_exit(client->subprocess);
    return FALSE;
}

/* The exited event fires only once both the child watch and stdout EOF have
 * been seen (in either order), so a final response already in the pipe is
 * dispatched to its waiter before pending requests fail and before the
 * UI is told the process is gone. */
static void finalize_exit_if_ready(bw_client *client) {
    if (client == NULL || client->finalizing || client->exited_fired || !client->wait_done ||
        !client->stdout_done)
        return;
    bw_client_ref(client);
    gint status = client->wait_status;
    bw_client_exit_fn exit_fn = client->events.exited;
    gpointer exit_user = client->events.user;

    remove_timer(&client->stop_timer_id);
    remove_timer(&client->defer_timer_id);
    if (client->read_cancellable != NULL)
        g_cancellable_cancel(client->read_cancellable);

    GSubprocess *old_subprocess = client->subprocess;
    client->subprocess = NULL;
    GOutputStream *old_out = client->out_stream;
    client->out_stream = NULL;
    GInputStream *old_in = client->in_stream;
    client->in_stream = NULL;
    GInputStream *old_err = client->err_stream;
    client->err_stream = NULL;
    GCancellable *old_read_cancellable = client->read_cancellable;
    client->read_cancellable = NULL;

    clear_write_queue(client);
    client->write_busy = FALSE;
    client->run_finishing = TRUE;
    client->running = FALSE;
    client->stopping = FALSE;

    fail_all_pending(client, "process_exited", "wallet process exited");

    client->exited_fired = TRUE;
    client->wait_done = FALSE;
    client->stdout_done = FALSE;
    client->stderr_done = FALSE;
    if (exit_fn != NULL)
        exit_fn(status, exit_user);

    if (old_out != NULL)
        g_object_unref(old_out);
    if (old_in != NULL)
        g_object_unref(old_in);
    if (old_err != NULL)
        g_object_unref(old_err);
    if (old_read_cancellable != NULL)
        g_object_unref(old_read_cancellable);
    if (old_subprocess != NULL)
        g_object_unref(old_subprocess);
    bw_client_unref(client);
}

static void on_subprocess_wait(GObject *source, GAsyncResult *result, gpointer user_data) {
    (void)source;
    bw_client *client = (bw_client *)user_data;
    GSubprocess *subprocess = client->subprocess;
    GError *error = NULL;
    gboolean finished = g_subprocess_wait_finish(subprocess, result, &error);
    if (!finished && error != NULL) {
        gchar *message =
            g_strdup_printf("waiting for the wallet process failed: %s", error->message);
        client_log_line(client, message);
        g_free(message);
    }
    g_clear_error(&error);
    if (client->subprocess != subprocess) {
        bw_client_unref(client);
        return;
    }
    client->wait_done = TRUE;
    client->wait_status = finished ? subprocess_exit_status(subprocess) : -1;
    client->running = FALSE;
    remove_timer(&client->stop_timer_id);
    if (client->stdout_done) {
        finalize_exit_if_ready(client);
    } else if (client->defer_timer_id == 0) {
        client->defer_timer_id =
            schedule_client_timer(client, BW_EXIT_DEDUPE_MS, on_defer_exit_timeout);
    }
    bw_client_unref(client);
}

static void arm_subprocess_wait(bw_client *client) {
    if (client == NULL || client->subprocess == NULL)
        return;
    g_subprocess_wait_async(client->subprocess, NULL, on_subprocess_wait, bw_client_ref(client));
}

/* ---- request submission ---- */

static const gchar *op_name_for_kind(bw_op_kind kind) {
    switch (kind) {
    case BW_OP_HELLO:
        return "hello";
    case BW_OP_SNAPSHOT:
        return "snapshot";
    case BW_OP_REFRESH:
        return "refresh";
    case BW_OP_HISTORY:
        return "history";
    case BW_OP_GRANTS:
        return "grants";
    case BW_OP_GRANT:
        return "grant";
    case BW_OP_REVOKE:
        return "revoke";
    case BW_OP_DENY_ORIGIN:
        return "deny_origin";
    case BW_OP_APPROVE_REVIEW:
        return "approve_review";
    case BW_OP_REJECT_REVIEW:
        return "reject_review";
    case BW_OP_SEND_RESULT:
        return "send_result";
    case BW_OP_SEND_DRAFT:
        return "send_draft";
    case BW_OP_SHUTDOWN:
        return "shutdown";
    }
    return "hello";
}

static guint default_timeout_for_kind(bw_op_kind kind) {
    if (kind == BW_OP_REFRESH || kind == BW_OP_SEND_DRAFT)
        return BW_LONG_TIMEOUT_SECONDS;
    return BW_DEFAULT_TIMEOUT_SECONDS;
}

static bw_pending *submit_request(bw_client *client, bw_op_kind kind, const gchar *op,
                                  JsonObject *params, guint timeout_seconds,
                                  bw_any_callback callback, gpointer user,
                                  GCancellable *cancellable) {
    if (client == NULL) {
        invoke_callback_simple(kind, NULL, callback, user, "io", "no client");
        if (params != NULL)
            json_object_unref(params);
        return NULL;
    }
    if (cancellable != NULL && g_cancellable_is_cancelled(cancellable)) {
        invoke_callback_simple(kind, client, callback, user, "cancelled", "request cancelled");
        if (params != NULL)
            json_object_unref(params);
        return NULL;
    }
    if (!client->running || client->subprocess == NULL) {
        invoke_callback_simple(kind, client, callback, user, "process_exited",
                               "wallet process is not running");
        if (params != NULL)
            json_object_unref(params);
        return NULL;
    }
    if (kind == BW_OP_REFRESH && client->refresh_pending != NULL) {
        /* Coalesce: attach this caller to the in-flight refresh wire request.
         * The stored result node is re-parsed per waiter at completion, so
         * every caller gets its own payload copy; cancelling one waiter only
         * detaches that waiter. */
        bw_pending *pending = client->refresh_pending;
        (void)waiter_new(client, pending, kind, callback, user, cancellable, timeout_seconds);
        if (params != NULL)
            json_object_unref(params);
        return pending;
    }

    client->next_sequence++;
    gchar *id = g_strdup_printf("bw-%" G_GUINT64_FORMAT, client->next_sequence);

    JsonObject *root = json_object_new();
    json_object_set_string_member(root, "id", id);
    json_object_set_int_member(root, "protocol", BW_OP_PROTOCOL_VERSION);
    json_object_set_string_member(root, "op", op);
    json_object_set_object_member(root, "params", params != NULL ? params : json_object_new());

    JsonNode *root_node = json_node_new(JSON_NODE_OBJECT);
    json_node_set_object(root_node, root);
    json_object_unref(root);
    JsonGenerator *generator = json_generator_new();
    json_generator_set_root(generator, root_node);
    gsize json_length = 0;
    gchar *json_text = json_generator_to_data(generator, &json_length);
    g_object_unref(generator);
    json_node_free(root_node);

    if (json_text == NULL || json_length > BW_OP_MAX_REQUEST_BYTES) {
        g_free(json_text);
        g_free(id);
        invoke_callback_simple(kind, client, callback, user, "invalid_argument",
                               "request exceeds the maximum frame size");
        return NULL;
    }
    gchar *line = g_strconcat(json_text, "\n", NULL);
    g_free(json_text);

    bw_pending *pending = g_new0(bw_pending, 1);
    pending->id = id;
    pending->op = g_strdup(op);
    pending->kind = kind;
    pending->sequence = client->next_sequence;
    g_hash_table_insert(client->pending_by_id, g_strdup(id), pending);
    client->pending_order = g_list_append(client->pending_order, pending);
    if (kind == BW_OP_REFRESH)
        client->refresh_pending = pending;

    (void)waiter_new(client, pending, kind, callback, user, cancellable, timeout_seconds);
    g_queue_push_tail(client->write_queue, line);
    pump_writes(client);
    return pending;
}

static gboolean has_pending_kind(bw_client *client, bw_op_kind kind) {
    for (GList *link = client->pending_order; link != NULL; link = link->next) {
        bw_pending *pending = (bw_pending *)link->data;
        if (pending->kind == kind)
            return TRUE;
    }
    return FALSE;
}

static void on_stop_shutdown_done(bw_client *client, gboolean ok, const gchar *code,
                                  const gchar *message, const bw_op_result *result, gpointer user) {
    (void)code;
    (void)message;
    (void)user;
    bw_op_result_free((bw_op_result *)result); /* caller-owned payload */
    if (client == NULL)
        return;
    if (!ok && client->subprocess != NULL && !client->wait_done)
        g_subprocess_force_exit(client->subprocess);
    /* On success the endpoint exits by itself; the stop force timer remains
     * as the backstop if it does not. */
}

/* ---- lifecycle ---- */

bw_client *bw_client_new(const bw_launch_config *config) {
    bw_client *client = g_new0(bw_client, 1);
    client->ref_count = 1;
    client->wait_status = -1;
    if (config != NULL)
        bw_launch_config_copy(&client->config, config);
    else
        bw_launch_config_init(&client->config);
    client->pending_by_id = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
    client->write_queue = g_queue_new();
    client->in_buffer = g_byte_array_new();
    client->in_prefix = g_string_new("");
    client->err_buffer = g_byte_array_new();
    return client;
}

static void bw_client_finalize(bw_client *client) {
    if (client == NULL || client->finalizing)
        return;
    client->finalizing = TRUE;
    remove_timer(&client->stop_timer_id);
    remove_timer(&client->defer_timer_id);
    if (client->read_cancellable != NULL) {
        g_cancellable_cancel(client->read_cancellable);
        g_clear_object(&client->read_cancellable);
    }
    /* No callbacks are invoked here: normal stop/exit paths have already
     * failed every waiter with process_exited before the last reference
     * could drop. This is only a resource sweep. */
    for (GList *link = client->pending_order; link != NULL; link = link->next) {
        bw_pending *pending = (bw_pending *)link->data;
        for (GList *wlink = pending->waiters; wlink != NULL; wlink = wlink->next) {
            bw_waiter *waiter = (bw_waiter *)wlink->data;
            waiter_cleanup_resources(waiter);
            g_free(waiter);
        }
        /* free_pending only releases the waiter list nodes, not the
         * (already freed) waiter structs. */
        pending->waiters = NULL;
        free_pending(pending);
    }
    g_list_free(client->pending_order);
    client->pending_order = NULL;
    g_hash_table_destroy(client->pending_by_id);
    client->pending_by_id = NULL;
    clear_write_queue(client);
    g_queue_free(client->write_queue);
    client->write_queue = NULL;
    if (client->subprocess != NULL) {
        if (!client->wait_done)
            g_subprocess_force_exit(client->subprocess);
        g_clear_object(&client->subprocess);
    }
    g_clear_object(&client->out_stream);
    g_clear_object(&client->in_stream);
    g_clear_object(&client->err_stream);
    g_free(client->instance_id);
    g_byte_array_free(client->in_buffer, TRUE);
    g_string_free(client->in_prefix, TRUE);
    g_byte_array_free(client->err_buffer, TRUE);
    bw_launch_config_clear(&client->config);
    g_free(client);
}

void bw_client_free(bw_client *client) {
    if (client == NULL || client->free_requested)
        return;
    client->free_requested = TRUE;
    bw_client_stop(client);
    bw_client_unref(client);
}

void bw_client_set_events(bw_client *client, const bw_client_events *events) {
    if (client == NULL)
        return;
    if (events != NULL)
        client->events = *events;
    else
        memset(&client->events, 0, sizeof client->events);
}

gboolean bw_client_start(bw_client *client, gchar **error) {
    if (error != NULL)
        *error = NULL;
    if (client == NULL) {
        if (error != NULL)
            *error = g_strdup("No client.");
        return FALSE;
    }
    if (!bw_launch_config_validate(&client->config, error))
        return FALSE;
    if (client->subprocess != NULL) {
        if (client->running && !client->stopping)
            return TRUE;
        if (error != NULL)
            *error = g_strdup("Wallet process is stopping or already running.");
        return FALSE;
    }
    if (client->run_finishing) {
        if (error != NULL)
            *error = g_strdup("Previous wallet process is still finishing.");
        return FALSE;
    }

    GError *spawn_error = NULL;
    GSubprocess *subprocess = spawn_from_config(&client->config, FALSE, &spawn_error);
    if (subprocess == NULL) {
        if (error != NULL)
            *error = g_strdup_printf("Could not start the wallet process: %s",
                                     spawn_error != NULL ? spawn_error->message : "unknown error");
        g_clear_error(&spawn_error);
        return FALSE;
    }

    g_free(client->instance_id);
    client->instance_id = NULL;
    g_byte_array_set_size(client->in_buffer, 0);
    g_byte_array_set_size(client->err_buffer, 0);
    g_string_truncate(client->in_prefix, 0);
    client->in_overflow = FALSE;
    client->err_overflow = FALSE;
    clear_write_queue(client);
    client->write_busy = FALSE;
    client->stopping = FALSE;
    client->run_finishing = FALSE;
    client->exited_fired = FALSE;
    client->wait_done = FALSE;
    client->stdout_done = FALSE;
    client->stderr_done = FALSE;
    client->wait_status = -1;
    if (client->read_cancellable != NULL)
        g_clear_object(&client->read_cancellable);
    client->read_cancellable = g_cancellable_new();

    client->subprocess = subprocess;
    client->out_stream = g_object_ref(g_subprocess_get_stdin_pipe(subprocess));
    client->in_stream = g_object_ref(g_subprocess_get_stdout_pipe(subprocess));
    client->err_stream = g_object_ref(g_subprocess_get_stderr_pipe(subprocess));
    client->running = TRUE;

    arm_stdout_read(client);
    arm_stderr_read(client);
    arm_subprocess_wait(client);
    return TRUE;
}

void bw_client_stop(bw_client *client) {
    if (client == NULL || client->finalizing || !client->running || client->subprocess == NULL ||
        client->wait_done)
        return;
    if (client->stopping)
        return;
    client->stopping = TRUE;
    /* Grace period: ask politely first, force only if the child has not
     * exited once the grace elapses. The child watch cancels this timer. */
    client->stop_timer_id = schedule_client_timer(client, BW_STOP_GRACE_MS, on_stop_force_timeout);
    if (!has_pending_kind(client, BW_OP_SHUTDOWN)) {
        (void)submit_request(client, BW_OP_SHUTDOWN, op_name_for_kind(BW_OP_SHUTDOWN), NULL,
                             BW_STOP_GRACE_MS / 1000 + 1, any_cb_op_result(on_stop_shutdown_done),
                             client, NULL);
    }
}

gboolean bw_client_running(const bw_client *client) {
    return client != NULL && client->running;
}

const bw_launch_config *bw_client_config(const bw_client *client) {
    return client != NULL ? &client->config : NULL;
}

/* ---- public operations ---- */

static void fail_local(bw_op_kind kind, bw_client *client, bw_any_callback callback, gpointer user,
                       const gchar *message) {
    invoke_callback_simple(kind, client, callback, user, "invalid_argument", message);
}

void bw_client_hello(bw_client *client, GCancellable *cancellable, bw_hello_cb cb, gpointer user) {
    (void)submit_request(client, BW_OP_HELLO, op_name_for_kind(BW_OP_HELLO), NULL,
                         default_timeout_for_kind(BW_OP_HELLO), any_cb_hello(cb), user,
                         cancellable);
}

void bw_client_snapshot(bw_client *client, GCancellable *cancellable, bw_snapshot_cb cb,
                        gpointer user) {
    (void)submit_request(client, BW_OP_SNAPSHOT, op_name_for_kind(BW_OP_SNAPSHOT), NULL,
                         default_timeout_for_kind(BW_OP_SNAPSHOT), any_cb_snapshot(cb), user,
                         cancellable);
}

void bw_client_refresh(bw_client *client, GCancellable *cancellable, bw_snapshot_cb cb,
                       gpointer user) {
    (void)submit_request(client, BW_OP_REFRESH, op_name_for_kind(BW_OP_REFRESH), NULL,
                         default_timeout_for_kind(BW_OP_REFRESH), any_cb_snapshot(cb), user,
                         cancellable);
}

void bw_client_history(bw_client *client, GCancellable *cancellable, guint offset, guint limit,
                       const gchar *status, const gchar *txid_substring, bw_history_cb cb,
                       gpointer user) {
    JsonObject *params = json_object_new();
    json_object_set_int_member(params, "offset", (gint64)offset);
    json_object_set_int_member(params, "limit", (gint64)limit);
    json_object_set_string_member(params, "status", status != NULL ? status : "");
    json_object_set_string_member(params, "txid", txid_substring != NULL ? txid_substring : "");
    (void)submit_request(client, BW_OP_HISTORY, op_name_for_kind(BW_OP_HISTORY), params,
                         default_timeout_for_kind(BW_OP_HISTORY), any_cb_history(cb), user,
                         cancellable);
}

void bw_client_grants(bw_client *client, GCancellable *cancellable, guint offset, guint limit,
                      bw_grants_cb cb, gpointer user) {
    JsonObject *params = json_object_new();
    json_object_set_int_member(params, "offset", (gint64)offset);
    json_object_set_int_member(params, "limit", (gint64)limit);
    (void)submit_request(client, BW_OP_GRANTS, op_name_for_kind(BW_OP_GRANTS), params,
                         default_timeout_for_kind(BW_OP_GRANTS), any_cb_grants(cb), user,
                         cancellable);
}

static void origin_operation(bw_client *client, GCancellable *cancellable, const gchar *origin,
                             bw_op_kind kind, bw_op_result_cb cb, gpointer user) {
    if (!non_empty(origin)) {
        fail_local(kind, client, any_cb_op_result(cb), user, "An exact origin is required.");
        return;
    }
    JsonObject *params = json_object_new();
    json_object_set_string_member(params, "origin", origin);
    (void)submit_request(client, kind, op_name_for_kind(kind), params,
                         default_timeout_for_kind(kind), any_cb_op_result(cb), user, cancellable);
}

void bw_client_grant(bw_client *client, GCancellable *cancellable, const gchar *origin,
                     bw_op_result_cb cb, gpointer user) {
    origin_operation(client, cancellable, origin, BW_OP_GRANT, cb, user);
}

void bw_client_revoke(bw_client *client, GCancellable *cancellable, const gchar *origin,
                      bw_op_result_cb cb, gpointer user) {
    origin_operation(client, cancellable, origin, BW_OP_REVOKE, cb, user);
}

void bw_client_deny_origin(bw_client *client, GCancellable *cancellable, const gchar *origin,
                           bw_op_result_cb cb, gpointer user) {
    origin_operation(client, cancellable, origin, BW_OP_DENY_ORIGIN, cb, user);
}

static void ticket_operation(bw_client *client, GCancellable *cancellable, const gchar *ticket,
                             bw_op_kind kind, bw_op_result_cb cb, gpointer user) {
    if (!non_empty(ticket)) {
        fail_local(kind, client, any_cb_op_result(cb), user, "A review ticket is required.");
        return;
    }
    JsonObject *params = json_object_new();
    json_object_set_string_member(params, "ticket", ticket);
    (void)submit_request(client, kind, op_name_for_kind(kind), params,
                         default_timeout_for_kind(kind), any_cb_op_result(cb), user, cancellable);
}

void bw_client_approve_review(bw_client *client, GCancellable *cancellable, const gchar *ticket,
                              bw_op_result_cb cb, gpointer user) {
    ticket_operation(client, cancellable, ticket, BW_OP_APPROVE_REVIEW, cb, user);
}

void bw_client_reject_review(bw_client *client, GCancellable *cancellable, const gchar *ticket,
                             bw_op_result_cb cb, gpointer user) {
    ticket_operation(client, cancellable, ticket, BW_OP_REJECT_REVIEW, cb, user);
}

void bw_client_send_result(bw_client *client, GCancellable *cancellable, const gchar *ticket,
                           bw_op_result_cb cb, gpointer user) {
    ticket_operation(client, cancellable, ticket, BW_OP_SEND_RESULT, cb, user);
}

void bw_client_send_draft(bw_client *client, GCancellable *cancellable, const gchar *script_hex,
                          const gchar *amount_sats, bw_review_cb cb, gpointer user) {
    guint64 parsed_amount = 0;
    if (!non_empty(script_hex)) {
        fail_local(BW_OP_SEND_DRAFT, client, any_cb_review(cb), user,
                   "A P2PKH locking script (hex) is required.");
        return;
    }
    if (!bw_sats_parse(amount_sats, &parsed_amount)) {
        fail_local(BW_OP_SEND_DRAFT, client, any_cb_review(cb), user,
                   "Amount must be a strict decimal satoshi string.");
        return;
    }
    JsonObject *params = json_object_new();
    json_object_set_string_member(params, "script_hex", script_hex);
    json_object_set_string_member(params, "amount_sats", amount_sats);
    (void)submit_request(client, BW_OP_SEND_DRAFT, op_name_for_kind(BW_OP_SEND_DRAFT), params,
                         default_timeout_for_kind(BW_OP_SEND_DRAFT), any_cb_review(cb), user,
                         cancellable);
}

void bw_client_shutdown(bw_client *client, GCancellable *cancellable, bw_op_result_cb cb,
                        gpointer user) {
    (void)submit_request(client, BW_OP_SHUTDOWN, op_name_for_kind(BW_OP_SHUTDOWN), NULL,
                         default_timeout_for_kind(BW_OP_SHUTDOWN), any_cb_op_result(cb), user,
                         cancellable);
}

/* ---- one-shot profile init ---- */

typedef struct {
    bw_launch_config config;
    GSubprocess *child;
    GCancellable *cancellable; /* referenced */
    gulong cancel_handler_id;
    gboolean cancel_requested;
    gboolean done;
    bw_init_cb callback;
    gpointer user;
} bw_init_op;

static void on_init_cancelled(GCancellable *cancellable, gpointer user_data) {
    (void)cancellable;
    bw_init_op *op = (bw_init_op *)user_data;
    if (op == NULL || op->done)
        return;
    op->cancel_requested = TRUE;
    if (op->child != NULL)
        g_subprocess_force_exit(op->child);
}

static void on_init_done(GObject *source, GAsyncResult *result, gpointer user_data) {
    (void)source;
    bw_init_op *op = (bw_init_op *)user_data;
    if (op == NULL || op->done)
        return;
    op->done = TRUE;
    GBytes *stdout_bytes = NULL;
    GBytes *stderr_bytes = NULL;
    GError *error = NULL;
    gboolean finished =
        g_subprocess_communicate_finish(op->child, result, &stdout_bytes, &stderr_bytes, &error);
    gint exit_code = subprocess_exit_status(op->child);
    gboolean cancelled = op->cancel_requested ||
                         (op->cancellable != NULL && g_cancellable_is_cancelled(op->cancellable));
    gboolean ok = FALSE;
    const gchar *code = NULL;
    gchar *message = NULL;
    if (cancelled) {
        code = "cancelled";
        message = g_strdup("profile creation cancelled");
    } else if (!finished) {
        code = "io";
        message =
            g_strdup_printf("profile creation failed: %s", error != NULL ? error->message : "?");
    } else if (exit_code == 0) {
        ok = TRUE;
    } else {
        code = "wallet_error";
        message = g_strdup_printf("profile creation exited with status %d", exit_code);
    }
    gchar *stderr_tail = NULL;
    if (stderr_bytes != NULL) {
        gsize length = 0;
        const gchar *data = (const gchar *)g_bytes_get_data(stderr_bytes, &length);
        if (data == NULL)
            length = 0;
        if (length > BW_INIT_STDERR_TAIL_BYTES) {
            data += length - BW_INIT_STDERR_TAIL_BYTES;
            length = BW_INIT_STDERR_TAIL_BYTES;
        }
        stderr_tail = sanitize_bytes(data, length, BW_INIT_STDERR_TAIL_BYTES);
    }
    bw_init_cb callback = op->callback;
    gpointer user = op->user;
    if (op->cancel_handler_id != 0 && op->cancellable != NULL) {
        gulong handler = op->cancel_handler_id;
        op->cancel_handler_id = 0;
        g_signal_handler_disconnect(op->cancellable, handler);
    }
    g_clear_object(&op->cancellable);
    g_clear_object(&op->child);
    bw_launch_config_clear(&op->config);
    g_free(op);
    if (callback != NULL)
        callback(ok, code, message, exit_code, stderr_tail, user);
    g_free(message);
    g_free(stderr_tail);
    if (stdout_bytes != NULL)
        g_bytes_unref(stdout_bytes);
    if (stderr_bytes != NULL)
        g_bytes_unref(stderr_bytes);
    g_clear_error(&error);
}

void bw_client_init_profile(const bw_launch_config *config, GCancellable *cancellable,
                            bw_init_cb cb, gpointer user) {
    if (cb == NULL)
        return;
    if (config == NULL) {
        cb(FALSE, "invalid_argument", "Missing launch configuration.", -1, NULL, user);
        return;
    }
    if (cancellable != NULL && g_cancellable_is_cancelled(cancellable)) {
        cb(FALSE, "cancelled", "profile creation cancelled", -1, NULL, user);
        return;
    }
    gchar *validation_error = NULL;
    if (!bw_launch_config_validate(config, &validation_error)) {
        cb(FALSE, "invalid_argument",
           validation_error != NULL ? validation_error : "Invalid launch configuration.", -1, NULL,
           user);
        g_free(validation_error);
        return;
    }
    bw_init_op *op = g_new0(bw_init_op, 1);
    bw_launch_config_copy(&op->config, config);
    op->callback = cb;
    op->user = user;
    if (cancellable != NULL) {
        op->cancellable = g_object_ref(cancellable);
        op->cancel_handler_id =
            g_cancellable_connect(cancellable, G_CALLBACK(on_init_cancelled), op, NULL);
    }
    GError *spawn_error = NULL;
    op->child = spawn_from_config(&op->config, TRUE, &spawn_error);
    if (op->child == NULL) {
        gchar *message = g_strdup_printf("could not start profile creation: %s",
                                         spawn_error != NULL ? spawn_error->message : "?");
        g_clear_error(&spawn_error);
        if (op->cancel_handler_id != 0 && op->cancellable != NULL)
            g_signal_handler_disconnect(op->cancellable, op->cancel_handler_id);
        g_clear_object(&op->cancellable);
        bw_launch_config_clear(&op->config);
        g_free(op);
        cb(FALSE, "io", message, -1, NULL, user);
        g_free(message);
        return;
    }
    /* communicate_async asserts a non-NULL stdin buffer on some GLib
     * versions; an empty one still closes the child's stdin pipe. */
    GBytes *empty_stdin = g_bytes_new(NULL, 0);
    g_subprocess_communicate_async(op->child, empty_stdin, cancellable, on_init_done, op);
    g_bytes_unref(empty_stdin);
}
