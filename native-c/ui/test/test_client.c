#define _POSIX_C_SOURCE 200809L

/* Lane 3 client test: drives a real bw_client against the fake operator
 * child (BW_FAKE_WALLET, wired by CMake/ctest) plus, on POSIX, a scripted
 * child that emits a malformed first frame. The WSL launch path runs only
 * when BW_FAKE_WALLET_LINUX points at a Linux fake inside the configured
 * distro; otherwise it reports SKIP and passes.
 *
 * Each scenario is a polling state machine on a 10ms tick with a 15s
 * watchdog, so synchronous pre-flight callbacks (e.g. an already-cancelled
 * GCancellable) and asynchronous replies are handled uniformly. */
#include "bw_client.h"

#include <glib.h>
#include <glib/gstdio.h>
#include <string.h>

#if defined(G_OS_UNIX)
#include <unistd.h>
#endif
#if defined(G_OS_WIN32)
#include <windows.h>
#endif

static int failures = 0;

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            g_printerr("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                             \
            failures++;                                                                            \
        }                                                                                          \
    } while (0)

#define TICK_MS 10
#define WATCHDOG_MS 15000
#define DRAIN_MS 150

typedef struct {
    gboolean called;
    gboolean ok;
    gchar *code;
    gchar *message;
    gchar *s1;
    gchar *s2;
    guint64 n1;
    guint64 n2;
    guint64 n3;
    guint64 n4;
    gboolean flag;
    gboolean flag2;
    guint count;
    gint exit_code;
} Result;

typedef struct {
    gint log_lines;
    gboolean exited_called;
    gint exit_status;
    gchar *last_log;
} EventRec;

static void result_reset(Result *result) {
    g_free(result->code);
    g_free(result->message);
    g_free(result->s1);
    g_free(result->s2);
    memset(result, 0, sizeof *result);
    result->exit_code = -1;
}

static void result_clear(Result *result) {
    result_reset(result);
}

static void record_result(Result *result, gboolean ok, const gchar *code, const gchar *message) {
    result->called = TRUE;
    result->ok = ok;
    g_free(result->code);
    result->code = g_strdup(code);
    g_free(result->message);
    result->message = g_strdup(message);
}

static void hello_cb(bw_client *client, gboolean ok, const gchar *code, const gchar *message,
                     const bw_hello *hello, gpointer user) {
    (void)client;
    Result *result = (Result *)user;
    record_result(result, ok, code, message);
    if (hello != NULL) {
        result->s1 = g_strdup(hello->instance_id);
        result->s2 = g_strdup(hello->wallet_version);
        result->n1 = (guint64)hello->protocol_version;
        result->count = hello->capabilities != NULL ? hello->capabilities->len : 0;
        bw_hello_free((bw_hello *)hello); /* caller-owned payload */
    }
}

static void snapshot_cb(bw_client *client, gboolean ok, const gchar *code, const gchar *message,
                        const bw_snapshot *snapshot, gpointer user) {
    (void)client;
    Result *result = (Result *)user;
    record_result(result, ok, code, message);
    if (snapshot != NULL) {
        result->s1 = g_strdup(snapshot->instance_id);
        result->s2 = g_strdup(snapshot->profile_name);
        result->n1 = snapshot->confirmed_sats;
        result->n2 = snapshot->pending_sats;
        result->n3 = snapshot->spendable_sats;
        result->n4 = snapshot->tip_height;
        result->flag = snapshot->balances_available;
        result->flag2 = snapshot->tip_available;
        bw_snapshot_free((bw_snapshot *)snapshot); /* caller-owned payload */
    }
}

static void history_cb(bw_client *client, gboolean ok, const gchar *code, const gchar *message,
                       const bw_history_page *page, gpointer user) {
    (void)client;
    Result *result = (Result *)user;
    record_result(result, ok, code, message);
    if (page != NULL) {
        result->n1 = page->total;
        result->count = page->entries != NULL ? page->entries->len : 0;
        result->flag = page->truncated;
        bw_history_page_free((bw_history_page *)page); /* caller-owned payload */
    }
}

static void op_result_cb(bw_client *client, gboolean ok, const gchar *code, const gchar *message,
                         const bw_op_result *result, gpointer user) {
    (void)client;
    Result *record = (Result *)user;
    record_result(record, ok, code, message);
    if (result != NULL) {
        record->flag = result->flag;
        record->s1 = g_strdup(result->origin != NULL ? result->origin : result->ticket);
        record->s2 = g_strdup(result->txid);
        bw_op_result_free((bw_op_result *)result); /* caller-owned payload */
    }
}

static void grants_cb(bw_client *client, gboolean ok, const gchar *code, const gchar *message,
                      const bw_grants_page *page, gpointer user) {
    (void)client;
    Result *result = (Result *)user;
    record_result(result, ok, code, message);
    if (page != NULL) {
        result->n1 = page->total;
        result->count = page->grants != NULL ? page->grants->len : 0;
        result->flag = page->truncated;
        result->s1 = page->grants != NULL && page->grants->len > 0
                         ? g_strdup((const gchar *)g_ptr_array_index(page->grants, 0))
                         : NULL;
        bw_grants_page_free((bw_grants_page *)page); /* caller-owned payload */
    }
}

static void init_cb(gboolean ok, const gchar *code, const gchar *message, gint exit_code,
                    const gchar *stderr_tail, gpointer user) {
    Result *result = (Result *)user;
    record_result(result, ok, code, message);
    result->exit_code = exit_code;
    result->s1 = g_strdup(stderr_tail);
}

static void log_line_cb(const gchar *line, gpointer user) {
    EventRec *events = (EventRec *)user;
    events->log_lines++;
    g_free(events->last_log);
    events->last_log = g_strdup(line);
}

static void exited_cb(gint exit_status, gpointer user) {
    EventRec *events = (EventRec *)user;
    events->exited_called = TRUE;
    events->exit_status = exit_status;
}

static void set_client_events(bw_client *client, EventRec *events) {
    bw_client_events callbacks;
    memset(&callbacks, 0, sizeof callbacks);
    callbacks.log_line = log_line_cb;
    callbacks.exited = exited_cb;
    callbacks.user = events;
    bw_client_set_events(client, &callbacks);
}

static gchar *locate_fake_wallet(void) {
    const gchar *from_env = g_getenv("BW_FAKE_WALLET");
    if (from_env != NULL && from_env[0] != '\0')
        return g_strdup(from_env);
#if defined(G_OS_UNIX)
    gchar exe_path[4096];
    gssize length = readlink("/proc/self/exe", exe_path, sizeof(exe_path) - 1);
    if (length > 0) {
        exe_path[length] = '\0';
        gchar *directory = g_path_get_dirname(exe_path);
        gchar *candidate = g_build_filename(directory, "bw_fake_wallet", NULL);
        g_free(directory);
        return candidate;
    }
#elif defined(G_OS_WIN32)
    gchar exe_path[MAX_PATH];
    DWORD length = GetModuleFileNameA(NULL, exe_path, (DWORD)sizeof(exe_path));
    if (length > 0 && length < sizeof(exe_path)) {
        gchar *directory = g_path_get_dirname(exe_path);
        gchar *candidate = g_build_filename(directory, "bw_fake_wallet.exe", NULL);
        g_free(directory);
        return candidate;
    }
#endif
    return NULL;
}

/* Launch validation requires POSIX-style absolute paths. On Windows the
 * direct-spawn fake path (E:\...) is rewritten to MSYS2 style (/e/...) for
 * the config; bw_client canonicalises it back for the Win32 spawn. */
static gchar *path_for_config(const gchar *native_path) {
#if defined(G_OS_WIN32)
    if (native_path != NULL && native_path[1] == ':' &&
        (native_path[2] == '\\' || native_path[2] == '/')) {
        GString *converted = g_string_new("");
        g_string_append_c(converted, '/');
        g_string_append_c(converted, native_path[0]);
        for (gsize i = 2; native_path[i] != '\0'; i++)
            g_string_append_c(converted, native_path[i] == '\\' ? '/' : native_path[i]);
        return g_string_free(converted, FALSE);
    }
#endif
    return g_strdup(native_path);
}

static void fill_config(bw_launch_config *config, bw_platform platform, const gchar *wallet_exe) {
    bw_launch_config_init(config);
    config->platform = platform;
    config->wallet_exe = g_strdup(wallet_exe);
    config->profile_dir = g_strdup("/tmp/bw-client-test-profile");
    config->worker = g_strdup("/tmp/bw-client-test-worker");
    config->archive_tool = g_strdup("/tmp/bw-client-test-archive-tool");
    config->archive_dir = g_strdup("/tmp/bw-client-test-archive");
    config->port = 0;
}

static gboolean watchdog_expired(gint64 started_ms, gint64 now_ms) {
    return now_ms - started_ms > WATCHDOG_MS;
}

/* ---- direct fake scenario ---- */

enum {
    D_WAIT_HELLO = 0,
    D_WAIT_SNAPSHOT,
    D_WAIT_HISTORY,
    D_WAIT_CANCELLED,
    D_WAIT_GRANT,
    D_WAIT_GRANTS,
    D_WAIT_SHUTDOWN,
    D_WAIT_EXITED,
    D_WAIT_INIT,
    D_DRAIN,
    D_DONE
};

typedef struct {
    bw_client *client;
    bw_launch_config config;
    GMainLoop *loop;
    gint64 started_ms;
    gint64 drain_started_ms;
    gint stage;
    GCancellable *cancel_ctx;
    EventRec events;
    Result hello;
    Result snapshot;
    Result history;
    Result cancelled;
    Result grant;
    Result grants;
    Result shutdown;
    Result init;
} DirectCtx;

static gboolean tick_direct(gpointer user_data) {
    DirectCtx *ctx = (DirectCtx *)user_data;
    gint64 now = g_get_monotonic_time() / 1000;
    if (watchdog_expired(ctx->started_ms, now)) {
        g_printerr("FAIL direct scenario timed out at stage %d\n", ctx->stage);
        failures++;
        if (ctx->client != NULL) {
            bw_client_free(ctx->client);
            ctx->client = NULL;
        }
        g_main_loop_quit(ctx->loop);
        return FALSE;
    }
    switch (ctx->stage) {
    case D_WAIT_HELLO:
        if (ctx->hello.called) {
            CHECK(ctx->hello.ok);
            CHECK(g_strcmp0(ctx->hello.s1, "fixture-instance-1") == 0);
            CHECK(ctx->hello.n1 == 1);
            CHECK(ctx->hello.count > 0);
            if (!ctx->hello.ok) {
                if (ctx->client != NULL) {
                    bw_client_free(ctx->client);
                    ctx->client = NULL;
                }
                ctx->stage = D_DRAIN;
                ctx->drain_started_ms = now;
                break;
            }
            ctx->stage = D_WAIT_SNAPSHOT;
            bw_client_snapshot(ctx->client, NULL, snapshot_cb, &ctx->snapshot);
        }
        break;
    case D_WAIT_SNAPSHOT:
        if (ctx->snapshot.called) {
            CHECK(ctx->snapshot.ok);
            CHECK(ctx->snapshot.flag);         /* balances_available */
            CHECK(ctx->snapshot.n1 == 123456); /* confirmed_sats */
            CHECK(ctx->snapshot.n2 == 5000);   /* pending_sats */
            CHECK(ctx->snapshot.n3 == 128456); /* spendable_sats */
            CHECK(g_strcmp0(ctx->snapshot.s1, "fixture-instance-1") == 0);
            CHECK(ctx->snapshot.flag2);        /* tip_available */
            CHECK(ctx->snapshot.n4 == 900123); /* tip_height */
            ctx->stage = D_WAIT_HISTORY;
            bw_client_history(ctx->client, NULL, 0, 10, "", "", history_cb, &ctx->history);
        }
        break;
    case D_WAIT_HISTORY:
        if (ctx->history.called) {
            CHECK(ctx->history.ok);
            ctx->stage = D_WAIT_CANCELLED;
            ctx->cancel_ctx = g_cancellable_new();
            g_cancellable_cancel(ctx->cancel_ctx);
            bw_client_snapshot(ctx->client, ctx->cancel_ctx, snapshot_cb, &ctx->cancelled);
        }
        break;
    case D_WAIT_CANCELLED:
        if (ctx->cancelled.called) {
            CHECK(!ctx->cancelled.ok);
            CHECK(g_strcmp0(ctx->cancelled.code, "cancelled") == 0);
            g_clear_object(&ctx->cancel_ctx);
            ctx->stage = D_WAIT_GRANT;
            bw_client_grant(ctx->client, NULL, "https://example.invalid", op_result_cb,
                            &ctx->grant);
        }
        break;
    case D_WAIT_GRANT:
        if (ctx->grant.called) {
            /* Lane 10 fake implements grant statefully (lead integration
             * update from the dd5cdc1 stub expectation). */
            CHECK(ctx->grant.ok);
            CHECK(ctx->grant.flag); /* granted */
            CHECK(g_strcmp0(ctx->grant.s1, "https://example.invalid") == 0);
            ctx->stage = D_WAIT_GRANTS;
            bw_client_grants(ctx->client, NULL, 0, 2, grants_cb, &ctx->grants);
        }
        break;
    case D_WAIT_GRANTS:
        if (ctx->grants.called) {
            /* Fake grants: 2 built-in + the one just granted = 3 total;
             * limit 2 must page with truncated=true. */
            CHECK(ctx->grants.ok);
            CHECK(ctx->grants.n1 == 3);
            CHECK(ctx->grants.count == 2);
            CHECK(ctx->grants.flag);
            ctx->stage = D_WAIT_SHUTDOWN;
            bw_client_shutdown(ctx->client, NULL, op_result_cb, &ctx->shutdown);
        }
        break;
    case D_WAIT_SHUTDOWN:
        if (ctx->shutdown.called) {
            CHECK(ctx->shutdown.ok);
            CHECK(ctx->shutdown.flag);
            ctx->stage = D_WAIT_EXITED;
        }
        break;
    case D_WAIT_EXITED:
        if (ctx->events.exited_called) {
            CHECK(ctx->events.exit_status == 0);
            CHECK(ctx->events.log_lines > 0);
            bw_client_free(ctx->client);
            ctx->client = NULL;
            ctx->stage = D_WAIT_INIT;
            bw_client_init_profile(&ctx->config, NULL, init_cb, &ctx->init);
        }
        break;
    case D_WAIT_INIT:
        if (ctx->init.called) {
            CHECK(ctx->init.ok);
            CHECK(ctx->init.exit_code == 0);
            ctx->stage = D_DRAIN;
            ctx->drain_started_ms = now;
        }
        break;
    case D_DRAIN:
        if (now - ctx->drain_started_ms >= DRAIN_MS) {
            ctx->stage = D_DONE;
            g_main_loop_quit(ctx->loop);
            return FALSE;
        }
        break;
    default:
        break;
    }
    return TRUE;
}

static void run_direct_fake(void) {
    DirectCtx ctx;
    memset(&ctx, 0, sizeof ctx);
    result_reset(&ctx.hello);
    result_reset(&ctx.snapshot);
    result_reset(&ctx.history);
    result_reset(&ctx.cancelled);
    result_reset(&ctx.grant);
    result_reset(&ctx.grants);
    result_reset(&ctx.shutdown);
    result_reset(&ctx.init);
    ctx.events.exit_status = -1;
    ctx.started_ms = g_get_monotonic_time() / 1000;

    gchar *fake = locate_fake_wallet();
    if (fake == NULL) {
        g_printerr("FAIL could not locate bw_fake_wallet (set BW_FAKE_WALLET)\n");
        failures++;
        return;
    }
    gchar *fake_for_config = path_for_config(fake);
    g_free(fake);
    fill_config(&ctx.config, BW_PLATFORM_LINUX, fake_for_config);
    g_free(fake_for_config);

    ctx.client = bw_client_new(&ctx.config);
    set_client_events(ctx.client, &ctx.events);
    gchar *error = NULL;
    gboolean started = bw_client_start(ctx.client, &error);
    CHECK(started);
    if (!started) {
        g_printerr("direct start failed: %s\n", error != NULL ? error : "?");
        g_free(error);
        bw_client_free(ctx.client);
        ctx.client = NULL;
        bw_launch_config_clear(&ctx.config);
        return;
    }
    g_free(error);
    CHECK(bw_client_running(ctx.client));

    ctx.stage = D_WAIT_HELLO;
    bw_client_hello(ctx.client, NULL, hello_cb, &ctx.hello);

    ctx.loop = g_main_loop_new(NULL, FALSE);
    g_timeout_add(TICK_MS, tick_direct, &ctx);
    g_main_loop_run(ctx.loop);
    g_main_loop_unref(ctx.loop);
    ctx.loop = NULL;

    CHECK(ctx.stage == D_DONE);
    if (ctx.client != NULL) {
        bw_client_free(ctx.client);
        ctx.client = NULL;
    }
    g_clear_object(&ctx.cancel_ctx);
    result_clear(&ctx.hello);
    result_clear(&ctx.snapshot);
    result_clear(&ctx.history);
    result_clear(&ctx.cancelled);
    result_clear(&ctx.grant);
    result_clear(&ctx.grants);
    result_clear(&ctx.shutdown);
    result_clear(&ctx.init);
    g_free(ctx.events.last_log);
    bw_launch_config_clear(&ctx.config);
}

/* ---- malformed-frame scenario (POSIX only) ---- */

#if defined(G_OS_UNIX)
enum { M_WAIT_HELLO1 = 0, M_WAIT_HELLO2, M_WAIT_EXITED, M_DRAIN, M_DONE };

typedef struct {
    bw_client *client;
    GMainLoop *loop;
    gint64 started_ms;
    gint64 drain_started_ms;
    gint stage;
    EventRec events;
    Result hello1;
    Result hello2;
} MalformedCtx;

static gboolean tick_malformed(gpointer user_data) {
    MalformedCtx *ctx = (MalformedCtx *)user_data;
    gint64 now = g_get_monotonic_time() / 1000;
    if (watchdog_expired(ctx->started_ms, now)) {
        g_printerr("FAIL malformed scenario timed out at stage %d\n", ctx->stage);
        failures++;
        if (ctx->client != NULL) {
            bw_client_free(ctx->client);
            ctx->client = NULL;
        }
        g_main_loop_quit(ctx->loop);
        return FALSE;
    }
    switch (ctx->stage) {
    case M_WAIT_HELLO1:
        if (ctx->hello1.called) {
            CHECK(!ctx->hello1.ok);
            CHECK(g_strcmp0(ctx->hello1.code, "bad_response") == 0);
            ctx->stage = M_WAIT_HELLO2;
            bw_client_hello(ctx->client, NULL, hello_cb, &ctx->hello2);
        }
        break;
    case M_WAIT_HELLO2:
        if (ctx->hello2.called) {
            CHECK(ctx->hello2.ok);
            CHECK(g_strcmp0(ctx->hello2.s1, "malformed-instance") == 0);
            ctx->stage = M_WAIT_EXITED;
            bw_client_stop(ctx->client);
        }
        break;
    case M_WAIT_EXITED:
        if (ctx->events.exited_called) {
            CHECK(ctx->events.exit_status == 0);
            bw_client_free(ctx->client);
            ctx->client = NULL;
            ctx->stage = M_DRAIN;
            ctx->drain_started_ms = now;
        }
        break;
    case M_DRAIN:
        if (now - ctx->drain_started_ms >= DRAIN_MS) {
            ctx->stage = M_DONE;
            g_main_loop_quit(ctx->loop);
            return FALSE;
        }
        break;
    default:
        break;
    }
    return TRUE;
}

static gchar *write_malformed_script(void) {
    gchar *path = g_strdup_printf("%s/bw-malformed-fake-%ld.sh", g_get_tmp_dir(), (long)getpid());
    /* Deterministic: consume the first request, emit one garbage line (the
     * first hello must fail bad_response), then answer the second hello,
     * then answer a shutdown request and exit 0. */
    const gchar *script =
        "#!/bin/sh\n"
        "IFS= read -r first || exit 0\n"
        "printf 'this is not json\\n'\n"
        "IFS= read -r second || exit 0\n"
        "id=$(printf %s \"$second\" | sed -n 's/.*\"id\":\"\\([^\"]*\\)\".*/\\1/p')\n"
        "printf '{\"id\":\"%s\",\"ok\":true,\"result\":{\"protocol_version\":1,"
        "\"instance_id\":\"malformed-instance\",\"wallet_version\":\"fixture\","
        "\"bridge_version\":\"operator/1\",\"network\":\"mainnet\","
        "\"capabilities\":[\"hello\"]}}\\n' \"$id\"\n"
        "while IFS= read -r line; do\n"
        "  case \"$line\" in\n"
        "    *shutdown*)\n"
        "      sid=$(printf %s \"$line\" | sed -n 's/.*\"id\":\"\\([^\"]*\\)\".*/\\1/p')\n"
        "      printf '{\"id\":\"%s\",\"ok\":true,\"result\":{\"shutdown\":true}}\\n' \"$sid\"\n"
        "      exit 0\n"
        "      ;;\n"
        "  esac\n"
        "done\n";
    GError *error = NULL;
    if (!g_file_set_contents(path, script, -1, &error)) {
        g_printerr("could not write malformed fake script: %s\n",
                   error != NULL ? error->message : "?");
        g_clear_error(&error);
        g_free(path);
        return NULL;
    }
    if (g_chmod(path, 0755) != 0) {
        g_printerr("could not chmod malformed fake script\n");
        g_unlink(path);
        g_free(path);
        return NULL;
    }
    return path;
}

static void run_malformed_fake(void) {
    MalformedCtx ctx;
    memset(&ctx, 0, sizeof ctx);
    result_reset(&ctx.hello1);
    result_reset(&ctx.hello2);
    ctx.events.exit_status = -1;
    ctx.started_ms = g_get_monotonic_time() / 1000;

    gchar *script = write_malformed_script();
    if (script == NULL) {
        failures++;
        return;
    }
    bw_launch_config config;
    fill_config(&config, BW_PLATFORM_LINUX, script);
    ctx.client = bw_client_new(&config);
    bw_launch_config_clear(&config);
    set_client_events(ctx.client, &ctx.events);
    gchar *error = NULL;
    gboolean started = bw_client_start(ctx.client, &error);
    CHECK(started);
    if (!started) {
        g_printerr("malformed start failed: %s\n", error != NULL ? error : "?");
        g_free(error);
        bw_client_free(ctx.client);
        ctx.client = NULL;
        g_unlink(script);
        g_free(script);
        return;
    }
    g_free(error);

    ctx.stage = M_WAIT_HELLO1;
    bw_client_hello(ctx.client, NULL, hello_cb, &ctx.hello1);

    ctx.loop = g_main_loop_new(NULL, FALSE);
    g_timeout_add(TICK_MS, tick_malformed, &ctx);
    g_main_loop_run(ctx.loop);
    g_main_loop_unref(ctx.loop);
    ctx.loop = NULL;

    CHECK(ctx.stage == M_DONE);
    if (ctx.client != NULL) {
        bw_client_free(ctx.client);
        ctx.client = NULL;
    }
    result_clear(&ctx.hello1);
    result_clear(&ctx.hello2);
    g_free(ctx.events.last_log);
    g_unlink(script);
    g_free(script);
}
#else
static void run_malformed_fake(void) {
    g_print("SKIP malformed-frame scenario (POSIX only)\n");
}
#endif /* G_OS_UNIX */

/* ---- WSL scenario (only when a Linux fake is configured) ---- */

enum { W_WAIT_HELLO = 0, W_WAIT_SHUTDOWN, W_WAIT_EXITED, W_DRAIN, W_DONE };

typedef struct {
    bw_client *client;
    GMainLoop *loop;
    gint64 started_ms;
    gint64 drain_started_ms;
    gint stage;
    gboolean skipped;
    EventRec events;
    Result hello;
    Result shutdown;
} WslCtx;

static gboolean tick_wsl(gpointer user_data) {
    WslCtx *ctx = (WslCtx *)user_data;
    gint64 now = g_get_monotonic_time() / 1000;
    if (watchdog_expired(ctx->started_ms, now)) {
        g_printerr("FAIL WSL scenario timed out at stage %d\n", ctx->stage);
        failures++;
        if (ctx->client != NULL) {
            bw_client_free(ctx->client);
            ctx->client = NULL;
        }
        g_main_loop_quit(ctx->loop);
        return FALSE;
    }
    switch (ctx->stage) {
    case W_WAIT_HELLO:
        if (ctx->hello.called) {
            if (!ctx->hello.ok && g_strcmp0(ctx->hello.code, "process_exited") == 0) {
                /* wsl.exe/distro/executable unavailable in this environment:
                 * the configured Linux fake is not actually present. */
                ctx->skipped = TRUE;
                g_print("SKIP WSL scenario: configured Linux fake unavailable (%s)\n",
                        ctx->hello.message != NULL ? ctx->hello.message : "?");
                if (ctx->client != NULL) {
                    bw_client_free(ctx->client);
                    ctx->client = NULL;
                }
                ctx->stage = W_DRAIN;
                ctx->drain_started_ms = now;
                break;
            }
            CHECK(ctx->hello.ok);
            CHECK(ctx->hello.s1 != NULL && ctx->hello.s1[0] != '\0');
            ctx->stage = W_WAIT_SHUTDOWN;
            bw_client_shutdown(ctx->client, NULL, op_result_cb, &ctx->shutdown);
        }
        break;
    case W_WAIT_SHUTDOWN:
        if (ctx->shutdown.called) {
            CHECK(ctx->shutdown.ok);
            CHECK(ctx->shutdown.flag);
            ctx->stage = W_WAIT_EXITED;
        }
        break;
    case W_WAIT_EXITED:
        if (ctx->events.exited_called) {
            CHECK(ctx->events.exit_status == 0);
            bw_client_free(ctx->client);
            ctx->client = NULL;
            ctx->stage = W_DRAIN;
            ctx->drain_started_ms = now;
        }
        break;
    case W_DRAIN:
        if (now - ctx->drain_started_ms >= DRAIN_MS) {
            ctx->stage = W_DONE;
            g_main_loop_quit(ctx->loop);
            return FALSE;
        }
        break;
    default:
        break;
    }
    return TRUE;
}

static void run_wsl_fake(void) {
    const gchar *linux_fake = g_getenv("BW_FAKE_WALLET_LINUX");
    if (linux_fake == NULL || linux_fake[0] == '\0') {
        g_print("SKIP WSL scenario (BW_FAKE_WALLET_LINUX not set)\n");
        return;
    }
    if (linux_fake[0] != '/') {
        g_print("SKIP WSL scenario (BW_FAKE_WALLET_LINUX must be an absolute Linux path)\n");
        return;
    }
    WslCtx ctx;
    memset(&ctx, 0, sizeof ctx);
    result_reset(&ctx.hello);
    result_reset(&ctx.shutdown);
    ctx.events.exit_status = -1;
    ctx.started_ms = g_get_monotonic_time() / 1000;

    bw_launch_config config;
    fill_config(&config, BW_PLATFORM_WINDOWS_WSL, linux_fake);
    const gchar *distro = g_getenv("BW_WSL_DISTRO");
    config.wsl_distro = g_strdup(distro != NULL && distro[0] != '\0' ? distro : "Ubuntu-E");
    ctx.client = bw_client_new(&config);
    bw_launch_config_clear(&config);
    set_client_events(ctx.client, &ctx.events);
    gchar *error = NULL;
    if (!bw_client_start(ctx.client, &error)) {
        g_print("SKIP WSL scenario: could not start through WSL (%s)\n",
                error != NULL ? error : "?");
        g_free(error);
        bw_client_free(ctx.client);
        ctx.client = NULL;
        result_clear(&ctx.hello);
        result_clear(&ctx.shutdown);
        g_free(ctx.events.last_log);
        return;
    }
    g_free(error);

    ctx.stage = W_WAIT_HELLO;
    bw_client_hello(ctx.client, NULL, hello_cb, &ctx.hello);

    ctx.loop = g_main_loop_new(NULL, FALSE);
    g_timeout_add(TICK_MS, tick_wsl, &ctx);
    g_main_loop_run(ctx.loop);
    g_main_loop_unref(ctx.loop);
    ctx.loop = NULL;

    if (!ctx.skipped)
        CHECK(ctx.stage == W_DONE);
    if (ctx.client != NULL) {
        bw_client_free(ctx.client);
        ctx.client = NULL;
    }
    result_clear(&ctx.hello);
    result_clear(&ctx.shutdown);
    g_free(ctx.events.last_log);
}

int main(void) {
    run_direct_fake();
    run_malformed_fake();
    run_wsl_fake();
    if (failures != 0) {
        g_printerr("%d client check(s) failed\n", failures);
        return 1;
    }
    g_print("test_client ok\n");
    return 0;
}
