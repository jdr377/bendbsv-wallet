/* BendBSV desktop wallet UI — entry point (lane 4, bsv-c8yt.4.3.4).
 *
 * Parses --fixture / BW_FIXTURE, builds the launch configuration from the
 * environment (variable names frozen in README.md), starts the managed
 * wallet client when the configuration is valid, and otherwise opens the
 * window disconnected with a status naming the missing variables.
 *
 * Client ownership: main creates the initial client and stops/frees it.
 * If the profile lane later attaches a replacement client through
 * bw_app_attach_client(), the shell holds it only by reference; main stops
 * whatever is attached at close-request/shutdown via
 * bw_app_attached_client() but never frees a client it did not create.
 *
 * Screenshot mode: with BW_SCREENSHOT_DIR set, the window is resized to
 * 1280x800 and then 720x540 and rendered to PNGs there, then the app quits.
 */
#include "bw_app.h"

#include <glib/gstdio.h>
#include <gsk/gsk.h>

typedef struct {
    bw_client *initial_client; /* owned by main; may be detached by profile lane */
    bw_client *stopped_client; /* last attached client main already stopped */
    gboolean initial_stopped;
    GtkWidget *window; /* borrowed from the application */
    gboolean activated;
} bw_main_state;

static bw_main_state main_state;

typedef struct {
    gboolean active;
    gboolean finished;
    gboolean failed;
    GtkWidget *window;   /* borrowed; pending timeouts are cancelled on destroy */
    GtkApplication *app; /* borrowed; outlives the screenshot sequence */
    gchar *dir;
    guint source_resize;
    guint source_large;
    guint source_small;
} bw_shot_state;

static bw_shot_state shot_state;

static gchar *env_dup(const gchar *name) {
    const gchar *value = g_getenv(name);
    return value != NULL ? g_strdup(value) : NULL;
}

static gboolean env_is_missing(const gchar *name) {
    const gchar *value = g_getenv(name);
    return value == NULL || value[0] == '\0';
}

static gchar *missing_names(const gchar *const *names, gsize count) {
    GString *joined = NULL;
    for (gsize i = 0; i < count; i++) {
        if (env_is_missing(names[i])) {
            if (joined == NULL)
                joined = g_string_new(names[i]);
            else
                g_string_append_printf(joined, ", %s", names[i]);
        }
    }
    if (joined == NULL)
        return NULL;
    return g_string_free(joined, FALSE);
}

static void fill_from_env(bw_launch_config *config, gboolean fixture_mode, gchar **missing_out) {
#ifdef _WIN32
    const bw_platform host_platform = BW_PLATFORM_WINDOWS_WSL;
#else
    const bw_platform host_platform = BW_PLATFORM_LINUX;
#endif
    bw_launch_config_init(config);
    config->platform = host_platform;

    if (fixture_mode) {
        const gchar *fake_linux = g_getenv("BW_FAKE_WALLET_LINUX");
        const gchar *fake = g_getenv("BW_FAKE_WALLET");
#ifndef _WIN32
        (void)fake_linux; /* the WSL fixture variant only applies on Windows */
#endif
#ifdef _WIN32
        if (fake_linux != NULL) {
            /* WSL fixture: the Linux fake executable inside the distro. */
            config->platform = BW_PLATFORM_WINDOWS_WSL;
            config->wallet_exe = g_strdup(fake_linux);
            config->wsl_distro = env_dup("BW_WSL_DISTRO");
            const gchar *const required[] = {"BW_WSL_DISTRO"};
            *missing_out = missing_names(required, G_N_ELEMENTS(required));
        } else
#endif
        {
            /* Direct fixture spawn (on Windows test-only: the fake is run
             * as a plain Linux-platform child). The fake ignores the wallet
             * paths below; keep them absolute so validation stays meaningful. */
            config->platform = BW_PLATFORM_LINUX;
            config->wallet_exe = fake != NULL ? g_strdup(fake) : NULL;
            const gchar *const required[] = {"BW_FAKE_WALLET"};
            *missing_out = missing_names(required, G_N_ELEMENTS(required));
        }
        config->profile_dir = env_dup("BW_PROFILE_DIR");
        if (config->profile_dir == NULL)
            config->profile_dir = g_strdup("/tmp/bw-fixture-profile");
        config->worker = env_dup("BW_WORKER");
        if (config->worker == NULL)
            config->worker = g_strdup("/bin/true");
        config->archive_tool = env_dup("BW_ARCHIVE_TOOL");
        if (config->archive_tool == NULL)
            config->archive_tool = g_strdup("/bin/true");
        config->archive_dir = env_dup("BW_ARCHIVE_DIR");
        if (config->archive_dir == NULL)
            config->archive_dir = g_strdup("/tmp");
    } else {
        config->wallet_exe = env_dup("BW_WALLET_EXE");
        config->wsl_distro = env_dup("BW_WSL_DISTRO");
        config->profile_dir = env_dup("BW_PROFILE_DIR");
        config->worker = env_dup("BW_WORKER");
        config->archive_tool = env_dup("BW_ARCHIVE_TOOL");
        config->archive_dir = env_dup("BW_ARCHIVE_DIR");
        if (host_platform == BW_PLATFORM_WINDOWS_WSL) {
            const gchar *const required[] = {"BW_WSL_DISTRO", "BW_WALLET_EXE",   "BW_PROFILE_DIR",
                                             "BW_WORKER",     "BW_ARCHIVE_TOOL", "BW_ARCHIVE_DIR"};
            *missing_out = missing_names(required, G_N_ELEMENTS(required));
        } else {
            const gchar *const required[] = {"BW_WALLET_EXE", "BW_PROFILE_DIR", "BW_WORKER",
                                             "BW_ARCHIVE_TOOL", "BW_ARCHIVE_DIR"};
            *missing_out = missing_names(required, G_N_ELEMENTS(required));
        }
    }

    const gchar *port = g_getenv("BW_PORT");
    config->port = port != NULL ? (guint)atoi(port) : 0;
    config->broadcaster = env_dup("BW_BROADCASTER");
    config->spend_source = env_dup("BW_SPEND_SOURCE");
}

static void stop_attached_once(void) {
    if (main_state.window == NULL)
        return;
    bw_client *attached = bw_app_attached_client(main_state.window);
    if (attached != NULL && attached != main_state.stopped_client) {
        bw_client_stop(attached);
        main_state.stopped_client = attached;
        if (attached == main_state.initial_client)
            main_state.initial_stopped = TRUE;
    }
}

static void stop_initial_if_needed(void) {
    if (main_state.initial_client != NULL && !main_state.initial_stopped) {
        bw_client_stop(main_state.initial_client);
        main_state.initial_stopped = TRUE;
        main_state.stopped_client = main_state.initial_client;
    }
}

static gboolean on_close_request(GtkWindow *window, gpointer user) {
    (void)window;
    (void)user;
    stop_attached_once();
    return FALSE;
}

static void on_window_destroy(GtkWidget *window, gpointer user) {
    (void)user;
    if (main_state.window == window)
        main_state.window = NULL;
}

static void on_app_shutdown(GtkApplication *app, gpointer user) {
    (void)app;
    (void)user;
    stop_attached_once();
    stop_initial_if_needed();
}

/* ---- screenshot mode (BW_SCREENSHOT_DIR) ---- */

static void shot_cancel_sources(void) {
    if (shot_state.source_resize != 0) {
        g_source_remove(shot_state.source_resize);
        shot_state.source_resize = 0;
    }
    if (shot_state.source_large != 0) {
        g_source_remove(shot_state.source_large);
        shot_state.source_large = 0;
    }
    if (shot_state.source_small != 0) {
        g_source_remove(shot_state.source_small);
        shot_state.source_small = 0;
    }
}

static void shot_finish(void) {
    if (shot_state.finished)
        return;
    shot_state.finished = TRUE;
    shot_cancel_sources();
    g_clear_pointer(&shot_state.dir, g_free);
    shot_state.window = NULL;
    if (shot_state.app != NULL)
        g_application_quit(G_APPLICATION(shot_state.app));
}

static gboolean capture_window_png(GtkWidget *window, const gchar *path) {
    GtkWidget *child = gtk_window_get_child(GTK_WINDOW(window));
    if (child == NULL)
        return FALSE;
    /* Capture the child (client area) allocation, not the whole toplevel:
     * on Windows the toplevel allocation includes decorations (~39px),
     * which would otherwise appear as a blank band in the PNG. */
    graphene_rect_t alloc;
    if (!gtk_widget_compute_bounds(child, window, &alloc) || alloc.size.width <= 0 ||
        alloc.size.height <= 0)
        return FALSE;

    GtkSnapshot *snapshot = gtk_snapshot_new();
    graphene_point_t offset;
    graphene_point_init(&offset, -alloc.origin.x, -alloc.origin.y);
    gtk_snapshot_translate(snapshot, &offset);
    gtk_widget_snapshot_child(window, child, snapshot);
    GskRenderNode *node = gtk_snapshot_free_to_node(snapshot);
    graphene_rect_t viewport;
    graphene_rect_init(&viewport, 0.0, 0.0, alloc.size.width, alloc.size.height);

    GdkTexture *texture = NULL;
    GdkDisplay *display = gtk_widget_get_display(window);
    GskRenderer *renderer = gsk_cairo_renderer_new();
    if (renderer != NULL) {
        /* render_texture requires a realized renderer (GTK 4.14 asserts). */
        if (gsk_renderer_realize_for_display(renderer, display, NULL))
            texture = gsk_renderer_render_texture(renderer, node, &viewport);
        if (gsk_renderer_is_realized(renderer))
            gsk_renderer_unrealize(renderer);
        g_object_unref(renderer);
    }
    if (texture == NULL) {
        GdkSurface *surface = gtk_native_get_surface(GTK_NATIVE(window));
        if (surface != NULL) {
            renderer = gsk_renderer_new_for_surface(surface);
            if (renderer != NULL) {
                if (!gsk_renderer_is_realized(renderer) &&
                    gsk_renderer_realize_for_display(renderer, display, NULL)) {
                    /* realized below */
                }
                if (gsk_renderer_is_realized(renderer))
                    texture = gsk_renderer_render_texture(renderer, node, &viewport);
                if (gsk_renderer_is_realized(renderer))
                    gsk_renderer_unrealize(renderer);
                g_object_unref(renderer);
            }
        }
    }

    gboolean ok = texture != NULL && gdk_texture_save_to_png(texture, path);
    if (texture != NULL)
        g_object_unref(texture);
    gsk_render_node_unref(node);
    return ok;
}

static gboolean shot_capture_at(const gchar *filename) {
    gchar *path = g_build_filename(shot_state.dir, filename, NULL);
    gboolean ok = capture_window_png(shot_state.window, path);
    if (!ok) {
        shot_state.failed = TRUE;
        g_printerr("screenshot capture failed: %s\n", path);
    }
    g_free(path);
    return ok;
}

static gboolean shot_capture_small(gpointer user) {
    (void)user;
    shot_state.source_small = 0;
    (void)shot_capture_at("overview-720x540.png");
    shot_finish();
    return FALSE;
}

/* GTK 4 has no gtk_window_resize(). On Linux, changing the default size
 * resizes the realized window (verified under Xvfb). On Windows the WM
 * ignores that for a realized window; hide + set default size + show
 * resizes it (probe-verified: child allocation follows the request). */
static void shot_resize_window(GtkWidget *window, gint width, gint height) {
#ifdef _WIN32
    /* The requested size is the frame size on the first present, so add
     * the measured decoration height to land the client area on target. */
    gint deco = 0;
    GtkWidget *child = gtk_window_get_child(GTK_WINDOW(window));
    if (child != NULL) {
        graphene_rect_t bounds;
        if (gtk_widget_compute_bounds(child, window, &bounds))
            deco = gtk_widget_get_height(window) - (gint)bounds.size.height;
        if (deco < 0)
            deco = 0;
    }
    gtk_widget_set_visible(window, FALSE);
    gtk_window_set_default_size(GTK_WINDOW(window), width, height + deco);
    gtk_widget_set_visible(window, TRUE);
#else
    gtk_window_set_default_size(GTK_WINDOW(window), width, height);
#endif
}

static gboolean shot_capture_large(gpointer user) {
    (void)user;
    shot_state.source_large = 0;
    (void)shot_capture_at("overview-1280x800.png");
    shot_resize_window(shot_state.window, 720, 540);
    shot_state.source_small = g_timeout_add(350, shot_capture_small, NULL);
    return FALSE;
}

static gboolean shot_resize_large(gpointer user) {
    (void)user;
    shot_state.source_resize = 0;
    shot_resize_window(shot_state.window, 1280, 800);
    shot_state.source_large = g_timeout_add(350, shot_capture_large, NULL);
    return FALSE;
}

static void shot_on_window_destroy(GtkWidget *window, gpointer user) {
    (void)window;
    (void)user;
    if (!shot_state.active || shot_state.finished)
        return;
    shot_state.failed = TRUE;
    shot_finish();
}

static void setup_screenshot_mode(GtkApplication *app, GtkWidget *window, const gchar *dir,
                                  gboolean fixture_mode) {
    if (!fixture_mode) {
        g_warning("BW_SCREENSHOT_DIR is set without fixture mode; screenshots may show live data");
    }
    shot_state.window = window;
    shot_state.app = app;
    shot_state.dir = g_strdup(dir);
    shot_state.active = TRUE;
    if (g_mkdir_with_parents(dir, 0755) != 0) {
        shot_state.failed = TRUE;
        g_printerr("cannot create screenshot directory: %s\n", dir);
        shot_finish();
        return;
    }
    g_signal_connect(window, "destroy", G_CALLBACK(shot_on_window_destroy), NULL);
    shot_state.source_resize = g_timeout_add(400, shot_resize_large, NULL);
}

static void on_activate(GtkApplication *app, gpointer user_data) {
    if (main_state.window != NULL) {
        gtk_window_present(GTK_WINDOW(main_state.window));
        return;
    }
    if (main_state.activated)
        return;
    main_state.activated = TRUE;

    gboolean fixture_mode = GPOINTER_TO_UINT(user_data) != 0;
    bw_launch_config config;
    gchar *missing = NULL;
    fill_from_env(&config, fixture_mode, &missing);

    bw_client *client = NULL;
    gchar *startup_error = NULL;
    gchar *validate_error = NULL;
    if (bw_launch_config_validate(&config, &validate_error)) {
        client = bw_client_new(&config);
        gchar *start_error = NULL;
        if (!bw_client_start(client, &start_error)) {
            startup_error = g_strdup_printf(
                "Not connected — %s", start_error != NULL ? start_error : "wallet did not start");
            g_free(start_error);
            bw_client_free(client);
            client = NULL;
        }
    } else if (missing != NULL) {
        startup_error = g_strdup_printf("Not connected — missing configuration: %s", missing);
    } else {
        startup_error =
            g_strdup_printf("Not connected — %s",
                            validate_error != NULL ? validate_error : "invalid configuration");
    }
    g_free(validate_error);
    g_free(missing);
    bw_launch_config_clear(&config);

    GtkWidget *window = bw_app_window_new(app, client, fixture_mode);
    main_state.initial_client = client;
    main_state.window = window;
    if (startup_error != NULL) {
        bw_app_set_status_message(window, startup_error);
        g_free(startup_error);
    }
    g_signal_connect(window, "close-request", G_CALLBACK(on_close_request), NULL);
    g_signal_connect(window, "destroy", G_CALLBACK(on_window_destroy), NULL);
    gtk_window_present(GTK_WINDOW(window));

    const gchar *shot_dir = g_getenv("BW_SCREENSHOT_DIR");
    if (shot_dir != NULL && shot_dir[0] != '\0')
        setup_screenshot_mode(app, window, shot_dir, fixture_mode);
}

int main(int argc, char **argv) {
    gboolean fixture_mode = FALSE;
    for (int i = 1; i < argc; i++) {
        if (g_strcmp0(argv[i], "--fixture") == 0)
            fixture_mode = TRUE;
    }
    if (g_strcmp0(g_getenv("BW_FIXTURE"), "1") == 0)
        fixture_mode = TRUE;

    /* Drop --fixture before handing argv to GApplication, which would
     * otherwise reject it as an unknown option. */
    char **filtered_argv = g_new(char *, (gsize)argc + 1);
    int filtered_count = 0;
    for (int i = 0; i < argc; i++) {
        if (i > 0 && g_strcmp0(argv[i], "--fixture") == 0)
            continue;
        filtered_argv[filtered_count++] = argv[i];
    }
    filtered_argv[filtered_count] = NULL;

    GtkApplication *app = gtk_application_new("org.bendbsv.wallet.ui", G_APPLICATION_DEFAULT_FLAGS);
    g_signal_connect(app, "activate", G_CALLBACK(on_activate),
                     GUINT_TO_POINTER(fixture_mode ? 1u : 0u));
    g_signal_connect(app, "shutdown", G_CALLBACK(on_app_shutdown), NULL);
    int status = g_application_run(G_APPLICATION(app), filtered_count, filtered_argv);
    g_free(filtered_argv);

    stop_initial_if_needed();
    if (main_state.initial_client != NULL) {
        bw_client_free(main_state.initial_client);
        main_state.initial_client = NULL;
    }
    g_object_unref(app);
    if (shot_state.failed)
        return 1;
    return status;
}
