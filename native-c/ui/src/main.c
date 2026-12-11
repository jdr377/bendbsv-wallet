/* BendBSV desktop wallet UI — entry point. LANE 4 STUB
 * (bsv-c8yt.4.3.4): lane 4 replaces this with the full startup/config flow.
 * Retained behavior: environment-configured launch (see README.md) and
 * --fixture mode. No wallet is spawned by this stub beyond bw_client. */
#include "bw_app.h"

static gchar *env_dup(const gchar *name)
{
    const gchar *value = g_getenv(name);
    return value != NULL ? g_strdup(value) : NULL;
}

static void fill_from_env(bw_launch_config *config, gboolean fixture_mode)
{
    bw_launch_config_init(config);
#ifdef _WIN32
    config->platform = BW_PLATFORM_WINDOWS_WSL;
#else
    config->platform = BW_PLATFORM_LINUX;
#endif
    config->wallet_exe = env_dup(fixture_mode ? "BW_FAKE_WALLET" : "BW_WALLET_EXE");
    config->wsl_distro = env_dup("BW_WSL_DISTRO");
    config->profile_dir = env_dup("BW_PROFILE_DIR");
    config->worker = env_dup("BW_WORKER");
    config->archive_tool = env_dup("BW_ARCHIVE_TOOL");
    config->archive_dir = env_dup("BW_ARCHIVE_DIR");
    const gchar *port = g_getenv("BW_PORT");
    config->port = port != NULL ? (guint)atoi(port) : 0;
    config->broadcaster = env_dup("BW_BROADCASTER");
    config->spend_source = env_dup("BW_SPEND_SOURCE");
    if (fixture_mode) {
        /* The fake child ignores wallet paths; keep validation meaningful by
         * pointing the required fields at harmless absolute placeholders. */
        if (config->profile_dir == NULL)
            config->profile_dir = g_strdup("/tmp/bw-fixture-profile");
        if (config->worker == NULL)
            config->worker = g_strdup("/bin/true");
        if (config->archive_tool == NULL)
            config->archive_tool = g_strdup("/bin/true");
        if (config->archive_dir == NULL)
            config->archive_dir = g_strdup("/tmp");
    }
}

static void on_activate(GtkApplication *app, gpointer user_data)
{
    gboolean fixture_mode = GPOINTER_TO_UINT(user_data) != 0;
    bw_launch_config config;
    fill_from_env(&config, fixture_mode);
    bw_client *client = NULL;
    gchar *error = NULL;
    if (bw_launch_config_validate(&config, &error)) {
        client = bw_client_new(&config);
        gchar *start_error = NULL;
        if (!bw_client_start(client, &start_error)) {
            g_warning("wallet client start failed: %s", start_error != NULL ? start_error : "?");
            g_free(start_error);
            bw_client_free(client);
            client = NULL;
        }
    } else {
        g_message("no wallet configured (%s)", error != NULL ? error : "?");
    }
    g_free(error);
    bw_launch_config_clear(&config);

    GtkWidget *window = bw_app_window_new(app, client, fixture_mode);
    gtk_window_present(GTK_WINDOW(window));
}

int main(int argc, char **argv)
{
    gboolean fixture_mode = FALSE;
    for (int i = 1; i < argc; i++) {
        if (g_strcmp0(argv[i], "--fixture") == 0)
            fixture_mode = TRUE;
    }
    if (g_getenv("BW_FIXTURE") != NULL)
        fixture_mode = TRUE;

    GtkApplication *app = gtk_application_new("org.bendbsv.wallet.ui", G_APPLICATION_DEFAULT_FLAGS);
    g_signal_connect(app, "activate", G_CALLBACK(on_activate),
                     GUINT_TO_POINTER(fixture_mode ? 1u : 0u));
    int status = g_application_run(G_APPLICATION(app), argc, argv);
    g_object_unref(app);
    return status;
}
