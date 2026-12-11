/* BendBSV desktop wallet UI — process client. LANE 3 STUB (bsv-c8yt.4.3.3):
 * replaced wholesale by the lane 3 worker. Until then every request fails
 * cleanly with code "io" so the skeleton links and never fakes success. */
#include "bw_client.h"

#include <string.h>

struct bw_client {
    bw_launch_config config;
    bw_client_events events;
    gboolean running;
};

bw_client *bw_client_new(const bw_launch_config *config)
{
    bw_client *client = g_new0(bw_client, 1);
    if (config != NULL)
        bw_launch_config_copy(&client->config, config);
    return client;
}

void bw_client_free(bw_client *client)
{
    if (client == NULL)
        return;
    bw_launch_config_clear(&client->config);
    g_free(client);
}

void bw_client_set_events(bw_client *client, const bw_client_events *events)
{
    if (client == NULL)
        return;
    if (events != NULL)
        client->events = *events;
    else
        memset(&client->events, 0, sizeof client->events);
}

gboolean bw_client_start(bw_client *client, gchar **error)
{
    if (client == NULL) {
        if (error != NULL)
            *error = g_strdup("No client.");
        return FALSE;
    }
    if (!bw_launch_config_validate(&client->config, error))
        return FALSE;
    client->running = TRUE; /* stub: no process is spawned yet */
    return TRUE;
}

void bw_client_stop(bw_client *client)
{
    if (client != NULL)
        client->running = FALSE;
}

gboolean bw_client_running(const bw_client *client)
{
    return client != NULL && client->running;
}

const bw_launch_config *bw_client_config(const bw_client *client)
{
    return client != NULL ? &client->config : NULL;
}

static void fail_snapshot(bw_snapshot_cb cb, gpointer user)
{
    if (cb != NULL)
        cb(NULL, FALSE, "io", "Process client not implemented yet (lane 3).", NULL, user);
}

void bw_client_hello(bw_client *client, GCancellable *cancellable, bw_hello_cb cb, gpointer user)
{
    (void)client;
    (void)cancellable;
    if (cb != NULL)
        cb(NULL, FALSE, "io", "Process client not implemented yet (lane 3).", NULL, user);
}

void bw_client_snapshot(bw_client *client, GCancellable *cancellable, bw_snapshot_cb cb, gpointer user)
{
    (void)client;
    (void)cancellable;
    fail_snapshot(cb, user);
}

void bw_client_refresh(bw_client *client, GCancellable *cancellable, bw_snapshot_cb cb, gpointer user)
{
    (void)client;
    (void)cancellable;
    fail_snapshot(cb, user);
}

void bw_client_history(bw_client *client, GCancellable *cancellable, guint offset, guint limit,
                       const gchar *status, const gchar *txid_substring, bw_history_cb cb, gpointer user)
{
    (void)client;
    (void)cancellable;
    (void)offset;
    (void)limit;
    (void)status;
    (void)txid_substring;
    if (cb != NULL)
        cb(NULL, FALSE, "io", "Process client not implemented yet (lane 3).", NULL, user);
}

static void fail_op(bw_op_result_cb cb, gpointer user)
{
    if (cb != NULL)
        cb(NULL, FALSE, "io", "Process client not implemented yet (lane 3).", NULL, user);
}

void bw_client_grant(bw_client *client, GCancellable *cancellable, const gchar *origin,
                     bw_op_result_cb cb, gpointer user)
{
    (void)client;
    (void)cancellable;
    (void)origin;
    fail_op(cb, user);
}

void bw_client_revoke(bw_client *client, GCancellable *cancellable, const gchar *origin,
                      bw_op_result_cb cb, gpointer user)
{
    (void)client;
    (void)cancellable;
    (void)origin;
    fail_op(cb, user);
}

void bw_client_deny_origin(bw_client *client, GCancellable *cancellable, const gchar *origin,
                           bw_op_result_cb cb, gpointer user)
{
    (void)client;
    (void)cancellable;
    (void)origin;
    fail_op(cb, user);
}

void bw_client_approve_review(bw_client *client, GCancellable *cancellable, const gchar *ticket,
                              bw_op_result_cb cb, gpointer user)
{
    (void)client;
    (void)cancellable;
    (void)ticket;
    fail_op(cb, user);
}

void bw_client_reject_review(bw_client *client, GCancellable *cancellable, const gchar *ticket,
                             bw_op_result_cb cb, gpointer user)
{
    (void)client;
    (void)cancellable;
    (void)ticket;
    fail_op(cb, user);
}

void bw_client_send_draft(bw_client *client, GCancellable *cancellable, const gchar *script_hex,
                          const gchar *amount_sats, bw_review_cb cb, gpointer user)
{
    (void)client;
    (void)cancellable;
    (void)script_hex;
    (void)amount_sats;
    if (cb != NULL)
        cb(NULL, FALSE, "io", "Process client not implemented yet (lane 3).", NULL, user);
}

void bw_client_shutdown(bw_client *client, GCancellable *cancellable, bw_op_result_cb cb, gpointer user)
{
    (void)client;
    (void)cancellable;
    fail_op(cb, user);
}

void bw_client_init_profile(const bw_launch_config *config, GCancellable *cancellable,
                            bw_init_cb cb, gpointer user)
{
    (void)config;
    (void)cancellable;
    if (cb != NULL)
        cb(FALSE, "io", "Process client not implemented yet (lane 3).", -1, NULL, user);
}
