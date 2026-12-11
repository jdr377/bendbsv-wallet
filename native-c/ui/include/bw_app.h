/* BendBSV desktop wallet UI — application shell (lane 4 owns this file). */
#ifndef BW_APP_H
#define BW_APP_H

#include "bw_operator.h"

#include <gtk/gtk.h>

G_BEGIN_DECLS

/* Main window. `fixture_mode` shows the persistent fixture badge and the
 * client (if any) is expected to be the fake child behind bw_client. */
GtkWidget *bw_app_window_new(GtkApplication *app, bw_client *client, gboolean fixture_mode);
/* Returns the client currently attached to the window, or NULL.
 *
 * Ownership: the shell only borrows the client. It never stops or frees a
 * client it did not create; the caller that created the client (main.c for
 * the initial client, the profile lane for a replacement) must stop and
 * free it. Stop the attached client through this accessor while the window
 * is still alive (e.g. on close-request) to catch replacements made by
 * bw_app_attach_client(). */
bw_client *bw_app_attached_client(GtkWidget *window);
/* (Re)binds every registered view to a client (or NULL) and refreshes.
 *
 * Any previously attached client is detached first: the shell cancels its
 * own outstanding requests and clears the events it registered on the old
 * client, but it does not stop or free that client (see ownership above).
 * Passing NULL disconnects the shell. */
void bw_app_attach_client(GtkWidget *window, bw_client *client);
/* Overrides the connection status label, e.g. with a startup configuration
 * error naming the missing environment variables (names only, no values).
 * The next attach/snapshot outcome replaces this text. NULL or empty text
 * resets the label to "Not connected". */
void bw_app_set_status_message(GtkWidget *window, const gchar *message);

G_END_DECLS

#endif /* BW_APP_H */
