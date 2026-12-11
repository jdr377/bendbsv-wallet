/* BendBSV desktop wallet UI — application shell (lane 4 owns this file). */
#ifndef BW_APP_H
#define BW_APP_H

#include "bw_operator.h"

#include <gtk/gtk.h>

G_BEGIN_DECLS

/* Main window. `fixture_mode` shows the persistent fixture badge and the
 * client (if any) is expected to be the fake child behind bw_client. */
GtkWidget *bw_app_window_new(GtkApplication *app, bw_client *client, gboolean fixture_mode);
/* (Re)binds every registered view to a client (or NULL) and refreshes. */
void bw_app_attach_client(GtkWidget *window, bw_client *client);

G_END_DECLS

#endif /* BW_APP_H */
