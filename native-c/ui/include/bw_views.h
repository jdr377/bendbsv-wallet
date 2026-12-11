/* BendBSV desktop wallet UI — frozen view factories (bsv-c8yt.4.3.1).
 *
 * Lead-owned. Lane branches must not edit this header; request changes
 * through the integration lead. Constructors accept client == NULL
 * (disconnected state) so the shell can be composed before a profile is
 * opened. Each view stores its client from set_client and must tolerate
 * it becoming NULL again. See OPERATOR.md for the ownership map.
 */
#ifndef BW_VIEWS_H
#define BW_VIEWS_H

#include "bw_operator.h"

#include <gtk/gtk.h>

G_BEGIN_DECLS

GtkWidget *bw_overview_view_new(bw_client *client);
void bw_overview_view_set_client(GtkWidget *view, bw_client *client);
void bw_overview_view_refresh(GtkWidget *view);

GtkWidget *bw_history_view_new(bw_client *client);
void bw_history_view_set_client(GtkWidget *view, bw_client *client);
void bw_history_view_refresh(GtkWidget *view);

GtkWidget *bw_connections_view_new(bw_client *client);
void bw_connections_view_set_client(GtkWidget *view, bw_client *client);
void bw_connections_view_refresh(GtkWidget *view);

GtkWidget *bw_profile_send_view_new(bw_client *client);
void bw_profile_send_view_set_client(GtkWidget *view, bw_client *client);
void bw_profile_send_view_refresh(GtkWidget *view);

GtkWidget *bw_diagnostics_view_new(bw_client *client);
void bw_diagnostics_view_set_client(GtkWidget *view, bw_client *client);
void bw_diagnostics_view_refresh(GtkWidget *view);
/* Lane 9 (bw_diagnostics.c) implements the bounded, redacting log store
 * behind this entry point; the shell forwards client log lines here. */
void bw_diagnostics_append(GtkWidget *view, const gchar *line);
/* Redacts one line: strips control characters, replaces recognizable
 * secret-shaped tokens, bounds the result. Implemented by lane 9. */
gchar *bw_log_redact_line(const gchar *line);

G_END_DECLS

#endif /* BW_VIEWS_H */
