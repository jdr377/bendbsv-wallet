/* BendBSV desktop wallet UI — connections/reviews/outbox stub
 * (lane 7, bsv-c8yt.4.3.7). */
#include "bw_views.h"

static bw_client *view_client(GtkWidget *view)
{
    return (bw_client *)g_object_get_data(G_OBJECT(view), "bw-client");
}

GtkWidget *bw_connections_view_new(bw_client *client)
{
    GtkWidget *label = gtk_label_new(client != NULL ? "Connections — connecting…"
                                                    : "Connections — not connected");
    g_object_set_data(G_OBJECT(label), "bw-client", client);
    return label;
}

void bw_connections_view_set_client(GtkWidget *view, bw_client *client)
{
    if (view != NULL)
        g_object_set_data(G_OBJECT(view), "bw-client", client);
}

void bw_connections_view_refresh(GtkWidget *view)
{
    if (view == NULL)
        return;
    gtk_label_set_text(GTK_LABEL(view),
                       view_client(view) != NULL ? "Connections — stub"
                                                 : "Connections — not connected");
}
