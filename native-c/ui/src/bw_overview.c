/* BendBSV desktop wallet UI — overview stub (lane 5, bsv-c8yt.4.3.5). */
#include "bw_views.h"

static bw_client *view_client(GtkWidget *view)
{
    return (bw_client *)g_object_get_data(G_OBJECT(view), "bw-client");
}

GtkWidget *bw_overview_view_new(bw_client *client)
{
    GtkWidget *label = gtk_label_new(client != NULL ? "Overview — connecting…"
                                                    : "Overview — not connected");
    g_object_set_data(G_OBJECT(label), "bw-client", client);
    return label;
}

void bw_overview_view_set_client(GtkWidget *view, bw_client *client)
{
    if (view != NULL)
        g_object_set_data(G_OBJECT(view), "bw-client", client);
}

void bw_overview_view_refresh(GtkWidget *view)
{
    if (view == NULL)
        return;
    gtk_label_set_text(GTK_LABEL(view),
                       view_client(view) != NULL ? "Overview — stub"
                                                 : "Overview — not connected");
}
