/* BendBSV desktop wallet UI — profile & send stub (lane 8, bsv-c8yt.4.3.8). */
#include "bw_views.h"

static bw_client *view_client(GtkWidget *view)
{
    return (bw_client *)g_object_get_data(G_OBJECT(view), "bw-client");
}

GtkWidget *bw_profile_send_view_new(bw_client *client)
{
    GtkWidget *label = gtk_label_new(client != NULL ? "Profile & Send — connecting…"
                                                    : "Profile & Send — not connected");
    g_object_set_data(G_OBJECT(label), "bw-client", client);
    return label;
}

void bw_profile_send_view_set_client(GtkWidget *view, bw_client *client)
{
    if (view != NULL)
        g_object_set_data(G_OBJECT(view), "bw-client", client);
}

void bw_profile_send_view_refresh(GtkWidget *view)
{
    if (view == NULL)
        return;
    gtk_label_set_text(GTK_LABEL(view),
                       view_client(view) != NULL ? "Profile & Send — stub"
                                                 : "Profile & Send — not connected");
}
