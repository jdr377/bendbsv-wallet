#include "bw_snapshot_views.h"

#include <string.h>

static gboolean has_label(GtkWidget *widget, const char *text) {
    if (GTK_IS_LABEL(widget) && strstr(gtk_label_get_text(GTK_LABEL(widget)), text))
        return TRUE;
    for (GtkWidget *child = gtk_widget_get_first_child(widget); child;
         child = gtk_widget_get_next_sibling(child))
        if (has_label(child, text))
            return TRUE;
    return FALSE;
}

int main(void) {
    if (!gtk_init_check())
        return 77;
    GtkWidget *overview = g_object_ref_sink(bw_overview_view_new(NULL));
    GtkWidget *connections = g_object_ref_sink(bw_connections_view_new(NULL));
    bw_pending_origin pending = {.origin = "https://pending.example", .expires_at_ms = -1};
    bw_snapshot snap = {.instance_id = "instance", .profile_name = "initial",
                        .generated_at_ms = 100, .pending_origins = g_ptr_array_new()};
    bw_overview_view_apply_snapshot(overview, &snap);
    bw_connections_view_apply_snapshot(connections, &snap, FALSE);
    g_assert_true(has_label(overview, "Profile: initial"));
    g_assert_true(has_label(connections, "No pending connection requests"));

    snap.generated_at_ms++;
    snap.profile_name = "refreshed";
    g_ptr_array_add(snap.pending_origins, &pending);
    bw_overview_view_apply_snapshot(overview, &snap);
    bw_connections_view_apply_snapshot(connections, &snap, TRUE);
    g_ptr_array_unref(snap.pending_origins);
    snap.pending_origins = NULL;
    snap.generated_at_ms--;
    snap.profile_name = "older";
    bw_overview_view_apply_snapshot(overview, &snap);
    bw_connections_view_apply_snapshot(connections, &snap, FALSE);
    g_assert_true(has_label(overview, "Profile: refreshed"));
    g_assert_true(has_label(connections, pending.origin));
    g_object_unref(overview);
    g_object_unref(connections);
    return 0;
}
