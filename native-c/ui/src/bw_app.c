/* BendBSV desktop wallet UI — application shell. LANE 4 STUB
 * (bsv-c8yt.4.3.4): replaced wholesale by the lane 4 worker, including the
 * theme. Kept intentionally plain so the skeleton builds and shows the
 * frozen view registration points. */
#include "bw_app.h"
#include "bw_views.h"

struct bw_app_state {
    GtkWidget *stack;
    GtkWidget *fixture_badge;
};

static void attach_to_page(GtkSelectionModel *pages, guint index, gpointer user)
{
    (void)pages;
    (void)index;
    (void)user;
}

GtkWidget *bw_app_window_new(GtkApplication *app, bw_client *client, gboolean fixture_mode)
{
    GtkWidget *window = gtk_application_window_new(app);
    gtk_window_set_title(GTK_WINDOW(window), "BendBSV Native Wallet");
    gtk_window_set_default_size(GTK_WINDOW(window), 1280, 800);

    struct bw_app_state *state = g_new0(struct bw_app_state, 1);
    g_object_set_data_full(G_OBJECT(window), "bw-app-state", state, g_free);

    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    gtk_window_set_child(GTK_WINDOW(window), box);

    GtkWidget *title = gtk_label_new(client != NULL ? "BendBSV Native Wallet"
                                                    : "BendBSV Native Wallet — not connected");
    gtk_label_set_xalign(GTK_LABEL(title), 0.0f);
    gtk_box_append(GTK_BOX(box), title);

    state->fixture_badge = gtk_label_new("FIXTURE DATA — not a live wallet");
    gtk_widget_set_visible(state->fixture_badge, fixture_mode);
    gtk_box_append(GTK_BOX(box), state->fixture_badge);

    state->stack = gtk_stack_new();
    gtk_stack_set_transition_type(GTK_STACK(state->stack), GTK_STACK_TRANSITION_TYPE_NONE);
    gtk_box_append(GTK_BOX(box), state->stack);

    struct {
        const gchar *title;
        const gchar *kind;
        GtkWidget *(*create)(bw_client *);
    } const views[] = {
        {"Overview", "overview", bw_overview_view_new},
        {"Activity", "history", bw_history_view_new},
        {"Connections", "connections", bw_connections_view_new},
        {"Profile & Send", "profile", bw_profile_send_view_new},
        {"Diagnostics", "diagnostics", bw_diagnostics_view_new},
    };
    for (gsize i = 0; i < G_N_ELEMENTS(views); i++) {
        GtkWidget *view = views[i].create(client);
        g_object_set_data(G_OBJECT(view), "bw-view-kind", (gpointer)views[i].kind);
        gtk_stack_add_titled(GTK_STACK(state->stack), view, views[i].kind, views[i].title);
        gtk_widget_set_vexpand(view, TRUE);
    }

    GtkWidget *switcher = gtk_stack_switcher_new();
    gtk_stack_switcher_set_stack(GTK_STACK_SWITCHER(switcher), GTK_STACK(state->stack));
    gtk_box_append(GTK_BOX(box), switcher);
    (void)attach_to_page;
    return window;
}

void bw_app_attach_client(GtkWidget *window, bw_client *client)
{
    if (window == NULL || !GTK_IS_WINDOW(window))
        return;
    struct bw_app_state *state = g_object_get_data(G_OBJECT(window), "bw-app-state");
    if (state == NULL)
        return;
    GListModel *pages = G_LIST_MODEL(gtk_stack_get_pages(GTK_STACK(state->stack)));
    for (guint i = 0; i < g_list_model_get_n_items(pages); i++) {
        GtkStackPage *page = g_list_model_get_item(pages, i);
        GtkWidget *view = gtk_stack_page_get_child(page);
        const gchar *kind = g_object_get_data(G_OBJECT(view), "bw-view-kind");
        if (kind == NULL)
            continue;
        if (g_strcmp0(kind, "overview") == 0) {
            bw_overview_view_set_client(view, client);
            bw_overview_view_refresh(view);
        } else if (g_strcmp0(kind, "history") == 0) {
            bw_history_view_set_client(view, client);
            bw_history_view_refresh(view);
        } else if (g_strcmp0(kind, "connections") == 0) {
            bw_connections_view_set_client(view, client);
            bw_connections_view_refresh(view);
        } else if (g_strcmp0(kind, "profile") == 0) {
            bw_profile_send_view_set_client(view, client);
            bw_profile_send_view_refresh(view);
        } else if (g_strcmp0(kind, "diagnostics") == 0) {
            bw_diagnostics_view_set_client(view, client);
            bw_diagnostics_view_refresh(view);
        }
        g_object_unref(page);
    }
    g_object_unref(pages);
}
