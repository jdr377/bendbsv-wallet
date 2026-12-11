/* BendBSV desktop wallet UI — diagnostics stub (lane 9, bsv-c8yt.4.3.9).
 * The stub keeps a bounded line count only; lane 9 implements the real
 * bounded log store, redaction, and export in this file. */
#include "bw_views.h"

#include <string.h>

gchar *bw_log_redact_line(const gchar *line)
{
    if (line == NULL)
        return g_strdup("");
    GString *out = g_string_new("");
    for (const gchar *p = line; *p != '\0' && out->len < 4096; p++) {
        unsigned char c = (unsigned char)*p;
        if (c >= 32 && c != 127)
            g_string_append_c(out, (char)c);
        else
            g_string_append_c(out, ' ');
    }
    return g_string_free(out, FALSE);
}

struct bw_diag_stub {
    guint lines;
};

static bw_client *view_client(GtkWidget *view)
{
    return (bw_client *)g_object_get_data(G_OBJECT(view), "bw-client");
}

GtkWidget *bw_diagnostics_view_new(bw_client *client)
{
    GtkWidget *label = gtk_label_new(client != NULL ? "Diagnostics — connecting…"
                                                    : "Diagnostics — not connected");
    g_object_set_data(G_OBJECT(label), "bw-client", client);
    g_object_set_data_full(G_OBJECT(label), "bw-diag-stub", g_new0(struct bw_diag_stub, 1), g_free);
    return label;
}

void bw_diagnostics_view_set_client(GtkWidget *view, bw_client *client)
{
    if (view != NULL)
        g_object_set_data(G_OBJECT(view), "bw-client", client);
}

void bw_diagnostics_view_refresh(GtkWidget *view)
{
    if (view == NULL)
        return;
    struct bw_diag_stub *stub = g_object_get_data(G_OBJECT(view), "bw-diag-stub");
    gchar *text = g_strdup_printf("Diagnostics — stub (%u log lines captured)",
                                  stub != NULL ? stub->lines : 0u);
    gtk_label_set_text(GTK_LABEL(view), view_client(view) != NULL ? text : "Diagnostics — not connected");
    g_free(text);
}

void bw_diagnostics_append(GtkWidget *view, const gchar *line)
{
    if (view == NULL || line == NULL)
        return;
    struct bw_diag_stub *stub = g_object_get_data(G_OBJECT(view), "bw-diag-stub");
    if (stub == NULL)
        return;
    gchar *clean = bw_log_redact_line(line);
    g_free(clean);
    if (stub->lines < 200)
        stub->lines++;
    bw_diagnostics_view_refresh(view);
}
