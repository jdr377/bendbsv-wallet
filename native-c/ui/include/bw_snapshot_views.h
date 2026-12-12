#ifndef BW_SNAPSHOT_VIEWS_H
#define BW_SNAPSHOT_VIEWS_H

#include "bw_views.h"

/* The caller owns the snapshot. Views retain only their own copies. */
void bw_overview_view_apply_snapshot(GtkWidget *view, const bw_snapshot *snapshot);
void bw_connections_view_apply_snapshot(GtkWidget *view, const bw_snapshot *snapshot,
                                        gboolean refresh_outbox);

#endif
