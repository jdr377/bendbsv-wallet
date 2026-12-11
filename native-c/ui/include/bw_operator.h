/* BendBSV desktop wallet UI — frozen operator API (bsv-c8yt.4.3.1).
 *
 * Lead-owned. Lane branches must not edit this header; request changes
 * through the integration lead. See OPERATOR.md for the wire contract.
 * Payloads passed to callbacks are OWNED by the caller: use the matching
 * *_free() after rendering/copying. Strings retained between callbacks
 * must be g_strdup()ed by the caller.
 */
#ifndef BW_OPERATOR_H
#define BW_OPERATOR_H

#include <gio/gio.h>
#include <glib.h>

G_BEGIN_DECLS

#define BW_OP_PROTOCOL_VERSION 1
#define BW_OP_MAX_REQUEST_BYTES 65536
#define BW_OP_MAX_RESPONSE_BYTES 262144
#define BW_OP_MAX_HISTORY_LIMIT 200
#define BW_MAX_MONEY_SATS G_GUINT64_CONSTANT(2100000000000000)

/* Strict decimal-string satoshi conversion (OPERATOR.md framing rules). */
gboolean bw_sats_parse(const gchar *text, guint64 *out_sats);
gchar *bw_sats_format(guint64 sats); /* decimal string, no separators */

/* ---- launch configuration (pure validation lives in bw_operator.c) ---- */

typedef enum { BW_PLATFORM_LINUX = 0, BW_PLATFORM_WINDOWS_WSL = 1 } bw_platform;

typedef struct {
    bw_platform platform;
    gchar *wallet_exe;  /* Linux: absolute host path. Windows: absolute Linux path in distro */
    gchar *wsl_distro;  /* Windows only, required there */
    gchar *profile_dir; /* Linux: absolute host path. Windows: absolute Linux path */
    gchar *worker;
    gchar *archive_tool;
    gchar *archive_dir;
    guint port;          /* 0 = endpoint default (3301) */
    gchar *broadcaster;  /* nullable */
    gchar *spend_source; /* nullable */
} bw_launch_config;

void bw_launch_config_init(bw_launch_config *config);
void bw_launch_config_clear(bw_launch_config *config);
void bw_launch_config_copy(bw_launch_config *dst, const bw_launch_config *src);
/* Sets *error (gchar*, caller frees) and returns FALSE on the first problem.
 * Never invents a distro, executable, or profile to fill a gap. */
gboolean bw_launch_config_validate(const bw_launch_config *config, gchar **error);

/* ---- typed payloads ---- */

typedef struct {
    gint protocol_version;
    gchar *instance_id;
    gchar *wallet_version;
    gchar *bridge_version;
    gchar *network;
    GPtrArray *capabilities; /* gchar* */
} bw_hello;
void bw_hello_free(bw_hello *hello);

typedef struct {
    gchar *origin;
    gint64 expires_at_ms; /* -1 unknown */
} bw_pending_origin;
void bw_pending_origin_free(bw_pending_origin *pending);

typedef struct {
    gboolean satoshis_available;
    guint64 satoshis;
    gchar *script_hex; /* nullable when the wallet supplied none */
    gint64 index;      /* vout or import output index; -1 unknown */
} bw_review_output;
void bw_review_output_free(bw_review_output *output);

typedef struct {
    gchar *ticket;
    gchar *kind;   /* draft|signing|import|publication|send */
    gchar *origin; /* exact origin, or "operator:local" for local sends */
    gchar *source; /* "dapp"|"operator" */
    gboolean fee_available;
    guint64 fee;
    gboolean no_send;
    gint64 expires_at_ms;    /* -1 unknown */
    GPtrArray *outputs;      /* bw_review_output* */
    GPtrArray *publications; /* gchar* display txids */
    gchar *import_txid;      /* nullable */
} bw_review;
void bw_review_free(bw_review *review);

typedef struct {
    gint protocol_version;
    gchar *instance_id;
    gint64 generated_at_ms;
    gchar *profile_name;
    gchar *network;
    gchar *wallet_version;
    gchar *bridge_version;
    gboolean balances_available;
    guint64 confirmed_sats;
    guint64 pending_sats;
    guint64 spendable_sats;
    guint64 held_sats;
    guint64 reserved_sats;
    guint output_count;
    gboolean tip_available;
    guint64 tip_height;
    gchar *tip_id;          /* nullable */
    gchar *sync_state;      /* synced|unknown|unavailable */
    gint64 last_refresh_ms; /* -1 none */
    gboolean discovery_configured;
    gboolean delivery_configured;
    GPtrArray *pending_origins; /* bw_pending_origin* */
    GPtrArray *grants;          /* gchar*; first page only when truncated */
    guint grants_total;         /* total saved grants (grants->len when the
                                   endpoint did not supply a total) */
    gboolean grants_truncated;  /* snapshot grants were byte-budget paged;
                                   fetch the rest via bw_client_grants */
    GPtrArray *reviews;         /* bw_review* */
} bw_snapshot;
void bw_snapshot_free(bw_snapshot *snapshot);

typedef struct {
    gchar *id;
    gchar *kind;   /* outbox|draft|output */
    gchar *txid;   /* nullable */
    gint64 vout;   /* -1 unknown */
    gchar *status; /* see OPERATOR.md history statuses */
    gboolean satoshis_available;
    guint64 satoshis;
    gchar *script_hex; /* nullable */
    gchar *basket;     /* nullable */
    gboolean available;
    gboolean held;
    guint attempts;
    gboolean retry_available;
    gint64 retry_at_unix;
    gboolean time_available;
    gint64 time_unix;
    gchar *origin; /* nullable (drafts) */
    gboolean fee_available;
    guint64 fee;
} bw_history_entry;
void bw_history_entry_free(bw_history_entry *entry);

typedef struct {
    guint total;
    guint offset;
    guint limit;
    gboolean truncated;
    GPtrArray *entries; /* bw_history_entry* */
} bw_history_page;
void bw_history_page_free(bw_history_page *page);

typedef struct {
    guint total;
    guint offset;
    guint limit;
    gboolean truncated; /* more grants exist beyond this page */
    GPtrArray *grants;  /* gchar* exact origins, sorted */
} bw_grants_page;
void bw_grants_page_free(bw_grants_page *page);

typedef struct {
    gchar *origin; /* nullable */
    gchar *ticket; /* nullable */
    gchar *target; /* nullable: "dapp"|"operator" */
    gchar *txid;   /* nullable */
    gboolean flag; /* granted/revoked/denied/decision_recorded/shutdown by op */
} bw_op_result;
void bw_op_result_free(bw_op_result *result);

/* ---- async client (implemented by lane 3 in bw_client.c) ---- */

typedef struct bw_client bw_client;

typedef void (*bw_client_log_fn)(const gchar *line, gpointer user);
typedef void (*bw_client_exit_fn)(gint exit_status, gpointer user);
typedef struct {
    bw_client_log_fn log_line; /* bounded, control characters stripped */
    bw_client_exit_fn exited;
    gpointer user;
} bw_client_events;

typedef void (*bw_hello_cb)(bw_client *client, gboolean ok, const gchar *code, const gchar *message,
                            const bw_hello *hello, gpointer user);
typedef void (*bw_snapshot_cb)(bw_client *client, gboolean ok, const gchar *code,
                               const gchar *message, const bw_snapshot *snapshot, gpointer user);
typedef void (*bw_history_cb)(bw_client *client, gboolean ok, const gchar *code,
                              const gchar *message, const bw_history_page *page, gpointer user);
typedef void (*bw_grants_cb)(bw_client *client, gboolean ok, const gchar *code,
                             const gchar *message, const bw_grants_page *page, gpointer user);
typedef void (*bw_op_result_cb)(bw_client *client, gboolean ok, const gchar *code,
                                const gchar *message, const bw_op_result *result, gpointer user);
typedef void (*bw_review_cb)(bw_client *client, gboolean ok, const gchar *code,
                             const gchar *message, const bw_review *review, gpointer user);
typedef void (*bw_init_cb)(gboolean ok, const gchar *code, const gchar *message, gint exit_code,
                           const gchar *stderr_tail, gpointer user);

bw_client *bw_client_new(const bw_launch_config *config);
void bw_client_free(bw_client *client);
void bw_client_set_events(bw_client *client, const bw_client_events *events);
/* Spawns the child. Returns FALSE synchronously only for invalid config;
 * process-level startup failures arrive via events.exited / hello errors. */
gboolean bw_client_start(bw_client *client, gchar **error);
/* Graceful shutdown op if responsive, then terminate; never orphans. */
void bw_client_stop(bw_client *client);
gboolean bw_client_running(const bw_client *client);
const bw_launch_config *bw_client_config(const bw_client *client);

void bw_client_hello(bw_client *client, GCancellable *cancellable, bw_hello_cb cb, gpointer user);
void bw_client_snapshot(bw_client *client, GCancellable *cancellable, bw_snapshot_cb cb,
                        gpointer user);
/* Coalesced by the client: concurrent refreshes attach to one request. */
void bw_client_refresh(bw_client *client, GCancellable *cancellable, bw_snapshot_cb cb,
                       gpointer user);
void bw_client_history(bw_client *client, GCancellable *cancellable, guint offset, guint limit,
                       const gchar *status, const gchar *txid_substring, bw_history_cb cb,
                       gpointer user);
/* Paged exact-origin grants (snapshot carries only the first page when
 * the list is large). */
void bw_client_grants(bw_client *client, GCancellable *cancellable, guint offset, guint limit,
                      bw_grants_cb cb, gpointer user);
void bw_client_grant(bw_client *client, GCancellable *cancellable, const gchar *origin,
                     bw_op_result_cb cb, gpointer user);
void bw_client_revoke(bw_client *client, GCancellable *cancellable, const gchar *origin,
                      bw_op_result_cb cb, gpointer user);
void bw_client_deny_origin(bw_client *client, GCancellable *cancellable, const gchar *origin,
                           bw_op_result_cb cb, gpointer user);
void bw_client_approve_review(bw_client *client, GCancellable *cancellable, const gchar *ticket,
                              bw_op_result_cb cb, gpointer user);
void bw_client_reject_review(bw_client *client, GCancellable *cancellable, const gchar *ticket,
                             bw_op_result_cb cb, gpointer user);
void bw_client_send_result(bw_client *client, GCancellable *cancellable, const gchar *ticket,
                           bw_op_result_cb cb, gpointer user);
/* amount_sats is a strict decimal string (see bw_sats_parse). */
void bw_client_send_draft(bw_client *client, GCancellable *cancellable, const gchar *script_hex,
                          const gchar *amount_sats, bw_review_cb cb, gpointer user);
void bw_client_shutdown(bw_client *client, GCancellable *cancellable, bw_op_result_cb cb,
                        gpointer user);
/* One-shot structured `init` run (no persistent client). */
void bw_client_init_profile(const bw_launch_config *config, GCancellable *cancellable,
                            bw_init_cb cb, gpointer user);

G_END_DECLS

#endif /* BW_OPERATOR_H */
