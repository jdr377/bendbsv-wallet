#ifndef NATIVE_WALLET_OPERATOR_H
#define NATIVE_WALLET_OPERATOR_H

#include "wallet_actions.h"

#include <stddef.h>
#include <stdint.h>

/* Native operator bridge (OPERATOR.md v1, lane bsv-c8yt.4.3.2).
 *
 * The endpoint is the sole authority for keys, grants, reviews and
 * delivery. This module serves the owner-only stdio channel of a managed
 * `serve-operator` child: it reuses the endpoint's grant, ticket, state
 * and outbox machinery through the host callbacks below and never reads
 * wallet files itself beyond the directory fd the endpoint owns. */

enum { WALLET_OPERATOR_MAX_LINE = 65536 };

typedef struct {
    char origin[WALLET_ORIGIN_MAX + 1];
    uint64_t expires_at_ms;
} wallet_operator_pending_origin;

/* Endpoint-side services the operator bridge needs. Implemented by
 * wallet_endpoint.c around its static helpers; `context` is the opaque
 * desktop_wallet. All callbacks may be NULL only where noted. */
typedef struct {
    void *context;
    int directory;
    wallet_actions *commands;
    const char *profile_path;
    bool (*discovery_configured)(void *context);
    bool (*discovery_synced)(void *context);
    void (*nudge_discovery)(void *context);
    bool (*delivery_configured)(void *context);
    /* Existing change_approval path: 0 on success, -1 with errno set. */
    int (*change_approval)(void *context, const char *origin, bool allow);
    /* Fails a pending connection wait for origin; true when one was live. */
    bool (*deny_origin)(void *context, const char *origin);
    /* Records a decision on the live dApp ticket; false = stale ticket. */
    bool (*dapp_decide)(void *context, const char *ticket, bool confirm);
    size_t (*list_pending)(void *context, wallet_operator_pending_origin *out, size_t cap);
    /* Copies the live dApp review, if any. */
    bool (*get_dapp_review)(void *context, char ticket[37], char origin[WALLET_ORIGIN_MAX + 1],
                            wallet_review *review, uint64_t *deadline_ms);
} wallet_operator_host;

typedef struct {
    char instance_id[33];
    uint64_t last_refresh_ms;
    bool has_last_refresh;
    /* Tip cache: read_tip result (success or failure) reused for 5 s. */
    uint64_t tip_cache_ms;
    bool tip_cache_valid, tip_ok;
    uint64_t tip_height;
    uint8_t tip_id[32];
    /* One-shot operator-originated send review awaiting a decision. */
    bool operator_review_active;
    char operator_ticket[37];
    uint64_t operator_deadline_ms;
    wallet_request operator_request;
    wallet_review operator_review;
    /* Stdin assembly: bytes read but not yet consumed as a full line. */
    char *pending;
    size_t pending_len, pending_cap;
    bool discard_until_newline;
    bool stdin_eof;
    bool shutdown_requested;
} wallet_operator_state;

/* Generates the random per-process instance id. */
bool wallet_operator_state_init(wallet_operator_state *state);

/* True when a complete line (or a complete oversized line) is buffered. */
bool wallet_operator_has_line(const wallet_operator_state *state);

/* Reads available stdin bytes and processes at most one complete request,
 * writing its response frame to stdout. Sets stdin_eof on EOF (any partial
 * line is discarded) and shutdown_requested after a shutdown op. */
void wallet_operator_service(wallet_operator_state *state, const wallet_operator_host *host,
                             int fd);

#endif
