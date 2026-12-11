#ifndef NATIVE_WALLET_OUTBOX_H
#define NATIVE_WALLET_OUTBOX_H

#include "wallet_chain.h"
#include <sys/types.h>

typedef struct {
    const char *program;
    uint64_t poll_after;
    uint64_t deadline;
    pid_t child;
    uint8_t txid[32];
} wallet_delivery;

/* Additive delivery-state projection for the operator history view. The
 * status values mirror the outbox's internal delivery_state. */
enum { WALLET_DELIVERY_RETRYING = 0, WALLET_DELIVERY_DELIVERED = 1, WALLET_DELIVERY_FAILED_ATTEMPT = 2 };

typedef struct {
    uint8_t status;
    uint32_t attempts;
    uint64_t retry_at;
} wallet_delivery_state;

/* Reads the persisted delivery record for txid, if any. Returns false when
 * the outbox has never attempted this transaction (out is zeroed). */
bool wallet_delivery_state_get(const wallet_snapshot *snapshot, bytes txid, wallet_delivery_state *out);

void wallet_deliver(wallet_actions *wallet, wallet_delivery *delivery, const wallet_discovery *discovery);
bool wallet_delivery_results(int directory, const wallet_delivery *delivery, const wallet_review *review,
                             uint8_t *response);
int native_wallet_queue(int directory, bool status);

#endif
