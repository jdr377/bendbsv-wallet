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

void wallet_deliver(wallet_actions *wallet, wallet_delivery *delivery, const wallet_discovery *discovery);
bool wallet_delivery_results(int directory, const wallet_delivery *delivery, const wallet_review *review,
                             uint8_t *response);
int native_wallet_queue(int directory, bool status);

#endif
