#ifndef NATIVE_WALLET_CHAIN_H
#define NATIVE_WALLET_CHAIN_H

#include "wallet_state.h"
#include <sys/types.h>

typedef struct {
    const char *program;
    uint64_t next_poll, deadline;
    pid_t child;
    int fd;
    uint8_t *reply;
    size_t len;
    bool synced;
    uint64_t height;
    uint8_t tip[32];
} wallet_discovery;

bool wallet_reconcile(wallet_actions *wallet, wallet_snapshot *snapshot);
void wallet_discover(wallet_actions *wallet, wallet_discovery *discovery);
bool wallet_discovery_ready(wallet_actions *wallet, const wallet_discovery *discovery);
bool wallet_conflicting_spend(wallet_actions *wallet, const wallet_snapshot *snapshot, bytes raw, bytes txid);

#endif
