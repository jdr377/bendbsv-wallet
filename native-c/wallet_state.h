#ifndef NATIVE_WALLET_STATE_H
#define NATIVE_WALLET_STATE_H

#include "wallet_actions.h"

enum { RECORD_FUNDING = 1, RECORD_PENDING = 2, RECORD_OUTBOX = 3, RECORD_DELIVERY = 4, RECORD_HELD_OWNER = 5,
       RECORD_OPERATOR_SEND = 6, RECORD_ACTION_HISTORY = 7 };

typedef struct {
    bytes point, script, basket, tags, instructions, funding, spending;
    bytes encoded; /* Complete WST row, borrowed from the input state. */
    uint64_t satoshis;
    bool available, held;
    /* Additive operator projection fields (lane 2): local_status is the
     * wallet-local status byte (0 unspent, 1 reserved, 2 spent);
     * *_observed report a canonical funding/spending observation. */
    uint8_t local_status;
    bool funding_observed, spending_observed;
} wallet_output;

typedef struct {
    bytes reference, draft;
    uint8_t status;
} wallet_draft;

bool wallet_snapshot_load(int dir, wallet_snapshot *snapshot);
bool wallet_snapshot_commit(int dir, wallet_snapshot *snapshot);
void wallet_snapshot_free(wallet_snapshot *snapshot);
bool wallet_snapshot_state(wallet_snapshot *snapshot, bytes state);
bool wallet_snapshot_record(wallet_snapshot *snapshot, uint8_t type, bytes key, bytes contents);
bytes wallet_record(const wallet_snapshot *snapshot, uint8_t type, bytes key);
bool wallet_snapshot_remove(wallet_snapshot *snapshot, uint8_t type, bytes key);
bytes wallet_record_next(reader *r, uint8_t *type, bytes *key);

bool wallet_find_draft(bytes state, bytes reference, wallet_draft *draft);

bool wallet_outputs(bytes state, wallet_output *outputs, size_t capacity, size_t *count,
                    wallet_draft *draft, bytes requested);

#endif
