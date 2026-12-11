#ifndef NATIVE_WALLET_ACTION_IMPL_H
#define NATIVE_WALLET_ACTION_IMPL_H

#include "wallet_state.h"

enum { MAX_OUTPUTS = 512, MAX_TAGS = 64, WALLET_NEEDS_REVIEW = -1 };
#define MAX_MONEY UINT64_C(2100000000000000)

bool action_count(reader *r, size_t max, size_t *count, bool optional);
bool action_flag(reader *r, uint8_t *flag);
bool action_description(bytes a);
bool action_basket(bytes a);
bool action_headers(wallet_actions *wallet, bytes beef, uint8_t mode,
                    bendbsv_sparse_spv_options *options, bendbsv_canonical_header *headers);
int action_review(wallet_review *review, bytes payload, uint64_t fee, uint8_t kind,
                  bool approved, const char **error);
int action_error(bendbsv_status status, const char **error);
int native_spend(wallet_actions *wallet, wallet_snapshot *snapshot, const wallet_request *request,
                 bool approved, writer *reply, wallet_review *review, const char **error);

/* Operator balance projection (lane 2 fix): the same verified-funding and
 * signability checks build_draft applies to coin-selection candidates, so
 * the dashboard can never advertise funds the wallet cannot actually spend
 * (e.g. basket outputs whose keys the desktop wallet does not hold). */
bool native_wallet_funding_verified(wallet_actions *wallet, const wallet_snapshot *snapshot,
                                    const wallet_output *row);
bool native_wallet_output_signable(wallet_actions *wallet, const wallet_snapshot *snapshot,
                                   const wallet_output *row);

#endif
