#ifndef NATIVE_WALLET_ACTION_IMPL_H
#define NATIVE_WALLET_ACTION_IMPL_H

#include "wallet_state.h"

enum { MAX_OUTPUTS = 512, MAX_TAGS = 64, WALLET_NEEDS_REVIEW = -1 };
#define MAX_MONEY UINT64_C(2100000000000000)
#define WALLET_OPERATOR_ORIGIN "operator:local"

typedef enum { FUNDING_UNVERIFIED, FUNDING_PENDING, FUNDING_CONFIRMED } wallet_funding_status;

bool action_count(reader *r, size_t max, size_t *count, bool optional);
bool action_flag(reader *r, uint8_t *flag);
bool action_description(bytes a);
bool action_basket(bytes a);
bool action_headers(wallet_actions *wallet, bytes beef, uint8_t mode,
                    bendbsv_sparse_spv_options *options, bendbsv_canonical_header *headers);
int action_review(wallet_review *review, bytes payload, uint64_t fee, uint8_t kind,
                  bool approved, const char **error);
int action_error(bendbsv_status status, const char **error);
int encode_list_outputs_reply(bool is_balance, bool spendable, uint64_t include,
                              uint8_t instructions, uint8_t include_tags,
                              const wallet_output *rows, size_t count, bytes chosen_bytes,
                              writer *reply, const char **error);
int native_spend(wallet_actions *wallet, wallet_snapshot *snapshot, const wallet_request *request,
                 bool approved, writer *reply, wallet_review *review, const char **error);

/* Bend distinguishes a verified unmined subject from canonical inclusion. */
wallet_funding_status native_wallet_funding_status(wallet_actions *wallet,
                                                    const wallet_snapshot *snapshot, bytes txid);
bool native_wallet_output_signable(wallet_actions *wallet, const wallet_snapshot *snapshot,
                                   const wallet_output *row);

#endif
