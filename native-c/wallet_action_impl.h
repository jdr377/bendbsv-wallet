#ifndef NATIVE_WALLET_ACTION_IMPL_H
#define NATIVE_WALLET_ACTION_IMPL_H

#include "wallet_state.h"

enum { MAX_OUTPUTS = 512, MAX_TAGS = 64, WALLET_NEEDS_REVIEW = -1, WALLET_ACTION_REF_BYTES = 18 };
#define MAX_MONEY UINT64_C(2100000000000000)
#define WALLET_OPERATOR_ORIGIN "operator:local"

typedef enum { FUNDING_UNVERIFIED, FUNDING_PENDING, FUNDING_CONFIRMED } wallet_funding_status;

bool action_count(reader *r, size_t max, size_t *count, bool optional);
bool action_flag(reader *r, uint8_t *flag);
bool action_description(bytes a);
int action_history_labels(wallet_actions *wallet, reader *r, writer *labels, bool query,
                          bool *time_filter, bool *has_p_labels, const char **error);
bool action_history_created(wallet_snapshot *snapshot, const char *origin, bytes reference,
                            bytes description, bytes labels, uint64_t amount,
                            const bytes *inputs, size_t input_count, const bytes *outputs, size_t output_count, bool change);
bool action_history_imported(wallet_actions *wallet, wallet_snapshot *snapshot, const char *origin,
                             bytes txid, bytes description, bytes labels, uint64_t amount, const uint32_t *indices, size_t count);
bool action_history_imported_output(wallet_actions *wallet, const wallet_snapshot *snapshot, const char *origin,
                                    bytes txid, uint32_t vout);
int action_history_list(wallet_actions *wallet, const wallet_snapshot *snapshot, const wallet_request *request,
                        writer *reply, const char **error);
bool action_basket(bytes a);
int wallet_p_normalize_label(bendbsv_session *engine, bytes raw, uint8_t *out, size_t cap, size_t *out_len);
int wallet_p_eval_protocol(wallet_actions *wallet, uint8_t level, bytes proto, bytes key_id,
                           uint8_t cp_mode, const uint8_t *cp_pub, size_t cp_len,
                           uint8_t *action_out, const char **error);
int wallet_p_eval_basket(wallet_actions *wallet, bytes basket, bytes script,
                         uint32_t asset_count, uint64_t satoshis,
                         uint8_t *action_out, const char **error);
int wallet_p_eval_label(wallet_actions *wallet, bytes label, uint8_t op_kind,
                        uint8_t *action_out, const char **error);
bool action_unwrap_beef(wallet_actions *wallet, bytes beef, uint8_t *bare, size_t *size);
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
