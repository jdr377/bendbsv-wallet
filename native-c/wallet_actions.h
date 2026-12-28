#ifndef NATIVE_WALLET_ACTIONS_H
#define NATIVE_WALLET_ACTIONS_H

#include <bendbsv.h>
#include "wallet_bytes.h"
#include "wallet_http.h"

typedef bool (*wallet_header_reader)(void *context, uint64_t height, uint8_t header[80]);
typedef bool (*wallet_tip_reader)(void *context, uint64_t *height, uint8_t id[32]);
typedef bool (*wallet_secret_reader)(void *context, uint8_t secret[32]);

typedef struct {
    int directory;
    bendbsv_session *engine;
    void *context;
    wallet_header_reader header;
    wallet_tip_reader tip;
    wallet_secret_reader secret;
    /* Optional installed P-module rules in Bend OP 83 binary wire format.
     * NULL/0 defaults to empty rule list (unsupported p-schemes fail closed). */
    const uint8_t *protocol_rules;
    size_t protocol_rules_len;
    const uint8_t *basket_rules;
    size_t basket_rules_len;
    const uint8_t *label_rules;
    size_t label_rules_len;
} wallet_actions;

typedef struct {
    uint8_t *state;
    size_t state_len;
    uint8_t *records;
    size_t records_len;
    bool dirty;
} wallet_snapshot;

enum { REVIEW_DRAFT, REVIEW_SIGNING, REVIEW_IMPORT, REVIEW_PUBLICATION, MAX_SEND_WITH = 64 };

typedef struct {
    uint8_t *raw;
    size_t raw_len;
    uint8_t nonce[18];
    uint64_t fee;
    uint8_t kind;
    bool no_send, wait_publication;
    size_t publication_count;
    uint8_t publications[MAX_SEND_WITH + 1][32];
    size_t status_offsets[MAX_SEND_WITH + 1];
} wallet_review;

bool wallet_review_set_raw(wallet_review *review, bytes raw);
bool wallet_review_copy(wallet_review *dst, const wallet_review *src);
void wallet_review_clear(wallet_review *review);

bool native_wallet_method(const char *method);
bool native_wallet_crypto_method(const char *method);
int native_wallet_call(wallet_actions *wallet, const wallet_request *request, bool approved,
                       writer *reply, wallet_review *review, const char **error);
int native_wallet_crypto_call(wallet_actions *wallet, const wallet_request *request,
                              writer *reply, const char **error);
bool wallet_random(uint8_t *bytes, size_t n);
void wallet_wipe(uint8_t *bytes, size_t n);

#endif
