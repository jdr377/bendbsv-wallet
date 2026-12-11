#ifndef BENDBSV_WALLET_HTTP_H
#define BENDBSV_WALLET_HTTP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum { WALLET_ORIGIN_MAX = 250, WALLET_REQUEST_MAX = 256 * 1024 };

typedef struct {
    char origin[WALLET_ORIGIN_MAX + 1];
    char method[40];
    uint8_t body[WALLET_REQUEST_MAX];
    size_t body_len;
    bool preflight;
} wallet_request;

bool wallet_origin_valid(const char *origin);
int wallet_http_read(int fd, uint16_t port, bool dual_loopback, wallet_request *request);
void wallet_http_reply(int fd, int code, const char *origin, const uint8_t *body, size_t len);
void wallet_wire_error(int fd, const char *origin, uint8_t code, const char *message);
uint64_t wallet_now_ms(void);

#endif
