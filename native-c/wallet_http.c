#define _POSIX_C_SOURCE 200809L
#include "wallet_http.h"

#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <time.h>

enum { HEADER_CAP = 8192, IO_TIMEOUT_MS = 2000 };

uint64_t wallet_now_ms(void) {
    struct timespec stamp;
    if (clock_gettime(CLOCK_MONOTONIC, &stamp)) abort();
    return (uint64_t)stamp.tv_sec * 1000 + (uint64_t)stamp.tv_nsec / 1000000;
}

static bool digits(const char *text, unsigned max, unsigned *value) {
    unsigned n = 0;
    if (!*text) return false;
    for (; *text; ++text) {
        if (*text < '0' || *text > '9') return false;
        unsigned digit = (unsigned)(*text - '0');
        if (digit > max || n > (max - digit) / 10) return false;
        n = n * 10 + digit;
    }
    *value = n;
    return true;
}

static bool letter(char ch) {
    return ch >= 'a' && ch <= 'z';
}

static bool valid_hostname(const char *host, size_t len) {
    if (!len || len > 253) return false;
    size_t label = 0;
    for (size_t i = 0; i < len; ++i) {
        char ch = host[i];
        if (ch == '.') {
            if (!label || host[i - 1] == '-') return false;
            label = 0;
        } else {
            if (!letter(ch) && (ch < '0' || ch > '9') && (ch != '-' || label == 0)) return false;
            if (++label > 63) return false;
        }
    }
    return label > 0 && host[len - 1] != '-';
}

bool wallet_origin_valid(const char *origin) {
    if (strlen(origin) > WALLET_ORIGIN_MAX) return false;
    bool secure = !strncmp(origin, "https://", 8);
    if (!secure && strncmp(origin, "http://", 7)) return false;
    const char *host = origin + (secure ? 8 : 7);
    bool ipv6 = !strncmp(host, "[::1]", 5);
    const char *port = strchr(host + (ipv6 ? 5 : 0), ':');
    size_t host_len = port ? (size_t)(port - host) : strlen(host);
    bool local = (host_len == 9 && !memcmp(host, "localhost", 9)) ||
                 (host_len == 9 && !memcmp(host, "127.0.0.1", 9)) ||
                 (ipv6 && host_len == 5);
    if ((!secure && !local) || (!ipv6 && !valid_hostname(host, host_len)) ||
        (ipv6 && host_len != 5)) return false;
    unsigned port_value;
    return !port || (port[1] >= '1' && port[1] <= '9' &&
                     digits(port + 1, 65535, &port_value) && port_value != (secure ? 443u : 80u));
}

static ssize_t receive_before(int fd, void *out, size_t cap, uint64_t deadline) {
    for (;;) {
        uint64_t now = wallet_now_ms();
        if (now >= deadline) return -1;
        struct pollfd poll_fd = { .fd = fd, .events = POLLIN };
        int ready = poll(&poll_fd, 1, (int)(deadline - now));
        if (ready < 0 && errno == EINTR) continue;
        if (ready <= 0) return -1;
        ssize_t n = recv(fd, out, cap, MSG_DONTWAIT);
        if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
        return n;
    }
}

static bool wallet_host(const char *host, uint16_t port, bool dual_loopback) {
    const char *names[] = {"127.0.0.1", "[::1]", "localhost"};
    for (size_t i = 0; i < (dual_loopback ? 3u : 1u); ++i) {
        char expected[32];
        snprintf(expected, sizeof expected, "%s:%u", names[i], (unsigned)port);
        if (!strcmp(host, expected)) return true;
    }
    return false;
}

static bool request_line(char *line, wallet_request *out) {
    char *path = strchr(line, ' ');
    if (!path) return false;
    *path++ = 0;
    out->preflight = !strcmp(line, "OPTIONS");
    if (!out->preflight && strcmp(line, "POST")) return false;
    if (*path++ != '/') return false;
    char *end = strchr(path, ' ');
    if (!end || strcmp(end, " HTTP/1.1")) return false;
    size_t len = (size_t)(end - path);
    if (!len || len >= sizeof out->method) return false;
    for (size_t i = 0; i < len; ++i) {
        if (!letter(path[i]) && (path[i] < 'A' || path[i] > 'Z')) return false;
    }
    memcpy(out->method, path, len);
    out->method[len] = 0;
    return true;
}

typedef struct {
    const char *host, *origin, *length, *content_type, *preflight_method, *preflight_headers, *private_network;
} headers;

static bool read_header(char *line, headers *fields) {
    char *value = strchr(line, ':');
    if (!value || value == line) return false;
    *value++ = 0;
    for (const char *p = line; *p; ++p) {
        unsigned char c = (unsigned char)*p;
        if (!letter((char)c) && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-') return false;
    }
    for (const unsigned char *p = (const unsigned char *)value; *p; ++p) {
        if ((*p < 32 && *p != '\t') || *p >= 127) return false;
    }
    while (*value == ' ' || *value == '\t') ++value;
    char *tail = value + strlen(value);
    while (tail > value && (tail[-1] == ' ' || tail[-1] == '\t')) *--tail = 0;
    const char **set = NULL;
    if (!strcasecmp(line, "Host")) set = &fields->host;
    else if (!strcasecmp(line, "Origin")) set = &fields->origin;
    else if (!strcasecmp(line, "Content-Length")) set = &fields->length;
    else if (!strcasecmp(line, "Content-Type")) set = &fields->content_type;
    else if (!strcasecmp(line, "Access-Control-Request-Method")) set = &fields->preflight_method;
    else if (!strcasecmp(line, "Access-Control-Request-Headers")) set = &fields->preflight_headers;
    else if (!strcasecmp(line, "Access-Control-Request-Private-Network")) set = &fields->private_network;
    else if (!strcasecmp(line, "Transfer-Encoding") || !strcasecmp(line, "Expect")) return false;
    if (!set) return true;
    if (*set) return false;
    *set = value;
    return true;
}

int wallet_http_read(int fd, uint16_t port, bool dual_loopback, wallet_request *request) {
    char buffer[HEADER_CAP + 1];
    size_t used = 0;
    uint64_t deadline = wallet_now_ms() + IO_TIMEOUT_MS;
    char *finish = NULL;
    while (!finish && used < HEADER_CAP) {
        ssize_t n = receive_before(fd, buffer + used, HEADER_CAP - used, deadline);
        if (n <= 0) return 400;
        size_t start = used > 3 ? used - 3 : 0;
        used += (size_t)n;
        for (; start + 4 <= used; ++start) {
            if (!memcmp(buffer + start, "\r\n\r\n", 4)) {
                finish = buffer + start;
                break;
            }
        }
    }
    if (!finish) return 413;
    size_t body_start = (size_t)(finish - buffer) + 4;
    if (memchr(buffer, 0, body_start)) return 400;
    *finish = 0;
    char *line = strstr(buffer, "\r\n");
    if (!line) return 400;
    *line = 0;
    if (!request_line(buffer, request)) return 400;
    headers fields = {0};
    line += 2;
    while (*line) {
        char *next = strstr(line, "\r\n");
        if (next) *next = 0;
        if (!read_header(line, &fields)) return 400;
        if (!next) break;
        line = next + 2;
    }
    if (!fields.host || !wallet_host(fields.host, port, dual_loopback) ||
        !fields.origin || !wallet_origin_valid(fields.origin)) return 403;
    unsigned body_len = 0;
    if (fields.length && !digits(fields.length, WALLET_REQUEST_MAX, &body_len)) return 413;
    if (request->preflight) {
        if (body_len || !fields.preflight_method || strcmp(fields.preflight_method, "POST") ||
            (fields.preflight_headers && strcasecmp(fields.preflight_headers, "content-type")) ||
            (fields.private_network && strcmp(fields.private_network, "true"))) return 403;
    } else if (!fields.length || !fields.content_type || strcasecmp(fields.content_type, "application/octet-stream")) {
        return 415;
    }
    size_t available = used - body_start;
    if (available > body_len) return 400;
    strcpy(request->origin, fields.origin);
    request->body_len = body_len;
    memcpy(request->body, buffer + body_start, available);
    while (available < body_len) {
        ssize_t n = receive_before(fd, request->body + available, body_len - available, deadline);
        if (n <= 0) return 400;
        available += (size_t)n;
    }
    return 200;
}

static void transmit(int fd, const void *bytes, size_t len) {
    const uint8_t *position = bytes;
    while (len) {
        ssize_t n = send(fd, position, len, MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return;
        position += (size_t)n;
        len -= (size_t)n;
    }
}

void wallet_http_reply(int fd, int code, const char *origin, const uint8_t *body, size_t len) {
    const char *reason = code == 200 ? "OK" : code == 204 ? "No Content" :
                         code == 403 ? "Forbidden" : code == 413 ? "Payload Too Large" :
                         code == 415 ? "Unsupported Media Type" : "Bad Request";
    char header[1024];
    int n = snprintf(header, sizeof header,
        "HTTP/1.1 %d %s\r\nContent-Type: application/octet-stream\r\nContent-Length: %zu\r\n"
        "Connection: close\r\nCache-Control: no-store\r\nVary: Origin, Access-Control-Request-Method, Access-Control-Request-Headers\r\n"
        "%s%s%s%s\r\n",
        code, reason, len, origin ? "Access-Control-Allow-Origin: " : "", origin ? origin : "", origin ? "\r\n" : "",
        code == 204 ? "Access-Control-Allow-Methods: POST\r\nAccess-Control-Allow-Headers: Content-Type\r\n"
                      "Access-Control-Allow-Private-Network: true\r\n" : "");
    if (n < 0 || (size_t)n >= sizeof header) return;
    transmit(fd, header, (size_t)n);
    if (len) transmit(fd, body, len);
}

void wallet_wire_error(int fd, const char *origin, uint8_t code, const char *message) {
    uint8_t bytes[255];
    static const char fallback[] = "Wallet operation failed BRC-100 validation or policy check.";
    if (!code) code = 1;
    if (!message || strlen(message) < 20) message = fallback;
    size_t len = strlen(message);
    if (len > 252) len = 252;
    bytes[0] = code;
    bytes[1] = (uint8_t)len;
    memcpy(bytes + 2, message, len);
    bytes[2 + len] = 0;
    wallet_http_reply(fd, 200, origin, bytes, len + 3);
}
