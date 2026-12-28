#define _POSIX_C_SOURCE 200809L
#include "wallet_operator.h"
#include "wallet_action_impl.h"
#include "wallet_chain.h"
#include "wallet_outbox.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

enum {
    WALLET_OPERATOR_MAX_MONEY = 2100000000000000ULL,
    WALLET_OPERATOR_REVIEW_MS = 300000,
    WALLET_OPERATOR_TIP_CACHE_MS = 5000,
    WALLET_OPERATOR_HISTORY_CAP = 2048,
    WALLET_OPERATOR_REPLY_CAP = BENDBSV_MAX_RECEIPT_BYTES + 4096,
    WALLET_OPERATOR_MAX_PARAMS = 16,
    /* Hard result-object byte budget: the frame cap is 262144 including
     * the envelope and request id, so list-bearing results (snapshot
     * grants, history pages, grants pages) are built to fit this budget
     * and paginate/truncate explicitly instead of overflowing it. */
    WALLET_OPERATOR_RESULT_BUDGET = 248000,
    WALLET_OPERATOR_MAX_ID = 128,
    WALLET_OPERATOR_MAX_FRAME = 262144
};

static const char wallet_version_text[] = "bendbsv-native-0.1.0";
static const char bridge_version_text[] = "operator/1";

/* Wire timestamps are wall-clock epoch milliseconds (the GUI renders them
 * as times). Internal deadlines use wallet_now_ms() (monotonic); convert
 * only at the emission boundary. Lead integration fix for lane 2. */
static uint64_t op_epoch_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)(ts.tv_nsec / 1000000);
}

static uint64_t op_deadline_epoch_ms(uint64_t monotonic_deadline) {
    uint64_t mono_now = wallet_now_ms();
    uint64_t epoch_now = op_epoch_ms();
    if (monotonic_deadline <= mono_now) return epoch_now;
    return epoch_now + (monotonic_deadline - mono_now);
}

/* ---------- growable response buffer ---------- */

typedef struct {
    char *buf;
    size_t len, cap;
    bool bad;
} strbuf;

static bool sb_reserve(strbuf *s, size_t add) {
    if (s->bad)
        return false;
    if (add > SIZE_MAX - s->len - 1) {
        s->bad = true;
        return false;
    }
    size_t need = s->len + add + 1;
    if (need <= s->cap)
        return true;
    size_t cap = s->cap ? s->cap : 256;
    while (cap < need) {
        if (cap > SIZE_MAX / 2) {
            cap = need;
            break;
        }
        cap *= 2;
    }
    char *next = realloc(s->buf, cap);
    if (!next) {
        s->bad = true;
        return false;
    }
    s->buf = next;
    s->cap = cap;
    return true;
}

static void sb_putn(strbuf *s, const char *p, size_t n) {
    if (!sb_reserve(s, n))
        return;
    if (n)
        memcpy(s->buf + s->len, p, n);
    s->len += n;
    s->buf[s->len] = 0;
}

static void sb_puts(strbuf *s, const char *p) {
    sb_putn(s, p, strlen(p));
}

static void sb_putc(strbuf *s, char c) {
    sb_putn(s, &c, 1);
}

static void sb_free(strbuf *s) {
    free(s->buf);
    *s = (strbuf){0};
}

static void sb_put_u64(strbuf *s, uint64_t value) {
    char tmp[24];
    int n = snprintf(tmp, sizeof tmp, "%" PRIu64, value);
    if (n > 0)
        sb_putn(s, tmp, (size_t)n);
}

static void sb_put_i64(strbuf *s, int64_t value) {
    char tmp[24];
    int n = snprintf(tmp, sizeof tmp, "%" PRIi64, value);
    if (n > 0)
        sb_putn(s, tmp, (size_t)n);
}

static void sb_put_bool(strbuf *s, bool value) {
    sb_puts(s, value ? "true" : "false");
}

static void sb_put_json_len(strbuf *s, const char *p, size_t n) {
    sb_putc(s, '"');
    for (size_t i = 0; i < n; ++i) {
        unsigned char c = (unsigned char)p[i];
        switch (c) {
        case '"':
            sb_puts(s, "\\\"");
            break;
        case '\\':
            sb_puts(s, "\\\\");
            break;
        case '\b':
            sb_puts(s, "\\b");
            break;
        case '\f':
            sb_puts(s, "\\f");
            break;
        case '\n':
            sb_puts(s, "\\n");
            break;
        case '\r':
            sb_puts(s, "\\r");
            break;
        case '\t':
            sb_puts(s, "\\t");
            break;
        default:
            if (c < 0x20) {
                char tmp[8];
                snprintf(tmp, sizeof tmp, "\\u%04x", c);
                sb_puts(s, tmp);
            } else {
                sb_putc(s, (char)c);
            }
        }
    }
    sb_putc(s, '"');
}

/* For byte strings sourced from binary wallet records (baskets, stored
 * origins, profile paths): non-ASCII bytes become \u00xx escapes so the
 * frame stays valid JSON even when the bytes are not valid UTF-8. */
static void sb_put_json_bytes_len(strbuf *s, const char *p, size_t n) {
    sb_putc(s, '"');
    for (size_t i = 0; i < n; ++i) {
        unsigned char c = (unsigned char)p[i];
        if (c == '"' || c == '\\') {
            sb_putc(s, '\\');
            sb_putc(s, (char)c);
        } else if (c >= 0x20 && c < 0x7f) {
            sb_putc(s, (char)c);
        } else if (c == '\n') {
            sb_puts(s, "\\n");
        } else if (c == '\r') {
            sb_puts(s, "\\r");
        } else if (c == '\t') {
            sb_puts(s, "\\t");
        } else {
            char tmp[8];
            snprintf(tmp, sizeof tmp, "\\u%04x", c);
            sb_puts(s, tmp);
        }
    }
    sb_putc(s, '"');
}

static void sb_put_json(strbuf *s, const char *p) {
    if (p)
        sb_put_json_len(s, p, strlen(p));
    else
        sb_puts(s, "null");
}

static void sb_put_hex(strbuf *s, const uint8_t *p, size_t n) {
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < n; ++i) {
        char pair[2] = {digits[p[i] >> 4], digits[p[i] & 15]};
        sb_putn(s, pair, 2);
    }
}

/* Display-order txid: the 32 stored bytes printed in reverse. */
static void sb_put_display_txid(strbuf *s, const uint8_t *p) {
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 32; i; --i) {
        char pair[2] = {digits[p[i - 1] >> 4], digits[p[i - 1] & 15]};
        sb_putn(s, pair, 2);
    }
}

static void sb_put_sats(strbuf *s, uint64_t value) {
    sb_putc(s, '"');
    sb_put_u64(s, value);
    sb_putc(s, '"');
}

static void hex_encode(const uint8_t *p, size_t n, char *out) {
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < n; ++i) {
        out[2 * i] = digits[p[i] >> 4];
        out[2 * i + 1] = digits[p[i] & 15];
    }
    out[2 * n] = 0;
}

static int hex_value(char c) {
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

static bool decode_hex(const char *text, size_t len, uint8_t **out, size_t *out_len) {
    *out = NULL;
    *out_len = 0;
    if (!len || len % 2)
        return false;
    uint8_t *bytes = malloc(len / 2);
    if (!bytes)
        return false;
    for (size_t i = 0; i < len / 2; ++i) {
        int hi = hex_value(text[2 * i]), lo = hex_value(text[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            free(bytes);
            return false;
        }
        bytes[i] = (uint8_t)((hi << 4) | lo);
    }
    *out = bytes;
    *out_len = len / 2;
    return true;
}

static bool parse_sats(const char *text, size_t len, uint64_t *out) {
    if (!len)
        return false;
    uint64_t value = 0;
    for (size_t i = 0; i < len; ++i) {
        if (text[i] < '0' || text[i] > '9')
            return false;
        uint64_t digit = (uint64_t)(text[i] - '0');
        if (value > (WALLET_OPERATOR_MAX_MONEY - digit) / 10)
            return false;
        value = value * 10 + digit;
    }
    *out = value;
    return true;
}

static uint64_t saturating_add(uint64_t a, uint64_t b) {
    return UINT64_MAX - a < b ? UINT64_MAX : a + b;
}

/* ---------- frame output ---------- */

static bool write_all(int fd, const char *bytes, size_t len) {
    while (len) {
        ssize_t n = write(fd, bytes, len);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return false;
        bytes += (size_t)n;
        len -= (size_t)n;
    }
    return true;
}

static void send_frame(strbuf *body) {
    if (body->bad || !body->buf || body->len >= WALLET_OPERATOR_MAX_FRAME)
        return;
    sb_putc(body, '\n');
    if (!body->bad)
        (void)write_all(STDOUT_FILENO, body->buf, body->len);
}

static void reply_error(const char *id, const char *code, const char *message) {
    strbuf body = {0};
    sb_puts(&body, "{\"id\":");
    sb_put_json(&body, id);
    sb_puts(&body, ",\"ok\":false,\"error\":{\"code\":");
    sb_put_json(&body, code);
    sb_puts(&body, ",\"message\":");
    sb_put_json(&body, message ? message : "Operation failed.");
    sb_puts(&body, "}}");
    send_frame(&body);
    sb_free(&body);
}

static void reply_result(const char *id, strbuf *result) {
    strbuf body = {0};
    sb_puts(&body, "{\"id\":");
    sb_put_json(&body, id);
    sb_puts(&body, ",\"ok\":true,\"result\":");
    if (result->buf)
        sb_putn(&body, result->buf, result->len);
    else
        sb_puts(&body, "null");
    sb_putc(&body, '}');
    if (body.bad)
        reply_error(id, "io", "Could not build the response.");
    else if (body.len >= WALLET_OPERATOR_MAX_FRAME)
        reply_error(id, "frame_too_large", "The encoded response exceeds the frame limit.");
    else
        send_frame(&body);
    sb_free(&body);
}

/* ---------- strict minimal JSON parser ---------- */

typedef struct {
    const char *p;
    size_t len, pos;
    bool bad;
} json_parser;

typedef enum { OP_PARAM_STRING, OP_PARAM_INT, OP_PARAM_BOOL } op_param_kind;

typedef struct {
    char key[64];
    op_param_kind kind;
    char *str;
    size_t str_len;
    int64_t num;
    bool overflow;
    bool boolean;
} op_param;

typedef struct {
    char *id;
    char *op;
    int64_t protocol;
    bool has_protocol, protocol_is_int, protocol_overflow, has_params;
    op_param params[WALLET_OPERATOR_MAX_PARAMS];
    size_t param_count;
} op_request;

static void op_request_free(op_request *request) {
    free(request->id);
    free(request->op);
    for (size_t i = 0; i < request->param_count; ++i)
        free(request->params[i].str);
    memset(request, 0, sizeof *request);
}

static void jp_ws(json_parser *parser) {
    while (parser->pos < parser->len) {
        char c = parser->p[parser->pos];
        if (c != ' ' && c != '\t' && c != '\n' && c != '\r')
            break;
        ++parser->pos;
    }
}

static bool jp_expect(json_parser *parser, char expected) {
    jp_ws(parser);
    if (parser->pos >= parser->len || parser->p[parser->pos] != expected) {
        parser->bad = true;
        return false;
    }
    ++parser->pos;
    return true;
}

static bool jp_at(json_parser *parser, char c) {
    jp_ws(parser);
    return parser->pos < parser->len && parser->p[parser->pos] == c;
}

static bool append_codepoint(strbuf *out, uint32_t cp) {
    char encoded[4];
    size_t n;
    if (cp < 0x80) {
        encoded[0] = (char)cp;
        n = 1;
    } else if (cp < 0x800) {
        encoded[0] = (char)(0xc0 | (cp >> 6));
        encoded[1] = (char)(0x80 | (cp & 63));
        n = 2;
    } else if (cp < 0x10000) {
        encoded[0] = (char)(0xe0 | (cp >> 12));
        encoded[1] = (char)(0x80 | ((cp >> 6) & 63));
        encoded[2] = (char)(0x80 | (cp & 63));
        n = 3;
    } else {
        encoded[0] = (char)(0xf0 | (cp >> 18));
        encoded[1] = (char)(0x80 | ((cp >> 12) & 63));
        encoded[2] = (char)(0x80 | ((cp >> 6) & 63));
        encoded[3] = (char)(0x80 | (cp & 63));
        n = 4;
    }
    sb_putn(out, encoded, n);
    return !out->bad;
}

static bool jp_hex4(json_parser *parser, uint32_t *out) {
    if (parser->pos + 4 > parser->len) {
        parser->bad = true;
        return false;
    }
    uint32_t value = 0;
    for (size_t i = 0; i < 4; ++i) {
        int digit = hex_value(parser->p[parser->pos + i]);
        if (digit < 0) {
            parser->bad = true;
            return false;
        }
        value = (value << 4) | (uint32_t)digit;
    }
    parser->pos += 4;
    *out = value;
    return true;
}

static char *jp_string(json_parser *parser, size_t *out_len) {
    jp_ws(parser);
    if (parser->pos >= parser->len || parser->p[parser->pos] != '"') {
        parser->bad = true;
        return NULL;
    }
    ++parser->pos;
    strbuf decoded = {0};
    while (parser->pos < parser->len) {
        unsigned char c = (unsigned char)parser->p[parser->pos++];
        if (c == '"') {
            sb_putc(&decoded, 0);
            if (decoded.bad) {
                sb_free(&decoded);
                parser->bad = true;
                return NULL;
            }
            if (out_len)
                *out_len = decoded.len - 1;
            return decoded.buf;
        }
        if (c == '\\') {
            if (parser->pos >= parser->len)
                break;
            char escape = parser->p[parser->pos++];
            bool ok = true;
            switch (escape) {
            case '"':
                sb_putc(&decoded, '"');
                break;
            case '\\':
                sb_putc(&decoded, '\\');
                break;
            case '/':
                sb_putc(&decoded, '/');
                break;
            case 'b':
                sb_putc(&decoded, '\b');
                break;
            case 'f':
                sb_putc(&decoded, '\f');
                break;
            case 'n':
                sb_putc(&decoded, '\n');
                break;
            case 'r':
                sb_putc(&decoded, '\r');
                break;
            case 't':
                sb_putc(&decoded, '\t');
                break;
            case 'u': {
                uint32_t cp;
                if (!jp_hex4(parser, &cp))
                    ok = false;
                if (ok && cp == 0)
                    ok = false;
                if (ok && cp >= 0xd800 && cp <= 0xdbff) {
                    if (parser->pos + 2 > parser->len || parser->p[parser->pos] != '\\' ||
                        parser->p[parser->pos + 1] != 'u')
                        ok = false;
                    else {
                        parser->pos += 2;
                        uint32_t low;
                        if (!jp_hex4(parser, &low) || low < 0xdc00 || low > 0xdfff)
                            ok = false;
                        else
                            cp = 0x10000 + ((cp - 0xd800) << 10) + (low - 0xdc00);
                    }
                } else if (ok && cp >= 0xdc00 && cp <= 0xdfff) {
                    ok = false;
                }
                if (ok)
                    ok = append_codepoint(&decoded, cp);
                break;
            }
            default:
                ok = false;
            }
            if (!ok || decoded.bad) {
                sb_free(&decoded);
                parser->bad = true;
                return NULL;
            }
            continue;
        }
        if (c < 0x20) {
            sb_free(&decoded);
            parser->bad = true;
            return NULL;
        }
        if (c < 0x80) {
            sb_putc(&decoded, (char)c);
        } else {
            uint32_t cp;
            size_t cont;
            if ((c & 0xe0) == 0xc0) {
                cp = c & 0x1f;
                cont = 1;
            } else if ((c & 0xf0) == 0xe0) {
                cp = c & 0x0f;
                cont = 2;
            } else if ((c & 0xf8) == 0xf0) {
                cp = c & 0x07;
                cont = 3;
            } else {
                sb_free(&decoded);
                parser->bad = true;
                return NULL;
            }
            char sequence[4];
            sequence[0] = (char)c;
            bool ok = true;
            for (size_t i = 0; i < cont; ++i) {
                if (parser->pos >= parser->len) {
                    ok = false;
                    break;
                }
                unsigned char next = (unsigned char)parser->p[parser->pos++];
                if ((next & 0xc0) != 0x80) {
                    ok = false;
                    break;
                }
                sequence[i + 1] = (char)next;
                cp = (cp << 6) | (next & 63);
            }
            uint32_t minimum = cont == 1 ? 0x80 : cont == 2 ? 0x800 : 0x10000;
            if (!ok || cp < minimum || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) {
                sb_free(&decoded);
                parser->bad = true;
                return NULL;
            }
            sb_putn(&decoded, sequence, cont + 1);
        }
        if (decoded.bad) {
            sb_free(&decoded);
            parser->bad = true;
            return NULL;
        }
    }
    sb_free(&decoded);
    parser->bad = true;
    return NULL;
}

typedef struct {
    int64_t value;
    bool is_int, overflow;
} json_int;

static bool jp_number(json_parser *parser, json_int *out) {
    jp_ws(parser);
    memset(out, 0, sizeof *out);
    out->is_int = true;
    bool neg = false;
    if (parser->pos < parser->len && parser->p[parser->pos] == '-') {
        neg = true;
        ++parser->pos;
    }
    if (parser->pos >= parser->len || parser->p[parser->pos] < '0' ||
        parser->p[parser->pos] > '9') {
        parser->bad = true;
        return false;
    }
    uint64_t limit = neg ? (uint64_t)INT64_MAX + 1 : (uint64_t)INT64_MAX;
    uint64_t magnitude = 0;
    if (parser->p[parser->pos] == '0') {
        ++parser->pos;
    } else {
        while (parser->pos < parser->len && parser->p[parser->pos] >= '0' &&
               parser->p[parser->pos] <= '9') {
            uint64_t digit = (uint64_t)(parser->p[parser->pos++] - '0');
            if (!out->overflow) {
                if (magnitude > (limit - digit) / 10)
                    out->overflow = true;
                else
                    magnitude = magnitude * 10 + digit;
            }
        }
    }
    if (parser->pos < parser->len && parser->p[parser->pos] == '.') {
        out->is_int = false;
        ++parser->pos;
        if (parser->pos >= parser->len || parser->p[parser->pos] < '0' ||
            parser->p[parser->pos] > '9') {
            parser->bad = true;
            return false;
        }
        while (parser->pos < parser->len && parser->p[parser->pos] >= '0' &&
               parser->p[parser->pos] <= '9')
            ++parser->pos;
    }
    if (parser->pos < parser->len &&
        (parser->p[parser->pos] == 'e' || parser->p[parser->pos] == 'E')) {
        out->is_int = false;
        ++parser->pos;
        if (parser->pos < parser->len &&
            (parser->p[parser->pos] == '+' || parser->p[parser->pos] == '-'))
            ++parser->pos;
        if (parser->pos >= parser->len || parser->p[parser->pos] < '0' ||
            parser->p[parser->pos] > '9') {
            parser->bad = true;
            return false;
        }
        while (parser->pos < parser->len && parser->p[parser->pos] >= '0' &&
               parser->p[parser->pos] <= '9')
            ++parser->pos;
    }
    if (out->overflow)
        out->value = neg ? INT64_MIN : INT64_MAX;
    else if (neg)
        out->value = magnitude == (uint64_t)INT64_MAX + 1 ? INT64_MIN : -(int64_t)magnitude;
    else
        out->value = (int64_t)magnitude;
    return true;
}

static bool jp_literal(json_parser *parser, const char *literal) {
    size_t n = strlen(literal);
    if (parser->pos + n > parser->len || memcmp(parser->p + parser->pos, literal, n)) {
        parser->bad = true;
        return false;
    }
    parser->pos += n;
    return true;
}

static bool jp_param_value(json_parser *parser, op_param *out) {
    jp_ws(parser);
    if (parser->pos >= parser->len) {
        parser->bad = true;
        return false;
    }
    char c = parser->p[parser->pos];
    if (c == '"') {
        out->kind = OP_PARAM_STRING;
        out->str = jp_string(parser, &out->str_len);
        return out->str != NULL;
    }
    if (c == 't') {
        if (!jp_literal(parser, "true"))
            return false;
        out->kind = OP_PARAM_BOOL;
        out->boolean = true;
        return true;
    }
    if (c == 'f') {
        if (!jp_literal(parser, "false"))
            return false;
        out->kind = OP_PARAM_BOOL;
        out->boolean = false;
        return true;
    }
    if (c == '-' || (c >= '0' && c <= '9')) {
        json_int number;
        if (!jp_number(parser, &number) || !number.is_int) {
            parser->bad = true;
            return false;
        }
        out->kind = OP_PARAM_INT;
        out->num = number.value;
        out->overflow = number.overflow;
        return true;
    }
    parser->bad = true;
    return false;
}

static bool jp_params(json_parser *parser, op_request *request) {
    if (!jp_expect(parser, '{'))
        return false;
    if (jp_at(parser, '}')) {
        ++parser->pos;
        return true;
    }
    for (;;) {
        size_t key_len = 0;
        char *key = jp_string(parser, &key_len);
        if (!key)
            return false;
        if (key_len >= sizeof request->params[0].key) {
            free(key);
            parser->bad = true;
            return false;
        }
        for (size_t i = 0; i < request->param_count; ++i) {
            if (!strcmp(request->params[i].key, key)) {
                free(key);
                parser->bad = true;
                return false;
            }
        }
        if (request->param_count >= WALLET_OPERATOR_MAX_PARAMS || !jp_expect(parser, ':')) {
            free(key);
            if (!parser->bad)
                parser->bad = true;
            return false;
        }
        op_param *param = &request->params[request->param_count];
        memset(param, 0, sizeof *param);
        memcpy(param->key, key, key_len + 1);
        free(key);
        if (!jp_param_value(parser, param))
            return false;
        ++request->param_count;
        if (jp_at(parser, ',')) {
            ++parser->pos;
            continue;
        }
        if (jp_at(parser, '}')) {
            ++parser->pos;
            return true;
        }
        parser->bad = true;
        return false;
    }
}

static bool jp_request(json_parser *parser, op_request *request) {
    memset(request, 0, sizeof *request);
    if (!jp_expect(parser, '{'))
        return false;
    if (jp_at(parser, '}')) {
        ++parser->pos;
        jp_ws(parser);
        return parser->pos == parser->len;
    }
    for (;;) {
        size_t key_len = 0;
        char *key = jp_string(parser, &key_len);
        if (!key)
            return false;
        enum { KEY_ID, KEY_OP, KEY_PROTOCOL, KEY_PARAMS, KEY_UNKNOWN } which = KEY_UNKNOWN;
        if (!strcmp(key, "id"))
            which = KEY_ID;
        else if (!strcmp(key, "op"))
            which = KEY_OP;
        else if (!strcmp(key, "protocol"))
            which = KEY_PROTOCOL;
        else if (!strcmp(key, "params"))
            which = KEY_PARAMS;
        if (!jp_expect(parser, ':')) {
            free(key);
            return false;
        }
        bool ok = true;
        if (which == KEY_UNKNOWN) {
            ok = false;
        } else if (which == KEY_ID || which == KEY_OP) {
            char **slot = which == KEY_ID ? &request->id : &request->op;
            if (*slot)
                ok = false;
            else {
                size_t value_len = 0;
                *slot = jp_string(parser, &value_len);
                ok = *slot != NULL;
            }
        } else if (which == KEY_PROTOCOL) {
            if (request->has_protocol) {
                ok = false;
            } else {
                json_int number;
                ok = jp_number(parser, &number);
                if (ok) {
                    request->protocol = number.value;
                    request->protocol_is_int = number.is_int;
                    request->protocol_overflow = number.overflow;
                    request->has_protocol = true;
                }
            }
        } else {
            if (request->has_params)
                ok = false;
            else {
                request->has_params = true;
                ok = jp_params(parser, request);
            }
        }
        free(key);
        if (!ok) {
            if (!parser->bad)
                parser->bad = true;
            return false;
        }
        if (jp_at(parser, ',')) {
            ++parser->pos;
            continue;
        }
        if (jp_at(parser, '}')) {
            ++parser->pos;
            break;
        }
        parser->bad = true;
        return false;
    }
    jp_ws(parser);
    if (parser->pos != parser->len) {
        parser->bad = true;
        return false;
    }
    return true;
}

static const op_param *find_param(const op_request *request, const char *name) {
    for (size_t i = 0; i < request->param_count; ++i)
        if (!strcmp(request->params[i].key, name))
            return &request->params[i];
    return NULL;
}

/* ---------- shared projections ---------- */

typedef struct {
    char **items;
    size_t len, cap;
} strlist;

static void strlist_free(strlist *list) {
    for (size_t i = 0; i < list->len; ++i)
        free(list->items[i]);
    free(list->items);
    *list = (strlist){0};
}

static bool strlist_push(strlist *list, char *item) {
    if (list->len == list->cap) {
        size_t cap = list->cap ? list->cap * 2 : 16;
        char **items = realloc(list->items, cap * sizeof *items);
        if (!items)
            return false;
        list->items = items;
        list->cap = cap;
    }
    list->items[list->len++] = item;
    return true;
}

static int compare_strings(const void *left, const void *right) {
    const char *const *a = left;
    const char *const *b = right;
    return strcmp(*a, *b);
}

static bool owner_only_dir(int fd) {
    struct stat st;
    return fstat(fd, &st) == 0 && st.st_uid == geteuid() && (st.st_mode & 077u) == 0 &&
           S_ISDIR(st.st_mode);
}

/* Enumerates approved-http/approved-https as exact origin strings. */
static void collect_grants(int directory, strlist *out) {
    static const struct {
        const char *dir;
        const char *scheme;
    } schemes[] = {{"approved-http", "http"}, {"approved-https", "https"}};
    for (size_t s = 0; s < sizeof schemes / sizeof schemes[0]; ++s) {
        int fd = openat(directory, schemes[s].dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0 || !owner_only_dir(fd)) {
            if (fd >= 0)
                close(fd);
            continue;
        }
        DIR *dir = fdopendir(fd);
        if (!dir) {
            close(fd);
            continue;
        }
        struct dirent *entry;
        while ((entry = readdir(dir)) != NULL) {
            if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, ".."))
                continue;
            struct stat st;
            if (fstatat(dirfd(dir), entry->d_name, &st, 0) || !S_ISREG(st.st_mode) ||
                st.st_uid != geteuid() || (st.st_mode & 077u) || st.st_nlink != 1 ||
                st.st_size != 0)
                continue;
            size_t len = strlen(schemes[s].scheme) + 3 + strlen(entry->d_name) + 1;
            char *origin = malloc(len);
            if (!origin)
                continue;
            snprintf(origin, len, "%s://%s", schemes[s].scheme, entry->d_name);
            if (!wallet_origin_valid(origin) || !strlist_push(out, origin))
                free(origin);
        }
        closedir(dir);
    }
    if (out->len > 1)
        qsort(out->items, out->len, sizeof *out->items, compare_strings);
}

static void refresh_tip_cache(wallet_operator_state *state, const wallet_operator_host *host,
                              uint64_t now) {
    if (state->tip_cache_valid && now >= state->tip_cache_ms &&
        now - state->tip_cache_ms < WALLET_OPERATOR_TIP_CACHE_MS)
        return;
    uint64_t height = 0;
    uint8_t id[32] = {0};
    bool ok = host->commands && host->commands->tip &&
              host->commands->tip(host->commands->context, &height, id);
    state->tip_cache_valid = true;
    state->tip_cache_ms = now;
    state->tip_ok = ok;
    if (ok) {
        state->tip_height = height;
        memcpy(state->tip_id, id, sizeof id);
    }
}

static void clear_operator_review(wallet_operator_state *state) {
    memset(&state->operator_request, 0, sizeof state->operator_request);
    wallet_review_clear(&state->operator_review);
    memset(state->operator_ticket, 0, sizeof state->operator_ticket);
    state->operator_deadline_ms = 0;
    state->operator_review_active = false;
}

static void sb_review_output(strbuf *out, bool *first, bool has_sats, uint64_t sats,
                             const uint8_t *script, size_t script_len, bool has_script,
                             int64_t index) {
    if (!*first)
        sb_putc(out, ',');
    *first = false;
    sb_puts(out, "{\"satoshis\":");
    if (has_sats)
        sb_put_sats(out, sats);
    else
        sb_puts(out, "null");
    sb_puts(out, ",\"script_hex\":");
    if (has_script) {
        sb_putc(out, '"');
        if (script_len)
            sb_put_hex(out, script, script_len);
        sb_putc(out, '"');
    } else {
        sb_puts(out, "null");
    }
    sb_puts(out, ",\"index\":");
    sb_put_i64(out, index);
    sb_putc(out, '}');
}

/* kind_override, when set ("send"), replaces the wallet review kind. */
static void build_review_object(strbuf *out, const char *ticket, const char *kind_override,
                                const char *origin, size_t origin_len, const char *source,
                                const wallet_review *review, bool has_expiry,
                                uint64_t expires_at_ms) {
    char kind[16];
    if (kind_override) {
        snprintf(kind, sizeof kind, "%s", kind_override);
    } else {
        const char *name = review->kind == REVIEW_IMPORT        ? "import"
                           : review->kind == REVIEW_PUBLICATION ? "publication"
                           : review->kind == REVIEW_SIGNING     ? "signing"
                                                                : "draft";
        snprintf(kind, sizeof kind, "%s", name);
    }
    char import_hex[65];
    bool has_import = false;
    if (!strcmp(kind, "import") && review->raw_len >= 32) {
        hex_encode(review->raw, 32, import_hex);
        has_import = true;
    }
    sb_puts(out, "{\"ticket\":");
    sb_put_json(out, ticket);
    sb_puts(out, ",\"kind\":");
    sb_put_json(out, kind);
    sb_puts(out, ",\"origin\":");
    sb_put_json_len(out, origin, origin_len);
    sb_puts(out, ",\"source\":");
    sb_put_json(out, source);
    sb_puts(out, ",\"fee_sats\":");
    if (!strcmp(kind, "import") || !strcmp(kind, "publication"))
        sb_puts(out, "null");
    else
        sb_put_sats(out, review->fee);
    sb_puts(out, ",\"no_send\":");
    sb_put_bool(out, review->no_send);
    sb_puts(out, ",\"expires_at_ms\":");
    if (has_expiry)
        sb_put_u64(out, expires_at_ms);
    else
        sb_puts(out, "null");
    sb_puts(out, ",\"outputs\":[");
    bool first = true;
    reader tx = {.rest = slice(review->raw, review->raw_len)};
    if (!strcmp(kind, "import")) {
        take(&tx, 32);
        size_t count = (size_t)read_le(&tx, 2);
        for (size_t i = 0; i < count && !tx.bad; ++i) {
            uint64_t index = read_le(&tx, 4), sats = read_le(&tx, 8);
            bytes script = blob(&tx);
            blob(&tx);
            if (tx.bad)
                break;
            sb_review_output(out, &first, true, sats, script.p, script.n, script.p != NULL,
                             (int64_t)index);
        }
    } else if (strcmp(kind, "publication")) {
        read_le(&tx, 4);
        uint64_t inputs = compact(&tx);
        for (uint64_t i = 0; i < inputs && !tx.bad; ++i) {
            take(&tx, 36);
            field(&tx, BENDBSV_MAX_RAW_BYTES, false);
            take(&tx, 4);
        }
        if (!tx.bad) {
            uint64_t outputs = compact(&tx);
            for (uint64_t i = 0; i < outputs && !tx.bad; ++i) {
                uint64_t sats = read_le(&tx, 8);
                bytes script = field(&tx, BENDBSV_MAX_RAW_BYTES, false);
                if (tx.bad)
                    break;
                sb_review_output(out, &first, true, sats, script.p, script.n, script.p != NULL,
                                 (int64_t)i);
            }
        }
    }
    sb_puts(out, "],\"publications\":[");
    first = true;
    if (!strcmp(kind, "publication")) {
        for (size_t offset = 0; offset + 32 <= review->raw_len; offset += 32) {
            if (!first)
                sb_putc(out, ',');
            first = false;
            sb_putc(out, '"');
            sb_put_display_txid(out, review->raw + offset);
            sb_putc(out, '"');
        }
    } else {
        size_t count = review->publication_count;
        if (count > MAX_SEND_WITH + 1)
            count = MAX_SEND_WITH + 1;
        for (size_t i = 0; i < count; ++i) {
            if (!first)
                sb_putc(out, ',');
            first = false;
            sb_putc(out, '"');
            sb_put_display_txid(out, review->publications[i]);
            sb_putc(out, '"');
        }
    }
    sb_puts(out, "],\"import_txid\":");
    if (has_import)
        sb_put_json(out, import_hex);
    else
        sb_puts(out, "null");
    sb_putc(out, '}');
}

typedef struct {
    bool available;
    uint64_t confirmed, pending, reserved, held, spendable, output_count;
} balances_projection;

/* Reuse funding verification for outputs from the same transaction. */
enum { WALLET_OP_VERIFIED_CACHE = 64 };

typedef struct {
    uint8_t txid[32];
    wallet_funding_status status;
} verified_entry;

typedef struct {
    verified_entry entries[WALLET_OP_VERIFIED_CACHE];
    size_t count;
} verified_cache;

static wallet_funding_status funding_for_row(const wallet_operator_host *host,
                                              const wallet_snapshot *snapshot,
                                              const wallet_output *row, verified_cache *cache) {
    if (host->commands == NULL || row->point.n < 32)
        return FUNDING_UNVERIFIED;
    for (size_t i = 0; i < cache->count; ++i) {
        if (!memcmp(cache->entries[i].txid, row->point.p, 32))
            return cache->entries[i].status;
    }
    wallet_funding_status status =
        native_wallet_funding_status(host->commands, snapshot, slice(row->point.p, 32));
    if (cache->count < WALLET_OP_VERIFIED_CACHE) {
        memcpy(cache->entries[cache->count].txid, row->point.p, 32);
        cache->entries[cache->count].status = status;
        ++cache->count;
    }
    return status;
}

static void compute_balances(const wallet_operator_host *host, balances_projection *balances) {
    memset(balances, 0, sizeof *balances);
    wallet_snapshot snapshot = {0};
    if (!wallet_snapshot_load(host->directory, &snapshot))
        return;
    if (!host->commands || !wallet_reconcile(host->commands, &snapshot)) {
        wallet_snapshot_free(&snapshot);
        return;
    }
    wallet_output *rows = calloc(MAX_OUTPUTS, sizeof *rows);
    if (!rows) {
        wallet_snapshot_free(&snapshot);
        return;
    }
    size_t count = 0;
    bool ok = wallet_outputs(slice(snapshot.state, snapshot.state_len), rows, MAX_OUTPUTS, &count,
                             NULL, (bytes){0});
    if (ok) {
        balances->available = true;
        balances->output_count = count;
        verified_cache cache = {0};
        for (size_t i = 0; i < count; ++i) {
            const wallet_output *row = &rows[i];
            if (row->spending_observed || row->local_status == 2)
                continue;
            else if (row->local_status == 1)
                balances->reserved = saturating_add(balances->reserved, row->satoshis);
            else if (row->held)
                balances->held = saturating_add(balances->held, row->satoshis);
            else {
                wallet_funding_status status = funding_for_row(host, &snapshot, row, &cache);
                if (row->funding_observed || status == FUNDING_CONFIRMED)
                    balances->confirmed = saturating_add(balances->confirmed, row->satoshis);
                else
                    balances->pending = saturating_add(balances->pending, row->satoshis);
                if (status == FUNDING_UNVERIFIED)
                    continue;
                bytes parent = wallet_record(&snapshot, RECORD_OUTBOX, slice(row->point.p, 32));
                bool conflict =
                    parent.p && wallet_conflicting_spend(host->commands, &snapshot, parent,
                                                         slice(row->point.p, 32));
                if (!conflict && native_wallet_output_signable(host->commands, &snapshot, row))
                    balances->spendable = saturating_add(balances->spendable, row->satoshis);
            }
        }
    }
    free(rows);
    wallet_snapshot_free(&snapshot);
}

static void profile_name(const wallet_operator_host *host, const char **ptr, size_t *len) {
    const char *path = host->profile_path ? host->profile_path : "";
    size_t total = strlen(path);
    while (total > 1 && path[total - 1] == '/')
        --total;
    size_t slash = total;
    bool found = false;
    for (size_t i = total; i; --i) {
        if (path[i - 1] == '/') {
            slash = i - 1;
            found = true;
            break;
        }
    }
    if (!found) {
        *ptr = path;
        *len = total;
    } else if (slash + 1 < total) {
        *ptr = path + slash + 1;
        *len = total - slash - 1;
    } else {
        *ptr = path;
        *len = total;
    }
}

static void build_snapshot_result(wallet_operator_state *state, const wallet_operator_host *host,
                                  strbuf *out, bool with_refreshed, uint64_t refreshed_at_ms) {
    uint64_t now = wallet_now_ms();
    if (state->operator_review_active && now >= state->operator_deadline_ms)
        clear_operator_review(state);
    refresh_tip_cache(state, host, now);
    balances_projection balances;
    compute_balances(host, &balances);

    sb_puts(out, "{\"protocol_version\":1,\"instance_id\":");
    sb_put_json(out, state->instance_id);
    sb_puts(out, ",\"generated_at_ms\":");
    sb_put_u64(out, op_epoch_ms());
    const char *name_ptr;
    size_t name_len;
    profile_name(host, &name_ptr, &name_len);
    sb_puts(out, ",\"profile_name\":");
    sb_put_json_bytes_len(out, name_ptr, name_len);
    sb_puts(out, ",\"network\":\"mainnet\",\"wallet_version\":");
    sb_put_json(out, wallet_version_text);
    sb_puts(out, ",\"bridge_version\":");
    sb_put_json(out, bridge_version_text);
    sb_puts(out, ",\"balances\":{\"available\":");
    sb_put_bool(out, balances.available);
    sb_puts(out, ",\"confirmed_sats\":");
    sb_put_sats(out, balances.confirmed);
    sb_puts(out, ",\"pending_sats\":");
    sb_put_sats(out, balances.pending);
    sb_puts(out, ",\"spendable_sats\":");
    sb_put_sats(out, balances.spendable);
    sb_puts(out, ",\"held_sats\":");
    sb_put_sats(out, balances.held);
    sb_puts(out, ",\"reserved_sats\":");
    sb_put_sats(out, balances.reserved);
    sb_puts(out, ",\"output_count\":");
    sb_put_u64(out, balances.output_count);
    sb_puts(out, "},\"health\":{\"tip_height\":");
    if (state->tip_ok)
        sb_put_sats(out, state->tip_height);
    else
        sb_puts(out, "null");
    sb_puts(out, ",\"tip_id\":");
    if (state->tip_ok) {
        sb_putc(out, '"');
        sb_put_hex(out, state->tip_id, sizeof state->tip_id);
        sb_putc(out, '"');
    } else {
        sb_puts(out, "null");
    }
    bool discovery_configured =
        host->discovery_configured && host->discovery_configured(host->context);
    bool discovery_synced = host->discovery_synced && host->discovery_synced(host->context);
    const char *sync_state = !state->tip_ok                             ? "unavailable"
                             : discovery_configured && discovery_synced ? "synced"
                                                                        : "unknown";
    sb_puts(out, ",\"sync_state\":");
    sb_put_json(out, sync_state);
    sb_puts(out, ",\"last_refresh_ms\":");
    if (state->has_last_refresh)
        sb_put_u64(out, state->last_refresh_ms);
    else
        sb_puts(out, "null");
    sb_puts(out, ",\"discovery_configured\":");
    sb_put_bool(out, discovery_configured);
    sb_puts(out, ",\"delivery_configured\":");
    sb_put_bool(out, host->delivery_configured && host->delivery_configured(host->context));
    sb_puts(out, "},\"pending_origins\":[");
    wallet_operator_pending_origin pending[8];
    size_t pending_count = 0;
    if (host->list_pending)
        pending_count =
            host->list_pending(host->context, pending, sizeof pending / sizeof pending[0]);
    if (pending_count > sizeof pending / sizeof pending[0])
        pending_count = sizeof pending / sizeof pending[0];
    for (size_t i = 0; i < pending_count; ++i) {
        if (i)
            sb_putc(out, ',');
        sb_puts(out, "{\"origin\":");
        sb_put_json(out, pending[i].origin);
        sb_puts(out, ",\"expires_at_ms\":");
        sb_put_u64(out, op_deadline_epoch_ms(pending[i].expires_at_ms));
        sb_putc(out, '}');
    }
    /* Reviews are built into a temp buffer first so the grants straight
     * below can be sized against the exact remaining byte budget. */
    strbuf reviews_buf = {0};
    bool first_review = true;
    char ticket[37];
    char origin[WALLET_ORIGIN_MAX + 1];
    wallet_review review = {0};
    uint64_t deadline = 0;
    if (host->get_dapp_review &&
        host->get_dapp_review(host->context, ticket, origin, &review, &deadline) &&
        deadline > now) {
        build_review_object(&reviews_buf, ticket, NULL, origin, strlen(origin), "dapp", &review,
                            true, op_deadline_epoch_ms(deadline));
        first_review = false;
    }
    wallet_review_clear(&review);
    if (state->operator_review_active) {
        if (!first_review)
            sb_putc(&reviews_buf, ',');
        build_review_object(&reviews_buf, state->operator_ticket, "send", "operator:local",
                            strlen("operator:local"), "operator", &state->operator_review, true,
                            op_deadline_epoch_ms(state->operator_deadline_ms));
    }
    sb_puts(out, "],\"grants\":[");
    strlist grants = {0};
    collect_grants(host->directory, &grants);
    {
        /* Paged by byte budget: emit grants until the next one would push
         * the result over budget, then say so explicitly. The full list
         * remains available through the paged grants operation. */
        const size_t reserve = reviews_buf.len + 256;
        bool grants_truncated = false;
        size_t emitted = 0;
        for (size_t i = 0; i < grants.len; ++i) {
            strbuf one = {0};
            sb_put_json(&one, grants.items[i]);
            size_t need = one.len + (emitted ? 1 : 0);
            if (out->len + need + reserve > WALLET_OPERATOR_RESULT_BUDGET) {
                grants_truncated = true;
                sb_free(&one);
                break;
            }
            if (emitted)
                sb_putc(out, ',');
            if (one.buf)
                sb_putn(out, one.buf, one.len);
            sb_free(&one);
            ++emitted;
        }
        sb_puts(out, "],\"grants_total\":");
        sb_put_u64(out, grants.len);
        sb_puts(out, ",\"grants_truncated\":");
        sb_put_bool(out, grants_truncated);
    }
    strlist_free(&grants);
    sb_puts(out, ",\"reviews\":[");
    if (reviews_buf.buf)
        sb_putn(out, reviews_buf.buf, reviews_buf.len);
    sb_free(&reviews_buf);
    sb_putc(out, ']');
    if (with_refreshed) {
        sb_puts(out, ",\"refreshed_at_ms\":");
        sb_put_u64(out, refreshed_at_ms);
    }
    sb_putc(out, '}');
}

/* ---------- history projection ---------- */

typedef struct {
    char id[176];
    const char *kind;
    char txid[65];
    bool has_txid;
    int64_t vout;
    char status[16];
    bool has_sats;
    uint64_t sats;
    bool has_script;
    const uint8_t *script;
    size_t script_len;
    bool has_basket;
    const uint8_t *basket;
    size_t basket_len;
    bool available, held;
    uint32_t attempts;
    bool has_retry;
    uint64_t retry_at;
    bool has_origin;
    const uint8_t *origin;
    size_t origin_len;
    bool has_fee;
    uint64_t fee;
} hist_entry;

typedef struct {
    strbuf entries;
    bool first;
    bool budget_truncated;
    uint64_t filtered_total, offset, limit;
    const char *status_filter;
    size_t status_len;
    const char *txid_filter;
    size_t txid_len;
} hist_sink;

static bool contains_ci(const char *haystack, const char *needle, size_t needle_len) {
    if (!needle_len)
        return true;
    size_t haystack_len = strlen(haystack);
    if (needle_len > haystack_len)
        return false;
    for (size_t i = 0; i + needle_len <= haystack_len; ++i) {
        bool match = true;
        for (size_t j = 0; j < needle_len; ++j) {
            char a = haystack[i + j], b = needle[j];
            if (a >= 'A' && a <= 'Z')
                a = (char)(a - 'A' + 'a');
            if (b >= 'A' && b <= 'Z')
                b = (char)(b - 'A' + 'a');
            if (a != b) {
                match = false;
                break;
            }
        }
        if (match)
            return true;
    }
    return false;
}

static void sb_history_entry(strbuf *out, const hist_entry *entry) {
    sb_puts(out, "{\"id\":");
    sb_put_json(out, entry->id);
    sb_puts(out, ",\"kind\":");
    sb_put_json(out, entry->kind);
    sb_puts(out, ",\"txid\":");
    sb_put_json(out, entry->has_txid ? entry->txid : NULL);
    sb_puts(out, ",\"vout\":");
    sb_put_i64(out, entry->vout);
    sb_puts(out, ",\"status\":");
    sb_put_json(out, entry->status);
    sb_puts(out, ",\"satoshis\":");
    if (entry->has_sats)
        sb_put_sats(out, entry->sats);
    else
        sb_puts(out, "null");
    sb_puts(out, ",\"script_hex\":");
    if (entry->has_script) {
        sb_putc(out, '"');
        if (entry->script_len)
            sb_put_hex(out, entry->script, entry->script_len);
        sb_putc(out, '"');
    } else {
        sb_puts(out, "null");
    }
    sb_puts(out, ",\"basket\":");
    if (entry->has_basket)
        sb_put_json_bytes_len(out, (const char *)entry->basket, entry->basket_len);
    else
        sb_puts(out, "null");
    sb_puts(out, ",\"available\":");
    sb_put_bool(out, entry->available);
    sb_puts(out, ",\"held\":");
    sb_put_bool(out, entry->held);
    sb_puts(out, ",\"attempts\":");
    sb_put_u64(out, entry->attempts);
    sb_puts(out, ",\"retry_at_unix\":");
    if (entry->has_retry)
        sb_put_u64(out, entry->retry_at);
    else
        sb_puts(out, "null");
    sb_puts(out, ",\"time_unix\":null,\"origin\":");
    if (entry->has_origin)
        sb_put_json_bytes_len(out, (const char *)entry->origin, entry->origin_len);
    else
        sb_puts(out, "null");
    sb_puts(out, ",\"fee_sats\":");
    if (entry->has_fee)
        sb_put_sats(out, entry->fee);
    else
        sb_puts(out, "null");
    sb_putc(out, '}');
}

static void hist_consider(hist_sink *sink, const hist_entry *entry) {
    if (sink->status_len && (strlen(entry->status) != sink->status_len ||
                             memcmp(entry->status, sink->status_filter, sink->status_len)))
        return;
    if (sink->txid_len &&
        (!entry->has_txid || !contains_ci(entry->txid, sink->txid_filter, sink->txid_len)))
        return;
    uint64_t index = sink->filtered_total++;
    if (index < sink->offset || index - sink->offset >= sink->limit || sink->budget_truncated)
        return;
    /* Byte budget: serialize into a temp first so an oversized entry
     * (e.g. a very large locking script) truncates the page explicitly
     * instead of overflowing the response frame cap. */
    strbuf one = {0};
    sb_history_entry(&one, entry);
    size_t need = one.len + (!sink->first ? 1 : 0);
    if (sink->entries.len + need + 256 > WALLET_OPERATOR_RESULT_BUDGET) {
        sink->budget_truncated = true;
        sb_free(&one);
        return;
    }
    if (!sink->first)
        sb_putc(&sink->entries, ',');
    sink->first = false;
    if (one.buf)
        sb_putn(&sink->entries, one.buf, one.len);
    sb_free(&one);
}

/* Parses a RECORD_PENDING record (origin blob, fee, proofs, input kinds). */
static void parse_pending_meta(bytes data, const uint8_t **origin, size_t *origin_len,
                               bool *has_fee, uint64_t *fee, bool *held) {
    *origin = NULL;
    *origin_len = 0;
    *has_fee = false;
    *fee = 0;
    *held = false;
    reader r = {.rest = data};
    bytes name = blob(&r);
    uint64_t amount = read_le(&r, 8);
    bytes proof = take(&r, (size_t)read_le(&r, 4));
    size_t inputs = (size_t)read_le(&r, 2);
    if (r.bad || proof.n > BENDBSV_MAX_RECEIPT_BYTES || inputs > BENDBSV_MAX_BUILD_SOURCES)
        return;
    for (size_t i = 0; i < inputs && !r.bad; ++i) {
        read_le(&r, 1);
        read_le(&r, 4);
        read_le(&r, 4);
    }
    if (r.bad)
        return;
    *origin = name.p;
    *origin_len = name.n;
    *has_fee = true;
    *fee = amount;
    if (r.rest.n)
        *held = read_le(&r, 1) == 1;
}

/* ---------- operation handlers ---------- */

static bool no_params(const op_request *request, const char **code, const char **message) {
    if (request->param_count) {
        *code = "invalid_argument";
        *message = "This operation takes no params.";
        return false;
    }
    return true;
}

static bool required_string(const op_request *request, const char *name, const op_param **out,
                            const char **code, const char **message) {
    const op_param *param = find_param(request, name);
    if (!param || param->kind != OP_PARAM_STRING) {
        *code = "invalid_argument";
        *message = "A string param is required.";
        return false;
    }
    *out = param;
    return true;
}

static bool handle_hello(const op_request *request, wallet_operator_state *state, strbuf *result,
                         const char **code, const char **message) {
    if (!no_params(request, code, message))
        return false;
    static const char *capabilities[] = {
        "hello",  "snapshot",    "refresh",        "history",       "grants",     "grant",
        "revoke", "deny_origin", "approve_review", "reject_review", "send_draft", "send_result",
        "shutdown"};
    sb_puts(result, "{\"protocol_version\":1,\"instance_id\":");
    sb_put_json(result, state->instance_id);
    sb_puts(result, ",\"wallet_version\":");
    sb_put_json(result, wallet_version_text);
    sb_puts(result, ",\"bridge_version\":");
    sb_put_json(result, bridge_version_text);
    sb_puts(result, ",\"network\":\"mainnet\",\"capabilities\":[");
    for (size_t i = 0; i < sizeof capabilities / sizeof capabilities[0]; ++i) {
        if (i)
            sb_putc(result, ',');
        sb_put_json(result, capabilities[i]);
    }
    sb_puts(result, "]}");
    return true;
}

static bool handle_snapshot(const op_request *request, wallet_operator_state *state,
                            const wallet_operator_host *host, strbuf *result, const char **code,
                            const char **message) {
    if (!no_params(request, code, message))
        return false;
    build_snapshot_result(state, host, result, false, 0);
    return true;
}

static bool handle_refresh(const op_request *request, wallet_operator_state *state,
                           const wallet_operator_host *host, strbuf *result, const char **code,
                           const char **message) {
    if (!no_params(request, code, message))
        return false;
    if (!host->commands) {
        *code = "wallet_error";
        *message = "The native wallet is unavailable.";
        return false;
    }
    wallet_snapshot snapshot = {0};
    if (!wallet_snapshot_load(host->directory, &snapshot)) {
        *code = "wallet_error";
        *message = "Could not load wallet state for refresh.";
        return false;
    }
    snapshot.dirty = false;
    bool ok = wallet_reconcile(host->commands, &snapshot) &&
              wallet_snapshot_commit(host->directory, &snapshot);
    wallet_snapshot_free(&snapshot);
    if (!ok) {
        *code = "wallet_error";
        *message = "Could not reconcile wallet observations with the canonical archive.";
        return false;
    }
    if (host->nudge_discovery)
        host->nudge_discovery(host->context);
    uint64_t now = op_epoch_ms();
    state->last_refresh_ms = now;
    state->has_last_refresh = true;
    build_snapshot_result(state, host, result, true, now);
    return true;
}

static bool handle_grants_list(const op_request *request, const wallet_operator_host *host,
                               strbuf *result, const char **code, const char **message) {
    /* Paged grants (P2 fix): offset/limit params plus the shared byte
     * budget, so arbitrarily many saved origins can never overflow the
     * response frame. `truncated` means more grants exist beyond this
     * page (by offset/limit or by the byte budget). */
    uint64_t offset = 0, limit = 200;
    const op_param *param;
    if ((param = find_param(request, "offset")) != NULL) {
        if (param->kind != OP_PARAM_INT || param->overflow || param->num < 0) {
            *code = "invalid_argument";
            *message = "offset must be a non-negative integer.";
            return false;
        }
        offset = (uint64_t)param->num;
    }
    if ((param = find_param(request, "limit")) != NULL) {
        if (param->kind != OP_PARAM_INT) {
            *code = "invalid_argument";
            *message = "limit must be an integer.";
            return false;
        }
        int64_t value = param->num;
        if (param->overflow)
            value = INT64_MAX;
        limit = value < 1 ? 1 : value > 500 ? 500 : (uint64_t)value;
    }
    strlist grants = {0};
    collect_grants(host->directory, &grants);
    sb_puts(result, "{\"grants\":[");
    uint64_t emitted = 0;
    bool truncated = false;
    for (uint64_t i = offset; i < grants.len && emitted < limit; ++i) {
        strbuf one = {0};
        sb_put_json(&one, grants.items[i]);
        size_t need = one.len + (emitted ? 1 : 0);
        if (result->len + need + 256 > WALLET_OPERATOR_RESULT_BUDGET) {
            truncated = true;
            sb_free(&one);
            break;
        }
        if (emitted)
            sb_putc(result, ',');
        if (one.buf)
            sb_putn(result, one.buf, one.len);
        sb_free(&one);
        ++emitted;
    }
    if (offset + emitted < grants.len)
        truncated = true;
    sb_puts(result, "],\"total\":");
    sb_put_u64(result, grants.len);
    sb_puts(result, ",\"offset\":");
    sb_put_u64(result, offset);
    sb_puts(result, ",\"limit\":");
    sb_put_u64(result, limit);
    sb_puts(result, ",\"truncated\":");
    sb_put_bool(result, truncated);
    sb_putc(result, '}');
    strlist_free(&grants);
    return true;
}

static bool handle_history(const op_request *request, const wallet_operator_host *host,
                           strbuf *result, const char **code, const char **message) {
    uint64_t offset = 0, limit = 50;
    const char *status_filter = "";
    size_t status_len = 0;
    const char *txid_filter = "";
    size_t txid_len = 0;
    const op_param *param;
    if ((param = find_param(request, "offset")) != NULL) {
        if (param->kind != OP_PARAM_INT || param->overflow || param->num < 0) {
            *code = "invalid_argument";
            *message = "offset must be a non-negative integer.";
            return false;
        }
        offset = (uint64_t)param->num;
    }
    if ((param = find_param(request, "limit")) != NULL) {
        if (param->kind != OP_PARAM_INT) {
            *code = "invalid_argument";
            *message = "limit must be an integer.";
            return false;
        }
        int64_t value = param->num;
        if (param->overflow)
            value = INT64_MAX;
        limit = value < 1 ? 1 : value > 200 ? 200 : (uint64_t)value;
    }
    if ((param = find_param(request, "status")) != NULL) {
        if (param->kind != OP_PARAM_STRING) {
            *code = "invalid_argument";
            *message = "status must be a string.";
            return false;
        }
        status_filter = param->str;
        status_len = param->str_len;
    }
    if ((param = find_param(request, "txid")) != NULL) {
        if (param->kind != OP_PARAM_STRING) {
            *code = "invalid_argument";
            *message = "txid must be a string.";
            return false;
        }
        txid_filter = param->str;
        txid_len = param->str_len;
    }

    wallet_snapshot snapshot = {0};
    if (!wallet_snapshot_load(host->directory, &snapshot)) {
        *code = "wallet_error";
        *message = "Could not load wallet state.";
        return false;
    }
    if (!host->commands || !wallet_reconcile(host->commands, &snapshot)) {
        wallet_snapshot_free(&snapshot);
        *code = "wallet_error";
        *message = "Could not reconcile wallet observations with the canonical archive.";
        return false;
    }
    hist_sink sink = {.first = true,
                      .offset = offset,
                      .limit = limit,
                      .status_filter = status_filter,
                      .status_len = status_len,
                      .txid_filter = txid_filter,
                      .txid_len = txid_len};
    sb_putc(&sink.entries, '[');
    size_t generated = 0;
    bool truncated = false, stop = false;

    /* 1. Outbox records, in record order. */
    reader records = {.rest = slice(snapshot.records, snapshot.records_len)};
    while (records.rest.n && !records.bad && !stop) {
        uint8_t type;
        bytes txid;
        bytes raw = wallet_record_next(&records, &type, &txid);
        (void)raw;
        if (records.bad || type != RECORD_OUTBOX || txid.n != 32)
            continue;
        if (generated >= WALLET_OPERATOR_HISTORY_CAP) {
            truncated = true;
            stop = true;
            break;
        }
        ++generated;
        hist_entry entry = {0};
        entry.kind = "outbox";
        char display[65];
        for (size_t i = 0; i < 32; ++i)
            snprintf(display + 2 * i, 3, "%02x", txid.p[31 - i]);
        snprintf(entry.txid, sizeof entry.txid, "%s", display);
        entry.has_txid = true;
        snprintf(entry.id, sizeof entry.id, "outbox:%s", display);
        entry.vout = -1;
        bytes held_record = wallet_record(&snapshot, RECORD_HELD_OWNER, txid);
        entry.held = held_record.p != NULL;
        if (entry.held) {
            entry.has_origin = true;
            entry.origin = held_record.p;
            entry.origin_len = held_record.n;
        }
        wallet_delivery_state delivery = {0};
        bool has_delivery = wallet_delivery_state_get(&snapshot, txid, &delivery);
        const char *status = "queued";
        if (entry.held)
            status = "held";
        else if (has_delivery && delivery.status == WALLET_DELIVERY_DELIVERED)
            status = "submitted";
        else if (has_delivery && delivery.attempts > 0)
            status = "retrying";
        snprintf(entry.status, sizeof entry.status, "%s", status);
        entry.attempts = has_delivery ? delivery.attempts : 0;
        entry.has_retry = has_delivery && delivery.retry_at > 0;
        entry.retry_at = delivery.retry_at;
        hist_consider(&sink, &entry);
    }

    /* 2. Pending drafts, in record order. */
    if (!stop) {
        reader pending_records = {.rest = slice(snapshot.records, snapshot.records_len)};
        while (pending_records.rest.n && !pending_records.bad && !stop) {
            uint8_t type;
            bytes reference;
            bytes data = wallet_record_next(&pending_records, &type, &reference);
            if (pending_records.bad || type != RECORD_PENDING)
                continue;
            if (generated >= WALLET_OPERATOR_HISTORY_CAP) {
                truncated = true;
                stop = true;
                break;
            }
            ++generated;
            hist_entry entry = {0};
            entry.kind = "draft";
            char hex[65];
            size_t hex_len = reference.n < 32 ? reference.n : 32;
            hex_encode(reference.p, hex_len, hex);
            snprintf(entry.id, sizeof entry.id, "draft:%s", hex);
            entry.vout = -1;
            snprintf(entry.status, sizeof entry.status, "draft");
            const uint8_t *origin;
            size_t origin_len;
            bool has_origin, has_fee, held;
            uint64_t fee;
            parse_pending_meta(data, &origin, &origin_len, &has_fee, &fee, &held);
            has_origin = origin != NULL;
            entry.has_origin = has_origin;
            entry.origin = origin;
            entry.origin_len = origin_len;
            entry.has_fee = has_fee;
            entry.fee = fee;
            entry.held = held;
            hist_consider(&sink, &entry);
        }
    }

    /* 3. Tracked outputs, in state order. */
    if (!stop) {
        wallet_output *rows = calloc(MAX_OUTPUTS, sizeof *rows);
        size_t count = 0;
        bool parsed = rows && wallet_outputs(slice(snapshot.state, snapshot.state_len), rows,
                                             MAX_OUTPUTS, &count, NULL, (bytes){0});
        if (parsed) {
            verified_cache cache = {0};
            for (size_t i = 0; i < count && !stop; ++i) {
                if (generated >= WALLET_OPERATOR_HISTORY_CAP) {
                    truncated = true;
                    stop = true;
                    break;
                }
                ++generated;
                const wallet_output *row = &rows[i];
                hist_entry entry = {0};
                entry.kind = "output";
                entry.has_txid = row->point.n >= 36;
                if (entry.has_txid) {
                    char display[65];
                    for (size_t j = 0; j < 32; ++j)
                        snprintf(display + 2 * j, 3, "%02x", row->point.p[31 - j]);
                    snprintf(entry.txid, sizeof entry.txid, "%s", display);
                    reader index = {.rest = slice(row->point.p + 32, 4)};
                    entry.vout = (int64_t)read_le(&index, 4);
                    snprintf(entry.id, sizeof entry.id, "output:%s.%lld", display,
                             (long long)entry.vout);
                } else {
                    snprintf(entry.id, sizeof entry.id, "output:%zu", i);
                    entry.vout = -1;
                }
                const char *status = "pending";
                if (row->spending_observed || row->local_status == 2)
                    status = "spent";
                else if (row->local_status == 1)
                    status = "reserved";
                else if (row->held)
                    status = "held";
                else if (row->funding_observed ||
                         funding_for_row(host, &snapshot, row, &cache) == FUNDING_CONFIRMED)
                    status = "confirmed";
                snprintf(entry.status, sizeof entry.status, "%s", status);
                entry.has_sats = true;
                entry.sats = row->satoshis;
                entry.has_script = row->script.p != NULL;
                entry.script = row->script.p;
                entry.script_len = row->script.n;
                entry.has_basket = row->basket.p != NULL;
                entry.basket = row->basket.p;
                entry.basket_len = row->basket.n;
                entry.available = row->available;
                entry.held = row->held;
                hist_consider(&sink, &entry);
            }
        }
        free(rows);
    }

    wallet_snapshot_free(&snapshot);
    sb_putc(&sink.entries, ']');
    sb_puts(result, "{\"total\":");
    sb_put_u64(result, sink.filtered_total);
    sb_puts(result, ",\"offset\":");
    sb_put_u64(result, offset);
    sb_puts(result, ",\"limit\":");
    sb_put_u64(result, limit);
    sb_puts(result, ",\"truncated\":");
    sb_put_bool(result, truncated || sink.budget_truncated);
    sb_puts(result, ",\"entries\":");
    if (sink.entries.buf)
        sb_putn(result, sink.entries.buf, sink.entries.len);
    sb_putc(result, '}');
    sb_free(&sink.entries);
    return true;
}

static bool handle_grant_revoke(const op_request *request, const wallet_operator_host *host,
                                bool allow, strbuf *result, const char **code,
                                const char **message) {
    const op_param *origin;
    if (!required_string(request, "origin", &origin, code, message))
        return false;
    if (!wallet_origin_valid(origin->str)) {
        *code = "invalid_argument";
        *message = "Origin is not valid.";
        return false;
    }
    if (!host->change_approval) {
        *code = "io";
        *message = "The grant store is unavailable.";
        return false;
    }
    errno = 0;
    if (host->change_approval(host->context, origin->str, allow)) {
        *code = errno == EINVAL ? "invalid_argument" : "io";
        *message = "Could not update the saved grant.";
        return false;
    }
    sb_puts(result, "{\"origin\":");
    sb_put_json(result, origin->str);
    sb_puts(result, allow ? ",\"granted\":true}" : ",\"revoked\":true}");
    return true;
}

static bool handle_deny_origin(const op_request *request, const wallet_operator_host *host,
                               strbuf *result, const char **code, const char **message) {
    const op_param *origin;
    if (!required_string(request, "origin", &origin, code, message))
        return false;
    if (!wallet_origin_valid(origin->str)) {
        *code = "invalid_argument";
        *message = "Origin is not valid.";
        return false;
    }
    if (!host->deny_origin || !host->deny_origin(host->context, origin->str)) {
        *code = "not_pending";
        *message = "No connection request is pending for this origin.";
        return false;
    }
    sb_puts(result, "{\"origin\":");
    sb_put_json(result, origin->str);
    sb_puts(result, ",\"denied\":true}");
    return true;
}

static bool check_ticket_param(const op_request *request, const op_param **out, const char **code,
                               const char **message) {
    return required_string(request, "ticket", out, code, message);
}

static void build_decision_result(strbuf *result, const char *ticket, const char *target,
                                  const char *txid) {
    sb_puts(result, "{\"ticket\":");
    sb_put_json(result, ticket);
    sb_puts(result, ",\"target\":");
    sb_put_json(result, target);
    sb_puts(result, ",\"decision_recorded\":true,\"txid\":");
    sb_put_json(result, txid);
    sb_putc(result, '}');
}

static bool handle_send_result(const op_request *request, const wallet_operator_host *host,
                               strbuf *result, const char **code, const char **message) {
    const op_param *ticket;
    if (!check_ticket_param(request, &ticket, code, message))
        return false;
    uint8_t nonce[sizeof(((wallet_review *)0)->nonce)];
    if (ticket->str_len != 2 * sizeof nonce || strspn(ticket->str, "0123456789abcdef") != ticket->str_len) {
        *code = "invalid_argument";
        *message = "A local send ticket must be 36 lowercase hex characters.";
        return false;
    }
    for (size_t i = 0; i < sizeof nonce; ++i)
        nonce[i] = (uint8_t)(16 * hex_value(ticket->str[2 * i]) + hex_value(ticket->str[2 * i + 1]));

    wallet_snapshot snapshot = {0};
    if (!wallet_snapshot_load(host->directory, &snapshot)) {
        *code = "wallet_error";
        *message = "Could not load the local send result.";
        return false;
    }
    bytes txid = wallet_record(&snapshot, RECORD_OPERATOR_SEND, slice(nonce, sizeof nonce));
    if (txid.n == 32) {
        char display[65];
        for (size_t i = 0; i < txid.n; ++i)
            snprintf(display + 2 * i, 3, "%02x", txid.p[31 - i]);
        build_decision_result(result, ticket->str, "operator", display);
    } else {
        sb_puts(result, "{\"ticket\":");
        sb_put_json(result, ticket->str);
        sb_puts(result, ",\"target\":\"operator\",\"decision_recorded\":false,\"txid\":null}");
    }
    wallet_snapshot_free(&snapshot);
    return true;
}

static bool handle_review_decision(const op_request *request, wallet_operator_state *state,
                                   const wallet_operator_host *host, bool confirm, strbuf *result,
                                   const char **code, const char **message) {
    const op_param *ticket_param;
    if (!check_ticket_param(request, &ticket_param, code, message))
        return false;
    const char *ticket = ticket_param->str;
    uint64_t now = wallet_now_ms();
    if (state->operator_review_active && !strcmp(ticket, state->operator_ticket)) {
        if (now >= state->operator_deadline_ms) {
            clear_operator_review(state);
            *code = "stale_review";
            *message = "The review has expired.";
            return false;
        }
        if (!confirm) {
            char ticket_copy[37];
            snprintf(ticket_copy, sizeof ticket_copy, "%s", ticket);
            clear_operator_review(state);
            build_decision_result(result, ticket_copy, "operator", NULL);
            return true;
        }
        if (!host->commands) {
            *code = "wallet_error";
            *message = "The native wallet is unavailable.";
            return false;
        }
        wallet_request *request_copy = malloc(sizeof *request_copy);
        wallet_review *review_copy = malloc(sizeof *review_copy);
        uint8_t *reply_bytes = calloc(1, WALLET_OPERATOR_REPLY_CAP);
        if (!request_copy || !review_copy || !reply_bytes) {
            free(request_copy);
            free(review_copy);
            free(reply_bytes);
            *code = "io";
            *message = "Could not allocate the approved send.";
            return false;
        }
        *request_copy = state->operator_request;
        memset(review_copy, 0, sizeof *review_copy);
        if (!wallet_review_copy(review_copy, &state->operator_review)) {
            free(request_copy);
            free(review_copy);
            free(reply_bytes);
            *code = "io";
            *message = "Could not allocate the approved send.";
            return false;
        }
        char ticket_copy[37];
        snprintf(ticket_copy, sizeof ticket_copy, "%s", ticket);
        /* One-shot: the slot is cleared before the signed call runs. */
        clear_operator_review(state);
        writer reply = {.p = reply_bytes, .cap = WALLET_OPERATOR_REPLY_CAP};
        const char *error = NULL;
        int rc =
            native_wallet_call(host->commands, request_copy, true, &reply, review_copy, &error);
        char txid[65];
        bool has_txid = false;
        if (!rc && reply.n >= 33 && reply_bytes[0] == 1) {
            hex_encode(reply_bytes + 1, 32, txid);
            has_txid = true;
        }
        wallet_review_clear(review_copy);
        free(request_copy);
        free(review_copy);
        free(reply_bytes);
        if (rc) {
            *code = rc == 7 ? "insufficient_funds" : "wallet_error";
            *message = error ? error : "The approved send failed.";
            return false;
        }
        build_decision_result(result, ticket_copy, "operator", has_txid ? txid : NULL);
        return true;
    }
    if (host->dapp_decide && host->dapp_decide(host->context, ticket, confirm)) {
        build_decision_result(result, ticket, "dapp", NULL);
        return true;
    }
    *code = "stale_review";
    *message = "The ticket is unknown, expired, or already decided.";
    return false;
}

static bool handle_send_draft(const op_request *request, wallet_operator_state *state,
                              const wallet_operator_host *host, strbuf *result, const char **code,
                              const char **message) {
    const op_param *script_param, *amount_param;
    if (!required_string(request, "script_hex", &script_param, code, message))
        return false;
    if (!required_string(request, "amount_sats", &amount_param, code, message)) {
        *message = "An amount_sats string param is required.";
        return false;
    }
    uint8_t *script = NULL;
    size_t script_len = 0;
    if (script_param->str_len > BENDBSV_MAX_DATA_BYTES * 2 ||
        !decode_hex(script_param->str, script_param->str_len, &script, &script_len) ||
        script_len > BENDBSV_MAX_DATA_BYTES) {
        free(script);
        *code = "invalid_argument";
        *message = "script_hex must be non-empty even hex within the data limit.";
        return false;
    }
    uint64_t amount = 0;
    if (!parse_sats(amount_param->str, amount_param->str_len, &amount) || !amount) {
        free(script);
        *code = "invalid_argument";
        *message = "amount_sats must be a positive decimal string within the money limit.";
        return false;
    }
    if (!host->commands) {
        free(script);
        *code = "wallet_error";
        *message = "The native wallet is unavailable.";
        return false;
    }
    wallet_request *wallet_req = calloc(1, sizeof *wallet_req);
    if (!wallet_req) {
        free(script);
        *code = "io";
        *message = "Could not allocate the send draft.";
        return false;
    }
    /* Dedicated local source identity. "operator:local" can never be a web
     * origin (wallet_origin_valid requires an http/https origin), so no
     * dApp string can collide with or forge this source. */
    strcpy(wallet_req->method, "createAction");
    strcpy(wallet_req->origin, WALLET_OPERATOR_ORIGIN);
    writer body = {.p = wallet_req->body, .cap = sizeof wallet_req->body};
    put_field(&body, slice("Operator send", sizeof "Operator send" - 1));
    varint(&body, UINT64_MAX); /* optional-missing proof */
    varint(&body, 0);          /* required inputs */
    varint(&body, 1);          /* recipients */
    put_field(&body, slice(script, script_len));
    varint(&body, amount);
    put_field(&body, slice("Operator payment", sizeof "Operator payment" - 1));
    varint(&body, UINT64_MAX); /* basket missing */
    varint(&body, UINT64_MAX); /* instructions missing */
    varint(&body, 0);          /* tags empty */
    varint(&body, UINT64_MAX); /* locktime */
    varint(&body, 1);          /* version */
    varint(&body, 0);          /* skip_empty */
    le(&body, 1, 1);           /* options present */
    le(&body, 1, 1);           /* process */
    le(&body, 0, 1);           /* delayed */
    le(&body, 255, 1);
    varint(&body, 0); /* skip_empty */
    le(&body, 0, 1);  /* only (txid only) */
    le(&body, 0, 1);  /* noSend */
    varint(&body, UINT64_MAX); /* noSendChange absent when noSend is false */
    varint(&body, 0); /* empty publication batch */
    le(&body, 0, 1);  /* randomize */
    if (body.bad) {
        free(wallet_req);
        free(script);
        *code = "invalid_argument";
        *message = "The send draft body is too large.";
        return false;
    }
    wallet_req->body_len = body.n;

    wallet_review review = {0};
    if (!wallet_random(review.nonce, sizeof review.nonce)) {
        free(wallet_req);
        free(script);
        *code = "io";
        *message = "Desktop entropy is unavailable.";
        return false;
    }
    uint8_t *reply_bytes = calloc(1, 4096);
    if (!reply_bytes) {
        free(wallet_req);
        free(script);
        *code = "io";
        *message = "Could not allocate the send draft.";
        return false;
    }
    writer reply = {.p = reply_bytes, .cap = 4096};
    const char *error = NULL;
    int rc = native_wallet_call(host->commands, wallet_req, false, &reply, &review, &error);
    free(reply_bytes);
    if (rc != WALLET_NEEDS_REVIEW) {
        wallet_review_clear(&review);
        free(wallet_req);
        free(script);
        *code = rc == 7 ? "insufficient_funds" : rc == 6 ? "invalid_argument" : "wallet_error";
        *message = error ? error : "The native wallet could not draft the send.";
        return false;
    }
    /* The unapproved path returns before any state commit, so rejecting
     * this review leaves the wallet unchanged. A new draft supersedes any
     * earlier operator review (its ticket becomes stale). */
    clear_operator_review(state);
    state->operator_request = *wallet_req;
    state->operator_review = review;
    for (size_t i = 0; i < sizeof review.nonce; ++i)
        snprintf(state->operator_ticket + 2 * i, 3, "%02x", review.nonce[i]);
    state->operator_deadline_ms = wallet_now_ms() + WALLET_OPERATOR_REVIEW_MS;
    state->operator_review_active = true;
    free(wallet_req);
    free(script);
    build_review_object(result, state->operator_ticket, "send", "operator:local",
                        strlen("operator:local"), "operator", &state->operator_review, true,
                        op_deadline_epoch_ms(state->operator_deadline_ms));
    return true;
}

static bool dispatch_op(wallet_operator_state *state, const wallet_operator_host *host,
                        const op_request *request, strbuf *result, const char **code,
                        const char **message) {
    const char *op = request->op;
    if (!strcmp(op, "hello"))
        return handle_hello(request, state, result, code, message);
    if (!strcmp(op, "snapshot"))
        return handle_snapshot(request, state, host, result, code, message);
    if (!strcmp(op, "refresh"))
        return handle_refresh(request, state, host, result, code, message);
    if (!strcmp(op, "history"))
        return handle_history(request, host, result, code, message);
    if (!strcmp(op, "grants"))
        return handle_grants_list(request, host, result, code, message);
    if (!strcmp(op, "grant"))
        return handle_grant_revoke(request, host, true, result, code, message);
    if (!strcmp(op, "revoke"))
        return handle_grant_revoke(request, host, false, result, code, message);
    if (!strcmp(op, "deny_origin"))
        return handle_deny_origin(request, host, result, code, message);
    if (!strcmp(op, "approve_review"))
        return handle_review_decision(request, state, host, true, result, code, message);
    if (!strcmp(op, "reject_review"))
        return handle_review_decision(request, state, host, false, result, code, message);
    if (!strcmp(op, "send_draft"))
        return handle_send_draft(request, state, host, result, code, message);
    if (!strcmp(op, "send_result"))
        return handle_send_result(request, host, result, code, message);
    if (!strcmp(op, "shutdown")) {
        if (!no_params(request, code, message))
            return false;
        sb_puts(result, "{\"shutdown\":true}");
        state->shutdown_requested = true;
        return true;
    }
    *code = "unknown_op";
    *message = "The operation is not supported by this bridge.";
    return false;
}

static void operator_process_line(wallet_operator_state *state, const wallet_operator_host *host,
                                  const char *line, size_t len) {
    json_parser parser = {.p = line, .len = len};
    op_request request;
    bool parsed = jp_request(&parser, &request);
    bool valid_id = request.id && request.id[0] && strlen(request.id) <= WALLET_OPERATOR_MAX_ID;
    if (!parsed) {
        reply_error(valid_id ? request.id : NULL, "malformed", "Request frame is malformed.");
        op_request_free(&request);
        return;
    }
    if (!valid_id) {
        reply_error(NULL, "malformed", "Request id must be 1 to 128 UTF-8 bytes.");
        op_request_free(&request);
        return;
    }
    if (!request.op) {
        reply_error(request.id, "malformed", "Request op is required.");
        op_request_free(&request);
        return;
    }
    if (!request.has_protocol || !request.protocol_is_int) {
        reply_error(request.id, "malformed", "Request protocol must be the integer 1.");
        op_request_free(&request);
        return;
    }
    if (request.protocol_overflow || request.protocol != 1) {
        reply_error(request.id, "unsupported_version",
                    "Operator protocol version is not supported.");
        op_request_free(&request);
        return;
    }
    strbuf result = {0};
    const char *code = NULL, *message = NULL;
    bool ok = dispatch_op(state, host, &request, &result, &code, &message);
    if (ok && !result.bad) {
        reply_result(request.id, &result);
    } else if (ok) {
        reply_error(request.id, "io", "Could not build the response.");
    } else {
        reply_error(request.id, code ? code : "wallet_error", message);
    }
    sb_free(&result);
    op_request_free(&request);
}

/* ---------- lifecycle and stdin service ---------- */

bool wallet_operator_state_init(wallet_operator_state *state) {
    memset(state, 0, sizeof *state);
    uint8_t random[16];
    if (!wallet_random(random, sizeof random))
        return false;
    hex_encode(random, sizeof random, state->instance_id);
    return true;
}

bool wallet_operator_has_line(const wallet_operator_state *state) {
    return state && state->pending && memchr(state->pending, '\n', state->pending_len) != NULL;
}

static bool pending_reserve(wallet_operator_state *state, size_t add) {
    if (state->pending_len + add < state->pending_len)
        return false;
    size_t need = state->pending_len + add;
    if (need <= state->pending_cap)
        return true;
    size_t cap = state->pending_cap ? state->pending_cap : 8192;
    while (cap < need)
        cap *= 2;
    char *next = realloc(state->pending, cap);
    if (!next)
        return false;
    state->pending = next;
    state->pending_cap = cap;
    return true;
}

static void pending_consume(wallet_operator_state *state, size_t n) {
    if (n >= state->pending_len) {
        state->pending_len = 0;
        return;
    }
    memmove(state->pending, state->pending + n, state->pending_len - n);
    state->pending_len -= n;
}

void wallet_operator_service(wallet_operator_state *state, const wallet_operator_host *host,
                             int fd) {
    if (!state || state->stdin_eof || state->shutdown_requested)
        return;
    for (;;) {
        char *newline =
            state->pending_len ? memchr(state->pending, '\n', state->pending_len) : NULL;
        if (state->discard_until_newline) {
            if (newline) {
                pending_consume(state, (size_t)(newline - state->pending) + 1);
                state->discard_until_newline = false;
                reply_error(NULL, "frame_too_large", "Request frame exceeds 65536 bytes.");
                return;
            }
            state->pending_len = 0;
        } else if (newline) {
            size_t line_len = (size_t)(newline - state->pending);
            if (line_len > WALLET_OPERATOR_MAX_LINE) {
                pending_consume(state, line_len + 1);
                reply_error(NULL, "frame_too_large", "Request frame exceeds 65536 bytes.");
                return;
            }
            operator_process_line(state, host, state->pending, line_len);
            pending_consume(state, line_len + 1);
            return;
        } else if (state->pending_len > WALLET_OPERATOR_MAX_LINE) {
            state->discard_until_newline = true;
            state->pending_len = 0;
        }
        char chunk[8192];
        ssize_t n;
        do
            n = read(fd, chunk, sizeof chunk);
        while (n < 0 && errno == EINTR);
        if (n > 0) {
            if (!pending_reserve(state, (size_t)n)) {
                state->stdin_eof = true;
                state->pending_len = 0;
                state->discard_until_newline = false;
                return;
            }
            memcpy(state->pending + state->pending_len, chunk, (size_t)n);
            state->pending_len += (size_t)n;
            continue;
        }
        if (n == 0) {
            /* EOF: a partial line (or oversized remainder) is discarded. */
            state->stdin_eof = true;
            state->pending_len = 0;
            state->discard_until_newline = false;
            return;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK)
            return;
        state->stdin_eof = true;
        state->pending_len = 0;
        state->discard_until_newline = false;
        return;
    }
}
