#ifndef NATIVE_WALLET_BYTES_H
#define NATIVE_WALLET_BYTES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

typedef struct { const uint8_t *p; size_t n; } bytes;
typedef struct { bytes rest; bool bad; } reader;
typedef struct { uint8_t *p; size_t n, cap; bool bad; } writer;

static inline bytes slice(const void *p, size_t n) { return (bytes){p, n}; }
static inline bool same(bytes a, bytes b) { return a.n == b.n && (!a.n || !memcmp(a.p, b.p, a.n)); }
static inline bool equals(bytes a, const char *b) { return same(a, slice(b, strlen(b))); }
static inline bool done(reader *r) { return !r->bad && !r->rest.n; }

static inline bytes take(reader *r, size_t n) {
    if (r->bad || n > r->rest.n) return r->bad = true, (bytes){0};
    bytes out = slice(r->rest.p, n);
    if (n) r->rest.p += n;
    r->rest.n -= n;
    return out;
}

static inline uint64_t read_le(reader *r, size_t n) {
    bytes a = take(r, n);
    uint64_t out = 0;
    for (size_t i = 0; i < a.n; ++i) out |= (uint64_t)a.p[i] << (8 * i);
    return out;
}

static inline uint64_t compact(reader *r) {
    uint64_t tag = read_le(r, 1);
    if (tag < 253) return tag;
    uint64_t n = read_le(r, tag == 253 ? 2 : tag == 254 ? 4 : 8);
    if (n < (tag == 253 ? 253u : tag == 254 ? 65536u : UINT64_C(4294967296))) r->bad = true;
    return n;
}

static inline bytes field(reader *r, size_t max, bool optional) {
    uint64_t n = compact(r);
    if (optional && n == UINT64_MAX) return (bytes){0};
    if (n > max) return r->bad = true, (bytes){0};
    return take(r, (size_t)n);
}

static inline bytes blob(reader *r) { return take(r, (size_t)read_le(r, 2)); }

static inline bytes optional_blob(reader *r) {
    uint64_t tag = read_le(r, 1);
    if (tag > 1) return r->bad = true, (bytes){0};
    return tag ? blob(r) : (bytes){0};
}

static inline void put(writer *w, bytes a) {
    if (w->bad || a.n > w->cap - w->n) { w->bad = true; return; }
    if (a.n) memcpy(w->p + w->n, a.p, a.n);
    w->n += a.n;
}

static inline void le(writer *w, uint64_t n, size_t width) {
    uint8_t out[8];
    for (size_t i = 0; i < width; ++i) out[i] = (uint8_t)(n >> (8 * i));
    put(w, slice(out, width));
}

static inline void varint(writer *w, uint64_t n) {
    if (n < 253) le(w, n, 1);
    else if (n <= UINT16_MAX) { le(w, 253, 1); le(w, n, 2); }
    else if (n <= UINT32_MAX) { le(w, 254, 1); le(w, n, 4); }
    else { le(w, 255, 1); le(w, n, 8); }
}

static inline void put_field(writer *w, bytes a) { varint(w, a.n); put(w, a); }
static inline void put_blob(writer *w, bytes a) {
    if (a.n > UINT16_MAX) { w->bad = true; return; }
    le(w, a.n, 2);
    put(w, a);
}
static inline void put_optional_blob(writer *w, bytes a) {
    le(w, a.p != NULL, 1);
    if (a.p) put_blob(w, a);
}

static inline void put_reversed(writer *w, bytes a) {
    for (size_t i = a.n; i; --i) le(w, a.p[i - 1], 1);
}

#endif
