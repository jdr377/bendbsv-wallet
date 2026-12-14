#define _POSIX_C_SOURCE 200809L
#include "wallet_state.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

enum { FILE_CAP = 8 * 1024 * 1024 };
static const char state_file[] = "wallet.snapshot";

static bool transfer(int fd, void *data, size_t len, bool writing) {
    uint8_t *position = data;
    while (len) {
        ssize_t n = writing ? write(fd, position, len) : read(fd, position, len);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        position += n;
        len -= (size_t)n;
    }
    return true;
}

bool wallet_random(uint8_t *out, size_t n) {
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    bool ok = transfer(fd, out, n, false);
    close(fd);
    return ok;
}

void wallet_wipe(uint8_t *data, size_t len) {
    volatile uint8_t *p = data;
    while (len--) *p++ = 0;
}

void wallet_snapshot_free(wallet_snapshot *s) {
    free(s->state);
    free(s->records);
    *s = (wallet_snapshot){0};
}

bool wallet_snapshot_state(wallet_snapshot *s, bytes state) {
    if (!state.n || state.n > BENDBSV_MAX_REPLY_BYTES) return false;
    uint8_t *copy = malloc(state.n);
    if (!copy) return false;
    memcpy(copy, state.p, state.n);
    free(s->state);
    s->state = copy;
    s->state_len = state.n;
    s->dirty = true;
    return true;
}

bool wallet_snapshot_load(int dir, wallet_snapshot *s) {
    static const uint8_t empty[] = {'W','S','T',1,0,0,0,0,0,0,0,0};
    int fd = openat(dir, state_file, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return errno == ENOENT && wallet_snapshot_state(s, slice(empty, sizeof empty));
    uint8_t header[8];
    struct stat st;
    bool ok = !fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_uid == geteuid() &&
        !(st.st_mode & 077) && st.st_size >= (off_t)sizeof header && st.st_size <= FILE_CAP &&
        transfer(fd, header, sizeof header, false) && !memcmp(header, "NWS1", 4);
    if (ok) {
        reader r = {.rest = slice(header + 4, 4)};
        s->state_len = (size_t)read_le(&r, 4);
        size_t body = (size_t)st.st_size - sizeof header;
        ok = s->state_len <= BENDBSV_MAX_REPLY_BYTES && s->state_len != 0 && s->state_len <= body;
        if (ok) {
            s->records_len = body - s->state_len;
            s->state = malloc(s->state_len);
            s->records = malloc(s->records_len ? s->records_len : 1);
            ok = s->state && s->records && transfer(fd, s->state, s->state_len, false) &&
                transfer(fd, s->records, s->records_len, false);
        }
    }
    close(fd);
    if (!ok) wallet_snapshot_free(s);
    return ok;
}

bool wallet_snapshot_commit(int dir, wallet_snapshot *s) {
    if (!s->dirty) return true;
    char tmp[48];
    uint32_t nonce;
    if (!wallet_random((uint8_t *)&nonce, sizeof nonce)) return false;
    snprintf(tmp, sizeof tmp, ".snapshot-%ld-%08x", (long)getpid(), nonce);
    int fd = openat(dir, tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return false;
    uint8_t header[8];
    writer w = {.p = header, .cap = sizeof header};
    put(&w, slice("NWS1", 4));
    le(&w, s->state_len, 4);
    bool ok = s->state_len + s->records_len + sizeof header <= FILE_CAP &&
        transfer(fd, header, sizeof header, true) &&
        transfer(fd, s->state, s->state_len, true) &&
        transfer(fd, s->records, s->records_len, true) && !fsync(fd);
    if (close(fd)) ok = false;
    if (ok) ok = !renameat(dir, tmp, dir, state_file);
    if (ok) ok = !fsync(dir);
    if (!ok) unlinkat(dir, tmp, 0);
    return ok;
}

bytes wallet_record_next(reader *r, uint8_t *type, bytes *key) {
    *type = (uint8_t)read_le(r, 1);
    *key = take(r, (size_t)read_le(r, 1));
    return take(r, (size_t)read_le(r, 4));
}

bytes wallet_record(const wallet_snapshot *s, uint8_t type, bytes key) {
    reader r = {.rest = slice(s->records, s->records_len)};
    while (r.rest.n && !r.bad) {
        bytes found;
        uint8_t kind;
        bytes data = wallet_record_next(&r, &kind, &found);
        if (!r.bad && kind == type && same(key, found)) return data;
    }
    return (bytes){0};
}

bool wallet_snapshot_remove(wallet_snapshot *s, uint8_t type, bytes key) {
    reader r = {.rest = slice(s->records, s->records_len)};
    while (r.rest.n && !r.bad) {
        const uint8_t *start = r.rest.p;
        bytes found;
        uint8_t kind;
        wallet_record_next(&r, &kind, &found);
        if (!r.bad && kind == type && same(key, found)) {
            memmove((uint8_t *)start, r.rest.p, r.rest.n);
            s->records_len -= (size_t)(r.rest.p - start);
            s->dirty = true;
            return true;
        }
    }
    return false;
}

bool wallet_snapshot_record(wallet_snapshot *s, uint8_t type, bytes key, bytes data) {
    if (!key.n || key.n > 32 || !data.n || data.n > FILE_CAP ||
        s->records_len + key.n + data.n + 6 > FILE_CAP || wallet_record(s, type, key).p) return false;
    size_t cap = s->records_len + key.n + data.n + 6;
    uint8_t *rows = realloc(s->records, cap);
    if (!rows) return false;
    s->records = rows;
    writer w = {.p = rows, .n = s->records_len, .cap = cap};
    le(&w, type, 1);
    le(&w, key.n, 1);
    put(&w, key);
    le(&w, data.n, 4);
    put(&w, data);
    s->records_len = w.n;
    s->dirty = true;
    return !w.bad;
}

static bytes blobs(reader *r) {
    bytes start = r->rest;
    size_t count = (size_t)read_le(r, 2);
    for (size_t i = 0; i < count && !r->bad; ++i) blob(r);
    return r->bad ? (bytes){0} : slice(start.p, start.n - r->rest.n);
}

static void skip_sources(reader *r) {
    size_t count = (size_t)read_le(r, 2);
    for (size_t i = 0; i < count && !r->bad; ++i) {
        take(r, 32);
        size_t outputs = (size_t)read_le(r, 2);
        for (size_t j = 0; j < outputs && !r->bad; ++j) {
            take(r, 8);
            blob(r);
        }
    }
}

static void skip_specs(reader *r) {
    size_t count = (size_t)read_le(r, 2);
    for (size_t i = 0; i < count && !r->bad; ++i) {
        take(r, 4);
        optional_blob(r);
        blobs(r);
        optional_blob(r);
    }
}

static wallet_draft read_draft(reader *r) {
    wallet_draft draft;
    draft.reference = blob(r);
    draft.status = (uint8_t)read_le(r, 1);
    draft.draft = blob(r);
    if (draft.status > 2) r->bad = true;
    skip_sources(r);
    take(r, (size_t)read_le(r, 2) * 36);
    skip_specs(r);
    return draft;
}

static uint64_t state_version(reader *r) {
    if (!equals(take(r, 3), "WST")) return 0;
    uint64_t version = read_le(r, 1);
    return version == 1 || version == 2 ? version : 0;
}

bool wallet_find_draft(bytes state, bytes reference, wallet_draft *draft) {
    reader r = {.rest = state};
    if (!state_version(&r)) return false;
    size_t count = (size_t)read_le(&r, 2);
    for (size_t i = 0; i < count && !r.bad; ++i) {
        wallet_draft current = read_draft(&r);
        if (!r.bad && same(current.reference, reference)) {
            *draft = current;
            return true;
        }
    }
    return false;
}

bool wallet_outputs(bytes state, wallet_output *outputs, size_t capacity, size_t *count,
                    wallet_draft *draft, bytes requested) {
    reader r = {.rest = state};
    uint64_t version = state_version(&r);
    if (!version) return false;
    size_t drafts = (size_t)read_le(&r, 2);
    for (size_t i = 0; i < drafts && !r.bad; ++i) {
        wallet_draft current = read_draft(&r);
        if (draft && current.status == 0 && same(requested, current.reference)) *draft = current;
    }
    blobs(&r);
    *count = (size_t)read_le(&r, 2);
    if (*count > capacity) return false;
    for (size_t i = 0; i < *count && !r.bad; ++i) {
        wallet_output *row = &outputs[i];
        row->point = take(&r, 36);
        row->satoshis = read_le(&r, 8);
        row->script = blob(&r);
        row->basket = optional_blob(&r);
        row->tags = blobs(&r);
        row->instructions = optional_blob(&r);
        uint64_t status = read_le(&r, 1);
        bool observed = status == 3 && version == 2;
        if (observed) status = read_le(&r, 1);
        if (status > 2) return false;
        if (status == 1) blob(&r);
        row->funding = observed ? optional_blob(&r) : (bytes){0};
        row->spending = observed ? optional_blob(&r) : (bytes){0};
        if (r.bad) return false;
        row->encoded = slice(row->point.p, (size_t)(r.rest.p - row->point.p));
        row->available = status == 0 && !row->spending.p;
        row->held = false;
        row->local_status = (uint8_t)status;
        row->funding_observed = observed && row->funding.p != NULL;
        row->spending_observed = observed && row->spending.p != NULL;
    }
    size_t hidden = (size_t)read_le(&r, 2);
    bytes txids = take(&r, hidden * 32);
    if (!done(&r)) return false;
    for (size_t i = 0; i < *count; ++i) {
        for (size_t j = 0; j < hidden; ++j) {
            if (!memcmp(outputs[i].point.p, txids.p + j * 32, 32)) outputs[i].held = true;
        }
    }
    return true;
}
