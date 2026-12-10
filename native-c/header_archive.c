#define _POSIX_C_SOURCE 200809L
#include "bendbsv.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

enum { WIDTH = 80, MAX_RANGE = 2000, PATH_BYTES = 4096 };
static const char genesis_hex[] =
    "010000000000000000000000000000000000000000000000000000000000000000000000"
    "3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a"
    "29ab5f49ffff001d1dac2b7c";
static const char genesis_id[] = "6fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000";

typedef uint8_t header[WIDTH];
typedef struct {
    uint64_t generation, first, last;
    bendbsv_chain_tip tip;
    bendbsv_mainnet_state state;
} span;

typedef struct {
    const char *dir;
    span *spans;
    size_t used, capacity;
    uint64_t generation;
    bendbsv_chain_tip tip;
} archive;

static void fail(const char *message) {
    fprintf(stderr, "header_archive: %s\n", message);
    exit(1);
}

static void unhex(uint8_t *out, const char *hex, size_t n) {
    const char *alphabet = "0123456789abcdef";
    for (size_t i = 0; i < n; ++i)
        out[i] = (uint8_t)(((strchr(alphabet, hex[2 * i]) - alphabet) << 4) |
            (strchr(alphabet, hex[2 * i + 1]) - alphabet));
}

static uint64_t read_le(const uint8_t *p, size_t n) {
    uint64_t value = 0;
    while (n) value = (value << 8) | p[--n];
    return value;
}

static void write_le(uint8_t *out, size_t n, uint64_t value) {
    while (n--) {
        *out++ = (uint8_t)value;
        value >>= 8;
    }
}

static int state_matches_tip(const bendbsv_mainnet_state *state, const bendbsv_chain_tip *tip) {
    const size_t count = tip->height >= 146 ? 147 : (size_t)tip->height + 1;
    return tip->height && state->len == 77 + count * 40 && state->bytes[72] == 1 &&
        read_le(state->bytes, 8) == tip->height &&
        !memcmp(state->bytes + 8, tip->header_id, 32) &&
        !memcmp(state->bytes + 40, tip->cumulative_work, 32);
}

static void segment_path(char *out, const archive *store, uint64_t index) {
    const int length = snprintf(out, PATH_BYTES, "%s/%016" PRIx64 ".bha", store->dir, index);
    if (length < 0 || length >= PATH_BYTES) fail("archive path too long");
}

static const span *find_span(const archive *store, uint64_t height) {
    size_t low = 0, high = store->used;
    while (low < high) {
        size_t middle = low + (high - low) / 2;
        const span *row = &store->spans[middle];
        if (height < row->first) high = middle;
        else if (height > row->last) low = middle + 1;
        else return row;
    }
    return NULL;
}

static void raw_at(const archive *store, const span *row, uint64_t height, uint8_t *out) {
    char path[PATH_BYTES];
    segment_path(path, store, row->generation);
    FILE *file = fopen(path, "rb");
    if (!file) fail("could not open header segment");
    if (fseek(file, (long)(WIDTH + (height - row->first) * WIDTH), SEEK_SET) ||
        fread(out, WIDTH, 1, file) != 1) fail("truncated header segment");
    fclose(file);
}

static void install_span(archive *store, span row) {
    while (store->used && store->spans[store->used - 1].first >= row.first) store->used--;
    if (store->used && store->spans[store->used - 1].last >= row.first)
        store->spans[store->used - 1].last = row.first - 1;
    if (store->used == store->capacity) {
        if (store->capacity > SIZE_MAX / 2 / sizeof(span)) fail("archive index too large");
        store->capacity = store->capacity ? store->capacity * 2 : 64;
        span *next = realloc(store->spans, store->capacity * sizeof(span));
        if (!next) fail("could not allocate archive index");
        store->spans = next;
    }
    store->spans[store->used++] = row;
    store->tip = row.tip;
    store->generation++;
}

static void check_tail(const archive *store) {
    DIR *dir = opendir(store->dir);
    if (!dir) fail("archive directory could not be listed");
    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL) {
        const char *name = entry->d_name;
        if (strlen(name) == 20 && !strcmp(name + 16, ".bha") &&
            strspn(name, "0123456789abcdef") == 16 &&
            strtoull(name, NULL, 16) >= store->generation) {
            closedir(dir);
            fail("header archive generation is missing");
        }
    }
    closedir(dir);
}

static void load(archive *store) {
    for (;;) {
        char path[PATH_BYTES];
        segment_path(path, store, store->generation);
        FILE *file = fopen(path, "rb");
        if (!file && errno == ENOENT) { check_tail(store); return; }
        if (!file) fail("could not open archive");
        uint8_t prefix[WIDTH];
        if (fread(prefix, WIDTH, 1, file) != 1) fail("invalid header archive prefix");
        const int qualified = !memcmp(prefix, "BHA2", 4);
        if (!qualified && memcmp(prefix, "BHA1", 4)) fail("invalid header archive magic");
        uint64_t first = read_le(prefix + 4, 8);
        const uint64_t count = read_le(prefix + 12, 4);
        if (!count || count > MAX_RANGE || first > UINT64_MAX - (count - 1) ||
            fseek(file, 0, SEEK_END)) fail("invalid header archive range");
        const long end = (long)(WIDTH + count * WIDTH);
        const long size = ftell(file);
        if (size < end || (qualified ? size == end || size - end > BENDBSV_MAX_MAINNET_STATE_BYTES : size != end))
            fail("invalid header archive range length");
        span row = {.generation = store->generation, .first = first, .last = first + count - 1};
        row.tip.height = row.last;
        memcpy(row.tip.header_id, prefix + 16, 32);
        memcpy(row.tip.cumulative_work, prefix + 48, 32);
        if (qualified) {
            row.state.len = (size_t)(size - end);
            if (fseek(file, end, SEEK_SET) || fread(row.state.bytes, 1, row.state.len, file) != row.state.len ||
                !state_matches_tip(&row.state, &row.tip)) fail("archive difficulty state does not match its tip");
        }
        fclose(file);
        if (!store->generation) {
            if (first || count != 1) fail("archive does not start at BSV mainnet Genesis");
            uint8_t expected[WIDTH], actual[WIDTH], id[32], work[32] = {0};
            unhex(expected, genesis_hex, WIDTH);
            unhex(id, genesis_id, 32);
            work[27] = 1; work[29] = 1; work[31] = 1;
            raw_at(store, &row, 0, actual);
            if (memcmp(actual, expected, WIDTH) ||
                memcmp(id, row.tip.header_id, 32) || memcmp(work, row.tip.cumulative_work, 32)) {
                fail("archive does not start at BSV mainnet Genesis");
            }
        } else if (!first || first - 1 > store->tip.height) fail("discontinuous archive range");
        install_span(store, row);
    }
}

static void publish(archive *store, uint64_t first, const header *headers, size_t count,
                    const bendbsv_chain_tip *tip, const bendbsv_mainnet_state *state) {
    if (first && (!state || !state_matches_tip(state, tip))) fail("publication needs verified mainnet difficulty state");
    char temp[PATH_BYTES], final[PATH_BYTES];
    segment_path(final, store, store->generation);
    const int length = snprintf(temp, sizeof temp, "%s/.archive-XXXXXX", store->dir);
    if (length < 0 || (size_t)length >= sizeof temp) fail("archive path too long");
    int fd = mkstemp(temp);
    FILE *file = fd >= 0 ? fdopen(fd, "wb") : NULL;
    if (!file) fail("temporary archive open failed");
    uint8_t prefix[WIDTH] = "BHA1";
    if (state) prefix[3] = '2';
    write_le(prefix + 4, 8, first);
    write_le(prefix + 12, 4, count);
    memcpy(prefix + 16, tip->header_id, 32);
    memcpy(prefix + 48, tip->cumulative_work, 32);
    int valid = fwrite(prefix, WIDTH, 1, file) == 1 &&
        fwrite(headers, WIDTH, count, file) == count &&
        (!state || fwrite(state->bytes, 1, state->len, file) == state->len) && !fflush(file) && !fsync(fd);
    if (fclose(file)) valid = 0;
    if (valid) valid = link(temp, final) == 0;
    unlink(temp);
    if (!valid) fail("segment commit failed or another writer won");
    int dir = open(store->dir, O_RDONLY);
    if (dir < 0 || fsync(dir)) fail("archive directory sync failed");
    close(dir);
    span row = {.generation=store->generation, .first=first, .last=tip->height, .tip=*tip};
    if (state) row.state = *state;
    install_span(store, row);
}

static void verify_mainnet(bendbsv_session *session, bendbsv_chain_tip *tip,
                           bendbsv_mainnet_state *state, const header *headers, size_t count) {
    for (size_t offset = 0; offset < count;) {
        size_t take = count - offset;
        if (take > BENDBSV_MAX_HEADERS) take = BENDBSV_MAX_HEADERS;
        const uint64_t first = tip->height + 1;
        bendbsv_status status = bendbsv_session_header_chain_verify_mainnet_batch(
            session, state->len ? state : NULL, headers + offset, take, tip, state);
        if (status != BENDBSV_OK) {
            fprintf(stderr, "header_archive: Bend mainnet verification failed in heights %" PRIu64
                "..%" PRIu64 " (status %d)\n", first, first + take - 1, status);
            exit(1);
        }
        offset += take;
    }
}

static bendbsv_chain_tip mainnet_at(const archive *store, bendbsv_session *session, uint64_t height,
                                    bendbsv_mainnet_state *state, int resume) {
    bendbsv_chain_tip tip = store->spans[0].tip;
    state->len = 0;
    if (resume) {
        for (size_t i = store->used; i > 0; --i) {
            const span *row = &store->spans[i - 1];
            if (row->state.len && row->tip.height <= height && row->last == row->tip.height) {
                tip = row->tip;
                *state = row->state;
                break;
            }
        }
    }
    header chunk[BENDBSV_MAX_HEADERS];
    while (tip.height < height) {
        const uint64_t first = tip.height + 1;
        const span *row = find_span(store, first);
        if (!row) fail("missing canonical headers for mainnet replay");
        char path[PATH_BYTES];
        segment_path(path, store, row->generation);
        FILE *file = fopen(path, "rb");
        if (!file || fseek(file, (long)(WIDTH + (first - row->first) * WIDTH), SEEK_SET))
            fail("could not open canonical archive segment");
        const uint64_t end = row->last < height ? row->last : height;
        while (tip.height < end) {
            const uint64_t remaining = end - tip.height;
            size_t count = remaining < BENDBSV_MAX_HEADERS ? (size_t)remaining : BENDBSV_MAX_HEADERS;
            if (fread(chunk, WIDTH, count, file) != count) fail("truncated canonical archive segment");
            verify_mainnet(session, &tip, state, chunk, count);
        }
        fclose(file);
        if (tip.height == row->tip.height &&
            (memcmp(tip.header_id, row->tip.header_id, 32) ||
             memcmp(tip.cumulative_work, row->tip.cumulative_work, 32) ||
             (row->state.len &&
              (row->state.len != state->len || memcmp(row->state.bytes, state->bytes, state->len))))) {
            fail("persisted header ID, chainwork or difficulty state differs from Bend verification");
        }
    }
    return tip;
}

static void check_expected_tip(const archive *store) {
    const char *hex = getenv("BENDBSV_HEADER_EXPECTED_TIP");
    if (!hex) return;
    if (!*hex && !store->generation) return;
    if (!store->generation || strlen(hex) != 64 || strspn(hex, "0123456789abcdef") != 64)
        fail("archive tip changed before commit");
    uint8_t expected[32];
    unhex(expected, hex, sizeof expected);
    if (memcmp(expected, store->tip.header_id, sizeof expected)) fail("archive tip changed before commit");
}

static uint64_t height_arg(const char *input) {
    if (!*input || strspn(input, "0123456789") != strlen(input)) fail("invalid decimal height");
    errno = 0;
    unsigned long long value = strtoull(input, NULL, 10);
    if (errno == ERANGE) fail("height is too large");
    return (uint64_t)value;
}

static void print_tip(const bendbsv_chain_tip *tip) {
    printf("{\"height\":\"%" PRIu64 "\",\"headerIdHex\":\"", tip->height);
    for (size_t i = 0; i < 32; ++i) printf("%02x", tip->header_id[i]);
    puts("\"}");
}

int main(int argc, char **argv) {
    if (argc < 4 || argc > 5) fail("usage: header_archive <absolute worker> <directory> tip|read|append|replace|audit [height]");
    archive store = {.dir = argv[2]};
    const int audit = argc == 4 && !strcmp(argv[3], "audit");
    if (!audit && mkdir(store.dir, 0700) && errno != EEXIST) fail("could not create archive directory");
    load(&store);
    check_expected_tip(&store);
    if (!store.generation) {
        if (audit) fail("missing archive Genesis segment");
        header genesis;
        bendbsv_chain_tip tip = {0};
        unhex(genesis, genesis_hex, WIDTH);
        unhex(tip.header_id, genesis_id, 32);
        tip.cumulative_work[27] = 1;
        tip.cumulative_work[29] = 1;
        tip.cumulative_work[31] = 1;
        publish(&store, 0, &genesis, 1, &tip, NULL);
    }
    if (argc == 4 && !strcmp(argv[3], "tip")) {
        print_tip(&store.tip);
    } else if (audit) {
        bendbsv_session *session = NULL;
        if (bendbsv_session_open(argv[1], NULL, 0, &session) != BENDBSV_OK) fail("could not start Bend worker");
        bendbsv_mainnet_state state;
        bendbsv_chain_tip verified = mainnet_at(&store, session, store.tip.height, &state, 0);
        bendbsv_session_close(session);
        print_tip(&verified);
    } else if (argc == 5 && !strcmp(argv[3], "read")) {
        uint64_t height = height_arg(argv[4]);
        const span *row = find_span(&store, height);
        if (!row) fail("height not available");
        header out;
        raw_at(&store, row, height, out);
        if (fwrite(out, WIDTH, 1, stdout) != 1) fail("header output failed");
    } else {
        const int replace = argc == 5 && !strcmp(argv[3], "replace");
        if (!replace && (argc != 4 || strcmp(argv[3], "append"))) fail("invalid archive operation");
        header inputs[MAX_RANGE];
        const size_t bytes = fread(inputs, 1, sizeof inputs, stdin);
        if (!bytes || bytes % WIDTH || ferror(stdin) || fgetc(stdin) != EOF || ferror(stdin))
            fail("expected at most 2000 complete binary headers");
        const size_t count = bytes / WIDTH;
        uint64_t first = store.tip.height + 1;
        bendbsv_session *session = NULL;
        if (bendbsv_session_open(argv[1], NULL, 0, &session) != BENDBSV_OK) fail("could not start Bend worker");
        bendbsv_mainnet_state state;
        bendbsv_chain_tip next;
        if (replace) {
            const uint64_t ancestor = height_arg(argv[4]);
            if (ancestor >= store.tip.height || store.tip.height - ancestor > BENDBSV_MAX_HEADERS ||
                count > BENDBSV_MAX_HEADERS) fail("fork exceeds bounded comparison range");
            first = ancestor + 1;
            next = mainnet_at(&store, session, ancestor, &state, 1);
            // Both branches start with the same authenticated difficulty state.
            header current_headers[BENDBSV_MAX_HEADERS];
            const size_t current_count = (size_t)(store.tip.height - ancestor);
            for (size_t i = 0; i < current_count; ++i)
                raw_at(&store, find_span(&store, first + i), first + i, current_headers[i]);
            bendbsv_chain_tip current = next;
            bendbsv_mainnet_state current_state = state;
            verify_mainnet(session, &current, &current_state, current_headers, current_count);
            if (memcmp(current.header_id, store.tip.header_id, 32) ||
                memcmp(current.cumulative_work, store.tip.cumulative_work, 32))
                fail("archived branch disagrees with Bend mainnet verification");
            const bendbsv_chain_tip shared = next;
            verify_mainnet(session, &next, &state, inputs, count);
            bendbsv_fork_decision verdict;
            if (bendbsv_session_header_chain_compare_fork(session, &shared, current_headers, current_count,
                    inputs, count, &verdict) != BENDBSV_OK || verdict.decision != BENDBSV_FORK_REORG)
                fail("Bend rejected the competing fork");
            if (next.height != verdict.new_tip.height || memcmp(next.header_id, verdict.new_tip.header_id, 32) ||
                memcmp(next.cumulative_work, verdict.new_tip.cumulative_work, 32))
                fail("Bend fork choice disagrees with the qualified candidate tip");
        } else {
            next = mainnet_at(&store, session, store.tip.height, &state, 1);
            verify_mainnet(session, &next, &state, inputs, count);
        }
        bendbsv_session_close(session);
        publish(&store, first, inputs, count, &next, &state);
        print_tip(&store.tip);
    }
    free(store.spans);
    return 0;
}
