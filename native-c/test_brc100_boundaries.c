#define _POSIX_C_SOURCE 200809L
#include "wallet_action_impl.h"
#include "wallet_actions.h"
#include "wallet_http.h"
#include "wallet_state.h"

#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

static bool dummy_tip(void *ctx, uint64_t *height, uint8_t id[32]) {
    (void)ctx;
    *height = 0;
    memset(id, 0, 32);
    return false;
}

static bool dummy_header(void *ctx, uint64_t height, uint8_t raw[80]) {
    (void)ctx;
    (void)height;
    memset(raw, 0, 80);
    return false;
}

static bool dummy_secret(void *ctx, uint8_t out[32]) {
    (void)ctx;
    memset(out, 0, 32);
    return false;
}

static void encode_list_outputs_req(wallet_request *req, const uint8_t *basket, size_t basket_len) {
    memset(req, 0, sizeof *req);
    strcpy(req->method, "listOutputs");
    strcpy(req->origin, "https://app.example");
    writer w = {.p = req->body, .cap = sizeof req->body};
    put_field(&w, slice(basket, basket_len));
    varint(&w, 0);        /* tags */
    le(&w, 255, 1);       /* tagQueryMode = absent */
    le(&w, 255, 1);       /* include = absent */
    le(&w, 255, 1);       /* includeCustomInstructions */
    le(&w, 255, 1);       /* includeTags */
    le(&w, 255, 1);       /* includeLabels */
    varint(&w, UINT64_MAX); /* limit */
    varint(&w, UINT64_MAX); /* offset */
    le(&w, 255, 1);       /* seekPermission */
    assert(!w.bad);
    req->body_len = w.n;
}

static void encode_create_action_req(wallet_request *req, uint64_t amount, uint64_t version) {
    memset(req, 0, sizeof *req);
    strcpy(req->method, "createAction");
    strcpy(req->origin, "https://app.example");
    writer w = {.p = req->body, .cap = sizeof req->body};
    put_field(&w, slice("boundary amount check", 21));
    varint(&w, UINT64_MAX); /* inputBEEF absent */
    varint(&w, UINT64_MAX); /* inputs absent */
    varint(&w, 1);          /* 1 output */
    static const uint8_t script[25] = {
        0x76, 0xa9, 0x14, 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0, 0x88, 0xac
    };
    put_field(&w, slice(script, sizeof script));
    varint(&w, amount);
    put_field(&w, slice("boundary output", 15));
    varint(&w, UINT64_MAX); /* basket absent */
    varint(&w, UINT64_MAX); /* customInstructions absent */
    varint(&w, UINT64_MAX); /* tags absent */
    varint(&w, 0);          /* lockTime = 0 */
    varint(&w, version);    /* version */
    varint(&w, UINT64_MAX); /* labels absent */
    le(&w, 0, 1);           /* options absent */
    assert(!w.bad);
    req->body_len = w.n;
}

static void check_wire_error_min_desc(void) {
    int fds[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
    wallet_wire_error(fds[0], "https://app.example", 0, "short");
    close(fds[0]);
    uint8_t buf[1024];
    ssize_t n = read(fds[1], buf, sizeof buf);
    close(fds[1]);
    assert(n > 0);
    const uint8_t *sep = NULL;
    for (ssize_t i = 0; i + 4 <= n; ++i) {
        if (!memcmp(buf + i, "\r\n\r\n", 4)) { sep = buf + i + 4; break; }
    }
    assert(sep != NULL);
    size_t body_len = (size_t)((buf + n) - sep);
    assert(body_len >= 3);
    assert(sep[0] == 1);      /* code 0 upgraded to nonzero 1 */
    assert(sep[1] >= 20);     /* short error message replaced with >= 20 byte description */
    assert(body_len == (size_t)sep[1] + 3);
}

int main(int argc, char **argv) {
    assert(argc == 4);
    int dir = open(argv[3], O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    assert(dir >= 0);

    wallet_actions wallet = {
        .directory = dir,
        .header = dummy_header,
        .tip = dummy_tip,
        .secret = dummy_secret,
    };
    assert(bendbsv_session_open(argv[1], argv[2], 5000, &wallet.engine) == BENDBSV_OK);

    /* Create empty initial snapshot and verify no rejected request mutates it. */
    wallet_snapshot before = {0};
    assert(wallet_snapshot_load(dir, &before));
    uint8_t *saved_state = malloc(BENDBSV_MAX_REPLY_BYTES);
    assert(saved_state != NULL);
    size_t saved_len = before.state_len;
    assert(saved_len <= BENDBSV_MAX_REPLY_BYTES);
    memcpy(saved_state, before.state, saved_len);
    wallet_snapshot_free(&before);

    /* 1. Direct action_basket (insertion) boundary checks */
    assert(!action_basket(slice("default", 7)));
    assert(!action_basket(slice("DEFAULT", 7)));
    assert(!action_basket(slice("change", 6)));
    assert(!action_basket(slice("internal-vault", 14)));
    assert(!action_basket(slice("admin", 5)));
    assert(!action_basket(slice("admin tools", 11)));
    assert(!action_basket(slice("p color asset", 13)));
    assert(!action_basket(slice("valid basket", 12)));
    assert(!action_basket(slice("my  savings", 11)));
    assert(!action_basket(slice("abcd", 4)));
    assert(action_basket(slice("abcde", 5)));
    uint8_t b300[300], b301[301], b400[400], b401[401];
    memset(b300, 'a', sizeof b300);
    memset(b301, 'a', sizeof b301);
    memset(b400, 'a', sizeof b400);
    memset(b401, 'a', sizeof b401);
    assert(action_basket(slice(b300, sizeof b300)));
    assert(!action_basket(slice(b301, sizeof b301)));
    assert(!action_basket(slice(b400, sizeof b400)));
    assert(!action_basket(slice(b401, sizeof b401)));

    /* 2. End-to-end native_wallet_call listOutputs boundary checks */
    wallet_request req;
    uint8_t out[4096];
    wallet_review review = {0};
    const char *err = NULL;

    struct { const uint8_t *name; size_t len; int want; } basket_cases[] = {
        {(const uint8_t *)"default", 7, 1},
        {(const uint8_t *)"DEFAULT", 7, 1},
        {(const uint8_t *)"admin", 5, 1},
        {(const uint8_t *)"admin tools", 11, 1},
        {(const uint8_t *)"p color asset", 13, 1},
        {(const uint8_t *)"internal-vault", 14, 1},
        {(const uint8_t *)"balance default", 15, 1},
        {(const uint8_t *)"balance admin x", 15, 1},
        {(const uint8_t *)"valid basket", 12, 6},
        {(const uint8_t *)"my  savings", 11, 6},
        {(const uint8_t *)"MySavings", 9, 6},
        {(const uint8_t *)"abcd", 4, 6},
        {b301, sizeof b301, 6},
        {b400, sizeof b400, 6},
        {b401, sizeof b401, 6},
        {(const uint8_t *)"abcde", 5, 0},
        {b300, sizeof b300, 0},
    };
    for (size_t i = 0; i < sizeof basket_cases / sizeof basket_cases[0]; ++i) {
        encode_list_outputs_req(&req, basket_cases[i].name, basket_cases[i].len);
        writer reply = {.p = out, .n = 1, .cap = sizeof out};
        err = NULL;
        int rc = native_wallet_call(&wallet, &req, false, &reply, &review, &err);
        assert(rc == basket_cases[i].want);
        if (rc != 0) assert(err != NULL && strlen(err) >= 20);
    }

    /* 3. End-to-end native_wallet_call createAction amount & version boundaries */
    encode_create_action_req(&req, 0, 1);
    {
        writer reply = {.p = out, .n = 1, .cap = sizeof out};
        err = NULL;
        assert(native_wallet_call(&wallet, &req, false, &reply, &review, &err) == 6);
        assert(err != NULL && strlen(err) >= 20);
    }
    encode_create_action_req(&req, MAX_MONEY + 1, 1);
    {
        writer reply = {.p = out, .n = 1, .cap = sizeof out};
        err = NULL;
        assert(native_wallet_call(&wallet, &req, false, &reply, &review, &err) == 6);
        assert(err != NULL && strlen(err) >= 20);
    }
    encode_create_action_req(&req, 1000, (uint64_t)UINT32_MAX + 1);
    {
        writer reply = {.p = out, .n = 1, .cap = sizeof out};
        err = NULL;
        assert(native_wallet_call(&wallet, &req, false, &reply, &review, &err) == 6);
        assert(err != NULL && strlen(err) >= 20);
    }
    /* version=0 and version=UINT32_MAX pass parse_create and fail only later (custody unavailable -> 1), not argument rejection (6). */
    encode_create_action_req(&req, 1000, 0);
    {
        writer reply = {.p = out, .n = 1, .cap = sizeof out};
        err = NULL;
        assert(native_wallet_call(&wallet, &req, false, &reply, &review, &err) == 1);
    }
    encode_create_action_req(&req, 1000, UINT32_MAX);
    {
        writer reply = {.p = out, .n = 1, .cap = sizeof out};
        err = NULL;
        assert(native_wallet_call(&wallet, &req, false, &reply, &review, &err) == 1);
    }

    /* 4. Wire error framing guarantees nonzero code and >= 20-byte description */
    check_wire_error_min_desc();

    /* 5. Verify zero unauthorized state mutation on disk */
    wallet_snapshot after = {0};
    assert(wallet_snapshot_load(dir, &after));
    assert(after.state_len == saved_len && !memcmp(after.state, saved_state, saved_len));
    wallet_snapshot_free(&after);
    free(saved_state);

    bendbsv_session_close(wallet.engine);
    close(dir);
    printf("NATIVE_C_BOUNDARIES_OK baskets=ok satoshis=ok version=ok wire_error=ok no_state_change=ok\n");
    return 0;
}
