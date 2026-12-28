#define _POSIX_C_SOURCE 200809L
#include "wallet_actions.h"
#include "wallet_operator.h"
#include "wallet_outbox.h"
#include <inttypes.h>
#include <sys/file.h>

#include <bendbsv.h>

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

enum { DEFAULT_PORT = 3301, AUTH_WAIT_MS = 30000, MAX_PENDING = 8 };
static const char legacy_key_file[] = "identity.key";
static const char recovery_key_file[] = "identity.brc75-v1";
enum { MNEMONIC_CAP = 256 };

typedef struct {
    int fd;
    char origin[WALLET_ORIGIN_MAX + 1];
    uint64_t deadline;
} pending_approval;

typedef struct {
    int fd;
    char ticket[37];
    uint64_t deadline;
    wallet_request request;
    wallet_review review;
} pending_action;

enum { MAX_WALLET_RESPONSE = BENDBSV_MAX_RECEIPT_BYTES + 4096, PUBLICATION_WAIT_MS = 9000 };

typedef struct {
    int fd;
    uint64_t deadline;
    char origin[WALLET_ORIGIN_MAX + 1];
    size_t len;
    uint8_t *response;
    wallet_review review;
} pending_publication;

typedef struct {
    int directory;
    const char *path;
    const char *worker, *archive_tool, *archive_dir;
    wallet_operator_state opstate;
    uint8_t identity[33];
    pending_approval pending[MAX_PENDING];
    pending_action action;
    pending_publication publication;
    wallet_actions commands;
    wallet_delivery delivery;
    wallet_discovery discovery;
} desktop_wallet;

static bool read_exact(int fd, uint8_t *bytes, size_t len) {
    while (len) {
        ssize_t n = read(fd, bytes, len);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        bytes += (size_t)n;
        len -= (size_t)n;
    }
    return true;
}

static bool write_exact(int fd, const uint8_t *bytes, size_t len) {
    while (len) {
        ssize_t n = write(fd, bytes, len);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        bytes += (size_t)n;
        len -= (size_t)n;
    }
    return true;
}

static bool private_file(int fd, size_t len, bool directory) {
    struct stat st;
    return fstat(fd, &st) == 0 && st.st_uid == geteuid() && (st.st_mode & 077u) == 0 &&
           (directory ? S_ISDIR(st.st_mode) : S_ISREG(st.st_mode) && st.st_nlink == 1 && st.st_size == (off_t)len);
}

static int open_directory(const char *path) {
    int dir = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dir < 0) return -1;
    if (private_file(dir, 0, true)) return dir;
    close(dir);
    errno = EACCES;
    return -1;
}

static bool record_exists(int dir, const char *name) {
    struct stat st;
    return fstatat(dir, name, &st, AT_SYMLINK_NOFOLLOW) == 0 || errno != ENOENT;
}

static const char *profile_key_file(int dir) {
    if (!record_exists(dir, recovery_key_file)) return legacy_key_file;
    if (!record_exists(dir, legacy_key_file)) return recovery_key_file;
    errno = EINVAL;
    return NULL;
}

static int install_identity(const char *path, const char *key_file, const uint8_t key[32]) {
    if (mkdir(path, 0700) && errno != EEXIST) return -1;
    int dir = open_directory(path);
    if (dir < 0) return -1;
    if (flock(dir, LOCK_EX | LOCK_NB)) {
        close(dir);
        return -1;
    }
    if (record_exists(dir, legacy_key_file) || record_exists(dir, recovery_key_file) ||
        record_exists(dir, "wallet.snapshot") || record_exists(dir, "approved-http") ||
        record_exists(dir, "approved-https")) {
        close(dir);
        errno = EEXIST;
        return -1;
    }
    uint32_t nonce;
    if (!wallet_random((uint8_t *)&nonce, sizeof nonce)) {
        close(dir);
        return -1;
    }
    char tmp[48];
    snprintf(tmp, sizeof tmp, ".identity-%ld-%08x", (long)getpid(), nonce);
    int file = openat(dir, tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (file < 0) {
        close(dir);
        return -1;
    }
    int error = !write_exact(file, key, 32) || fsync(file) ? (errno ? errno : EIO) : 0;
    if (close(file) && !error) error = errno;
    if (!error && renameat(dir, tmp, dir, key_file)) error = errno;
    if (error) unlinkat(dir, tmp, 0);
    if (!error && fsync(dir)) error = errno;
    close(dir);
    errno = error;
    return error ? -1 : 0;
}

static int initialize(const char *path) {
    uint8_t key[32];
    int result = wallet_random(key, sizeof key) ? install_identity(path, legacy_key_file, key) : -1;
    wallet_wipe(key, sizeof key);
    return result;
}

static int generate_recovery(const char *worker) {
    uint8_t entropy[16];
    char words[MNEMONIC_CAP];
    size_t len = 0;
    int result = -1;
    if (wallet_random(entropy, sizeof entropy)) {
        bendbsv_status status = bendbsv_mnemonic_from_entropy(worker, entropy, sizeof entropy,
                                                               words, sizeof words, &len);
        if (status != BENDBSV_OK || len >= sizeof words) errno = EIO;
        else if (write_exact(STDOUT_FILENO, (const uint8_t *)words, len) &&
                 write_exact(STDOUT_FILENO, (const uint8_t *)"\n", 1)) result = 0;
    }
    wallet_wipe(entropy, sizeof entropy);
    wallet_wipe((uint8_t *)words, sizeof words);
    return result;
}

/* The pipe carries one English mnemonic line. Bend checks words and checksum. */
static bool read_recovery_words(char words[MNEMONIC_CAP]) {
    if (isatty(STDIN_FILENO)) return false;
    size_t len = 0, read_count = 0;
    bool space = false;
    int c;
    while ((c = fgetc(stdin)) != EOF && c != '\n') {
        if (++read_count >= MNEMONIC_CAP) return false;
        if (c == ' ' || c == '\t' || c == '\r') {
            space = len != 0;
        } else {
            if (c < 'a' || c > 'z') return false;
            if (space) words[len++] = ' ';
            words[len++] = (char)c;
            space = false;
        }
    }
    words[len] = '\0';
    return len != 0 && !ferror(stdin);
}

static int restore_recovery(const char *path, const char *worker) {
    char words[MNEMONIC_CAP];
    uint8_t key[32];
    int result = -1;
    if (!read_recovery_words(words)) errno = EINVAL;
    else if (bendbsv_brc75_key_from_mnemonic(worker, words, NULL, 0, key) != BENDBSV_OK)
        errno = EINVAL;
    else result = install_identity(path, recovery_key_file, key);
    wallet_wipe((uint8_t *)words, sizeof words);
    wallet_wipe(key, sizeof key);
    return result;
}

static int grant_directory(int dir, const char *origin, bool create) {
    const char *name = !strncmp(origin, "https:", 6) ? "approved-https" : "approved-http";
    if (create && mkdirat(dir, name, 0700) && errno != EEXIST) return -1;
    int grants = openat(dir, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (grants < 0) return -1;
    if (private_file(grants, 0, true)) return grants;
    close(grants);
    errno = EACCES;
    return -1;
}

static const char *grant_name(const char *origin) {
    return strstr(origin, "://") + 3;
}

static bool approved(int dir, const char *origin) {
    int grants = grant_directory(dir, origin, false);
    if (grants < 0) return false;
    int file = openat(grants, grant_name(origin), O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    bool allowed = file >= 0 && private_file(file, 0, false);
    if (file >= 0) close(file);
    close(grants);
    return allowed;
}

static int change_approval(const char *path, const char *origin, bool allow) {
    if (!wallet_origin_valid(origin)) {
        errno = EINVAL;
        return -1;
    }
    int dir = open_directory(path);
    if (dir < 0) return -1;
    int grants = grant_directory(dir, origin, allow);
    int result = -1;
    if (grants >= 0) {
        if (allow) {
            int fd = openat(grants, grant_name(origin), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
            if (fd >= 0) result = close(fd);
            else if (errno == EEXIST && approved(dir, origin)) result = 0;
        } else {
            result = unlinkat(grants, grant_name(origin), 0);
            if (result && errno == ENOENT) result = 0;
        }
        if (!result && (fsync(grants) || fsync(dir))) result = -1;
        close(grants);
    } else if (!allow && errno == ENOENT) {
        result = 0;
    }
    close(dir);
    return result;
}

static bool read_profile_key(int dir, const char *key_file, uint8_t secret[32]) {
    int fd = openat(dir, key_file, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    bool ok = fd >= 0 && private_file(fd, 32, false) && read_exact(fd, secret, 32);
    if (fd >= 0) close(fd);
    return ok;
}

static bool read_secret(void *context, uint8_t secret[32]) {
    const desktop_wallet *wallet = context;
    const char *key_file = profile_key_file(wallet->directory);
    return key_file && read_profile_key(wallet->directory, key_file, secret);
}

static int profile_info(const char *path, const char *worker) {
    int dir = open_directory(path);
    if (dir < 0) return -1;
    const char *key_file = profile_key_file(dir);
    uint8_t secret[32], identity[33];
    bool ok = key_file && read_profile_key(dir, key_file, secret) &&
              bendbsv_public_key_from_private(worker, secret, identity) == BENDBSV_OK;
    wallet_wipe(secret, sizeof secret);
    close(dir);
    if (!ok) {
        errno = EINVAL;
        return -1;
    }
    printf("{\"key_scheme\":\"%s\",\"identity_key\":\"",
           key_file == recovery_key_file ? "brc75-v1" : "legacy-random");
    for (size_t i = 0; i < sizeof identity; ++i) printf("%02x", identity[i]);
    printf("\"}\n");
    return fflush(stdout);
}

static bool read_identity(desktop_wallet *wallet) {
    uint8_t secret[32];
    bool ok = read_secret(wallet, secret) &&
        bendbsv_session_public_key_from_private(wallet->commands.engine, secret, wallet->identity) == BENDBSV_OK;
    wallet_wipe(secret, sizeof secret);
    return ok;
}

static int listen_loopback(int family, uint16_t *port) {
    int fd = socket(family, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    int on = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on)) goto failed;
    if (family == AF_INET) {
        struct sockaddr_in address = { .sin_family = AF_INET, .sin_port = htons(*port), .sin_addr = { htonl(INADDR_LOOPBACK) } };
        socklen_t len = sizeof address;
        if (bind(fd, (const struct sockaddr *)&address, len) || getsockname(fd, (struct sockaddr *)&address, &len)) goto failed;
        *port = ntohs(address.sin_port);
    } else {
        struct sockaddr_in6 address = { .sin6_family = AF_INET6, .sin6_port = htons(*port), .sin6_addr = IN6ADDR_LOOPBACK_INIT };
        if (setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &on, sizeof on) ||
            bind(fd, (const struct sockaddr *)&address, sizeof address)) goto failed;
    }
    if (!listen(fd, 16)) return fd;
failed:
    close(fd);
    return -1;
}

static size_t write_varint(uint8_t *out, uint32_t value) {
    if (value < 253) {
        out[0] = (uint8_t)value;
        return 1;
    }
    size_t len = value <= 0xffff ? 2 : 4;
    out[0] = len == 2 ? 253 : 254;
    for (size_t i = 0; i < len; ++i) out[i + 1] = (uint8_t)(value >> (8 * i));
    return len + 1;
}

static bool read_height(const wallet_request *request, uint32_t *height) {
    if (!request->body_len) return false;
    uint8_t first = request->body[0];
    if (request->body_len == 1 && first > 0 && first < 253) {
        *height = first;
        return true;
    }
    size_t width = first == 253 ? 2 : first == 254 ? 4 : 0;
    if (!width || request->body_len != width + 1) return false;
    *height = 0;
    for (size_t i = 0; i < width; ++i) *height |= (uint32_t)request->body[i + 1] << (8 * i);
    return *height >= (width == 2 ? 253u : 65536u);
}

static bool archive_read(const desktop_wallet *wallet, const char *operation, const char *height,
                         uint8_t *out, size_t cap, size_t *len) {
    int fds[2];
    if (pipe(fds)) return false;
    posix_spawn_file_actions_t actions;
    int error = posix_spawn_file_actions_init(&actions);
    if (error) {
        close(fds[0]);
        close(fds[1]);
        return false;
    }
    error = posix_spawn_file_actions_addclose(&actions, fds[0]);
    if (!error) error = posix_spawn_file_actions_adddup2(&actions, fds[1], STDOUT_FILENO);
    if (!error) error = posix_spawn_file_actions_addclose(&actions, fds[1]);
    char *const argv[] = {(char *)wallet->archive_tool, (char *)wallet->worker, (char *)wallet->archive_dir,
                          (char *)operation, (char *)height, NULL};
    pid_t pid;
    if (!error) error = posix_spawn(&pid, wallet->archive_tool, &actions, NULL, argv, environ);
    posix_spawn_file_actions_destroy(&actions);
    close(fds[1]);
    if (error) {
        close(fds[0]);
        return false;
    }
    ssize_t n = 1;
    *len = 0;
    while (*len < cap) {
        n = read(fds[0], out + *len, cap - *len);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        *len += (size_t)n;
    }
    if (*len == cap) {
        uint8_t sentinel;
        do n = read(fds[0], &sentinel, 1); while (n < 0 && errno == EINTR);
    }
    close(fds[0]);
    int status;
    pid_t stopped;
    do stopped = waitpid(pid, &status, 0); while (stopped < 0 && errno == EINTR);
    return !n && stopped == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static bool read_header(void *context, uint64_t height, uint8_t header[80]) {
    const desktop_wallet *wallet = context;
    char text[24];
    snprintf(text, sizeof text, "%llu", (unsigned long long)height);
    size_t len;
    return archive_read(wallet, "read", text, header, 80, &len) && len == 80;
}

static bool read_tip(void *context, uint64_t *height, uint8_t id[32]) {
    const desktop_wallet *wallet = context;
    uint8_t tip[160];
    size_t len;
    if (!archive_read(wallet, "tip", NULL, tip, sizeof tip - 1, &len)) return false;
    tip[len] = 0;
    char hex[65];
    if (sscanf((const char *)tip, "{\"height\":\"%" SCNu64 "\",\"headerIdHex\":\"%64[0-9a-f]\"}", height, hex) != 2 ||
        strlen(hex) != 64) return false;
    for (size_t i = 0; i < 32; ++i) {
        unsigned byte;
        if (sscanf(hex + i * 2, "%2x", &byte) != 1) return false;
        id[i] = (uint8_t)byte;
    }
    return true;
}

static size_t chain_answer(const desktop_wallet *wallet, const wallet_request *request, uint8_t *reply) {
    size_t len;
    if (!strcmp(request->method, "getHeight")) {
        uint64_t height;
        uint8_t id[32];
        if (!read_tip((void *)wallet, &height, id) || height > UINT32_MAX || !height) return 0;
        return write_varint(reply, (uint32_t)height);
    }
    uint32_t height;
    if (!read_height(request, &height)) return 0;
    char text[12];
    snprintf(text, sizeof text, "%u", height);
    if (!archive_read(wallet, "read", text, reply, 80, &len) || len != 80) return 0;
    return len;
}

static bool ask_approval(desktop_wallet *wallet, int fd, const char *origin) {
    size_t slot = MAX_PENDING;
    for (size_t i = 0; i < MAX_PENDING; ++i) {
        if (wallet->pending[i].fd < 0) slot = i;
        else if (!strcmp(wallet->pending[i].origin, origin)) return false;
    }
    if (slot == MAX_PENDING) return false;
    pending_approval *pending = &wallet->pending[slot];
    pending->fd = fd;
    pending->deadline = wallet_now_ms() + AUTH_WAIT_MS;
    strcpy(pending->origin, origin);
    fprintf(stderr, "Connection requested by %s\n", origin);
    return true;
}

static bool check_approvals(desktop_wallet *wallet) {
    bool waiting = false;
    uint64_t now = wallet_now_ms();
    for (size_t i = 0; i < MAX_PENDING; ++i) {
        pending_approval *pending = &wallet->pending[i];
        if (pending->fd < 0) continue;
        uint8_t marker;
        ssize_t n = recv(pending->fd, &marker, 1, MSG_PEEK | MSG_DONTWAIT);
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
            if (now >= pending->deadline) {
                wallet_wire_error(pending->fd, pending->origin, 1, "Desktop wallet approval timed out.");
            } else if (approved(wallet->directory, pending->origin)) {
                const uint8_t ok[] = {0};
                wallet_http_reply(pending->fd, 200, pending->origin, ok, sizeof ok);
            } else {
                waiting = true;
                continue;
            }
        }
        close(pending->fd);
        pending->fd = -1;
    }
    return waiting;
}

static bool action_path(char name[46], const char *ticket) {
    if (strlen(ticket) != 36 || strspn(ticket, "0123456789abcdef") != 36) return false;
    snprintf(name, 46, ".review-%s", ticket);
    return true;
}

static int set_action_decision(const char *path, const char *ticket, bool confirm) {
    char name[46];
    if (!action_path(name, ticket)) { errno = EINVAL; return -1; }
    int dir = open_directory(path);
    if (dir < 0) return -1;
    int fd = openat(dir, name, O_WRONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    const char letter = confirm ? 'A' : 'D';
    int rc = fd >= 0 && private_file(fd, 1, false) && pwrite(fd, &letter, 1, 0) == 1 ? 0 : -1;
    if (fd >= 0) close(fd);
    close(dir);
    return rc;
}

static void print_action(const pending_action *action) {
    const wallet_review *review = &action->review;
    const char *kind = review->kind == REVIEW_IMPORT ? "import" : review->kind == REVIEW_PUBLICATION ? "publication" :
        review->kind == REVIEW_SIGNING ? "signing" : "draft";
    fprintf(stderr, "Review %s %s from %s", action->ticket, kind, action->request.origin);
    if (review->kind == REVIEW_SIGNING || review->kind == REVIEW_DRAFT)
        fprintf(stderr, ", fee %llu sats%s", (unsigned long long)review->fee, review->no_send ? ", held" : "");
    fputc('\n', stderr);
    reader tx = {.rest = slice(review->raw, review->raw_len)};
    if (review->kind == REVIEW_PUBLICATION) {
        while (tx.rest.n) {
            bytes id = take(&tx, 32);
            fputs("  publish ", stderr);
            for (size_t j = id.n; j; --j) fprintf(stderr, "%02x", id.p[j - 1]);
            fputc('\n', stderr);
        }
        return;
    }
    for (size_t i = 0; i < review->publication_count; ++i) {
        fputs("  publish ", stderr);
        for (size_t j = 32; j; --j) fprintf(stderr, "%02x", review->publications[i][j - 1]);
        fputc('\n', stderr);
    }
    if (review->kind == REVIEW_IMPORT) {
        bytes txid = take(&tx, 32);
        fputs("  transaction ", stderr);
        for (size_t i = 0; i < txid.n; ++i) fprintf(stderr, "%02x", txid.p[i]);
        fputc('\n', stderr);
        size_t count = (size_t)read_le(&tx, 2);
        for (size_t i = 0; i < count && !tx.bad; ++i) {
            uint64_t index = read_le(&tx, 4), sats = read_le(&tx, 8);
            bytes script = blob(&tx);
            bytes basket = blob(&tx);
            fprintf(stderr, "  output %llu  %llu sats  script ", (unsigned long long)index, (unsigned long long)sats);
            for (size_t j = 0; j < script.n; ++j) fprintf(stderr, "%02x", script.p[j]);
            fputs("  basket ", stderr);
            for (size_t j = 0; j < basket.n; ++j) {
                uint8_t ch = basket.p[j];
                if (ch >= 32 && ch <= 126) fputc(ch, stderr);
                else fprintf(stderr, "\\x%02x", ch);
            }
            fputc('\n', stderr);
        }
        return;
    }
    read_le(&tx, 4);
    uint64_t inputs = compact(&tx);
    for (uint64_t i = 0; i < inputs && !tx.bad; ++i) {
        take(&tx, 36);
        field(&tx, BENDBSV_MAX_RAW_BYTES, false);
        take(&tx, 4);
    }
    uint64_t outputs = compact(&tx);
    for (uint64_t i = 0; i < outputs && !tx.bad; ++i) {
        uint64_t sats = read_le(&tx, 8);
        bytes script = field(&tx, BENDBSV_MAX_RAW_BYTES, false);
        if (tx.bad) break;
        fprintf(stderr, "  output %llu  %llu sats  script ", (unsigned long long)i, (unsigned long long)sats);
        for (size_t j = 0; j < script.n; ++j) fprintf(stderr, "%02x", script.p[j]);
        fputc('\n', stderr);
    }
}

static bool defer_action(desktop_wallet *wallet, int fd, const wallet_request *request, const wallet_review *review) {
    pending_action *action = &wallet->action;
    for (size_t i = 0; i < sizeof review->nonce; ++i) snprintf(action->ticket + 2 * i, 3, "%02x", review->nonce[i]);
    char name[46];
    if (!action_path(name, action->ticket)) return false;
    int marker = openat(wallet->directory, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (marker < 0) return false;
    bool ok = write(marker, "P", 1) == 1;
    close(marker);
    if (!ok) {
        unlinkat(wallet->directory, name, 0);
        return false;
    }
    action->fd = fd;
    action->deadline = wallet_now_ms() + AUTH_WAIT_MS;
    action->request = *request;
    if (!wallet_review_copy(&action->review, review)) {
        action->fd = -1;
        unlinkat(wallet->directory, name, 0);
        return false;
    }
    print_action(action);
    return true;
}

static bool dispatch_wallet_action(desktop_wallet *wallet, int fd, const wallet_request *request,
                                   bool approved_action, wallet_review *review) {
    uint8_t *response = calloc(1, MAX_WALLET_RESPONSE);
    if (!response) {
        wallet_wire_error(fd, request->origin, 1, "Desktop wallet out of memory.");
        return false;
    }
    writer reply = {.p = response, .n = 1, .cap = MAX_WALLET_RESPONSE};
    const char *error;
    int result = native_wallet_call(&wallet->commands, request, approved_action, &reply, review, &error);
    if (result == -1 && !approved_action) {
        if (defer_action(wallet, fd, request, review)) {
            free(response);
            return true;
        }
        result = 1;
        error = "Could not open a desktop review.";
    }
    if (result) {
        wallet_wire_error(fd, request->origin, (uint8_t)(result < 0 ? 1 : result), error);
        free(response);
    } else if (review->wait_publication && review->publication_count &&
        !wallet_delivery_results(wallet->directory, &wallet->delivery, review, response)) {
        pending_publication *pending = &wallet->publication;
        free(pending->response);
        pending->response = response;
        pending->fd = fd;
        pending->deadline = wallet_now_ms() + PUBLICATION_WAIT_MS;
        strcpy(pending->origin, request->origin);
        pending->len = reply.n;
        if (!wallet_review_copy(&pending->review, review)) {
            wallet_wire_error(fd, request->origin, 1, "Desktop wallet out of memory.");
            free(pending->response);
            pending->response = NULL;
            pending->fd = -1;
            return false;
        }
        return true;
    } else {
        wallet_http_reply(fd, 200, request->origin, reply.p, reply.n);
        free(response);
    }
    return false;
}

static bool check_action(desktop_wallet *wallet) {
    pending_action *action = &wallet->action;
    if (action->fd < 0) return false;
    char name[46];
    if (!action_path(name, action->ticket)) abort();
    int fd = openat(wallet->directory, name, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    char decision = 0;
    if (fd >= 0) {
        if (private_file(fd, 1, false) && read(fd, &decision, 1) != 1) decision = 0;
        close(fd);
    }
    uint8_t spare;
    ssize_t connection = recv(action->fd, &spare, 1, MSG_DONTWAIT | MSG_PEEK);
    if (connection < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
        const char *origin = action->request.origin;
        if (!approved(wallet->directory, origin) || decision == 'D' || wallet_now_ms() >= action->deadline) {
            wallet_wire_error(action->fd, origin, 1, "Desktop review was declined, revoked, or timed out.");
        } else if (decision == 'A') {
            if (dispatch_wallet_action(wallet, action->fd, &action->request, true, &action->review)) {
                action->fd = -1;
                wallet_review_clear(&action->review);
                unlinkat(wallet->directory, name, 0);
                return false;
            }
        } else {
            return true;
        }
    }
    close(action->fd);
    action->fd = -1;
    wallet_review_clear(&action->review);
    unlinkat(wallet->directory, name, 0);
    return false;
}

static bool check_publication(desktop_wallet *wallet) {
    pending_publication *pending = &wallet->publication;
    if (pending->fd < 0) return false;
    uint8_t spare;
    ssize_t connection = recv(pending->fd, &spare, 1, MSG_DONTWAIT | MSG_PEEK);
    if (connection < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
        if (!approved(wallet->directory, pending->origin)) {
            wallet_wire_error(pending->fd, pending->origin, 1, "The desktop wallet revoked this site.");
        } else if (wallet_delivery_results(wallet->directory, &wallet->delivery, &pending->review, pending->response) ||
                   wallet_now_ms() >= pending->deadline) {
            wallet_http_reply(pending->fd, 200, pending->origin, pending->response, pending->len);
        } else return true;
    }
    close(pending->fd);
    pending->fd = -1;
    free(pending->response);
    pending->response = NULL;
    wallet_review_clear(&pending->review);
    return false;
}

static bool serve_call(desktop_wallet *wallet, int fd, const wallet_request *request) {
    const char *call = request->method, *origin = request->origin;
    uint8_t reply[81] = {0};
    size_t len = 0;
    bool allowed = approved(wallet->directory, origin);
    if (native_wallet_crypto_method(call)) {
        if (!allowed) goto permission;
        uint8_t *buf = calloc(1, MAX_WALLET_RESPONSE);
        if (!buf) {
            wallet_wire_error(fd, origin, 1, "Desktop wallet out of memory.");
            return false;
        }
        writer out = {.p = buf, .n = 1, .cap = MAX_WALLET_RESPONSE};
        const char *error = NULL;
        int rc = native_wallet_crypto_call(&wallet->commands, request, &out, &error);
        if (rc) wallet_wire_error(fd, origin, (uint8_t)rc, error);
        else wallet_http_reply(fd, 200, origin, out.p, out.n);
        free(buf);
        return false;
    } else if (!strcmp(call, "getHeaderForHeight")) {
        if (!allowed) goto permission;
        uint32_t height;
        if (!read_height(request, &height)) goto arguments;
        len = chain_answer(wallet, request, reply + 1);
        if (!len) goto chain;
    } else {
        if (!strcmp(call, "getVersion")) {
            static const char version[] = "bendbsv-native-0.1.0";
            if (request->body_len) goto arguments;
            len = sizeof version - 1;
            memcpy(reply + 1, version, len);
        } else if (!strcmp(call, "isAuthenticated")) {
            if (request->body_len) goto arguments;
            reply[1] = (uint8_t)allowed;
            len = 1;
        } else if (!strcmp(call, "waitForAuthentication")) {
            if (request->body_len) goto arguments;
            if (!allowed) {
                if (ask_approval(wallet, fd, origin)) return true;
                wallet_wire_error(fd, origin, 1, "Desktop wallet approval is already pending.");
                return false;
            }
        } else {
            if (!allowed) goto permission;
            if (!strcmp(call, "getNetwork")) {
                if (request->body_len) goto arguments;
                len = 1;
            } else if (!strcmp(call, "getHeight")) {
                if (request->body_len) goto arguments;
                len = chain_answer(wallet, request, reply + 1);
                if (!len) goto chain;
            } else if (native_wallet_method(call)) {
                bool listing = !strcmp(call, "listOutputs") || !strcmp(call, "listActions");
                if (!listing && (wallet->action.fd >= 0 || wallet->publication.fd >= 0)) {
                    wallet_wire_error(fd, origin, 1, "A desktop transaction review is pending.");
                    return false;
                }
                wallet_review review = {0};
                if (!listing && strcmp(call, "relinquishOutput") && !wallet_random(review.nonce, sizeof review.nonce)) {
                    wallet_wire_error(fd, origin, 1, "Desktop entropy is unavailable.");
                    return false;
                }
                bool kept = dispatch_wallet_action(wallet, fd, request, false, &review);
                wallet_review_clear(&review);
                return kept;
            } else {
                wallet_wire_error(fd, origin, 2, "This wallet method is unavailable.");
                return false;
            }
        }
    }
    wallet_http_reply(fd, 200, origin, reply, len + 1);
    return false;
arguments:
    wallet_wire_error(fd, origin, 6, "Invalid wallet arguments.");
    return false;
permission:
    wallet_wire_error(fd, origin, 1, "Approve this site in the desktop wallet.");
    return false;
chain:
    wallet_wire_error(fd, origin, 1, "The requested header is absent from the local verified archive.");
    return false;
}

/* Operator host callbacks: thin wrappers over the endpoint's existing
 * grant, ticket, pending-approval and discovery state. */
static bool op_discovery_configured(void *context) { return ((desktop_wallet *)context)->discovery.program != NULL; }

static bool op_discovery_synced(void *context) { return ((desktop_wallet *)context)->discovery.synced; }

static void op_nudge_discovery(void *context) { ((desktop_wallet *)context)->discovery.next_poll = 0; }

static bool op_delivery_configured(void *context) { return ((desktop_wallet *)context)->delivery.program != NULL; }

static int op_change_approval(void *context, const char *origin, bool allow) {
    return change_approval(((desktop_wallet *)context)->path, origin, allow);
}

static bool op_deny_origin(void *context, const char *origin) {
    desktop_wallet *wallet = context;
    for (size_t i = 0; i < MAX_PENDING; ++i) {
        pending_approval *pending = &wallet->pending[i];
        if (pending->fd >= 0 && !strcmp(pending->origin, origin)) {
            wallet_wire_error(pending->fd, pending->origin, 1, "Desktop wallet denied this site.");
            close(pending->fd);
            pending->fd = -1;
            return true;
        }
    }
    return false;
}

static bool op_dapp_decide(void *context, const char *ticket, bool confirm) {
    desktop_wallet *wallet = context;
    pending_action *action = &wallet->action;
    if (action->fd < 0 || strcmp(action->ticket, ticket) || wallet_now_ms() >= action->deadline) return false;
    return set_action_decision(wallet->path, ticket, confirm) == 0;
}

static size_t op_list_pending(void *context, wallet_operator_pending_origin *out, size_t cap) {
    desktop_wallet *wallet = context;
    size_t count = 0;
    for (size_t i = 0; i < MAX_PENDING && count < cap; ++i) {
        pending_approval *pending = &wallet->pending[i];
        if (pending->fd < 0) continue;
        strcpy(out[count].origin, pending->origin);
        out[count].expires_at_ms = pending->deadline;
        ++count;
    }
    return count;
}

static bool op_get_dapp_review(void *context, char ticket[37], char origin[WALLET_ORIGIN_MAX + 1],
                               wallet_review *review, uint64_t *deadline_ms) {
    desktop_wallet *wallet = context;
    pending_action *action = &wallet->action;
    if (action->fd < 0) return false;
    strcpy(ticket, action->ticket);
    strcpy(origin, action->request.origin);
    if (!wallet_review_copy(review, &action->review)) return false;
    *deadline_ms = action->deadline;
    return true;
}

static int run_listener(desktop_wallet *wallet, uint16_t port, bool operator_mode) {
    struct pollfd fds[] = {{.fd = -1, .events = POLLIN}, {.fd = -1, .events = POLLIN}, {.fd = -1, .events = POLLIN}};
    fds[0].fd = listen_loopback(AF_INET, &port);
    if (fds[0].fd < 0) return -1;
    fds[1].fd = listen_loopback(AF_INET6, &port);
    const bool dual = fds[1].fd >= 0;
    wallet_operator_host host = {0};
    if (operator_mode) {
        /* Stdout carries protocol frames only. SIGPIPE is ignored so a
         * closed GUI pipe surfaces as a write error, not process death. */
        signal(SIGPIPE, SIG_IGN);
        int flags = fcntl(STDIN_FILENO, F_GETFL, 0);
        if (flags >= 0) fcntl(STDIN_FILENO, F_SETFL, flags | O_NONBLOCK);
        fds[2].fd = STDIN_FILENO;
        host = (wallet_operator_host){
            .context = wallet, .directory = wallet->directory, .commands = &wallet->commands,
            .profile_path = wallet->path, .discovery_configured = op_discovery_configured,
            .discovery_synced = op_discovery_synced, .nudge_discovery = op_nudge_discovery,
            .delivery_configured = op_delivery_configured, .change_approval = op_change_approval,
            .deny_origin = op_deny_origin, .dapp_decide = op_dapp_decide, .list_pending = op_list_pending,
            .get_dapp_review = op_get_dapp_review,
        };
    } else {
        printf("Ready http://%s:%u\n", dual ? "localhost" : "127.0.0.1", (unsigned)port);
        fflush(stdout);
    }
    for (;;) {
        bool pending = check_approvals(wallet);
        pending = check_action(wallet) || pending;
        wallet_discover(&wallet->commands, &wallet->discovery);
        wallet_deliver(&wallet->commands, &wallet->delivery, &wallet->discovery);
        pending = check_publication(wallet) || pending;
        int timeout = pending ? 100 : wallet->delivery.program || wallet->discovery.program ? 500 : -1;
        if (operator_mode && wallet_operator_has_line(&wallet->opstate)) timeout = 0;
        int ready = poll(fds, operator_mode ? 3 : 2, timeout);
        if (ready < 0 && errno == EINTR) continue;
        if (ready < 0) break;
        if (operator_mode &&
            (wallet_operator_has_line(&wallet->opstate) ||
             (fds[2].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)))) {
            wallet_operator_service(&wallet->opstate, &host, STDIN_FILENO);
            if (wallet->opstate.shutdown_requested || wallet->opstate.stdin_eof) {
                close(fds[0].fd);
                if (dual) close(fds[1].fd);
                return 0;
            }
        }
        for (size_t i = 0; i < 2; ++i) {
            if (!(fds[i].revents & POLLIN)) continue;
            int fd = accept(fds[i].fd, NULL, NULL);
            if (fd < 0) continue;
            if (fcntl(fd, F_SETFD, FD_CLOEXEC) < 0) {
                close(fd);
                continue;
            }
            struct timeval send_timeout = {2, 0};
            if (setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &send_timeout, sizeof send_timeout)) {
                close(fd);
                continue;
            }
            wallet_request request = {0};
            int status = wallet_http_read(fd, port, dual, &request);
            if (status != 200) wallet_http_reply(fd, status, NULL, NULL, 0);
            else if (request.preflight) wallet_http_reply(fd, 204, request.origin, NULL, 0);
            else if (serve_call(wallet, fd, &request)) continue;
            close(fd);
        }
    }
    close(fds[0].fd);
    if (dual) close(fds[1].fd);
    return -1;
}

static int serve(int argc, char **argv, bool operator_mode) {
    uint16_t port = DEFAULT_PORT;
    if (argc >= 7) {
        char *end;
        errno = 0;
        unsigned long n = strtoul(argv[6], &end, 10);
        if (errno || !*argv[6] || *end || n > 65535 || (n && n < 1024)) return -1;
        port = (uint16_t)n;
    }
    desktop_wallet *wallet = calloc(1, sizeof *wallet);
    if (!wallet) return -1;
    wallet->directory = open_directory(argv[2]);
    wallet->path = argv[2];
    wallet->worker = argv[3];
    wallet->archive_tool = argv[4];
    wallet->archive_dir = argv[5];
    if (operator_mode && !wallet_operator_state_init(&wallet->opstate)) {
        if (wallet->directory >= 0) close(wallet->directory);
        free(wallet);
        return -1;
    }
    for (int i = 7; i < argc; ++i) {
        if (i == 7 && !strcmp(argv[i], "-")) continue;
        if (argv[i][0] != '/' || access(argv[i], X_OK)) {
            if (wallet->directory >= 0) close(wallet->directory);
            free(wallet);
            errno = EINVAL;
            return -1;
        }
        if (i == 7) wallet->delivery.program = argv[i];
        else wallet->discovery.program = argv[i];
    }
    if (wallet->directory < 0) { free(wallet); return -1; }
    if (flock(wallet->directory, LOCK_EX | LOCK_NB)) { close(wallet->directory); free(wallet); return -1; }
    for (size_t i = 0; i < MAX_PENDING; ++i) wallet->pending[i].fd = -1;
    wallet->action.fd = -1;
    wallet->publication.fd = -1;
    char worker[4096];
    const char *last = strrchr(wallet->worker, '/');
    size_t prefix = last ? (size_t)(last - wallet->worker + 1) : 0;
    if (prefix > sizeof worker - sizeof "bendbsv-wallet-worker") { close(wallet->directory); free(wallet); return -1; }
    memcpy(worker, wallet->worker, prefix);
    strcpy(worker + prefix, "bendbsv-wallet-worker");
    wallet->commands = (wallet_actions){
        .directory = wallet->directory, .context = wallet, .header = read_header, .tip = read_tip, .secret = read_secret,
    };
    if (bendbsv_session_open(wallet->worker, worker, 5000, &wallet->commands.engine) != BENDBSV_OK || !read_identity(wallet)) {
        fprintf(stderr, "Could not load the native Bend wallet workers or desktop identity.\n");
        if (wallet->commands.engine) bendbsv_session_close(wallet->commands.engine);
        close(wallet->directory);
        free(wallet);
        return -1;
    }
    int result = run_listener(wallet, port, operator_mode);
    wallet_review_clear(&wallet->action.review);
    wallet_review_clear(&wallet->publication.review);
    free(wallet->publication.response);
    bendbsv_session_close(wallet->commands.engine);
    close(wallet->directory);
    free(wallet);
    return result;
}

int main(int argc, char **argv) {
    int result;
    if (argc == 3 && !strcmp(argv[1], "init")) result = initialize(argv[2]);
    else if (argc == 3 && !strcmp(argv[1], "generate-recovery")) result = generate_recovery(argv[2]);
    else if (argc == 4 && !strcmp(argv[1], "restore-recovery")) result = restore_recovery(argv[2], argv[3]);
    else if (argc == 4 && !strcmp(argv[1], "profile-info")) result = profile_info(argv[2], argv[3]);
    else if (argc == 4 && (!strcmp(argv[1], "approve") || !strcmp(argv[1], "revoke"))) {
        result = change_approval(argv[2], argv[3], !strcmp(argv[1], "approve"));
    } else if (argc == 4 && (!strcmp(argv[1], "approve-action") || !strcmp(argv[1], "reject-action"))) {
        result = set_action_decision(argv[2], argv[3], !strcmp(argv[1], "approve-action"));
    } else if (argc == 3 && (!strcmp(argv[1], "queued") || !strcmp(argv[1], "delivery"))) {
        int dir = open_directory(argv[2]);
        if (dir < 0) result = -1;
        else { result = native_wallet_queue(dir, !strcmp(argv[1], "delivery")); close(dir); }
    } else if ((argc >= 6 && argc <= 9) && !strcmp(argv[1], "serve")) result = serve(argc, argv, false);
    else if ((argc >= 6 && argc <= 9) && !strcmp(argv[1], "serve-operator")) result = serve(argc, argv, true);
    else {
        fprintf(stderr, "Usage:\n"
            "  %s init <wallet-dir>\n"
            "  %s generate-recovery <worker>\n"
            "  %s restore-recovery <new-wallet-dir> <worker>  (words on stdin)\n"
            "  %s profile-info <wallet-dir> <worker>\n"
            "  %s approve|revoke <wallet-dir> <origin>\n"
            "  %s approve-action|reject-action <wallet-dir> <review-ticket>\n"
            "  %s queued|delivery <wallet-dir>\n"
            "  %s serve|serve-operator <wallet-dir> <worker> <header-archive> <archive-dir> [port [absolute-broadcaster|- [absolute-spend-source]]]\n",
            argv[0], argv[0], argv[0], argv[0], argv[0], argv[0], argv[0], argv[0]);
        return 2;
    }
    if (result && errno) perror("wallet_endpoint");
    return result ? 1 : 0;
}
