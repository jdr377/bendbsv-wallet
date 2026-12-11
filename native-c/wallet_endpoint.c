#define _POSIX_C_SOURCE 200809L
#include "wallet_http.h"

#include <bendbsv.h>

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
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
static const char key_file[] = "identity.key";

typedef struct {
    int fd;
    char origin[WALLET_ORIGIN_MAX + 1];
    uint64_t deadline;
} pending_approval;

typedef struct {
    int directory;
    const char *worker, *archive_tool, *archive_dir;
    uint8_t identity[33];
    pending_approval pending[MAX_PENDING];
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

static void wipe(uint8_t *data, size_t len) {
    volatile uint8_t *p = data;
    while (len--) *p++ = 0;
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

static int initialize(const char *path) {
    if (mkdir(path, 0700) && errno != EEXIST) return -1;
    int dir = open_directory(path);
    if (dir < 0) return -1;
    int random = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    uint8_t private_key[32];
    bool generated = random >= 0 && read_exact(random, private_key, sizeof private_key);
    if (random >= 0) close(random);
    int file = generated ? openat(dir, key_file, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600) : -1;
    bool saved = file >= 0 && write_exact(file, private_key, sizeof private_key) && fsync(file) == 0;
    wipe(private_key, sizeof private_key);
    if (file >= 0 && close(file)) saved = false;
    if (!saved && file >= 0) unlinkat(dir, key_file, 0);
    int result = saved && fsync(dir) == 0 ? 0 : -1;
    close(dir);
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

static bool read_identity(desktop_wallet *wallet) {
    int fd = openat(wallet->directory, key_file, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    uint8_t secret[32];
    bool ready = fd >= 0 && private_file(fd, sizeof secret, false) && read_exact(fd, secret, sizeof secret);
    if (fd >= 0) close(fd);
    if (ready) {
        bendbsv_session *session = NULL;
        ready = bendbsv_session_open(wallet->worker, NULL, 5000, &session) == BENDBSV_OK;
        if (ready) {
            ready = bendbsv_session_public_key_from_private(session, secret, wallet->identity) == BENDBSV_OK;
            bendbsv_session_close(session);
        }
    }
    wipe(secret, sizeof secret);
    return ready;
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

static size_t chain_answer(const desktop_wallet *wallet, const wallet_request *request, uint8_t *reply) {
    size_t len;
    if (!strcmp(request->method, "getHeight")) {
        uint8_t tip[160];
        uint32_t height;
        if (!archive_read(wallet, "tip", NULL, tip, sizeof tip - 1, &len)) return 0;
        tip[len] = 0;
        if (sscanf((const char *)tip, "{\"height\":\"%u\"", &height) != 1 || !height) return 0;
        return write_varint(reply, height);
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

static bool serve_call(desktop_wallet *wallet, int fd, const wallet_request *request) {
    const char *call = request->method, *origin = request->origin;
    uint8_t reply[81] = {0};
    size_t len = 0;
    bool allowed = approved(wallet->directory, origin);
    if (!strcmp(call, "getPublicKey")) {
        if (!allowed) goto permission;
        if (request->body_len != 4 || request->body[0] != 1 ||
            (request->body[1] != 0 && request->body[1] != 255) || request->body[2] != 255 ||
            (request->body[3] > 1 && request->body[3] != 255)) {
            wallet_wire_error(fd, origin, 2, "This endpoint supports identity key queries.");
            return false;
        }
        memcpy(reply + 1, wallet->identity, sizeof wallet->identity);
        len = sizeof wallet->identity;
    } else if (!strcmp(call, "getHeaderForHeight")) {
        if (!allowed) goto permission;
        uint32_t height;
        if (!read_height(request, &height)) goto arguments;
        len = chain_answer(wallet, request, reply + 1);
        if (!len) goto chain;
    } else {
        if (!strcmp(call, "getVersion")) {
            static const char version[] = "BendBSV-Native 0.1.0";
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

static int run_listener(desktop_wallet *wallet, uint16_t port) {
    struct pollfd fds[] = {{.fd = -1, .events = POLLIN}, {.fd = -1, .events = POLLIN}};
    fds[0].fd = listen_loopback(AF_INET, &port);
    if (fds[0].fd < 0) return -1;
    fds[1].fd = listen_loopback(AF_INET6, &port);
    const bool dual = fds[1].fd >= 0;
    printf("Ready http://%s:%u\n", dual ? "localhost" : "127.0.0.1", (unsigned)port);
    fflush(stdout);
    for (;;) {
        bool pending = check_approvals(wallet);
        int ready = poll(fds, 2, pending ? 100 : -1);
        if (ready < 0 && errno == EINTR) continue;
        if (ready < 0) break;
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

static int serve(int argc, char **argv) {
    uint16_t port = DEFAULT_PORT;
    if (argc == 7) {
        char *end;
        errno = 0;
        unsigned long n = strtoul(argv[6], &end, 10);
        if (errno || !*argv[6] || *end || n > 65535 || (n && n < 1024)) return -1;
        port = (uint16_t)n;
    }
    desktop_wallet wallet = {
        .directory = open_directory(argv[2]), .worker = argv[3], .archive_tool = argv[4], .archive_dir = argv[5],
    };
    if (wallet.directory < 0) return -1;
    for (size_t i = 0; i < MAX_PENDING; ++i) wallet.pending[i].fd = -1;
    if (!read_identity(&wallet)) {
        fprintf(stderr, "Could not load or derive the desktop wallet identity.\n");
        close(wallet.directory);
        return -1;
    }
    int result = run_listener(&wallet, port);
    close(wallet.directory);
    return result;
}

int main(int argc, char **argv) {
    int result;
    if (argc == 3 && !strcmp(argv[1], "init")) result = initialize(argv[2]);
    else if (argc == 4 && (!strcmp(argv[1], "approve") || !strcmp(argv[1], "revoke"))) {
        result = change_approval(argv[2], argv[3], !strcmp(argv[1], "approve"));
    } else if ((argc == 6 || argc == 7) && !strcmp(argv[1], "serve")) result = serve(argc, argv);
    else {
        fprintf(stderr, "Usage:\n"
            "  %s init <wallet-dir>\n"
            "  %s approve|revoke <wallet-dir> <origin>\n"
            "  %s serve <wallet-dir> <worker> <header-archive> <archive-dir> [port]\n", argv[0], argv[0], argv[0]);
        return 2;
    }
    if (result && errno) perror("wallet_endpoint");
    return result ? 1 : 0;
}
