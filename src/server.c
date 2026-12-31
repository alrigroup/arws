/*
 * Copyright (c) ALRIGROUP and its affiliates.
 *
 * This code is licensed under the ARGLR - ALRI GROUP LICENSE RESERVED
 * found in the LICENSE file in the root directory of this source tree
 * and at: https://github.com/alrigroup/licenses/tree/main
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "server.h"
#include "arws_conn_wheel.h"
#include "proto/arws_proto.h"
#include "cJSON.h"
#include "log.h"
#include "aros_hal.h"
#include "arws_config.h"
#include "arws_utils.h"
#include "arws_ratelimit.h"
#include "arws_proxy.h"
#include "arws_stream_proxy.h"
#ifdef ARWS_USE_RUST_GUARD
#include "arws_guard.h"
#endif

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <openssl/rand.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

#define MAX_POLL_EVENTS 1024
#define ARWS_EXTRA_HDR_BUF 2048
#define ARWS_WRITE_BUF_SIZE 65536
#define ARWS_MAX_TRUSTED_PROXIES 32

typedef struct ArwsWorker ArwsWorker;

struct ClientConnection {
    int fd;
    int32_t slot_idx;
    int32_t next_free_idx;
    ArwsConnState state;
    ArwsWheelNode wheel_node;
    ArwsWorker *worker;
    void *ssl;

    int keep_alive;
    uint32_t reqs_served;
    int response_sent;

    int headers_parsed;
    size_t body_start;
    size_t content_length;
    size_t total_needed;

    char peer_ip[64];
    char client_ip[64];
    char current_path[256];
    char trace_id[65];

    size_t read_len;
    size_t extra_headers_len;

    /* Non-blocking write / sendfile continuation state */
    size_t write_len;
    size_t write_off;
    int sf_memfd;
    uint64_t sf_offset;
    size_t sf_remaining;
    FILE *sf_fp;

    /* Pluggable protocol state (SPEC-07) */
    ArwsProtoVersion proto_ver;
    ArwsH2Session *h2;
    uint8_t *h2_out;
    size_t h2_out_len;
    size_t h2_out_off;
    size_t h2_out_cap;
    int cap_active;
    uint8_t *cap_buf;
    size_t cap_len;
    size_t cap_cap;

    HttpRequest req;
    char *heap_body;
    size_t heap_body_cap;
    size_t heap_body_len;
    int using_heap_body;

    /* Large scratch buffers at the end to avoid faulting pages during boot init */
    char read_buf[ARWS_HDR_BUF_SIZE + 1];
    char extra_headers[ARWS_EXTRA_HDR_BUF];
    char write_buf[ARWS_WRITE_BUF_SIZE];
};

typedef struct ClientConnection ArwsConnSlot;

struct ArwsWorker {
    int worker_id;
    int listen_fd;
    int port;
    int mode;
    ArPoll *poll;
    ArwsConnSlot slots[ARWS_CONNS_PER_WORKER];
    int32_t free_head;
    int32_t inited_count;
    int active_conns;
    ArwsConnWheel wheel;
    uint64_t rng_s[4];
    void *thread;

    /* HTTP/3 (QUIC) listener owned by this shared-nothing worker. */
    ArwsH3Server *h3;
    ArwsConnSlot *h3_slot;
    int h3_fd;
};

typedef struct {
    uint32_t net_host;
    uint32_t mask_host;
} ArwsTrustedNet;

static _Atomic int g_running = 0;
static RequestHandler g_request_handler = NULL;
static LoggerCallback g_logger = NULL;
static char g_bind_address[64] = "0.0.0.0";
static void *g_ssl_ctx = NULL;
static char g_h3_cert_path[512] = "";
static char g_h3_key_path[512] = "";
static int g_h3_enabled = 0;
static ArwsWorker *g_workers = NULL;
static int g_num_workers = 0;
static ArwsTrustedNet g_trusted_proxies[ARWS_MAX_TRUSTED_PROXIES];
static int g_trusted_proxy_count = 0;
static int g_behind_cloudflare = 0;

/* -------------------------------------------------------------------------
 * Utilities: xoshiro256** PRNG (RAND_bytes seeded), Anti-CRLF, Path & CIDR
 * ------------------------------------------------------------------------- */

static inline uint64_t rotl64(const uint64_t x, int k) {
    return (x << k) | (x >> (64 - k));
}

static uint64_t xoshiro256ss_next(uint64_t s[4]) {
    const uint64_t result = rotl64(s[1] * 5, 7) * 9;
    const uint64_t t = s[1] << 17;
    s[2] ^= s[0];
    s[3] ^= s[1];
    s[1] ^= s[2];
    s[0] ^= s[3];
    s[2] ^= t;
    s[3] = rotl64(s[3], 45);
    return result;
}

static uint64_t splitmix64(uint64_t *x) {
    uint64_t z = (*x += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static void worker_rng_seed(ArwsWorker *w) {
    unsigned char seed_bytes[32];
    if (RAND_bytes(seed_bytes, (int)sizeof(seed_bytes)) == 1) {
        memcpy(w->rng_s, seed_bytes, sizeof(w->rng_s));
        if ((w->rng_s[0] | w->rng_s[1] | w->rng_s[2] | w->rng_s[3]) != 0ULL) {
            return;
        }
    }
    uint64_t t = ar_time_ms() ^ ((uint64_t)(uintptr_t)w) ^ ((uint64_t)w->worker_id << 32);
    w->rng_s[0] = splitmix64(&t);
    w->rng_s[1] = splitmix64(&t);
    w->rng_s[2] = splitmix64(&t);
    w->rng_s[3] = splitmix64(&t);
}

static void generate_trace_id(ArwsWorker *w, char out[65]) {
    static const char hex[] = "0123456789abcdef";
    uint64_t hi;
    uint64_t lo;
    if (w) {
        hi = xoshiro256ss_next(w->rng_s);
        lo = xoshiro256ss_next(w->rng_s);
    } else {
        /* Framed/connectionless protocols (HTTP/3) have no worker RNG. */
        unsigned char raw[16];
        if (RAND_bytes(raw, (int)sizeof(raw)) == 1) {
            memcpy(&hi, raw, sizeof(hi));
            memcpy(&lo, raw + sizeof(hi), sizeof(lo));
        } else {
            hi = ar_time_ms() ^ ((uint64_t)(uintptr_t)out);
            lo = ~hi;
        }
    }
    for (int i = 0; i < 16; i++) {
        out[i]      = hex[(hi >> ((15 - i) * 4)) & 0xF];
        out[16 + i] = hex[(lo >> ((15 - i) * 4)) & 0xF];
    }
    out[32] = '\0';
}

static int is_valid_trace_id(const char *s) {
    if (!s || s[0] == '\0') return 0;
    size_t len = 0;
    while (s[len] != '\0') {
        unsigned char c = (unsigned char)s[len];
        len++;
        if (len > 64) return 0;
        int ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                 (c >= '0' && c <= '9') || c == '-' || c == '_';
        if (!ok) return 0;
    }
    return 1;
}

static int has_crlf(const char *s) {
    if (!s) return 0;
    for (size_t i = 0; s[i] != '\0'; i++) {
        if (s[i] == '\r' || s[i] == '\n') return 1;
    }
    return 0;
}

static int parse_ipv4_host(const char *ip, uint32_t *out_host) {
    if (!ip || !out_host) return 0;
    if (strncmp(ip, "::ffff:", 7) == 0 || strncmp(ip, "::FFFF:", 7) == 0) {
        ip += 7;
    }
    uint32_t parts[4] = {0, 0, 0, 0};
    const char *p = ip;
    for (int i = 0; i < 4; i++) {
        if (*p < '0' || *p > '9') return 0;
        unsigned long val = 0;
        int digits = 0;
        while (*p >= '0' && *p <= '9') {
            val = val * 10UL + (unsigned long)(*p - '0');
            if (val > 255UL || ++digits > 3) return 0;
            p++;
        }
        parts[i] = (uint32_t)val;
        if (i < 3) {
            if (*p != '.') return 0;
            p++;
        }
    }
    if (*p != '\0') return 0;
    *out_host = (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3];
    return 1;
}

static void trusted_proxies_init(void) {
    g_trusted_proxy_count = 0;
    const char *cf_env = getenv("BEHIND_CLOUDFLARE");
    g_behind_cloudflare = (cf_env && strcmp(cf_env, "true") == 0) ? 1 : 0;

    const char *env = getenv("ARWS_TRUSTED_PROXY");
    if (!env || !env[0]) return;

    char list[2048];
    int ln = snprintf(list, sizeof(list), "%s", env);
    if (ln <= 0 || (size_t)ln >= sizeof(list)) return;

    char *p = list;
    while (*p && g_trusted_proxy_count < ARWS_MAX_TRUSTED_PROXIES) {
        while (*p == ' ' || *p == '\t' || *p == ',') p++;
        if (!*p) break;
        char *comma = strchr(p, ',');
        if (comma) *comma = '\0';

        int prefix = 32;
        char *slash = strchr(p, '/');
        if (slash) {
            *slash = '\0';
            char *endp = NULL;
            long pfx = strtol(slash + 1, &endp, 10);
            if (endp == slash + 1 || *endp != '\0' || pfx < 0 || pfx > 32) {
                p = comma ? (comma + 1) : (p + strlen(p));
                continue;
            }
            prefix = (int)pfx;
        }
        uint32_t net_host = 0;
        if (parse_ipv4_host(p, &net_host)) {
            uint32_t mask = (prefix == 0) ? 0U : (~0U << (32 - prefix));
            g_trusted_proxies[g_trusted_proxy_count].net_host = net_host & mask;
            g_trusted_proxies[g_trusted_proxy_count].mask_host = mask;
            g_trusted_proxy_count++;
        }
        p = comma ? (comma + 1) : (p + strlen(p));
    }
}

static int ip_is_trusted_proxy(const char *ip) {
    if (g_trusted_proxy_count <= 0) return 0;
    uint32_t addr_host = 0;
    if (!parse_ipv4_host(ip, &addr_host)) return 0;
    for (int i = 0; i < g_trusted_proxy_count; i++) {
        if ((addr_host & g_trusted_proxies[i].mask_host) == g_trusted_proxies[i].net_host) {
            return 1;
        }
    }
    return 0;
}

static int ip_looks_valid(const char *ip) {
    if (!ip || ip[0] == '\0') return 0;
    size_t len = 0;
    while (ip[len] != '\0') {
        unsigned char c = (unsigned char)ip[len];
        if (len >= 63) return 0;
        int ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
                 (c >= 'A' && c <= 'F') || c == '.' || c == ':';
        if (!ok) return 0;
        len++;
    }
    return 1;
}

int server_path_safe(const char *path) {
    if (!path || path[0] == '\0') return 0;
    if (strstr(path, "..")) return 0;
    if (strstr(path, "%2e") || strstr(path, "%2E")) return 0;
    if (strstr(path, "%2f") || strstr(path, "%2F")) return 0;
    if (strstr(path, "%5c") || strstr(path, "%5C")) return 0;
    if (strstr(path, "%00")) return 0;
    for (size_t i = 0; path[i] != '\0'; i++) {
        unsigned char c = (unsigned char)path[i];
        if (c == '\\' || c < 0x20 || c == 0x7F) return 0;
    }
    return 1;
}

/* -------------------------------------------------------------------------
 * Timing Wheel adapter & O(1) Slot Free-List
 * ------------------------------------------------------------------------- */

static ArwsWheelNode *wheel_get_node(void *ctx, int32_t slot_idx) {
    ArwsWorker *w = (ArwsWorker *)ctx;
    if (!w || slot_idx < 0 || slot_idx >= ARWS_CONNS_PER_WORKER) return NULL;
    return &w->slots[slot_idx].wheel_node;
}

static void worker_slots_init(ArwsWorker *w) {
    w->free_head = -1;
    w->inited_count = 0;
    w->active_conns = 0;
}

static ArwsConnSlot *worker_slot_alloc(ArwsWorker *w) {
    ArwsConnSlot *s = NULL;
    if (w->free_head >= 0) {
        int32_t idx = w->free_head;
        s = &w->slots[idx];
        w->free_head = s->next_free_idx;
    } else if (w->inited_count < ARWS_CONNS_PER_WORKER) {
        int32_t idx = w->inited_count++;
        s = &w->slots[idx];
        s->fd = -1;
        s->slot_idx = idx;
        s->wheel_node.prev_idx = -1;
        s->wheel_node.next_idx = -1;
        s->wheel_node.bucket = -1;
        s->worker = w;
    } else {
        return NULL;
    }

    s->next_free_idx = -1;
    s->state = ARWS_CONN_READ_HEADERS;
    s->keep_alive = 1;
    s->reqs_served = 0;
    s->response_sent = 0;
    s->headers_parsed = 0;
    s->body_start = 0;
    s->content_length = 0;
    s->total_needed = 0;
    s->read_len = 0;
    s->read_buf[0] = '\0';
    s->extra_headers_len = 0;
    s->write_len = 0;
    s->write_off = 0;
    s->sf_memfd = -1;
    s->sf_offset = 0;
    s->sf_remaining = 0;
    s->sf_fp = NULL;
    s->proto_ver = ARWS_PROTO_HTTP1;
    s->h2 = NULL;
    s->h2_out = NULL;
    s->h2_out_len = 0;
    s->h2_out_off = 0;
    s->h2_out_cap = 0;
    s->cap_active = 0;
    s->cap_buf = NULL;
    s->cap_len = 0;
    s->cap_cap = 0;
    s->heap_body = NULL;
    s->heap_body_cap = 0;
    s->heap_body_len = 0;
    s->using_heap_body = 0;
    s->ssl = NULL;
    s->trace_id[0] = '\0';
    s->current_path[0] = '\0';
    memset(&s->req, 0, sizeof(s->req));
    w->active_conns++;
    return s;
}

static void worker_slot_free(ArwsWorker *w, ArwsConnSlot *s) {
    if (!w || !s) return;
    arws_wheel_cancel(&w->wheel, w, wheel_get_node, s->slot_idx);
    if (s->req.json_doc) {
        cJSON_Delete(s->req.json_doc);
        s->req.json_doc = NULL;
    }
    if (s->heap_body) {
        ar_mem_free(s->heap_body);
        s->heap_body = NULL;
    }
    s->heap_body_cap = 0;
    s->heap_body_len = 0;
    s->using_heap_body = 0;
    if (s->sf_fp) {
        fclose(s->sf_fp);
        s->sf_fp = NULL;
    }
    if (s->h2) {
        arws_h2_session_free(s->h2);
        s->h2 = NULL;
    }
    free(s->h2_out);
    s->h2_out = NULL;
    s->h2_out_len = 0;
    s->h2_out_off = 0;
    s->h2_out_cap = 0;
    s->cap_active = 0;
    free(s->cap_buf);
    s->cap_buf = NULL;
    s->cap_len = 0;
    s->cap_cap = 0;
    s->proto_ver = ARWS_PROTO_HTTP1;
    if (s->ssl) {
        ar_ssl_free(s->ssl);
        s->ssl = NULL;
    }
    if (s->fd >= 0) {
        ar_poll_remove(w->poll, s->fd);
        ar_socket_close(s->fd);
        s->fd = -1;
    }
    s->sf_memfd = -1;
    s->state = ARWS_CONN_FREE;
    s->next_free_idx = w->free_head;
    w->free_head = s->slot_idx;
    if (w->active_conns > 0) {
        w->active_conns--;
    }
}

/* Re-arms the O(1) idle/stall timeout for a connection slot. */
static void conn_arm_wheel(ArwsConnSlot *slot, uint32_t timeout_ms, uint64_t now_ms) {
    if (!slot || !slot->worker) return;
    arws_wheel_schedule(&slot->worker->wheel, slot->worker, wheel_get_node,
                        slot->slot_idx, timeout_ms, now_ms);
}

/* -------------------------------------------------------------------------
 * Listener Setup via AROS HAL
 * ------------------------------------------------------------------------- */

static int create_reuseport_listener(const char *bind_addr, int port) {
    int fd = ar_socket_create(1);
    if (fd < 0) return -1;

    if (ar_socket_reuseaddr(fd, 1) < 0 ||
        ar_socket_reuseport(fd, 1) < 0 ||
        ar_socket_set_nodelay(fd, 1) < 0 ||
        ar_socket_set_nonblock(fd) < 0) {
        ar_socket_close(fd);
        return -1;
    }

    if (ar_socket_bind(fd, bind_addr, (uint16_t)port) < 0) {
        ar_socket_close(fd);
        return -1;
    }

    if (ar_socket_listen(fd, 4096) < 0) {
        ar_socket_close(fd);
        return -1;
    }

    return fd;
}

/* -------------------------------------------------------------------------
 * Public Connection & Logging APIs
 * ------------------------------------------------------------------------- */

static void track_access(const char *ip, const char *path, int status, const char *trace_id) {
    if (g_logger) {
        g_logger(ip ? ip : "-", path ? path : "-", status, trace_id ? trace_id : "-");
    }
}

void server_set_logger(LoggerCallback callback) {
    g_logger = callback;
}

void server_set_bind_address(const char *addr) {
    if (addr && addr[0]) {
        snprintf(g_bind_address, sizeof(g_bind_address), "%s", addr);
    }
}

const char *server_get_client_ip(ClientConnection *conn) {
    return conn ? conn->client_ip : "";
}

const char *server_conn_get_trace_id(const ClientConnection *conn) {
    return conn ? conn->trace_id : "";
}

void server_conn_set_keepalive(ClientConnection *conn, int enable) {
    if (conn) {
        conn->keep_alive = enable ? 1 : 0;
    }
}

int server_conn_should_keepalive(const ClientConnection *conn) {
    return conn && conn->keep_alive &&
           (conn->reqs_served + 1U < ARWS_KEEPALIVE_MAX_REQS);
}

int server_conn_get_fd(ClientConnection *conn) {
    return conn ? conn->fd : -1;
}

void server_conn_close(ClientConnection *conn) {
    if (!conn) return;
    conn->keep_alive = 0;
    conn->state = ARWS_CONN_CLOSING;
}

/* ------------------------------------------------------------------------- */
/* Response capture for framed protocols (HTTP/2 / HTTP/3)                    */
/* ------------------------------------------------------------------------- */

#define ARWS_CAP_MAX_BYTES (16U * 1024U * 1024U)

static int cap_reserve(ClientConnection *conn, size_t extra) {
    if (extra > ARWS_CAP_MAX_BYTES || conn->cap_len > ARWS_CAP_MAX_BYTES - extra) {
        return -1;
    }
    size_t need = conn->cap_len + extra;
    if (need <= conn->cap_cap) return 0;
    size_t want = conn->cap_cap ? conn->cap_cap : 4096;
    while (want < need) {
        if (want > ARWS_CAP_MAX_BYTES / 2) { want = ARWS_CAP_MAX_BYTES; break; }
        want *= 2;
    }
    uint8_t *nb = (uint8_t *)realloc(conn->cap_buf, want);
    if (!nb) return -1;
    conn->cap_buf = nb;
    conn->cap_cap = want;
    return 0;
}

static int cap_append(ClientConnection *conn, const void *data, size_t len) {
    if (!conn || (!data && len)) return -1;
    if (len == 0) return 0;
    if (cap_reserve(conn, len) != 0) return -1;
    memcpy(conn->cap_buf + conn->cap_len, data, len);
    conn->cap_len += len;
    return 0;
}

static void cap_reset(ClientConnection *conn) {
    if (conn) conn->cap_len = 0;
}

/* Raw transport write used for protocol-level frames (egress is never captured). */
int server_conn_proto_version(const ClientConnection *conn) {
    return conn ? (int)conn->proto_ver : (int)ARWS_PROTO_HTTP1;
}

int server_conn_proto_write(ClientConnection *conn, const void *buf, size_t len) {
    if (!conn || !buf || len == 0) return -1;
    int saved = conn->cap_active;
    conn->cap_active = 0;
    ar_iovec_t iov;
    iov.iov_base = (void *)(uintptr_t)buf;
    iov.iov_len = len;
    int rc = server_conn_writev(conn, &iov, 1);
    conn->cap_active = saved;
    return (rc < 0) ? -1 : 0;
}

int server_conn_read(ClientConnection *conn, void *buf, int num) {
    if (!conn || conn->fd < 0 || !buf || num <= 0) return -1;
    errno = 0;
    if (conn->ssl) {
        return ar_ssl_read(conn->ssl, buf, num);
    }
    return ar_socket_recv(conn->fd, buf, (size_t)num);
}

int server_conn_write(ClientConnection *conn, const void *buf, int num) {
    if (!conn || !buf || num <= 0) return -1;
    if (conn->cap_active) {
        if (cap_append(conn, buf, (size_t)num) != 0) return -1;
        return num;
    }
    if (conn->fd < 0) return -1;
    const char *p = (const char *)buf;
    int sent = 0;
    while (sent < num) {
        errno = 0;
        int w = conn->ssl
                    ? ar_ssl_write(conn->ssl, p + sent, num - sent)
                    : ar_socket_send(conn->fd, p + sent, (size_t)(num - sent));
        if (w > 0) {
            sent += w;
            continue;
        }
        if (w == -EINTR || errno == EINTR) continue;
        if (w == -EAGAIN || w == -EWOULDBLOCK || errno == EAGAIN || errno == EWOULDBLOCK) {
            ArPoll *wp = ar_poll_create();
            if (!wp) return -1;
            if (ar_poll_add(wp, conn->fd, AR_EVENT_WRITE, NULL) != 0) {
                ar_poll_destroy(wp);
                return -1;
            }
            ArPollEvent ev;
            int r = ar_poll_wait(wp, &ev, 1, 10000);
            ar_poll_destroy(wp);
            if (r <= 0 || (ev.events & AR_EVENT_ERROR)) return -1;
            continue;
        }
        return -1;
    }
    return sent;
}

static void arm_write_event(ArwsConnSlot *conn) {
    if (conn && conn->worker && conn->worker->poll && conn->fd >= 0) {
        ar_poll_mod(conn->worker->poll, conn->fd, AR_EVENT_WRITE);
    }
}

static int buffer_remaining_iov(ClientConnection *conn, const ar_iovec_t *iov, int iovcnt, size_t skip) {
    size_t copied = 0;
    for (int i = 0; i < iovcnt; i++) {
        if (!iov[i].iov_base || iov[i].iov_len == 0) continue;
        if (skip >= iov[i].iov_len) {
            skip -= iov[i].iov_len;
            continue;
        }
        const char *src = (const char *)iov[i].iov_base + skip;
        size_t rem = iov[i].iov_len - skip;
        skip = 0;
        if (rem > ARWS_WRITE_BUF_SIZE - copied) {
            return -1; /* fail-closed: do not silently truncate */
        }
        memcpy(conn->write_buf + copied, src, rem);
        copied += rem;
    }
    conn->write_len = copied;
    conn->write_off = 0;
    conn->state = ARWS_CONN_WRITE_IOV;
    arm_write_event(conn);
    return 0;
}

int server_conn_writev(ClientConnection *conn, const ar_iovec_t *iov, int iovcnt) {
    if (!conn || !iov || iovcnt <= 0) return -1;

    size_t total_len = 0;
    for (int i = 0; i < iovcnt; i++) {
        if (iov[i].iov_len > SIZE_MAX - total_len) return -1;
        total_len += iov[i].iov_len;
    }

    if (conn->cap_active) {
        for (int i = 0; i < iovcnt; i++) {
            if (iov[i].iov_len && cap_append(conn, iov[i].iov_base, iov[i].iov_len) != 0) {
                return -1;
            }
        }
        return (int)total_len;
    }

    if (conn->fd < 0) return -1;

    if (conn->ssl) {
        size_t sent = 0;
        for (int i = 0; i < iovcnt; i++) {
            if (!iov[i].iov_base || iov[i].iov_len == 0) continue;
            size_t off = 0;
            while (off < iov[i].iov_len) {
                size_t chunk = iov[i].iov_len - off;
                errno = 0;
                int w = ar_ssl_write(conn->ssl, (const char *)iov[i].iov_base + off,
                                     (chunk > (size_t)INT_MAX) ? INT_MAX : (int)chunk);
                if (w <= 0) {
                    if (w == -EAGAIN || w == -EWOULDBLOCK || errno == EAGAIN || errno == EWOULDBLOCK) {
                        if (buffer_remaining_iov(conn, iov, iovcnt, sent) < 0) return -1;
                        return (int)sent;
                    }
                    return -1;
                }
                off += (size_t)w;
                sent += (size_t)w;
            }
        }
        return (int)sent;
    }

    errno = 0;
    ssize_t n = ar_socket_writev(conn->fd, iov, iovcnt);
    if (n >= 0 && (size_t)n == total_len) {
        return (int)n;
    }
    if (n < 0 && n != -EAGAIN && n != -EWOULDBLOCK && errno != EAGAIN && errno != EWOULDBLOCK) {
        return -1;
    }

    /* Partial write or EAGAIN: fail-closed if remainder exceeds ARWS_WRITE_BUF_SIZE */
    size_t sent = (n > 0) ? (size_t)n : 0;
    if (buffer_remaining_iov(conn, iov, iovcnt, sent) < 0) {
        return -1;
    }
    return (int)sent;
}

/* Resumes a TLS sendfile transfer from conn->sf_*. Returns 1 = complete,
 * 0 = would block (write event re-armed), -1 = fatal error. */
static int tls_sendfile_continue(ClientConnection *conn) {
    if (!conn || !conn->ssl) return -1;

    if (ar_ssl_ktls_send_active(conn->ssl)) {
        while (conn->sf_remaining > 0) {
            errno = 0;
            ssize_t sent = ar_ssl_sendfile(conn->ssl, conn->sf_memfd,
                                           conn->sf_offset, conn->sf_remaining);
            if (sent < 0) {
                if (sent == -EINTR || errno == EINTR) continue;
                if (sent == -EAGAIN || sent == -EWOULDBLOCK || errno == EAGAIN || errno == EWOULDBLOCK) {
                    return 0;
                }
                return -1;
            }
            if (sent == 0) return -1;
            conn->sf_offset += (uint64_t)sent;
            conn->sf_remaining -= (size_t)sent;
        }
        return 1;
    }

    char buf[16384];
    while (conn->sf_remaining > 0) {
        size_t chunk = (conn->sf_remaining > sizeof(buf)) ? sizeof(buf) : conn->sf_remaining;
        errno = 0;
        ssize_t nread = ar_fd_pread(conn->sf_memfd, buf, chunk, conn->sf_offset);
        if (nread < 0) {
            if (nread == -EINTR || errno == EINTR) continue;
            return -1;
        }
        if (nread == 0) return -1;
        size_t written = 0;
        while (written < (size_t)nread) {
            errno = 0;
            int w = ar_ssl_write(conn->ssl, buf + written, (int)((size_t)nread - written));
            if (w <= 0) {
                if (w == -EINTR || errno == EINTR) continue;
                if (w == -EAGAIN || w == -EWOULDBLOCK || errno == EAGAIN || errno == EWOULDBLOCK) {
                    conn->sf_offset += (uint64_t)written;
                    conn->sf_remaining -= (size_t)written;
                    return 0;
                }
                return -1;
            }
            written += (size_t)w;
        }
        conn->sf_offset += (uint64_t)nread;
        conn->sf_remaining -= (size_t)nread;
    }
    return 1;
}

int server_conn_sendfile_slice(ClientConnection *conn, int memfd, uint64_t offset, size_t size,
                               const char *preformatted_hdr, size_t hdr_len) {
    if (!conn || conn->fd < 0 || memfd < 0) return -1;
    if (offset > (uint64_t)INT64_MAX || size > (uint64_t)INT64_MAX - offset) return -1;
    if (hdr_len > ARWS_WRITE_BUF_SIZE) return -1;

    if (conn->cap_active) {
        if (preformatted_hdr && hdr_len > 0 &&
            cap_append(conn, preformatted_hdr, hdr_len) != 0) {
            return -1;
        }
        uint64_t off = offset;
        size_t remaining = size;
        char buf[16384];
        while (remaining > 0) {
            size_t chunk = (remaining > sizeof(buf)) ? sizeof(buf) : remaining;
            ssize_t nread = ar_fd_pread(memfd, buf, chunk, off);
            if (nread < 0) {
                if (nread == -EINTR || errno == EINTR) continue;
                return -1;
            }
            if (nread == 0) return -1;
            if (cap_append(conn, buf, (size_t)nread) != 0) return -1;
            off += (uint64_t)nread;
            remaining -= (size_t)nread;
        }
        return 0;
    }

    if (conn->ssl) {
        if (preformatted_hdr && hdr_len > 0) {
            size_t h_off = 0;
            while (h_off < hdr_len) {
                errno = 0;
                int w = server_conn_write(conn, preformatted_hdr + h_off, (int)(hdr_len - h_off));
                if (w <= 0) {
                    if (w == -EINTR || errno == EINTR) continue;
                    if (w == -EAGAIN || w == -EWOULDBLOCK || errno == EAGAIN || errno == EWOULDBLOCK) {
                        size_t rem = hdr_len - h_off;
                        if (rem > ARWS_WRITE_BUF_SIZE) return -1;
                        memcpy(conn->write_buf, preformatted_hdr + h_off, rem);
                        conn->write_len = rem;
                        conn->write_off = 0;
                        conn->sf_memfd = memfd;
                        conn->sf_offset = offset;
                        conn->sf_remaining = size;
                        conn->state = ARWS_CONN_WRITE_SENDFILE;
                        arm_write_event(conn);
                        return 0;
                    }
                    return -1;
                }
                h_off += (size_t)w;
            }
        }
        if (size == 0) return 0;

        conn->sf_memfd = memfd;
        conn->sf_offset = offset;
        conn->sf_remaining = size;
        int rc = tls_sendfile_continue(conn);
        if (rc < 0) return -1;
        if (rc == 0) {
            conn->state = ARWS_CONN_WRITE_SENDFILE;
            arm_write_event(conn);
            return 0;
        }
        conn->sf_memfd = -1;
        return 0;
    }

    ar_socket_set_cork(conn->fd, 1);

    if (preformatted_hdr && hdr_len > 0) {
        int w = ar_socket_send(conn->fd, preformatted_hdr, hdr_len);
        if (w < 0) {
            ar_socket_set_cork(conn->fd, 0);
            if (w == -EAGAIN || w == -EWOULDBLOCK || errno == EAGAIN || errno == EWOULDBLOCK) {
                memcpy(conn->write_buf, preformatted_hdr, hdr_len);
                conn->write_len = hdr_len;
                conn->write_off = 0;
                conn->sf_memfd = memfd;
                conn->sf_offset = offset;
                conn->sf_remaining = size;
                conn->state = ARWS_CONN_WRITE_SENDFILE;
                arm_write_event(conn);
                return 0;
            }
            return -1;
        }
        if ((size_t)w < hdr_len) {
            size_t rem_hdr = hdr_len - (size_t)w;
            memcpy(conn->write_buf, preformatted_hdr + w, rem_hdr);
            conn->write_len = rem_hdr;
            conn->write_off = 0;
            conn->sf_memfd = memfd;
            conn->sf_offset = offset;
            conn->sf_remaining = size;
            conn->state = ARWS_CONN_WRITE_SENDFILE;
            arm_write_event(conn);
            return 0;
        }
    }

    uint64_t off = offset;
    size_t remaining = size;
    while (remaining > 0) {
        ssize_t sent = ar_socket_sendfile(conn->fd, memfd, &off, remaining);
        if (sent < 0) {
            if (sent == -EINTR || errno == EINTR) continue;
            if (sent == -EAGAIN || sent == -EWOULDBLOCK || errno == EAGAIN || errno == EWOULDBLOCK) {
                conn->write_len = 0;
                conn->write_off = 0;
                conn->sf_memfd = memfd;
                conn->sf_offset = off;
                conn->sf_remaining = remaining;
                conn->state = ARWS_CONN_WRITE_SENDFILE;
                arm_write_event(conn);
                return 0;
            }
            ar_socket_set_cork(conn->fd, 0);
            return -1;
        }
        if (sent == 0) {
            ar_socket_set_cork(conn->fd, 0);
            return -1;
        }
        remaining -= (size_t)sent;
    }

    ar_socket_set_cork(conn->fd, 0);
    return 0;
}

/* -------------------------------------------------------------------------
 * HTTP Response Helpers (Zero-Heap via writev)
 * ------------------------------------------------------------------------- */

static const char *http_status_text(int status) {
    switch (status) {
        case 200: return "OK";
        case 201: return "Created";
        case 204: return "No Content";
        case 301: return "Moved Permanently";
        case 302: return "Found";
        case 400: return "Bad Request";
        case 401: return "Unauthorized";
        case 403: return "Forbidden";
        case 404: return "Not Found";
        case 413: return "Payload Too Large";
        case 429: return "Too Many Requests";
        case 431: return "Request Header Fields Too Large";
        case 500: return "Internal Server Error";
        case 501: return "Not Implemented";
        case 502: return "Bad Gateway";
        case 503: return "Service Unavailable";
        default:  return "OK";
    }
}

void server_add_header(ClientConnection *conn, const char *header_line) {
    if (!conn || !header_line || has_crlf(header_line)) return;
    size_t len = strlen(header_line);
    if (conn->extra_headers_len + len + 2 < ARWS_EXTRA_HDR_BUF) {
        memcpy(conn->extra_headers + conn->extra_headers_len, header_line, len);
        conn->extra_headers_len += len;
        conn->extra_headers[conn->extra_headers_len++] = '\r';
        conn->extra_headers[conn->extra_headers_len++] = '\n';
    }
}

void server_send_response(ClientConnection *conn, int status, const char *content_type, const char *body) {
    if (!conn) return;
    size_t body_len = (status == 204 || status == 304 || !body) ? 0 : strlen(body);
    const char *ctype = (content_type && !has_crlf(content_type)) ? content_type : "text/plain";
    const char *conn_hdr = server_conn_should_keepalive(conn)
                           ? "keep-alive" : "close";

    char hdr_buf[4096];
    int hdr_len;
    if (status == 204 || status == 304) {
        hdr_len = snprintf(hdr_buf, sizeof(hdr_buf),
            "HTTP/1.1 %d %s\r\n"
            "Connection: %s\r\n"
            "X-ALRI-Trace-ID: %s\r\n"
            "%.*s"
            "\r\n",
            status, http_status_text(status),
            conn_hdr,
            conn->trace_id,
            (int)conn->extra_headers_len, conn->extra_headers);
    } else {
        hdr_len = snprintf(hdr_buf, sizeof(hdr_buf),
            "HTTP/1.1 %d %s\r\n"
            "Content-Type: %s\r\n"
            "Content-Length: %zu\r\n"
            "Connection: %s\r\n"
            "X-ALRI-Trace-ID: %s\r\n"
            "%.*s"
            "\r\n",
            status, http_status_text(status),
            ctype,
            body_len,
            conn_hdr,
            conn->trace_id,
            (int)conn->extra_headers_len, conn->extra_headers);
    }

    if (hdr_len <= 0 || (size_t)hdr_len >= sizeof(hdr_buf)) {
        server_conn_close(conn);
        return;
    }

    ar_iovec_t iov[2];
    iov[0].iov_base = hdr_buf;
    iov[0].iov_len  = (size_t)hdr_len;
    int iovcnt = 1;
    if (body && body_len > 0) {
        iov[1].iov_base = (void *)(uintptr_t)body;
        iov[1].iov_len  = body_len;
        iovcnt = 2;
    }
    if (server_conn_writev(conn, iov, iovcnt) < 0) {
        server_conn_close(conn);
    }

    conn->response_sent = 1;
    track_access(conn->client_ip, conn->current_path, status, conn->trace_id);
}

void server_redirect(ClientConnection *conn, const char *url) {
    if (!conn || !url || url[0] == '\0' || has_crlf(url)) return;
    char loc[1024];
    int n = snprintf(loc, sizeof(loc), "Location: %s", url);
    if (n < 0 || (size_t)n >= sizeof(loc)) return;
    server_add_header(conn, loc);
    server_send_response(conn, 302, "text/plain", "");
}

void server_send_404(ClientConnection *conn) {
    server_send_response(conn, 404, "text/plain", "404 Not Found");
}

void server_send_json(ClientConnection *conn, int status, cJSON *json_obj) {
    if (!conn || !json_obj) return;
    char *str = cJSON_PrintUnformatted(json_obj);
    if (str) {
        server_send_response(conn, status, "application/json", str);
        cJSON_free(str);
    } else {
        server_send_response(conn, 500, "application/json", "{\"error\":\"json_encode\"}");
    }
}

int server_serve_file(ClientConnection *conn, const char *filepath, const char *content_type) {
    if (!conn || !filepath || !server_path_safe(filepath)) {
        if (conn) server_send_404(conn);
        return -1;
    }
    const char *ctype = (content_type && !has_crlf(content_type)) ? content_type : "application/octet-stream";

    char resolved[4096];
    if (!realpath(filepath, resolved)) {
        server_send_404(conn);
        return -1;
    }
    /* Resolve-then-open with O_NOFOLLOW to close the symlink TOCTOU window. */
    int ffd = open(resolved, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (ffd < 0) {
        server_send_404(conn);
        return -1;
    }
    struct stat st;
    if (fstat(ffd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) {
        close(ffd);
        server_send_404(conn);
        return -1;
    }
    FILE *fp = fdopen(ffd, "rbe");
    if (!fp) {
        close(ffd);
        server_send_404(conn);
        return -1;
    }
    long fsize = (long)st.st_size;

    const char *conn_hdr = server_conn_should_keepalive(conn)
                           ? "keep-alive" : "close";

    char hdr_buf[2048];
    int hdr_len = snprintf(hdr_buf, sizeof(hdr_buf),
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %ld\r\n"
        "Connection: %s\r\n"
        "X-ALRI-Trace-ID: %s\r\n"
        "\r\n",
        ctype, fsize, conn_hdr, conn->trace_id);

    if (hdr_len <= 0 || (size_t)hdr_len >= sizeof(hdr_buf)) {
        fclose(fp);
        server_conn_close(conn);
        return -1;
    }

    if (!conn->ssl && (size_t)fsize <= 32768) {
        char body_buf[32768];
        size_t got = (fsize > 0) ? fread(body_buf, 1, (size_t)fsize, fp) : 0;
        fclose(fp);
        if (got != (size_t)fsize) {
            server_conn_close(conn);
            return -1;
        }
        ar_iovec_t iov[2];
        iov[0].iov_base = hdr_buf;
        iov[0].iov_len = (size_t)hdr_len;
        iov[1].iov_base = body_buf;
        iov[1].iov_len = got;
        if (server_conn_writev(conn, iov, (got > 0) ? 2 : 1) < 0) {
            server_conn_close(conn);
            return -1;
        }
        conn->response_sent = 1;
        track_access(conn->client_ip, conn->current_path, 200, conn->trace_id);
        return 0;
    }

    int hw = server_conn_write(conn, hdr_buf, hdr_len);
    if (hw < 0) {
        if (hw == -EAGAIN || hw == -EWOULDBLOCK || errno == EAGAIN || errno == EWOULDBLOCK) {
            memcpy(conn->write_buf, hdr_buf, (size_t)hdr_len);
            conn->write_len = (size_t)hdr_len;
            conn->write_off = 0;
            conn->sf_fp = fp;
            conn->sf_remaining = (size_t)fsize;
            conn->state = ARWS_CONN_WRITE_IOV;
            arm_write_event(conn);
            conn->response_sent = 1;
            track_access(conn->client_ip, conn->current_path, 200, conn->trace_id);
            return 0;
        }
        fclose(fp);
        server_conn_close(conn);
        return -1;
    }
    if (hw < hdr_len) {
        size_t rem = (size_t)(hdr_len - hw);
        memcpy(conn->write_buf, hdr_buf + hw, rem);
        conn->write_len = rem;
        conn->write_off = 0;
        conn->sf_fp = fp;
        conn->sf_remaining = (size_t)fsize;
        conn->state = ARWS_CONN_WRITE_IOV;
        arm_write_event(conn);
        conn->response_sent = 1;
        track_access(conn->client_ip, conn->current_path, 200, conn->trace_id);
        return 0;
    }

    size_t nread;
    while ((nread = fread(conn->write_buf, 1, sizeof(conn->write_buf), fp)) > 0) {
        size_t off = 0;
        while (off < nread) {
            int w = server_conn_write(conn, conn->write_buf + off, (int)(nread - off));
            if (w < 0) {
                if (w == -EAGAIN || w == -EWOULDBLOCK || errno == EAGAIN || errno == EWOULDBLOCK) {
                    conn->write_off = off;
                    conn->write_len = nread;
                    conn->sf_fp = fp;
                    conn->state = ARWS_CONN_WRITE_IOV;
                    arm_write_event(conn);
                    conn->response_sent = 1;
                    track_access(conn->client_ip, conn->current_path, 200, conn->trace_id);
                    return 0;
                }
                fclose(fp);
                server_conn_close(conn);
                return -1;
            }
            if (w == 0) {
                fclose(fp);
                server_conn_close(conn);
                return -1;
            }
            off += (size_t)w;
        }
    }
    if (ferror(fp)) {
        fclose(fp);
        server_conn_close(conn);
        return -1;
    }
    fclose(fp);
    conn->response_sent = 1;
    track_access(conn->client_ip, conn->current_path, 200, conn->trace_id);
    return 0;
}

/* -------------------------------------------------------------------------
 * HTTP Request Parsing (Zero-Heap in-place, Strict Content-Length)
 * ------------------------------------------------------------------------- */

const char *get_header(HttpRequest *req, const char *header_name) {
    if (!req || !header_name) return NULL;
    for (int i = 0; i < req->header_count; i++) {
        if (strcasecmp(req->headers[i].name, header_name) == 0) {
            return req->headers[i].value;
        }
    }
    return NULL;
}

const char *get_query_param(HttpRequest *req, const char *key) {
    if (!req || !key) return NULL;
    for (int i = 0; i < req->query_count; i++) {
        if (strcmp(req->parsed_query[i].key, key) == 0) {
            return req->parsed_query[i].value;
        }
    }
    return NULL;
}

const char *get_path_param(HttpRequest *req, const char *key) {
    if (!req || !key) return NULL;
    for (int i = 0; i < req->path_param_count; i++) {
        if (strcmp(req->path_params[i].key, key) == 0) {
            return req->path_params[i].value;
        }
    }
    return NULL;
}

cJSON *parse_json_body(HttpRequest *req) {
    if (!req || !req->body) return NULL;
    if (!req->json_doc) {
        if (req->body_length_in_buffer > 0) {
            req->json_doc = cJSON_ParseWithLength(req->body, (size_t)req->body_length_in_buffer);
        } else {
            req->json_doc = cJSON_Parse(req->body);
        }
    }
    return req->json_doc;
}

static int parse_strict_content_length(const char *val, size_t *out) {
    if (!val || !out || val[0] < '0' || val[0] > '9') return -1;
#ifdef ARWS_USE_RUST_GUARD
    uint64_t cl64 = 0;
    if (arws_guard_parse_content_length(val, strlen(val), &cl64) != 0) return -1;
    if (cl64 > (uint64_t)SIZE_MAX) return -1;
    *out = (size_t)cl64;
    return 0;
#else
    errno = 0;
    char *end = NULL;
    unsigned long long cl = strtoull(val, &end, 10);
    if (errno == ERANGE || end == val || *end != '\0') return -1;
    if (cl > (unsigned long long)SIZE_MAX) return -1;
    *out = (size_t)cl;
    return 0;
#endif
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

static int decode_path_pass(char *path) {
    char *src = path;
    char *dst = path;
    while (*src) {
        if (src[0] == '%' && src[1] != '\0' && src[2] != '\0') {
            int hi = hex_val(src[1]);
            int lo = hex_val(src[2]);
            if (hi >= 0 && lo >= 0) {
                unsigned char dec = (unsigned char)((hi << 4) | lo);
                if (dec == 0 || dec < 0x20 || dec == 0x7F) return -1;
                *dst++ = (char)dec;
                src += 3;
                continue;
            }
        }
        *dst++ = *src++;
    }
    *dst = '\0';
    return 0;
}

static void parse_query_params(HttpRequest *req) {
    if (!req) return;
    req->query_count = 0;
    req->query_parse_buf[0] = '\0';
    if (!req->query_params || req->query_params[0] == '\0') return;
    int n = snprintf(req->query_parse_buf, sizeof(req->query_parse_buf), "%s", req->query_params);
    if (n <= 0) return;
    char *q = req->query_parse_buf;
    while (q && q[0] != '\0' && req->query_count < (int)(sizeof(req->parsed_query) / sizeof(req->parsed_query[0]))) {
        char *amp = strchr(q, '&');
        if (amp) *amp = '\0';
        char *eq = strchr(q, '=');
        if (eq) *eq = '\0';
        if (q[0] != '\0') {
            req->parsed_query[req->query_count].key = q;
            req->parsed_query[req->query_count].value = eq ? (eq + 1) : "";
            req->query_count++;
        }
        q = amp ? (amp + 1) : NULL;
    }
}

static int parse_http_headers(ArwsConnSlot *conn, size_t hdr_end_offset) {
    char *buf = conn->read_buf;

    /* Reset per-request state to prevent cross-request leaks */
    conn->extra_headers_len = 0;
    conn->write_len = 0;
    conn->write_off = 0;
    conn->sf_memfd = -1;
    conn->sf_offset = 0;
    conn->sf_remaining = 0;
    conn->trace_id[0] = '\0';
    conn->current_path[0] = '\0';
    conn->using_heap_body = 0;
    conn->heap_body_len = 0;
    snprintf(conn->client_ip, sizeof(conn->client_ip), "%s", conn->peer_ip);

    /* Reject NUL bytes and bare CR/LF inside the header block */
    size_t hdr_limit = hdr_end_offset + 2;
    for (size_t i = 0; i < hdr_limit; i++) {
        unsigned char c = (unsigned char)buf[i];
        if (c == '\0') return -1;
        if (c == '\r') {
            if (i + 1 >= hdr_limit || buf[i + 1] != '\n') return -1;
        } else if (c == '\n') {
            if (i == 0 || buf[i - 1] != '\r') return -1;
        }
    }
    buf[hdr_limit] = '\0';

    HttpRequest *req = &conn->req;
    memset(req, 0, sizeof(*req));

    char *line_end = strstr(buf, "\r\n");
    if (!line_end) return -1;
    *line_end = '\0';

    char *sp1 = strchr(buf, ' ');
    if (!sp1 || sp1 == buf) return -1;
    *sp1 = '\0';
    req->method = buf;
    for (const char *m = req->method; *m; m++) {
        if (*m < 'A' || *m > 'Z') return -1;
    }

    char *sp2 = strchr(sp1 + 1, ' ');
    if (!sp2 || sp2 == sp1 + 1) return -1;
    *sp2 = '\0';
    char *full_path = sp1 + 1;
    char *version = sp2 + 1;

    if (strcmp(version, "HTTP/1.0") == 0) {
        conn->keep_alive = 0;
    } else if (strcmp(version, "HTTP/1.1") == 0) {
        conn->keep_alive = 1;
    } else {
        return -1;
    }

    for (const char *u = full_path; *u; u++) {
        unsigned char c = (unsigned char)*u;
        if (c <= 0x20 || c == 0x7F) return -1;
    }

    char *qmark = strchr(full_path, '?');
    if (qmark) {
        *qmark = '\0';
        req->query_params = qmark + 1;
        if (strstr(req->query_params, "%00")) return -1;
    }
#ifdef ARWS_USE_RUST_GUARD
    if (!arws_guard_validate_path_query(full_path, strlen(full_path),
                                        req->query_params,
                                        req->query_params ? strlen(req->query_params) : 0)) {
        return -1;
    }
#endif
    if (!server_path_safe(full_path)) return -1;

    /* Controlled double-decode check on path component */
    char path_check[512];
    int pn = snprintf(path_check, sizeof(path_check), "%s", full_path);
    if (pn < 0 || (size_t)pn >= sizeof(path_check)) return -1;
    for (int pass = 0; pass < 2; pass++) {
        if (decode_path_pass(path_check) != 0 || !server_path_safe(path_check)) {
            return -1;
        }
    }

    req->path = full_path;
    parse_query_params(req);
    snprintf(conn->current_path, sizeof(conn->current_path), "%s", req->path);

    char *cur = line_end + 2;
    size_t content_length = 0;
    int seen_content_length = 0;
    int seen_host = 0;
    int is_http11 = (strcmp(version, "HTTP/1.1") == 0);
    while (cur < buf + hdr_limit) {
        char *next = strstr(cur, "\r\n");
        if (!next) return -1;
        *next = '\0';
        if (cur == next) break;

        char *colon = strchr(cur, ':');
        if (!colon || colon == cur) return -1;
        for (const char *hn = cur; hn < colon; hn++) {
            unsigned char c = (unsigned char)*hn;
            if (c <= 0x20 || c == 0x7F) return -1;
        }

        *colon = '\0';
        char *val = colon + 1;
        while (*val == ' ' || *val == '\t') val++;
        for (const char *hv = val; *hv; hv++) {
            unsigned char c = (unsigned char)*hv;
            if ((c < 0x20 && c != '\t') || c == 0x7F) return -1;
        }

        if (req->header_count >= 100) return -1;
        req->headers[req->header_count].name = cur;
        req->headers[req->header_count].value = val;
        req->header_count++;

        if (strcasecmp(cur, "Host") == 0) {
            if (seen_host) return -1;
            seen_host = 1;
            int hn = snprintf(req->host, sizeof(req->host), "%s", val);
            if (hn < 0 || (size_t)hn >= sizeof(req->host)) return -1;
        } else if (strcasecmp(cur, "Connection") == 0) {
            if (strcasecmp(val, "close") == 0) {
                conn->keep_alive = 0;
            } else if (strcasecmp(val, "keep-alive") == 0) {
                conn->keep_alive = 1;
            }
        } else if (strcasecmp(cur, "Transfer-Encoding") == 0) {
            return -2; /* 501 Not Implemented */
        } else if (strcasecmp(cur, "Content-Length") == 0) {
            if (seen_content_length) return -1;
            seen_content_length = 1;
            if (parse_strict_content_length(val, &content_length) != 0) {
                return -1;
            }
        } else if (strcasecmp(cur, "Cookie") == 0) {
            req->cookies = val;
        }
        cur = next + 2;
    }

    if (is_http11 && !seen_host) {
        return -1;
    }

    if (ip_is_trusted_proxy(conn->peer_ip)) {
        if (g_behind_cloudflare) {
            const char *cf_ip = get_header(req, "CF-Connecting-IP");
            if (cf_ip && ip_looks_valid(cf_ip)) {
                snprintf(conn->client_ip, sizeof(conn->client_ip), "%s", cf_ip);
            }
        } else {
            const char *xff = get_header(req, "X-Forwarded-For");
            if (xff && xff[0]) {
                while (*xff == ' ' || *xff == '\t') xff++;
                char xff_buf[64];
                snprintf(xff_buf, sizeof(xff_buf), "%s", xff);
                char *comma = strchr(xff_buf, ',');
                if (comma) *comma = '\0';
                char *sp = xff_buf;
                while (*sp) {
                    if ((unsigned char)*sp <= 0x20) { *sp = '\0'; break; }
                    sp++;
                }
                if (ip_looks_valid(xff_buf)) {
                    snprintf(conn->client_ip, sizeof(conn->client_ip), "%s", xff_buf);
                }
            }
        }
    }

    const char *trace_hdr = get_header(req, "X-ALRI-Trace-ID");
    if (is_valid_trace_id(trace_hdr)) {
        snprintf(conn->trace_id, sizeof(conn->trace_id), "%s", trace_hdr);
    } else {
        generate_trace_id(conn->worker, conn->trace_id);
    }

    size_t body_start = hdr_end_offset + 4;
    size_t max_body = arws_route_max_body_bytes(req->path);
    if (content_length > max_body ||
        content_length > (size_t)INT_MAX ||
        content_length > SIZE_MAX - body_start) {
        return -3; /* 413 Payload Too Large */
    }

    conn->headers_parsed = 1;
    conn->body_start = body_start;
    conn->content_length = content_length;
    conn->total_needed = body_start + content_length;

    if (content_length > (size_t)(ARWS_HDR_BUF_SIZE - body_start)) {
        size_t need = content_length + 1;
        if (conn->heap_body_cap < need) {
            ar_mem_free(conn->heap_body);
            conn->heap_body = (char *)ar_mem_alloc(need);
            conn->heap_body_cap = conn->heap_body ? need : 0;
        }
        if (!conn->heap_body) {
            conn->headers_parsed = 0;
            return -4; /* 500 Internal Server Error */
        }
        size_t already = (conn->read_len > body_start) ? (conn->read_len - body_start) : 0;
        if (already > content_length) already = content_length;
        if (already > 0) {
            memcpy(conn->heap_body, conn->read_buf + body_start, already);
        }
        conn->heap_body_len = already;
        conn->using_heap_body = 1;
        if (conn->read_len > body_start + already) {
            size_t extra = conn->read_len - (body_start + already);
            memmove(conn->read_buf + body_start, conn->read_buf + body_start + already, extra);
            conn->read_len = body_start + extra;
        } else {
            conn->read_len = body_start;
        }
    }
    return 0;
}

/* -------------------------------------------------------------------------
 * HTTP/2 (SPEC-07): dispatch shim + non-blocking output pump
 * ------------------------------------------------------------------------- */

static int h2_name_ieq(const char *name, const char *lit) {
    size_t i = 0;
    for (; name[i] && lit[i]; i++) {
        char a = name[i];
        char b = lit[i];
        if (a >= 'A' && a <= 'Z') a = (char)(a - 'A' + 'a');
        if (b >= 'A' && b <= 'Z') b = (char)(b - 'A' + 'a');
        if (a != b) return 0;
    }
    return name[i] == '\0' && lit[i] == '\0';
}

/* Builds a canonical HTTP/1.1 request line + headers in slot->read_buf so the
 * battle-tested ARWS parser (parse_http_headers) validates h2 requests with
 * exactly the same anti-smuggling rules as HTTP/1.1. */
static int h2_build_synthetic(ArwsConnSlot *slot, const ArwsProtoRequest *req,
                              size_t *out_hdr_end) {
    char *buf = slot->read_buf;
    size_t cap = ARWS_HDR_BUF_SIZE;
    size_t pos = 0;
    int has_cl = 0;

    for (size_t i = 0; i < req->header_count; i++) {
        if (req->header_names[i] && h2_name_ieq(req->header_names[i], "content-length")) {
            has_cl = 1;
        }
    }

    const char *method = req->method ? req->method : "GET";
    const char *path = req->path ? req->path : "/";
    const char *query = req->query;
    int n = snprintf(buf, cap, "%s %s%s%s HTTP/1.1\r\n", method, path,
                     (query && query[0]) ? "?" : "", (query && query[0]) ? query : "");
    if (n < 0 || (size_t)n >= cap) return -1;
    pos = (size_t)n;

    const char *authority = (req->authority && req->authority[0]) ? req->authority
                                                                  : "arws.local";
    n = snprintf(buf + pos, cap - pos, "Host: %s\r\n", authority);
    if (n < 0 || (size_t)n >= cap - pos) return -1;
    pos += (size_t)n;

    for (size_t i = 0; i < req->header_count; i++) {
        const char *hn = req->header_names[i];
        const char *hv = req->header_values[i];
        if (!hn || !hv || h2_name_ieq(hn, "host")) continue;
        n = snprintf(buf + pos, cap - pos, "%s: %s\r\n", hn, hv);
        if (n < 0 || (size_t)n >= cap - pos) return -1;
        pos += (size_t)n;
    }

    if (req->body_len > 0 && !has_cl) {
        n = snprintf(buf + pos, cap - pos, "Content-Length: %zu\r\n", req->body_len);
        if (n < 0 || (size_t)n >= cap - pos) return -1;
        pos += (size_t)n;
    }

    if (pos < 2 || pos + 2 > cap) return -1;
    size_t p = pos;
    buf[pos++] = '\r';
    buf[pos++] = '\n';
    *out_hdr_end = p - 2;
    return 0;
}

static int h2_parse_captured(ArwsConnSlot *slot, ArwsProtoResponse *resp) {
    if (!slot->cap_buf || slot->cap_len < 12) return -1;

    const char *buf = (const char *)slot->cap_buf;
    size_t len = slot->cap_len;

    if (memcmp(buf, "HTTP/1.1 ", 9) != 0) return -1;
    int status = 0;
    for (int i = 9; i < 12; i++) {
        if (buf[i] < '0' || buf[i] > '9') return -1;
        status = status * 10 + (buf[i] - '0');
    }
    if (status < 100 || status > 999) return -1;

    size_t line_end = 0;
    for (size_t i = 0; i + 1 < len; i++) {
        if (buf[i] == '\r' && buf[i + 1] == '\n') { line_end = i; break; }
    }
    if (line_end == 0) return -1;

    size_t hdr_end = 0;
    for (size_t i = line_end + 2; i + 3 < len; i++) {
        if (buf[i] == '\r' && buf[i + 1] == '\n' &&
            buf[i + 2] == '\r' && buf[i + 3] == '\n') {
            hdr_end = i;
            break;
        }
    }
    if (hdr_end == 0) return -1;

    resp->status = status;
    resp->content_type = NULL;
    resp->extra_headers = buf + line_end + 2;
    resp->extra_headers_len = hdr_end - (line_end + 2);
    resp->body = buf + hdr_end + 4;
    resp->body_len = len - (hdr_end + 4);
    if (status == 204 || status == 304) {
        resp->body = NULL;
        resp->body_len = 0;
    }
    return 0;
}

/* Shared dispatch bridge: framed protocols are normalized into the canonical
 * HTTP/1.1 request shape, routed by the same pipeline, and the HTTP/1.1
 * response is captured and re-framed by the protocol driver. */
static int proto_dispatch_captured(ArwsConnSlot *slot, const ArwsProtoRequest *req,
                                   ArwsProtoResponse *resp) {
    if (!slot || !req || !resp) return -1;

    memset(resp, 0, sizeof(*resp));

    size_t hdr_end = 0;
    if (h2_build_synthetic(slot, req, &hdr_end) != 0) {
        resp->status = 431;
        resp->content_type = "text/plain; charset=utf-8";
        resp->body = "Request Header Fields Too Large";
        resp->body_len = 32;
        return 0;
    }

    if (hdr_end + 4 > ARWS_HDR_BUF_SIZE) {
        resp->status = 431;
        resp->content_type = "text/plain; charset=utf-8";
        resp->body = "Request Header Fields Too Large";
        resp->body_len = 31;
        return 0;
    }

    size_t max_body = arws_route_max_body_bytes(req->path);
    if (req->body_len > max_body || req->body_len > (size_t)INT_MAX) {
        resp->status = 413;
        resp->content_type = "text/plain; charset=utf-8";
        resp->body = "Payload Too Large";
        resp->body_len = 17;
        return 0;
    }

    cap_reset(slot);
    slot->cap_active = 1;
    int pr = parse_http_headers(slot, hdr_end);
    if (pr != 0) {
        slot->cap_active = 0;
        if (pr == -2) {
            resp->status = 501;
            resp->body = "Not Implemented";
        } else if (pr == -3) {
            resp->status = 413;
            resp->body = "Payload Too Large";
        } else if (pr == -4) {
            resp->status = 500;
            resp->body = "Internal Server Error";
        } else {
            resp->status = 400;
            resp->body = "Bad Request";
        }
        resp->content_type = "text/plain; charset=utf-8";
        resp->body_len = strlen((const char *)resp->body);
        return 0;
    }

    /* Framed protocols deliver length-delimited bodies without a terminating
     * NUL. The shared HTTP/1.1 pipeline (and user handlers) treat req->body as
     * a C string, so stage a NUL-terminated copy owned by the slot. */
    if (req->body_len > 0 && req->body) {
        size_t need = req->body_len + 1;
        if (slot->heap_body_cap < need) {
            ar_mem_free(slot->heap_body);
            slot->heap_body = (char *)ar_mem_alloc(need);
            slot->heap_body_cap = slot->heap_body ? need : 0;
        }
        if (!slot->heap_body) {
            slot->cap_active = 0;
            resp->status = 500;
            resp->content_type = "text/plain; charset=utf-8";
            resp->body = "Internal Server Error";
            resp->body_len = 21;
            return 0;
        }
        memcpy(slot->heap_body, req->body, req->body_len);
        slot->heap_body[req->body_len] = '\0';
        slot->req.body = slot->heap_body;
    } else {
        slot->req.body = NULL;
    }
    slot->req.body_length_in_buffer = (int)req->body_len;
    if (req->body_len > 0) slot->content_length = req->body_len;

    slot->response_sent = 0;
    slot->extra_headers_len = 0;
    if (!arws_ratelimit_check(slot->client_ip, slot->req.host, slot->req.path)) {
        slot->cap_active = 0;
        resp->status = 429;
        resp->content_type = "text/plain; charset=utf-8";
        resp->body = "Too Many Requests";
        resp->body_len = 17;
        return 0;
    }
    if (g_request_handler) {
        g_request_handler(slot, &slot->req);
    }
    slot->cap_active = 0;

    if (h2_parse_captured(slot, resp) != 0) {
        resp->status = 500;
        resp->content_type = "text/plain; charset=utf-8";
        resp->body = "Internal Server Error";
        resp->body_len = 21;
    }
    if (slot->heap_body && slot->heap_body_cap > 65536) {
        ar_mem_free(slot->heap_body);
        slot->heap_body = NULL;
        slot->heap_body_cap = 0;
    }
    slot->heap_body_len = 0;
    slot->using_heap_body = 0;
    return 0;
}

static int h2_server_handler(void *conn_ctx, const ArwsProtoRequest *req,
                             ArwsProtoResponse *resp, void *user_data) {
    (void)user_data;
    return proto_dispatch_captured((ArwsConnSlot *)conn_ctx, req, resp);
}

static int h3_server_handler(void *conn_ctx, const ArwsProtoRequest *req,
                             ArwsProtoResponse *resp, void *user_data) {
    (void)conn_ctx;
    return proto_dispatch_captured((ArwsConnSlot *)user_data, req, resp);
}

static int h2_out_reserve(ArwsConnSlot *slot, size_t extra) {
    size_t need = slot->h2_out_len + extra;
    if (need <= slot->h2_out_cap) return 0;
    size_t want = slot->h2_out_cap ? slot->h2_out_cap : 8192;
    while (want < need) {
        if (want > (size_t)-1 / 2) return -1;
        want *= 2;
    }
    uint8_t *nb = (uint8_t *)realloc(slot->h2_out, want);
    if (!nb) return -1;
    slot->h2_out = nb;
    slot->h2_out_cap = want;
    return 0;
}

/* Flush pending HTTP/2 frames. Returns 0 ok (possibly with buffered remainder),
 * -1 fatal. When the socket is not writable the write event stays armed. */
static int h2_flush(ArwsConnSlot *slot) {
    if (!slot || !slot->h2) return -1;

    for (;;) {
        if (slot->h2_out_off < slot->h2_out_len) {
            int w = server_conn_write(slot, slot->h2_out + slot->h2_out_off,
                                      (int)(slot->h2_out_len - slot->h2_out_off));
            if (w < 0) {
                if (w == -EAGAIN || w == -EWOULDBLOCK || errno == EAGAIN || errno == EWOULDBLOCK) {
                    arm_write_event(slot);
                    return 0;
                }
                return -1;
            }
            slot->h2_out_off += (size_t)w;
            if (slot->h2_out_off >= slot->h2_out_len) {
                slot->h2_out_off = 0;
                slot->h2_out_len = 0;
            }
            continue;
        }

        char tmp[8192];
        ssize_t n = arws_h2_session_write(slot->h2, tmp, sizeof(tmp));
        if (n < 0) return -1;
        if (n == 0) return 0;

        size_t off = 0;
        while (off < (size_t)n) {
            int w = server_conn_write(slot, tmp + off, (int)((size_t)n - off));
            if (w < 0) {
                if (w == -EAGAIN || w == -EWOULDBLOCK || errno == EAGAIN || errno == EWOULDBLOCK) {
                    if (h2_out_reserve(slot, (size_t)n - off) != 0) return -1;
                    memcpy(slot->h2_out + slot->h2_out_len, tmp + off, (size_t)n - off);
                    slot->h2_out_len += (size_t)n - off;
                    arm_write_event(slot);
                    return 0;
                }
                return -1;
            }
            off += (size_t)w;
        }
    }
}

static void handle_h2_read(ArwsWorker *w, ArwsConnSlot *slot, uint64_t now_ms) {
    for (;;) {
        int n = server_conn_read(slot, slot->write_buf, ARWS_WRITE_BUF_SIZE);
        if (n < 0) {
            if (n == -EAGAIN || n == -EWOULDBLOCK || errno == EAGAIN || errno == EWOULDBLOCK) break;
            worker_slot_free(w, slot);
            return;
        }
        if (n == 0) {
            worker_slot_free(w, slot);
            return;
        }
        if (arws_h2_session_read(slot->h2, slot->write_buf, (size_t)n) < 0) {
            worker_slot_free(w, slot);
            return;
        }
        if (h2_flush(slot) < 0) {
            worker_slot_free(w, slot);
            return;
        }
        if (arws_h2_session_is_closed(slot->h2)) {
            if (!arws_h2_session_want_write(slot->h2) &&
                slot->h2_out_off >= slot->h2_out_len) {
                worker_slot_free(w, slot);
                return;
            }
            break;
        }
        if (n < ARWS_WRITE_BUF_SIZE) break;
    }
    conn_arm_wheel(slot, ARWS_KEEPALIVE_IDLE_MS, now_ms);
}

/* -------------------------------------------------------------------------
 * Worker Event Loop (Shared-Nothing)
 * ------------------------------------------------------------------------- */

static void finish_request_keepalive(ArwsWorker *w, ArwsConnSlot *slot, uint64_t now_ms) {
    slot->reqs_served++;
    if (slot->req.json_doc) {
        cJSON_Delete(slot->req.json_doc);
        slot->req.json_doc = NULL;
    }

    if (!slot->keep_alive || slot->reqs_served >= ARWS_KEEPALIVE_MAX_REQS ||
        slot->state == ARWS_CONN_CLOSING) {
        worker_slot_free(w, slot);
        return;
    }

    size_t consumed = slot->using_heap_body ? slot->body_start : slot->total_needed;
    if (slot->read_len > consumed) {
        size_t rem = slot->read_len - consumed;
        memmove(slot->read_buf, slot->read_buf + consumed, rem);
        slot->read_len = rem;
    } else {
        slot->read_len = 0;
    }
    if (slot->heap_body && slot->heap_body_cap > 65536) {
        ar_mem_free(slot->heap_body);
        slot->heap_body = NULL;
        slot->heap_body_cap = 0;
    }
    slot->using_heap_body = 0;
    slot->heap_body_len = 0;
    slot->read_buf[slot->read_len] = '\0';
    slot->headers_parsed = 0;
    slot->body_start = 0;
    slot->content_length = 0;
    slot->total_needed = 0;
    slot->extra_headers_len = 0;
    slot->write_len = 0;
    slot->write_off = 0;
    slot->sf_memfd = -1;
    slot->sf_offset = 0;
    slot->sf_remaining = 0;
    slot->trace_id[0] = '\0';
    slot->current_path[0] = '\0';
    slot->state = ARWS_CONN_READ_HEADERS;

    arws_wheel_schedule(&w->wheel, w, wheel_get_node, slot->slot_idx,
                        ARWS_KEEPALIVE_IDLE_MS, now_ms);
}

static void handle_conn_read(ArwsWorker *w, ArwsConnSlot *slot, uint64_t now_ms);

static void handle_conn_write(ArwsWorker *w, ArwsConnSlot *slot, uint64_t now_ms) {
    /* Slow clients get the idle budget, not the 5s header timeout. */
    conn_arm_wheel(slot, ARWS_KEEPALIVE_IDLE_MS, now_ms);

    if (slot->proto_ver == ARWS_PROTO_HTTP2) {
        if (h2_flush(slot) < 0) {
            worker_slot_free(w, slot);
            return;
        }
        if (slot->h2_out_off < slot->h2_out_len) return; /* EAGAIN: wait writable */
        if (arws_h2_session_is_closed(slot->h2) &&
            !arws_h2_session_want_write(slot->h2)) {
            worker_slot_free(w, slot);
            return;
        }
        if (slot->worker && slot->worker->poll && slot->fd >= 0) {
            ar_poll_mod(slot->worker->poll, slot->fd, AR_EVENT_READ);
        }
        return;
    }

    if (slot->write_off < slot->write_len) {
        int n = server_conn_write(slot, slot->write_buf + slot->write_off,
                                  (int)(slot->write_len - slot->write_off));
        if (n < 0) {
            if (n == -EAGAIN || n == -EWOULDBLOCK || errno == EAGAIN || errno == EWOULDBLOCK) return;
            worker_slot_free(w, slot);
            return;
        }
        if (n == 0) {
            worker_slot_free(w, slot);
            return;
        }
        slot->write_off += (size_t)n;
        if (slot->write_off < slot->write_len) return;
    }

    if (slot->sf_fp) {
        size_t nread;
        while ((nread = fread(slot->write_buf, 1, sizeof(slot->write_buf), slot->sf_fp)) > 0) {
            size_t off = 0;
            while (off < nread) {
                int nw = server_conn_write(slot, slot->write_buf + off, (int)(nread - off));
                if (nw < 0) {
                    if (nw == -EAGAIN || nw == -EWOULDBLOCK || errno == EAGAIN || errno == EWOULDBLOCK) {
                        slot->write_off = off;
                        slot->write_len = nread;
                        return;
                    }
                    worker_slot_free(w, slot);
                    return;
                }
                if (nw == 0) {
                    worker_slot_free(w, slot);
                    return;
                }
                off += (size_t)nw;
            }
        }
        if (ferror(slot->sf_fp)) {
            worker_slot_free(w, slot);
            return;
        }
        fclose(slot->sf_fp);
        slot->sf_fp = NULL;
    }

    if (slot->state == ARWS_CONN_WRITE_SENDFILE && slot->sf_remaining > 0) {
        if (slot->ssl) {
            int rc = tls_sendfile_continue(slot);
            if (rc < 0) {
                worker_slot_free(w, slot);
                return;
            }
            if (rc == 0) return; /* TLS backpressure: wait for writable */
        } else {
            while (slot->sf_remaining > 0) {
                errno = 0;
                ssize_t sent = ar_socket_sendfile(slot->fd, slot->sf_memfd,
                                                  &slot->sf_offset, slot->sf_remaining);
                if (sent < 0) {
                    if (sent == -EINTR || errno == EINTR) continue;
                    if (sent == -EAGAIN || sent == -EWOULDBLOCK || errno == EAGAIN || errno == EWOULDBLOCK) return;
                    ar_socket_set_cork(slot->fd, 0);
                    worker_slot_free(w, slot);
                    return;
                }
                if (sent == 0) {
                    ar_socket_set_cork(slot->fd, 0);
                    worker_slot_free(w, slot);
                    return;
                }
                slot->sf_remaining -= (size_t)sent;
            }
            ar_socket_set_cork(slot->fd, 0);
        }
        slot->sf_memfd = -1;
    }

    ar_poll_mod(w->poll, slot->fd, AR_EVENT_READ);
    finish_request_keepalive(w, slot, now_ms);
    if (slot->state == ARWS_CONN_READ_HEADERS && slot->read_len > 0) {
        handle_conn_read(w, slot, now_ms);
    }
}

static void handle_accept(ArwsWorker *w, uint64_t now_ms) {
    for (;;) {
        int cfd = ar_socket_accept(w->listen_fd);
        if (cfd < 0) {
            if (cfd == -EAGAIN || cfd == -EWOULDBLOCK || errno == EAGAIN || errno == EWOULDBLOCK) break;
            if (cfd == -EINTR || errno == EINTR) continue;
            break;
        }

        ArwsConnSlot *slot = worker_slot_alloc(w);
        if (!slot) {
            ar_socket_close(cfd);
            continue;
        }

        ar_socket_set_nonblock(cfd);
        ar_socket_set_nodelay(cfd, 1);

        slot->fd = cfd;
        if (ar_socket_get_peer_ip(cfd, slot->peer_ip, sizeof(slot->peer_ip)) != 0) {
            snprintf(slot->peer_ip, sizeof(slot->peer_ip), "0.0.0.0");
        }
        snprintf(slot->client_ip, sizeof(slot->client_ip), "%s", slot->peer_ip);

        if (w->mode == MODE_SECURE && g_ssl_ctx) {
            slot->ssl = ar_ssl_new(g_ssl_ctx, cfd);
            if (!slot->ssl) {
                worker_slot_free(w, slot);
                continue;
            }
            slot->state = ARWS_CONN_TLS_HANDSHAKE;
        } else {
            slot->state = ARWS_CONN_READ_HEADERS;
        }

        if (ar_poll_add(w->poll, cfd, AR_EVENT_READ, slot) != 0) {
            worker_slot_free(w, slot);
            continue;
        }

        arws_wheel_schedule(&w->wheel, w, wheel_get_node, slot->slot_idx,
                            ARWS_HEADER_TIMEOUT_MS, now_ms);
    }
}

static void handle_conn_read(ArwsWorker *w, ArwsConnSlot *slot, uint64_t now_ms) {
    if (slot->state != ARWS_CONN_TLS_HANDSHAKE &&
        slot->state != ARWS_CONN_READ_HEADERS &&
        slot->state != ARWS_CONN_READ_BODY) {
        return;
    }

    if (slot->proto_ver == ARWS_PROTO_HTTP2) {
        handle_h2_read(w, slot, now_ms);
        return;
    }

    if (slot->state == ARWS_CONN_TLS_HANDSHAKE) {
        errno = 0;
        int hs = ar_ssl_handshake(slot->ssl);
        if (hs < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) return;
            worker_slot_free(w, slot);
            return;
        }
        slot->state = ARWS_CONN_READ_HEADERS;

        /* ALPN: upgrade the connection to HTTP/2 when negotiated. */
        if (arws_proto_alpn_select(slot->ssl) == ARWS_PROTO_HTTP2) {
            ArwsH2SessionConfig hc;
            memset(&hc, 0, sizeof(hc));
            hc.handler = h2_server_handler;
            hc.conn_ctx = slot;
            slot->h2 = arws_h2_session_new(&hc);
            if (!slot->h2) {
                worker_slot_free(w, slot);
                return;
            }
            slot->proto_ver = ARWS_PROTO_HTTP2;
            if (h2_flush(slot) < 0) {
                worker_slot_free(w, slot);
                return;
            }
            handle_h2_read(w, slot, now_ms);
            return;
        }
        conn_arm_wheel(slot, ARWS_HEADER_TIMEOUT_MS, now_ms);
    }

    for (;;) {
        int need_recv = 0;
        if (!slot->headers_parsed) {
            slot->read_buf[slot->read_len] = '\0';
            char *hdr_end = strstr(slot->read_buf, "\r\n\r\n");
            if (!hdr_end) {
                need_recv = 1;
            } else {
                size_t hdr_end_off = (size_t)(hdr_end - slot->read_buf);
                int pr = parse_http_headers(slot, hdr_end_off);
                if (pr != 0) {
                    slot->keep_alive = 0;
                    if (pr == -2) {
                        server_send_response(slot, 501, "text/plain", "Not Implemented");
                    } else if (pr == -3) {
                        server_send_response(slot, 413, "text/plain", "Payload Too Large");
                    } else if (pr == -4) {
                        server_send_response(slot, 500, "text/plain", "Internal Server Error");
                    } else {
                        server_send_response(slot, 400, "text/plain", "Bad Request");
                    }
                    worker_slot_free(w, slot);
                    return;
                }
            }
        }

        if (slot->headers_parsed && slot->using_heap_body &&
            slot->heap_body_len < slot->content_length) {
            slot->state = ARWS_CONN_READ_BODY;
            size_t rem = slot->content_length - slot->heap_body_len;
            size_t want = (rem > 65536U) ? 65536U : rem;
            int n = server_conn_read(slot, slot->heap_body + slot->heap_body_len, (int)want);
            if (n < 0) {
                if (n == -EAGAIN || n == -EWOULDBLOCK || errno == EAGAIN || errno == EWOULDBLOCK) break;
                worker_slot_free(w, slot);
                return;
            }
            if (n == 0) {
                worker_slot_free(w, slot);
                return;
            }
            slot->heap_body_len += (size_t)n;
            conn_arm_wheel(slot, ARWS_KEEPALIVE_IDLE_MS, now_ms);
            continue;
        }

        if (slot->headers_parsed && !slot->using_heap_body &&
            slot->read_len < slot->total_needed) {
            slot->state = ARWS_CONN_READ_BODY;
            need_recv = 1;
        }

        if (need_recv) {
            size_t avail = ARWS_HDR_BUF_SIZE - slot->read_len;
            if (avail == 0) {
                slot->keep_alive = 0;
                server_send_response(slot, 400, "text/plain", "Header Too Large");
                worker_slot_free(w, slot);
                return;
            }
            int n = server_conn_read(slot, slot->read_buf + slot->read_len, (int)avail);
            if (n < 0) {
                if (n == -EAGAIN || n == -EWOULDBLOCK || errno == EAGAIN || errno == EWOULDBLOCK) break;
                worker_slot_free(w, slot);
                return;
            }
            if (n == 0) {
                worker_slot_free(w, slot);
                return;
            }
            slot->read_len += (size_t)n;
            slot->read_buf[slot->read_len] = '\0';
            continue;
        }

        char saved_byte = '\0';
        size_t body_end = slot->body_start + slot->content_length;
        if (slot->content_length > 0) {
            if (slot->using_heap_body) {
                slot->heap_body[slot->content_length] = '\0';
                slot->req.body = slot->heap_body;
                slot->req.body_length_in_buffer = (int)slot->content_length;
            } else {
                saved_byte = slot->read_buf[body_end];
                slot->req.body = slot->read_buf + slot->body_start;
                slot->req.body[slot->content_length] = '\0';
                slot->req.body_length_in_buffer = (int)slot->content_length;
            }
        }

        /* Single Rate Limit check (SPEC-04.2): 1 = allowed, 0 = blocked */
        if (!arws_ratelimit_check(slot->client_ip, slot->req.host, slot->req.path)) {
            server_send_response(slot, 429, "text/plain", "Too Many Requests");
        } else {
            slot->response_sent = 0;
            slot->extra_headers_len = 0;
            if (g_request_handler) {
                g_request_handler(slot, &slot->req);
            }
        }

        if (slot->content_length > 0 && !slot->using_heap_body) {
            slot->read_buf[body_end] = saved_byte;
        }

        if (slot->state == ARWS_CONN_WRITE_IOV || slot->state == ARWS_CONN_WRITE_SENDFILE) {
            conn_arm_wheel(slot, ARWS_KEEPALIVE_IDLE_MS, now_ms);
            break;
        }

        finish_request_keepalive(w, slot, now_ms);
        if (slot->state == ARWS_CONN_FREE || slot->read_len == 0) break;
    }
}

static void *worker_thread_main(void *arg) {
    ArwsWorker *w = (ArwsWorker *)arg;
    ArPollEvent events[MAX_POLL_EVENTS];
    int32_t expired[256];

    while (atomic_load(&g_running)) {
        uint64_t now_ms = ar_time_ms();
        uint64_t now_ns = now_ms * 1000000ULL;
        int timeout_ms = (w->active_conns == 0) ? 1000 : 100;

        if (w->h3) {
            uint64_t exp = arws_h3_server_next_expiry(w->h3);
            if (exp != 0) {
                if (exp <= now_ns) {
                    timeout_ms = 0;
                } else {
                    uint64_t d = (exp - now_ns) / 1000000ULL;
                    if (d < (uint64_t)timeout_ms) timeout_ms = (int)d;
                }
            }
        }

        int nev = ar_poll_wait(w->poll, events, MAX_POLL_EVENTS, timeout_ms);
        now_ms = ar_time_ms();
        now_ns = now_ms * 1000000ULL;

        /* QUIC loss detection / PTO timers. */
        if (w->h3) {
            uint64_t exp = arws_h3_server_next_expiry(w->h3);
            if (exp != 0 && now_ns >= exp) {
                arws_h3_server_on_timer(w->h3, now_ns);
                (void)arws_h3_server_flush(w->h3, now_ns);
            }
        }

        for (int i = 0; i < nev; i++) {
            if (w->h3 && events[i].fd == w->h3_fd) {
                if (arws_h3_server_recv(w->h3, now_ns) >= 0) {
                    (void)arws_h3_server_flush(w->h3, now_ns);
                }
                continue;
            }
            if (events[i].fd == w->listen_fd) {
                handle_accept(w, now_ms);
            } else {
                ArwsConnSlot *slot = (ArwsConnSlot *)events[i].user_data;
                if (!slot || slot->state == ARWS_CONN_FREE) continue;
                if (events[i].events & AR_EVENT_ERROR) {
                    worker_slot_free(w, slot);
                } else if ((slot->state == ARWS_CONN_WRITE_IOV ||
                            slot->state == ARWS_CONN_WRITE_SENDFILE) &&
                           (events[i].events & AR_EVENT_READ) &&
                           !(events[i].events & AR_EVENT_WRITE)) {
                    /* os_poll_wait maps EPOLLHUP|EPOLLERR to AR_EVENT_READ */
                    worker_slot_free(w, slot);
                } else {
                    if (events[i].events & AR_EVENT_WRITE) {
                        handle_conn_write(w, slot, now_ms);
                    }
                    if ((events[i].events & AR_EVENT_READ) && slot->state != ARWS_CONN_FREE) {
                        handle_conn_read(w, slot, now_ms);
                    }
                }
            }
        }

        int nexp = arws_wheel_tick(&w->wheel, w, wheel_get_node, now_ms, expired, 256);
        for (int i = 0; i < nexp; i++) {
            ArwsConnSlot *slot = &w->slots[expired[i]];
            if (slot->state != ARWS_CONN_FREE) {
                worker_slot_free(w, slot);
            }
        }
    }

    /* Close pooled upstream sockets owned by this worker thread. */
    arws_stream_proxy_thread_cleanup();
    arws_proxy_thread_cleanup();

    return NULL;
}

static void init_ssl_context(void) {
    g_ssl_ctx = ar_ssl_ctx_create(1);
    if (!g_ssl_ctx) return;

    ar_ssl_ctx_enable_ktls(g_ssl_ctx);

    /* Advertise HTTP/2 over TLS via ALPN (RFC 7301). */
    size_t alpn_len = 0;
    const uint8_t *alpn = arws_proto_alpn_wire(0, &alpn_len);
    if (alpn && alpn_len) {
        (void)ar_ssl_ctx_set_alpn_server(g_ssl_ctx, alpn, alpn_len);
    }

    const char *cert_paths[] = {
        "storage/arws/certs/cert.pem",
        "arcore/storage/arws/certs/cert.pem",
        "../storage/arws/certs/cert.pem"
    };
    const char *key_paths[] = {
        "storage/arws/certs/key.pem",
        "arcore/storage/arws/certs/key.pem",
        "../storage/arws/certs/key.pem"
    };
    for (int i = 0; i < 3; i++) {
        if (ar_ssl_ctx_use_certificate(g_ssl_ctx, cert_paths[i], key_paths[i]) == 0) {
            snprintf(g_h3_cert_path, sizeof(g_h3_cert_path), "%s", cert_paths[i]);
            snprintf(g_h3_key_path, sizeof(g_h3_key_path), "%s", key_paths[i]);
            g_h3_enabled = 1;
            break;
        }
    }
    const char *h3_env = getenv("ARWS_DISABLE_H3");
    if (h3_env && h3_env[0] == '1') g_h3_enabled = 0;

    const char *cert_roots[] = {
        "storage/arws/certs",
        "arcore/storage/arws/certs",
        "../storage/arws/certs"
    };
    for (int r = 0; r < 3; r++) {
        DIR *cd = opendir(cert_roots[r]);
        if (!cd) continue;
        struct dirent *de;
        while ((de = readdir(cd)) != NULL) {
            if (de->d_name[0] == '.') continue;
            char cp[512], kp[512];
            int cl = snprintf(cp, sizeof(cp), "%s/%s/cert.pem", cert_roots[r], de->d_name);
            int kl = snprintf(kp, sizeof(kp), "%s/%s/key.pem", cert_roots[r], de->d_name);
            if (cl > 0 && (size_t)cl < sizeof(cp) && kl > 0 && (size_t)kl < sizeof(kp)) {
                ar_ssl_ctx_add_sni_cert(g_ssl_ctx, de->d_name, cp, kp);
            }
        }
        closedir(cd);
        break;
    }
}

int server_start(int port, int mode, RequestHandler handler) {
    if (atomic_load(&g_running)) return -1;
    if (port <= 0 || port > 65535) return -1;
    g_request_handler = handler;

    trusted_proxies_init();

    if (mode == MODE_SECURE) {
        init_ssl_context();
        if (!g_ssl_ctx) return -1;
    }

    int ncpu = ar_cpu_online_count();
    if (ncpu < 1) ncpu = 1;
    if (ncpu > ARWS_MAX_WORKERS) ncpu = ARWS_MAX_WORKERS;
    g_num_workers = ncpu;

    g_workers = (ArwsWorker *)calloc((size_t)g_num_workers, sizeof(ArwsWorker));
    if (!g_workers) {
        if (g_ssl_ctx) {
            ar_ssl_ctx_free(g_ssl_ctx);
            g_ssl_ctx = NULL;
        }
        return -1;
    }

    for (int i = 0; i < g_num_workers; i++) {
        g_workers[i].listen_fd = -1;
    }

    atomic_store(&g_running, 1);
    uint64_t now_ms = ar_time_ms();

    for (int i = 0; i < g_num_workers; i++) {
        ArwsWorker *w = &g_workers[i];
        w->worker_id = i;
        w->port = port;
        w->mode = mode;
        worker_rng_seed(w);
        worker_slots_init(w);
        arws_wheel_init(&w->wheel, now_ms);

        w->poll = ar_poll_create();
        w->listen_fd = create_reuseport_listener(g_bind_address, port);
        if (!w->poll || w->listen_fd < 0) {
            server_stop();
            return -1;
        }
        if (ar_poll_add(w->poll, w->listen_fd, AR_EVENT_READ, NULL) != 0) {
            server_stop();
            return -1;
        }

        /* HTTP/3 over QUIC: one UDP SO_REUSEPORT socket per worker. */
        w->h3 = NULL;
        w->h3_slot = NULL;
        w->h3_fd = -1;
        if (mode == MODE_SECURE && g_h3_enabled && g_h3_cert_path[0]) {
            w->h3_slot = (ArwsConnSlot *)calloc(1, sizeof(ArwsConnSlot));
            if (w->h3_slot) {
                w->h3_slot->fd = -1;
                w->h3_slot->worker = NULL;
                w->h3_slot->proto_ver = ARWS_PROTO_HTTP3;
                snprintf(w->h3_slot->peer_ip, sizeof(w->h3_slot->peer_ip), "%s", "quic");
                snprintf(w->h3_slot->client_ip, sizeof(w->h3_slot->client_ip), "%s", "quic");

                ArwsH3ServerConfig hc;
                memset(&hc, 0, sizeof(hc));
                hc.bind_addr = g_bind_address;
                hc.port = port;
                hc.cert_path = g_h3_cert_path;
                hc.key_path = g_h3_key_path;
                hc.handler = h3_server_handler;
                hc.user_data = w->h3_slot;

                w->h3 = arws_h3_server_new(&hc);
                if (w->h3) {
                    w->h3_fd = arws_h3_server_fd(w->h3);
                    if (w->h3_fd < 0 ||
                        ar_poll_add(w->poll, w->h3_fd, AR_EVENT_READ, NULL) != 0) {
                        arws_h3_server_free(w->h3);
                        w->h3 = NULL;
                        w->h3_fd = -1;
                    }
                }
            }
        }

        w->thread = ar_thread_create(worker_thread_main, w);
        if (!w->thread) {
            server_stop();
            return -1;
        }
    }

    return 0;
}

void server_stop(void) {
    atomic_store(&g_running, 0);
    if (g_workers) {
        for (int i = 0; i < g_num_workers; i++) {
            ArwsWorker *w = &g_workers[i];
            if (w->thread) {
                ar_thread_join(w->thread);
                w->thread = NULL;
            }
            for (int32_t j = 0; j < w->inited_count; j++) {
                if (w->slots[j].state != ARWS_CONN_FREE) {
                    worker_slot_free(w, &w->slots[j]);
                }
            }
            if (w->h3) {
                arws_h3_server_free(w->h3);
                w->h3 = NULL;
                w->h3_fd = -1;
            }
            free(w->h3_slot);
            w->h3_slot = NULL;
            if (w->listen_fd >= 0) {
                ar_socket_close(w->listen_fd);
                w->listen_fd = -1;
            }
            if (w->poll) {
                ar_poll_destroy(w->poll);
                w->poll = NULL;
            }
        }
        free(g_workers);
        g_workers = NULL;
        g_num_workers = 0;
    }
    if (g_ssl_ctx) {
        ar_ssl_ctx_free(g_ssl_ctx);
        g_ssl_ctx = NULL;
    }
}
