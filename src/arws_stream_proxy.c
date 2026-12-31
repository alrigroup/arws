/*
 * Copyright (c) ALRIGROUP and its affiliates.
 *
 * This code is licensed under the ARGLR - ALRI GROUP LICENSE RESERVED
 * found in the LICENSE file in the root directory of this source tree
 * and at: https://github.com/alrigroup/licenses/tree/main
 */

#include "aros_hal.h"
#include "ar_ipc.h"
#include "arws_stream_proxy.h"
#include "log.h"
#include <stdatomic.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <errno.h>
#include <limits.h>

#ifndef _WIN32
#include <strings.h>
#endif

static int g_arws_debug_trace = 0;

#define ARWS_TRACE(...)                                         \
    do {                                                        \
        if (__builtin_expect(g_arws_debug_trace, 0)) {          \
            alri_print(__VA_ARGS__);                            \
        }                                                       \
    } while (0)

#define ARWS_POOL_MAX_TARGETS 32
#define ARWS_POOL_MAX_CONNS   8

typedef struct {
    char key[280]; /* "tcp:host:port" or "unix:/path" */
    int  fds[ARWS_POOL_MAX_CONNS];
    int  count;
} ArwsUpstreamTargetPool;

typedef struct {
    ArwsUpstreamTargetPool targets[ARWS_POOL_MAX_TARGETS];
    int target_count;
} ArwsUpstreamPool;

/* Zero-mutex thread-local Keep-Alive pool + scratch buffers */
static _Thread_local ArwsUpstreamPool tl_upstreams;
static _Thread_local unsigned char    tl_req_buf[ARWS_STREAM_BUF_SIZE];
static _Thread_local unsigned char    tl_resp_buf[ARWS_STREAM_BUF_SIZE];

static int parse_int_strict(const char *s, int def_val, int min_val, int max_val) {
    if (!s || *s == '\0') return def_val;
    char *end = NULL;
    errno = 0;
    long v = strtol(s, &end, 10);
    if (errno == ERANGE || end == s || v < (long)min_val || v > (long)max_val) {
        return def_val;
    }
    return (int)v;
}


static int parse_target_url(const char *url, int *is_unix, char *host_or_path,
                            int buf_size, int *port) {
    if (!url || !is_unix || !host_or_path || buf_size < 1 || !port) return -1;

    if (strncmp(url, "unix://", 7) == 0) {
        *is_unix = 1;
        *port = 0;
        snprintf(host_or_path, (size_t)buf_size, "%s", url + 7);
        return (host_or_path[0] != '\0') ? 0 : -1;
    }

    *is_unix = 0;
    const char *p = url;
    if (strncmp(p, "http://", 7) == 0) {
        p += 7;
    } else if (strncmp(p, "https://", 8) == 0) {
        p += 8;
    }

    const char *slash = strchr(p, '/');
    const char *colon = strchr(p, ':');

    if (colon && (!slash || colon < slash)) {
        int hlen = (int)(colon - p);
        if (hlen <= 0 || hlen >= buf_size) return -1;
        memcpy(host_or_path, p, (size_t)hlen);
        host_or_path[hlen] = '\0';
        int parsed_port = parse_int_strict(colon + 1, -1, 1, 65535);
        if (parsed_port <= 0) return -1;
        *port = parsed_port;
    } else {
        int hlen = slash ? (int)(slash - p) : (int)strlen(p);
        if (hlen <= 0 || hlen >= buf_size) return -1;
        memcpy(host_or_path, p, (size_t)hlen);
        host_or_path[hlen] = '\0';
        *port = 80;
    }
    return 0;
}

static void make_pool_key(int is_unix, const char *host_or_path, int port,
                          char *out, size_t out_sz) {
    if (is_unix) {
        snprintf(out, out_sz, "unix:%.260s", host_or_path);
    } else {
        snprintf(out, out_sz, "tcp:%.250s:%d", host_or_path, port);
    }
}

static int connect_upstream(int is_unix, const char *host_or_path, int port) {
    if (is_unix) {
        int fd = ar_ipc_unix_client_connect(host_or_path);
        if (fd < 0) return -1;
        ar_socket_set_recv_timeout(fd, ARWS_STREAM_TIMEOUT_MS);
        return fd;
    }

    int fd = ar_socket_create(1);
    if (fd < 0) return -1;
    if (ar_socket_connect(fd, host_or_path, (uint16_t)port) < 0) {
        ar_socket_close(fd);
        return -1;
    }
    ar_socket_set_recv_timeout(fd, ARWS_STREAM_TIMEOUT_MS);
    return fd;
}

static int poll_read_single(int fd, int timeout_ms);

static int pool_acquire_conn(int is_unix, const char *host_or_path, int port) {
    if (!is_unix) {
        return connect_upstream(is_unix, host_or_path, port);
    }
    char key[280];
    make_pool_key(is_unix, host_or_path, port, key, sizeof(key));

    for (int i = 0; i < tl_upstreams.target_count; i++) {
        ArwsUpstreamTargetPool *tp = &tl_upstreams.targets[i];
        if (strcmp(tp->key, key) == 0) {
            while (tp->count > 0) {
                int fd = tp->fds[--tp->count];
                if (poll_read_single(fd, 0) == 0) {
                    return fd;
                }
                ar_socket_close(fd);
            }
            break;
        }
    }
    return connect_upstream(is_unix, host_or_path, port);
}

static void pool_release_conn(int is_unix, const char *host_or_path, int port, int fd) {
    if (fd < 0) return;
    if (!is_unix) {
        ar_socket_close(fd);
        return;
    }
    char key[280];
    make_pool_key(is_unix, host_or_path, port, key, sizeof(key));

    ArwsUpstreamTargetPool *tp = NULL;
    for (int i = 0; i < tl_upstreams.target_count; i++) {
        if (strcmp(tl_upstreams.targets[i].key, key) == 0) {
            tp = &tl_upstreams.targets[i];
            break;
        }
    }
    if (!tp && tl_upstreams.target_count < ARWS_POOL_MAX_TARGETS) {
        tp = &tl_upstreams.targets[tl_upstreams.target_count++];
        snprintf(tp->key, sizeof(tp->key), "%s", key);
        tp->count = 0;
    }
    if (tp && tp->count < ARWS_POOL_MAX_CONNS) {
        tp->fds[tp->count++] = fd;
        return;
    }
    ar_socket_close(fd);
}

static _Thread_local ArPoll *tl_stream_poll = NULL;

static int poll_read_single(int fd, int timeout_ms) {
    if (!tl_stream_poll) {
        tl_stream_poll = ar_poll_create();
        if (!tl_stream_poll) return -1;
    }
    if (ar_poll_add(tl_stream_poll, fd, 1, NULL) < 0) {
        return -1;
    }
    ArPollEvent ev;
    int r = ar_poll_wait(tl_stream_poll, &ev, 1, timeout_ms);
    ar_poll_remove(tl_stream_poll, fd);
    return r;
}

static int send_all(int fd, const unsigned char *data, int len) {
    int sent = 0;
    while (sent < len) {
        int n = ar_socket_send(fd, (const char *)data + sent, len - sent);
        if (n <= 0) return -1;
        sent += n;
    }
    return sent;
}

static int send_all_size(int fd, const unsigned char *data, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        size_t rem = len - sent;
        size_t chunk = (rem > (size_t)ARWS_STREAM_BUF_SIZE)
                           ? (size_t)ARWS_STREAM_BUF_SIZE
                           : rem;
        int n = ar_socket_send(fd, (const char *)data + sent, chunk);
        if (n <= 0) return -1;
        sent += (size_t)n;
    }
    return 0;
}

static int find_header_end(const unsigned char *buf, int len) {
    for (int i = 0; i + 3 < len; i++) {
        if (buf[i] == '\r' && buf[i + 1] == '\n' &&
            buf[i + 2] == '\r' && buf[i + 3] == '\n') {
            return i + 4;
        }
    }
    return -1;
}

static int parse_status_code(const unsigned char *buf, int len) {
    if (len < 12) return 0;
    const unsigned char *sp = (const unsigned char *)memchr(buf, ' ', (size_t)len);
    if (!sp || (int)(sp - buf) + 4 > len) return 0;
    int code = 0;
    for (int i = 1; i <= 3; i++) {
        if (sp[i] < '0' || sp[i] > '9') return 0;
        code = code * 10 + (sp[i] - '0');
    }
    return code;
}

static long parse_content_length(const unsigned char *buf, int header_end) {
    long found = -1L;
    for (int i = 0; i + 15 < header_end; i++) {
        if ((i == 0 || buf[i - 1] == '\n') &&
            strncasecmp((const char *)buf + i, "Content-Length:", 15) == 0) {
            int p = i + 15;
            while (p < header_end && (buf[p] == ' ' || buf[p] == '\t')) p++;
            if (p >= header_end || buf[p] < '0' || buf[p] > '9') return -2L;
            long val = 0;
            while (p < header_end && buf[p] >= '0' && buf[p] <= '9') {
                int d = buf[p] - '0';
                if (val > (LONG_MAX - d) / 10) return -2L;
                val = val * 10 + d;
                p++;
            }
            while (p < header_end && (buf[p] == ' ' || buf[p] == '\t')) p++;
            if (p < header_end && buf[p] != '\r' && buf[p] != '\n') return -2L;
            if (found >= 0 && found != val) return -2L; /* conflicting Content-Length */
            found = val;
        }
    }
    return found;
}

static int is_chunked_encoding(const unsigned char *buf, int header_end) {
    for (int i = 0; i + 18 < header_end; i++) {
        if ((i == 0 || buf[i - 1] == '\n') &&
            strncasecmp((const char *)buf + i, "Transfer-Encoding:", 18) == 0) {
            const unsigned char *val = buf + i + 18;
            const unsigned char *eol = (const unsigned char *)memchr(val, '\n', (size_t)(header_end - (i + 18)));
            size_t vlen = eol ? (size_t)(eol - val) : (size_t)(header_end - (i + 18));
            for (size_t j = 0; j + 7 <= vlen; j++) {
                if (strncasecmp((const char *)val + j, "chunked", 7) == 0) return 1;
            }
        }
    }
    return 0;
}

/* Incremental RFC 7230 chunked-body framing parser. The proxy forwards the
 * byte stream verbatim; this machine only tracks where the body ends so the
 * upstream connection is never reused with a half-framed response. */
enum {
    CH_SIZE = 0,
    CH_EXT,
    CH_SIZE_LF,
    CH_DATA,
    CH_DATA_CR,
    CH_DATA_LF,
    CH_TRAILER_START,
    CH_TRAILER_LINE,
    CH_TRAILER_LF,
    CH_DONE,
    CH_ERROR
};

typedef struct {
    int state;
    uint64_t rem;
    int digits;
} ChunkParser;

static void chunk_parser_reset(ChunkParser *cp) {
    cp->state = CH_SIZE;
    cp->rem = 0;
    cp->digits = 0;
}

/* Returns the number of bytes consumed; *done is set once framing completes. */
static int chunk_feed(ChunkParser *cp, const unsigned char *p, int n, int *done) {
    int i = 0;
    for (; i < n; i++) {
        unsigned char c = p[i];
        switch (cp->state) {
            case CH_SIZE:
                if (c >= '0' && c <= '9') {
                    cp->rem = cp->rem * 16U + (uint64_t)(c - '0');
                    cp->digits++;
                } else if (c >= 'a' && c <= 'f') {
                    cp->rem = cp->rem * 16U + (uint64_t)(c - 'a' + 10);
                    cp->digits++;
                } else if (c >= 'A' && c <= 'F') {
                    cp->rem = cp->rem * 16U + (uint64_t)(c - 'A' + 10);
                    cp->digits++;
                } else if (c == ';') {
                    if (cp->digits == 0) { cp->state = CH_ERROR; *done = 0; return i; }
                    cp->state = CH_EXT;
                } else if (c == '\r') {
                    if (cp->digits == 0) { cp->state = CH_ERROR; *done = 0; return i; }
                    cp->state = CH_SIZE_LF;
                } else {
                    cp->state = CH_ERROR;
                    *done = 0;
                    return i;
                }
                if (cp->rem > (1ULL << 40)) { cp->state = CH_ERROR; *done = 0; return i; }
                break;
            case CH_EXT:
                if (c == '\r') cp->state = CH_SIZE_LF;
                break;
            case CH_SIZE_LF:
                if (c != '\n') { cp->state = CH_ERROR; *done = 0; return i; }
                if (cp->rem == 0) {
                    cp->state = CH_TRAILER_START;
                } else {
                    cp->state = CH_DATA;
                }
                break;
            case CH_DATA:
                if (cp->rem > 0) cp->rem--;
                if (cp->rem == 0) cp->state = CH_DATA_CR;
                break;
            case CH_DATA_CR:
                if (c != '\r') { cp->state = CH_ERROR; *done = 0; return i; }
                cp->state = CH_DATA_LF;
                break;
            case CH_DATA_LF:
                if (c != '\n') { cp->state = CH_ERROR; *done = 0; return i; }
                cp->rem = 0;
                cp->digits = 0;
                cp->state = CH_SIZE;
                break;
            case CH_TRAILER_START:
                if (c == '\r') {
                    cp->state = CH_TRAILER_LF;
                } else {
                    cp->state = CH_TRAILER_LINE;
                }
                break;
            case CH_TRAILER_LINE:
                if (c == '\n') cp->state = CH_TRAILER_START;
                break;
            case CH_TRAILER_LF:
                if (c != '\n') { cp->state = CH_ERROR; *done = 0; return i; }
                cp->state = CH_DONE;
                *done = 1;
                return i + 1;
            case CH_DONE:
                *done = 1;
                return i;
            default:
                *done = 0;
                return i;
        }
    }
    *done = (cp->state == CH_DONE);
    return n;
}

/* Close every pooled upstream socket owned by the calling thread and destroy
 * its poll set. Must run on the worker thread itself (thread-local state). */
void arws_stream_proxy_thread_cleanup(void) {
    for (int i = 0; i < tl_upstreams.target_count; i++) {
        ArwsUpstreamTargetPool *tp = &tl_upstreams.targets[i];
        for (int j = 0; j < tp->count; j++) {
            if (tp->fds[j] >= 0) ar_socket_close(tp->fds[j]);
            tp->fds[j] = -1;
        }
        tp->count = 0;
    }
    tl_upstreams.target_count = 0;
    if (tl_stream_poll) {
        ar_poll_destroy(tl_stream_poll);
        tl_stream_poll = NULL;
    }
}

static int response_has_connection_close(const unsigned char *buf, int header_end) {
    for (int i = 0; i + 11 < header_end; i++) {
        if ((i == 0 || buf[i - 1] == '\n') &&
            strncasecmp((const char *)buf + i, "Connection:", 11) == 0) {
            const unsigned char *val = buf + i + 11;
            const unsigned char *eol = (const unsigned char *)memchr(val, '\n', (size_t)(header_end - (i + 11)));
            size_t vlen = eol ? (size_t)(eol - val) : (size_t)(header_end - (i + 11));
            for (size_t j = 0; j + 5 <= vlen; j++) {
                if (strncasecmp((const char *)val + j, "close", 5) == 0) return 1;
            }
        }
    }
    return 0;
}

/* Build a client-facing copy of the upstream header block that forces
 * "Connection: close". The upstream socket is left untouched, so it can
 * still be returned to the thread-local pool for the next request. */
#define ARWS_STREAM_HDR_MAX 8192

static int build_client_close_header(const unsigned char *buf, int header_end,
                                     char *out, size_t cap) {
    size_t o = 0;
    int i = 0;
    int replaced = 0;

    if (header_end <= 0 || cap == 0) return -1;

    while (i < header_end) {
        int line_end = i;
        int next;

        while (line_end < header_end && buf[line_end] != '\n') line_end++;
        next = (line_end < header_end) ? line_end + 1 : header_end;

        if (line_end - i >= 11 &&
            strncasecmp((const char *)buf + i, "Connection:", 11) == 0) {
            if (!replaced) {
                int n = snprintf(out + o, cap - o, "Connection: close\r\n");
                if (n < 0 || (size_t)n >= cap - o) return -1;
                o += (size_t)n;
                replaced = 1;
            }
            i = next;
            continue;
        }

        {
            size_t len = (size_t)(next - i);
            if (o + len >= cap) return -1;
            memcpy(out + o, buf + i, len);
            o += len;
        }
        i = next;
    }

    if (!replaced) {
        /* Header block ends with CRLF CRLF: inject before the blank line. */
        if (o < 2 || out[o - 2] != '\r' || out[o - 1] != '\n') return -1;
        o -= 2;
        {
            int n = snprintf(out + o, cap - o, "Connection: close\r\n\r\n");
            if (n < 0 || (size_t)n >= cap - o) return -1;
            o += (size_t)n;
        }
    }

    return (int)o;
}

static int is_websocket_upgrade(const HttpRequest *req) {
    if (!req) return 0;
    for (int i = 0; i < req->header_count; i++) {
        if (strcasecmp(req->headers[i].name, "Upgrade") == 0 &&
            strcasecmp(req->headers[i].value, "websocket") == 0) {
            return 1;
        }
    }
    return 0;
}

/* Connection-scoped (hop-by-hop) headers must never cross the proxy boundary.
 * X-Real-IP / Forwarded are client-controlled and would spoof identity, so the
 * proxy always regenerates only X-Forwarded-For from the validated peer IP. */
static int is_dropped_request_header(const char *name, int ws_upgrade) {
    if (!name) return 1;
    static const char *const drop[] = {
        "Connection", "Proxy-Connection", "Keep-Alive",
        "Proxy-Authenticate", "Proxy-Authorization",
        "Transfer-Encoding", "TE", "Trailer",
        "X-Forwarded-For", "X-Real-IP", "Forwarded",
        "CF-Connecting-IP", "X-ALRI-Trace-ID"
    };
    for (size_t i = 0; i < sizeof(drop) / sizeof(drop[0]); i++) {
        if (strcasecmp(name, drop[i]) == 0) return 1;
    }
    if (strcasecmp(name, "Upgrade") == 0) return ws_upgrade ? 0 : 1;
    return 0;
}

static int arws_build_http_headers(ClientConnection *conn, HttpRequest *req,
                                   unsigned char *buf, int bufsize) {
    if (!req || !buf || bufsize <= 0) return -1;

    int ws_upgrade = is_websocket_upgrade(req);
    const char *trace_id = conn ? server_conn_get_trace_id(conn) : "0";

    int has_query = (req->query_params && req->query_params[0] != '\0');
    int pos = snprintf((char *)buf, (size_t)bufsize,
                       "%s %s%s%s HTTP/1.1\r\n",
                       req->method,
                       req->path,
                       has_query ? "?" : "",
                       has_query ? req->query_params : "");
    if (pos < 0 || pos >= bufsize) return -1;

    for (int i = 0; i < req->header_count; i++) {
        if (is_dropped_request_header(req->headers[i].name, ws_upgrade)) {
            continue;
        }
        int n = snprintf((char *)buf + pos, (size_t)(bufsize - pos),
                         "%s: %s\r\n",
                         req->headers[i].name, req->headers[i].value);
        if (n < 0 || pos + n >= bufsize) return -1;
        pos += n;
    }

    const char *conn_hdr = ws_upgrade ? "Upgrade" : "keep-alive";
    const char *peer_ip = conn ? server_get_client_ip(conn) : "0.0.0.0";
    int n = snprintf((char *)buf + pos, (size_t)(bufsize - pos),
                     "Connection: %s\r\n"
                     "X-Forwarded-For: %s\r\n"
                     "X-ALRI-Trace-ID: %s\r\n\r\n",
                     conn_hdr,
                     peer_ip ? peer_ip : "0.0.0.0",
                     trace_id ? trace_id : "0");
    if (n < 0 || pos + n >= bufsize) return -1;
    pos += n;
    return pos;
}

int arws_build_http_request(ClientConnection *conn, HttpRequest *req,
                            unsigned char *buf, int bufsize) {
    int pos = arws_build_http_headers(conn, req, buf, bufsize);
    if (pos <= 0) return -1;

    if (req->body && req->body_length_in_buffer > 0) {
        if (req->body_length_in_buffer > bufsize - pos) return -1;
        memcpy(buf + pos, req->body, (size_t)req->body_length_in_buffer);
        pos += req->body_length_in_buffer;
    }
    return pos;
}

int arws_stream_proxy_forward(ClientConnection *conn, HttpRequest *req,
                              const char *target_url) {
    if (!conn || !req || !target_url) return -1;

    int is_unix = 0;
    char host_or_path[256];
    int port = 80;
    if (parse_target_url(target_url, &is_unix, host_or_path, sizeof(host_or_path), &port) < 0) {
        return -1;
    }

    int hdr_len = arws_build_http_headers(conn, req, tl_req_buf, (int)sizeof(tl_req_buf));
    if (hdr_len <= 0) return -1;

    size_t body_len = (req->body && req->body_length_in_buffer > 0)
                          ? (size_t)req->body_length_in_buffer
                          : 0;
    int inline_body = (body_len > 0 && body_len <= (size_t)(sizeof(tl_req_buf) - (size_t)hdr_len));
    int raw_len = hdr_len;
    if (inline_body) {
        memcpy(tl_req_buf + hdr_len, req->body, body_len);
        raw_len += (int)body_len;
    }

    ARWS_TRACE(CYN "[ARWS-PROXY]" RST " forward: target=%s, hdr_len=%d, body_len=%zu, host=%s, path=%s\n",
               target_url, hdr_len, body_len, req->host, req->path);

    int target_fd = pool_acquire_conn(is_unix, host_or_path, port);
    if (target_fd < 0) return -1;

    if (send_all(target_fd, tl_req_buf, raw_len) < 0) {
        ARWS_TRACE(RED "[ARWS-PROXY]" RST " pool socket send failed, retrying clean connect...\n");
        ar_socket_close(target_fd);
        target_fd = connect_upstream(is_unix, host_or_path, port);
        if (target_fd < 0 || send_all(target_fd, tl_req_buf, raw_len) < 0) {
            if (target_fd >= 0) ar_socket_close(target_fd);
            return -1;
        }
    }

    if (body_len > 0 && !inline_body) {
        if (send_all_size(target_fd, (const unsigned char *)req->body, body_len) < 0) {
            ar_socket_close(target_fd);
            return -1;
        }
    }

    int total = 0;
    int header_end = -1;
    while (total < (int)sizeof(tl_resp_buf)) {
        int r = poll_read_single(target_fd, ARWS_STREAM_TIMEOUT_MS);
        if (r <= 0) {
            ARWS_TRACE(RED "[ARWS-PROXY]" RST " poll timeout/error r=%d (total=%d)\n", r, total);
            break;
        }
        int n = ar_socket_recv(target_fd, tl_resp_buf + total, (int)sizeof(tl_resp_buf) - total);
        if (n <= 0) {
            ARWS_TRACE(RED "[ARWS-PROXY]" RST " recv returned n=%d (total=%d)\n", n, total);
            break;
        }
        total += n;
        header_end = find_header_end(tl_resp_buf, total);
        if (header_end >= 0) break;
    }

    if (header_end < 0) {
        ar_socket_close(target_fd);
        return -1;
    }

    ARWS_TRACE(CYN "[ARWS-PROXY]" RST " response header_end=%d, total=%d\n", header_end, total);

    int status = parse_status_code(tl_resp_buf, header_end);
    int is_head = (strcasecmp(req->method, "HEAD") == 0);
    int chunked = is_chunked_encoding(tl_resp_buf, header_end);
    long content_len = parse_content_length(tl_resp_buf, header_end);
    if (content_len == -2L || (chunked && content_len >= 0)) {
        ar_socket_close(target_fd);
        return -1;
    }

    int no_body = is_head || status == 204 || status == 304 || status == 101;
    int upstream_close = response_has_connection_close(tl_resp_buf, header_end);
    int body_avail = total - header_end;
    int write_end = total;

    if (no_body) {
        write_end = header_end;
        if (body_avail > 0) upstream_close = 1; /* illegal body: never pool */
        body_avail = 0;
    } else if (!chunked && content_len >= 0 && (long)body_avail > content_len) {
        /* Never forward bytes past Content-Length (pipelined response). */
        write_end = header_end + (int)content_len;
        body_avail = (int)content_len;
        upstream_close = 1;
    }

    int eof_delimited = (!no_body && !chunked && content_len < 0);
    int client_close = upstream_close || eof_delimited ||
                       !server_conn_should_keepalive(conn);
    if (client_close) {
        server_conn_set_keepalive(conn, 0);
    }

    if (write_end > 0) {
        if (client_close) {
            char hdr[ARWS_STREAM_HDR_MAX];
            int nh = build_client_close_header(tl_resp_buf, header_end, hdr,
                                               sizeof(hdr));
            int body_part = write_end - header_end;

            if (nh > 0) {
                if (server_conn_write(conn, hdr, nh) < 0 ||
                    (body_part > 0 &&
                     server_conn_write(conn,
                                       (const char *)tl_resp_buf + header_end,
                                       body_part) < 0)) {
                    ar_socket_close(target_fd);
                    return -1;
                }
            } else if (server_conn_write(conn, (const char *)tl_resp_buf,
                                         write_end) < 0) {
                /* Header too large to rewrite: forward it and close. */
                ar_socket_close(target_fd);
                return -1;
            }
        } else if (server_conn_write(conn, (const char *)tl_resp_buf,
                                     write_end) < 0) {
            ar_socket_close(target_fd);
            return -1;
        }
    }

    if (status == 101) {
        /* Protocol upgrade: the current engine does not tunnel; close cleanly. */
        ar_socket_close(target_fd);
        return 0;
    }

    uint64_t body_sent = (uint64_t)body_avail;

    if (no_body) {
        /* HEAD / 204 / 304 carry no body regardless of Content-Length. */
    } else if (chunked) {
        ChunkParser cp;
        chunk_parser_reset(&cp);
        int done = 0;
        int consumed = chunk_feed(&cp, tl_resp_buf + header_end, body_avail, &done);
        if (consumed < body_avail) upstream_close = 1;
        while (!done && cp.state != CH_ERROR) {
            int r = poll_read_single(target_fd, ARWS_STREAM_TIMEOUT_MS);
            if (r <= 0) { upstream_close = 1; break; }
            int n = ar_socket_recv(target_fd, tl_resp_buf, (int)sizeof(tl_resp_buf));
            if (n <= 0) { upstream_close = 1; break; }
            consumed = chunk_feed(&cp, tl_resp_buf, n, &done);
            if (consumed > 0 &&
                server_conn_write(conn, (const char *)tl_resp_buf, consumed) < 0) {
                ar_socket_close(target_fd);
                return -1;
            }
            if (consumed < n) { upstream_close = 1; break; }
        }
        if (cp.state == CH_ERROR) upstream_close = 1;
        /* Conservative: do not pool an upstream whose chunk stream we stopped
         * observing at the terminating chunk. */
        upstream_close = 1;
    } else if (content_len >= 0) {
        while (body_sent < (uint64_t)content_len) {
            uint64_t need = (uint64_t)content_len - body_sent;
            int want = (need > (uint64_t)sizeof(tl_resp_buf))
                           ? (int)sizeof(tl_resp_buf)
                           : (int)need;
            int r = poll_read_single(target_fd, ARWS_STREAM_TIMEOUT_MS);
            if (r <= 0) { upstream_close = 1; break; }
            int n = ar_socket_recv(target_fd, tl_resp_buf, want);
            if (n <= 0) { upstream_close = 1; break; }
            body_sent += (uint64_t)n;
            if (server_conn_write(conn, (const char *)tl_resp_buf, n) < 0) {
                ar_socket_close(target_fd);
                return -1;
            }
        }
    } else {
        /* EOF-delimited response: the client connection must close to delimit. */
        server_conn_set_keepalive(conn, 0);
        while (1) {
            int r = poll_read_single(target_fd, ARWS_STREAM_TIMEOUT_MS);
            if (r <= 0) break;
            int n = ar_socket_recv(target_fd, tl_resp_buf, (int)sizeof(tl_resp_buf));
            if (n <= 0) break;
            if (server_conn_write(conn, (const char *)tl_resp_buf, n) < 0) {
                ar_socket_close(target_fd);
                return -1;
            }
        }
        upstream_close = 1;
    }

    if (upstream_close) {
        ar_socket_close(target_fd);
    } else {
        pool_release_conn(is_unix, host_or_path, port, target_fd);
    }
    return 0;
}
