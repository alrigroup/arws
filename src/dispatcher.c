/*
 * Copyright (c) ALRIGROUP and its affiliates.
 *
 * This code is licensed under the ARGLR - ALRI GROUP LICENSE RESERVED
 * found in the LICENSE file in the root directory of this source tree
 * and at: https://github.com/alrigroup/licenses/tree/main
 */

#include "aros_hal.h"
#include "ar_ipc.h"
#include "arws_gateway.h"
#include "arws_utils.h"
#include "arws_cache.h"
#include "arws_config.h"
#include "arws_proxy.h"
#include "arws_stream_proxy.h"
#include "arws_upstream.h"
#include "proto/arws_proto.h"
#include "log.h"
#include <string.h>
#ifndef _WIN32
#include <strings.h>
#endif
#include <stdio.h>
#include <stdlib.h>

static int g_arws_dispatch_trace = 0;

#define ARWS_TRACE(...)                                         \
    do {                                                        \
        if (__builtin_expect(g_arws_dispatch_trace, 0)) {       \
            alri_print(__VA_ARGS__);                            \
        }                                                       \
    } while (0)

static _Thread_local unsigned char tl_disp_raw_buf[32768];
static _Thread_local unsigned char tl_disp_resp_buf[65536];


static int is_static_path(const char *path) {
    if (!path) return 0;
    const char *dot = strrchr(path, '.');
    if (!dot) return 0;
    const char *ext = dot + 1;
    if (strcasecmp(ext, "css") == 0) return 1;
    if (strcasecmp(ext, "js") == 0) return 1;
    if (strcasecmp(ext, "png") == 0) return 1;
    if (strcasecmp(ext, "jpg") == 0 || strcasecmp(ext, "jpeg") == 0) return 1;
    if (strcasecmp(ext, "gif") == 0) return 1;
    if (strcasecmp(ext, "svg") == 0) return 1;
    if (strcasecmp(ext, "ico") == 0) return 1;
    if (strcasecmp(ext, "woff") == 0 || strcasecmp(ext, "woff2") == 0) return 1;
    if (strcasecmp(ext, "ttf") == 0) return 1;
    if (strcasecmp(ext, "webp") == 0) return 1;
    if (strcasecmp(ext, "pdf") == 0) return 1;
    return 0;
}

static int header_name_eq(const char *p, const char *name, int nlen) {
    for (int i = 0; i < nlen; i++) {
        char c = p[i], a = name[i];
        if (c >= 'a' && c <= 'z') c -= 'a' - 'A';
        if (a >= 'a' && a <= 'z') a -= 'a' - 'A';
        if (c != a) return 0;
    }
    return 1;
}

/* True when the response carries a Set-Cookie header. Responses that vary
   per user (or set cookies) must not be cached/replayed to other clients. */
static int response_has_set_cookie(const unsigned char *buf, int len) {
    if (!buf || len <= 0) return 0;
    int hlen = len;
    for (int i = 0; i + 3 < len; i++) {
        if (buf[i] == '\r' && buf[i + 1] == '\n' &&
            buf[i + 2] == '\r' && buf[i + 3] == '\n') {
            hlen = i + 4;
            break;
        }
    }
    for (int i = 0; i + 11 <= hlen; i++) {
        /* Header starts at offset 0 or right after an LF. Never read buf[-1]. */
        if (i != 0 && buf[i - 1] != '\n') continue;
        if (header_name_eq((const char *)buf + i, "Set-Cookie", 10) &&
            buf[i + 10] == ':') {
            return 1;
        }
    }
    return 0;
}

/* True when an upstream response explicitly asks to close the connection. */
static int response_has_connection_close(const unsigned char *buf, int len) {
    if (!buf || len <= 0) return 0;
    for (int i = 0; i + 11 <= len; i++) {
        if (i != 0 && buf[i - 1] != '\n') continue;
        if (!header_name_eq((const char *)buf + i, "Connection", 10) ||
            buf[i + 10] != ':') {
            continue;
        }
        int v = i + 11;
        while (v < len && (buf[v] == ' ' || buf[v] == '\t')) v++;
        int end = v;
        while (end < len && buf[end] != '\r' && buf[end] != '\n') end++;
        for (int j = v; j + 5 <= end; j++) {
            if (strncasecmp((const char *)buf + j, "close", 5) == 0) return 1;
        }
    }
    return 0;
}

int arws_dispatch(ClientConnection *conn, HttpRequest *req, const char *effective_mode) {
    ArwsRoute route;
    ARWS_TRACE(CYN "[ARWS]" RST " dispatch: effective_mode=%s\n", effective_mode);
    int result = arws_route_match(conn, req, effective_mode, &route);
    ARWS_TRACE(CYN "[ARWS]" RST " dispatch: route_match result=%d\n", result);

    if (result == 0) {
        ARWS_TRACE(CYN "[ARWS]" RST " dispatch: 404\n");
        arws_send_404(conn);
        return 0;
    }

    if (result == 2 && route.use_handler) {
        ARWS_TRACE(CYN "[ARWS]" RST " dispatch: handler\n");
        route.handler(conn, req);
        return 0;
    }

    if (result == 1 && route.use_redirect && route.redirect_target[0] != '\0') {
        ARWS_TRACE(CYN "[ARWS]" RST " dispatch: redirect -> %s\n", route.redirect_target);
        arws_send_302(conn, route.redirect_target);
        return 0;
    }

    if (result == 1 && route.target_kind == ARWS_TARGET_MEMFD_ZERO && route.memfd >= 0) {
        /* route_match() took a lifetime reference on the memfd for us. */
        ArwsMemfdRef *mf_ref = route.memfd_ref;
        int is_head = (strcasecmp(req->method, "HEAD") == 0);
        if (route.memfd_cache_policy == AR_MEMFD_CACHE_NO_CACHE) {
            char expected_etag[32];
            snprintf(expected_etag, sizeof(expected_etag), "\"%08x\"", route.memfd_crc32);
            for (int i = 0; i < req->header_count; i++) {
                if (strcasecmp(req->headers[i].name, "If-None-Match") == 0 &&
                    strcmp(req->headers[i].value, expected_etag) == 0) {
                    char hdr_304[160];
                    const char *conn_hdr = server_conn_should_keepalive(conn)
                                               ? "keep-alive" : "close";
                    int n304 = snprintf(hdr_304, sizeof(hdr_304),
                                        "HTTP/1.1 304 Not Modified\r\n"
                                        "ETag: %s\r\n"
                                        "Content-Length: 0\r\n"
                                        "Connection: %s\r\n\r\n",
                                        expected_etag, conn_hdr);
                    int rc = 0;
                    if (n304 > 0 && n304 < (int)sizeof(hdr_304)) {
                        ar_iovec_t iov = { .iov_base = hdr_304, .iov_len = (size_t)n304 };
                        if (server_conn_writev(conn, &iov, 1) < 0) rc = -1;
                    }
                    if (mf_ref) arws_memfd_ref_release(mf_ref);
                    return rc;
                }
            }
        }
        const char *ctype = route.memfd_content_type[0]
                                ? route.memfd_content_type
                                : "application/octet-stream";
        const char *cc = (route.memfd_cache_policy == AR_MEMFD_CACHE_IMMUTABLE)
                             ? "public, max-age=31536000, immutable"
                             : ((route.memfd_cache_policy == AR_MEMFD_CACHE_NO_CACHE)
                                    ? "no-cache"
                                    : "no-store");
        char hdr[512];
        const char *conn_hdr = server_conn_should_keepalive(conn)
                                   ? "keep-alive" : "close";
        int hlen = snprintf(hdr, sizeof(hdr),
                            "HTTP/1.1 %s\r\n"
                            "Content-Type: %s\r\n"
                            "Content-Length: %llu\r\n"
                            "Cache-Control: %s\r\n"
                            "ETag: \"%08x\"\r\n"
                            "Connection: %s\r\n\r\n",
                            route.memfd_is_notfound ? "404 Not Found" : "200 OK",
                            ctype,
                            (unsigned long long)route.memfd_size,
                            cc,
                            route.memfd_crc32,
                            conn_hdr);
        /* SPEC-07: optional 103 Early Hints for ARWE HTML routes (HTTP/1.1). */
        if (!is_head && arws_config_get_early_hints() &&
            strstr(ctype, "text/html") != NULL) {
            (void)arws_early_hints_send(conn, ARWS_EARLY_HINTS_ARWE_ENGINE);
        }

        int rc = 0;
        if (hlen > 0 && hlen < (int)sizeof(hdr)) {
            size_t send_sz = is_head ? 0 : (size_t)route.memfd_size;
            if (server_conn_sendfile_slice(conn, route.memfd, route.memfd_offset,
                                           send_sz, hdr, (size_t)hlen) < 0) {
                rc = -1;
            }
        }
        if (mf_ref) arws_memfd_ref_release(mf_ref);
        return rc;
    }

    if (result == 1 && route.proxy_target[0] != '\0') {
        char final_target[256];
        const char *pool_name = NULL;
        ArwsBackendNode *selected_node = NULL;

        if (route.proxy_target[0] == '@') {
            pool_name = route.proxy_target + 1;
            const char *client_ip = server_get_client_ip(conn);
            selected_node = arws_upstream_select(pool_name, client_ip);
            if (!selected_node) {
                ARWS_TRACE(RED "[ARWS-LB]" RST " No healthy backends in pool '@%s'\n", pool_name);
                arws_send_503(conn, "No healthy backend available in upstream pool");
                return 0;
            }
            snprintf(final_target, sizeof(final_target), "http://%s:%d",
                     selected_node->host, selected_node->port);
        } else {
            strncpy(final_target, route.proxy_target, sizeof(final_target) - 1);
            final_target[sizeof(final_target) - 1] = '\0';
        }

        int fwd_res = arws_stream_proxy_forward(conn, req, final_target);
        if (selected_node && pool_name) {
            int status = (fwd_res == 0) ? 200 : 502;
            arws_upstream_release(pool_name, selected_node, status);
        }
        return fwd_res;
    }

    if (result == 1 && route.backend_id >= 0) {
        ARWS_TRACE(CYN "[ARWS]" RST " dispatch: backend_id=%d\n", route.backend_id);
        int raw_len = arws_build_http_request(conn, req, tl_disp_raw_buf, (int)sizeof(tl_disp_raw_buf));
        ARWS_TRACE(CYN "[ARWS]" RST " dispatch: raw_len=%d\n", raw_len);
        if (raw_len <= 0) {
            arws_send_502(conn, "Bad Gateway");
            return -1;
        }

        int is_get = (strcmp(req->method, "GET") == 0);
        int is_static = is_get && is_static_path(req->path);
        int has_no_cache = arws_config_is_no_cache(req->host, req->path);
        int use_cache = 0;
        if (is_get && !has_no_cache) {
            if (is_static) {
                use_cache = 1;
            } else if (arws_config_get_cache_ttl() > 0) {
                use_cache = 1;
            }
        }

        if (use_cache) {
            char cache_key[512];
            if (arws_cache_make_key(cache_key, sizeof(cache_key),
                                    req->method, req->host, req->path,
                                    req->query_params) >= 0) {
                ArwsCacheLease lease;
                if (arws_cache_acquire(cache_key, &lease)) {
                    ARWS_TRACE(GRN "[ARWS-CACHE]" RST " HIT: %s\n", cache_key);
                    if (response_has_connection_close(lease.data, (int)lease.len)) {
                        server_conn_set_keepalive(conn, 0);
                    }
                    ar_iovec_t iov = { .iov_base = (void *)lease.data, .iov_len = lease.len };
                    int wr = server_conn_writev(conn, &iov, 1);
                    arws_cache_release(&lease);
                    return (wr < 0) ? -1 : 0;
                }
            }
        }

        arws_dispatch_lock(route.backend_id);

        ARWS_TRACE(CYN "[ARWS]" RST " dispatch: sending to backend...\n");
        if (arws_backend_send_request(route.backend_id, tl_disp_raw_buf, raw_len) < 0) {
            arws_dispatch_unlock(route.backend_id);
            arws_send_502(conn, "Backend unavailable");
            return -1;
        }

        ARWS_TRACE(CYN "[ARWS]" RST " dispatch: reading response...\n");
        int resp_len = arws_backend_read_response(route.backend_id,
                                                   tl_disp_resp_buf, (int)sizeof(tl_disp_resp_buf));
        arws_dispatch_unlock(route.backend_id);

        ARWS_TRACE(CYN "[ARWS]" RST " dispatch: resp_len=%d\n", resp_len);
        if (resp_len <= 0) {
            ARWS_TRACE(CYN "[ARWS]" RST " dispatch: backend error\n");
            arws_send_502(conn, "Backend error");
            return -1;
        }

        if (response_has_connection_close(tl_disp_resp_buf, resp_len)) {
            server_conn_set_keepalive(conn, 0);
        }

        if (use_cache) {
            char cache_key[512];
            if (arws_cache_make_key(cache_key, sizeof(cache_key),
                                    req->method, req->host, req->path,
                                    req->query_params) >= 0 &&
                resp_len >= 10 && strncmp((const char *)tl_disp_resp_buf, "HTTP/1.1 ", 9) == 0 &&
                tl_disp_resp_buf[9] == '2' && !response_has_set_cookie(tl_disp_resp_buf, resp_len)) {
                arws_cache_set(cache_key, tl_disp_resp_buf, resp_len);
            }
        }

        ar_iovec_t iov = { .iov_base = tl_disp_resp_buf, .iov_len = (size_t)resp_len };
        if (server_conn_writev(conn, &iov, 1) < 0) {
            return -1;
        }
        ARWS_TRACE(CYN "[ARWS]" RST " dispatch: done\n");
        return 0;
    }

    ARWS_TRACE(CYN "[ARWS]" RST " dispatch: fallback 404\n");
    arws_send_404(conn);
    return 0;
}
