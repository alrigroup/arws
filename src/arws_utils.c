/*
 * Copyright (c) ALRIGROUP and its affiliates.
 *
 * This code is licensed under the ARGLR - ALRI GROUP LICENSE RESERVED
 * found in the LICENSE file in the root directory of this source tree
 * and at: https://github.com/alrigroup/licenses/tree/main
 */

#include "arws_utils.h"
#include "arws_web_data.h"
#include "server.h"
#include "aros_hal.h"
#include <stdatomic.h>
#include <string.h>
#include <stdio.h>

static int utils_has_crlf(const char *s) {
    if (!s) return 0;
    for (size_t i = 0; s[i] != '\0'; i++) {
        if (s[i] == '\r' || s[i] == '\n') return 1;
    }
    return 0;
}

static void json_escape(char *dst, size_t dst_size, const char *src) {
    if (!dst || dst_size == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    size_t di = 0;
    for (size_t si = 0; src[si] != '\0' && di < dst_size - 1; si++) {
        unsigned char c = (unsigned char)src[si];
        switch (c) {
            case '"':  if (di + 2 < dst_size) { dst[di++] = '\\'; dst[di++] = '"'; } break;
            case '\\': if (di + 2 < dst_size) { dst[di++] = '\\'; dst[di++] = '\\'; } break;
            case '\n': if (di + 2 < dst_size) { dst[di++] = '\\'; dst[di++] = 'n'; } break;
            case '\r': if (di + 2 < dst_size) { dst[di++] = '\\'; dst[di++] = 'r'; } break;
            case '\t': if (di + 2 < dst_size) { dst[di++] = '\\'; dst[di++] = 't'; } break;
            default:
                if (c < 0x20) {
                    if (di + 6 < dst_size) {
                        int n = snprintf(dst + di, dst_size - di, "\\u%04x", c);
                        if (n > 0 && (size_t)n < dst_size - di) {
                            di += (size_t)n;
                        }
                    }
                } else {
                    dst[di++] = (char)c;
                }
                break;
        }
    }
    dst[di] = '\0';
}

void arws_sendpage(ClientConnection *conn, const char *html) {
    server_send_response(conn, 200, "text/html; charset=utf-8", html);
}

void arws_send_200(ClientConnection *conn, const char *body) {
    server_send_response(conn, 200, "text/plain; charset=utf-8", body);
}

void arws_send_201(ClientConnection *conn, const char *body) {
    server_send_response(conn, 201, "text/plain; charset=utf-8", body);
}

void arws_send_204(ClientConnection *conn) {
    server_send_response(conn, 204, "text/plain", "");
}

void arws_send_301(ClientConnection *conn, const char *url) {
    if (!conn || !url || url[0] == '\0' || utils_has_crlf(url)) return;
    char loc[1024];
    int n = snprintf(loc, sizeof(loc), "Location: %s", url);
    if (n < 0 || (size_t)n >= sizeof(loc)) return;
    server_add_header(conn, loc);
    server_send_response(conn, 301, "text/plain", "Moved Permanently");
}

void arws_send_302(ClientConnection *conn, const char *url) {
    if (!conn || !url || url[0] == '\0' || utils_has_crlf(url)) return;
    char loc[1024];
    int n = snprintf(loc, sizeof(loc), "Location: %s", url);
    if (n < 0 || (size_t)n >= sizeof(loc)) return;
    server_add_header(conn, loc);
    server_send_response(conn, 302, "text/plain", "Found");
}

static void send_json_error_fmt(ClientConnection *conn, int status, const char *msg, const char *fallback) {
    char json[512], escaped[384];
    json_escape(escaped, sizeof(escaped), msg);
    const char *text = escaped[0] ? escaped : fallback;
    int n = snprintf(json, sizeof(json), "{\"status\":%d,\"error\":\"%s\"}", status, text);
    if (n < 0 || (size_t)n >= sizeof(json)) {
        snprintf(json, sizeof(json), "{\"status\":%d,\"error\":\"%s\"}", status, fallback);
    }
    server_send_response(conn, status, "application/json", json);
}

void arws_send_400(ClientConnection *conn, const char *msg) {
    send_json_error_fmt(conn, 400, msg, "Bad Request");
}

void arws_send_401(ClientConnection *conn, const char *msg) {
    server_add_header(conn, "WWW-Authenticate: Bearer");
    send_json_error_fmt(conn, 401, msg, "Unauthorized");
}

void arws_send_403(ClientConnection *conn, const char *msg) {
    send_json_error_fmt(conn, 403, msg, "Forbidden");
}

void arws_send_429(ClientConnection *conn, const char *msg) {
    send_json_error_fmt(conn, 429, msg, "Too Many Requests");
}

typedef struct {
    _Atomic int state; /* 0 = uninit, 1 = loading, 2 = ready */
    int has_custom;
    char buf[65536];
} ArwsPreloadedHtml;

static ArwsPreloadedHtml g_html_404 = { 0 };
static ArwsPreloadedHtml g_html_maint = { 0 };

static const char *get_preloaded_html(ArwsPreloadedHtml *slot, const char *filepath, const char *embedded) {
    int st = atomic_load_explicit(&slot->state, memory_order_acquire);
    if (st == 2) {
        return slot->has_custom ? slot->buf : embedded;
    }
    int expected = 0;
    if (atomic_compare_exchange_strong_explicit(&slot->state, &expected, 1,
                                                memory_order_acq_rel, memory_order_acquire)) {
        FILE *f = fopen(filepath, "rbe");
        if (f) {
            if (fseek(f, 0, SEEK_END) == 0) {
                long fsize = ftell(f);
                if (fsize > 0 && (size_t)fsize < sizeof(slot->buf) && fseek(f, 0, SEEK_SET) == 0) {
                    size_t got = fread(slot->buf, 1, (size_t)fsize, f);
                    slot->buf[got] = '\0';
                    slot->has_custom = 1;
                }
            }
            fclose(f);
        }
        atomic_store_explicit(&slot->state, 2, memory_order_release);
        return slot->has_custom ? slot->buf : embedded;
    }
    return embedded;
}

void arws_send_404(ClientConnection *conn) {
    const char *html = get_preloaded_html(&g_html_404, "programfiles/arws/web/404/index.html", arws_404_html);
    server_send_response(conn, 404, "text/html; charset=utf-8", html);
}

void arws_send_maintenance(ClientConnection *conn) {
    const char *html = get_preloaded_html(&g_html_maint, "programfiles/arws/web/maintenance/index.html", arws_maintenance_html);
    server_send_response(conn, 503, "text/html; charset=utf-8", html);
}

void arws_send_500(ClientConnection *conn, const char *msg) {
    send_json_error_fmt(conn, 500, msg, "Internal Server Error");
}

void arws_send_501(ClientConnection *conn, const char *msg) {
    send_json_error_fmt(conn, 501, msg, "Not Implemented");
}

void arws_send_502(ClientConnection *conn, const char *msg) {
    send_json_error_fmt(conn, 502, msg, "Bad Gateway");
}

void arws_send_503(ClientConnection *conn, const char *msg) {
    send_json_error_fmt(conn, 503, msg, "Service Unavailable");
}

void arws_send_json(ClientConnection *conn, int status, const char *json) {
    server_send_response(conn, status, "application/json", json);
}

void arws_send_error(ClientConnection *conn, int status, const char *msg) {
    send_json_error_fmt(conn, status, msg, "Error");
}

int arws_serve_file(ClientConnection *conn, const char *path,
                    const char *content_type) {
    return server_serve_file(conn, path, content_type);
}
