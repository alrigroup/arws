/*
 * Copyright (c) ALRIGROUP and its affiliates.
 *
 * This code is licensed under the ARGLR - ALRI GROUP LICENSE RESERVED
 * found in the LICENSE file in the root directory of this source tree
 * and at: https://github.com/alrigroup/licenses/tree/main
 */

#include "arws_proxy.h"
#include "log.h"
#include "aros_hal.h"
#include <string.h>
#ifndef _WIN32
#include <strings.h>
#endif
#include <stdlib.h>
#include <stdio.h>
#include <errno.h>
#include <limits.h>

#ifdef _WIN32
#include <winsock2.h>
#endif

static int parse_url(const char *url, char *host, int host_size,
                     int *port) {
    if (!url || !host || host_size < 1) return -1;

    *port = 80;
    const char *p = url;

    if (strncmp(p, "http://", 7) == 0) p += 7;
    else if (strncmp(p, "https://", 8) == 0) { p += 8; *port = 443; }
    else return -1;

    int hi = 0;
    while (*p && *p != ':' && *p != '/' && *p != '?' && hi < host_size - 1)
        host[hi++] = *p++;
    host[hi] = '\0';

    if (*p == ':') {
        p++;
        *port = 0;
        int digits = 0;
        while (*p >= '0' && *p <= '9') {
            if (digits >= 5 || *port > (65535 - (*p - '0')) / 10)
                return -1;
            *port = (*port * 10) + (*p - '0');
            digits++;
            p++;
        }
        if (*port <= 0) return -1;
    }

    return 0;
}

static int build_502_response(unsigned char *buf, int maxlen) {
    const char *body = "<html><body><h1>502 Bad Gateway</h1></body></html>";
    int body_len = strlen(body);
    return snprintf((char *)buf, maxlen,
        "HTTP/1.1 502 Bad Gateway\r\n"
        "Content-Type: text/html\r\n"
        "Content-Length: %d\r\n"
        "Connection: close\r\n\r\n%s",
        body_len, body);
}

int arws_proxy_init(void) {
    return 0;
}

static _Thread_local ArPoll *tl_proxy_poll = NULL;

static int proxy_poll_read(int fd, int timeout_ms) {
    if (!tl_proxy_poll) {
        tl_proxy_poll = ar_poll_create();
        if (!tl_proxy_poll) return -1;
    }
    if (ar_poll_add(tl_proxy_poll, fd, 1, NULL) < 0) return -1;
    ArPollEvent ev;
    int r = ar_poll_wait(tl_proxy_poll, &ev, 1, timeout_ms);
    ar_poll_remove(tl_proxy_poll, fd);
    return r;
}

/* Release the thread-local poll set before the owning worker thread exits. */
void arws_proxy_thread_cleanup(void) {
    if (tl_proxy_poll) {
        ar_poll_destroy(tl_proxy_poll);
        tl_proxy_poll = NULL;
    }
}

static long parse_cl_bounded(const unsigned char *buf, int header_end) {
    for (int i = 0; i + 15 < header_end; i++) {
        if ((i == 0 || buf[i - 1] == '\n') &&
            (buf[i] == 'C' || buf[i] == 'c') &&
            (buf[i + 1] == 'o' || buf[i + 1] == 'O') &&
            strncasecmp((const char *)buf + i, "Content-Length:", 15) == 0) {
            int p = i + 15;
            while (p < header_end && (buf[p] == ' ' || buf[p] == '\t')) p++;
            if (p >= header_end || buf[p] < '0' || buf[p] > '9') return -1;
            long val = 0;
            while (p < header_end && buf[p] >= '0' && buf[p] <= '9') {
                int d = buf[p] - '0';
                if (val > (INT_MAX - d) / 10) return -1;
                val = val * 10 + d;
                p++;
            }
            while (p < header_end && (buf[p] == ' ' || buf[p] == '\t')) p++;
            if (p < header_end && buf[p] != '\r' && buf[p] != '\n') return -1;
            return val;
        }
    }
    return -1;
}

int arws_proxy_forward(const char *target_url,
                       const unsigned char *raw_req, int raw_len,
                       unsigned char *out_resp, int max_resp_len) {
    if (!out_resp || max_resp_len <= 0 || (raw_len > 0 && !raw_req)) return -1;
    char host[256];
    int port;

    if (parse_url(target_url, host, sizeof(host), &port) < 0) {
        return build_502_response(out_resp, max_resp_len);
    }

    int fd = ar_socket_create(1);
    if (fd < 0) {
        return build_502_response(out_resp, max_resp_len);
    }

    if (ar_socket_connect(fd, host, (uint16_t)port) < 0) {
        ar_socket_close(fd);
        return build_502_response(out_resp, max_resp_len);
    }

    ar_socket_set_recv_timeout(fd, 3000);

    int sent = 0;
    while (sent < raw_len) {
        int n = ar_socket_send(fd, (const char*)raw_req + sent, raw_len - sent);
        if (n <= 0) {
            ar_socket_close(fd);
            return build_502_response(out_resp, max_resp_len);
        }
        sent += n;
    }

    int total = 0;
    int header_end = -1;

    while (total < max_resp_len) {
        int r = proxy_poll_read(fd, 3000);
        if (r <= 0) break;

        int n = ar_socket_recv(fd, out_resp + total, max_resp_len - total);
        if (n <= 0) break;
        total += n;

        if (header_end < 0) {
            for (int i = (total > 4 ? total - 4 : 0); i < total - 3; i++) {
                if (out_resp[i] == '\r' && out_resp[i+1] == '\n' &&
                    out_resp[i+2] == '\r' && out_resp[i+3] == '\n') {
                    header_end = i + 4;
                    break;
                }
            }
        }

        if (header_end >= 0) {
            int body_so_far = total - header_end;
            long cl_val = parse_cl_bounded(out_resp, header_end);
            if (cl_val >= 0) {
                if (body_so_far >= (int)cl_val) break;
            } else {
                break;
            }
        }
    }

    ar_socket_close(fd);
    return total;
}
