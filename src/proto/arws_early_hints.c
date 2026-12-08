/*
 * Copyright (c) 2026 ALRIGROUP and its affiliates.
 * Engineered and maintained by ALRI Development.
 *
 * This code is licensed under the ARGLP - ALRI GROUP LICENSE PERMISSIVE
 * found in the LICENSE file in the root directory of this source tree
 * and at: https://github.com/alrigroup/licenses
 */

#include "arws_proto.h"
#include "server.h"

#include <stdio.h>
#include <string.h>

static int eh_has_crlf(const char *s) {
    if (!s) return 0;
    for (const char *p = s; *p; p++) {
        if (*p == '\r' || *p == '\n') return 1;
    }
    return 0;
}

int arws_early_hints_build(char *out, size_t cap, const char *links) {
    if (!out || cap == 0 || !links || links[0] == '\0') return -1;
    /* Anti-response-splitting: reject any CRLF in the caller-supplied value. */
    if (eh_has_crlf(links)) return -1;

    int n = snprintf(out, cap,
                     "HTTP/1.1 103 Early Hints\r\n"
                     "Link: %s\r\n"
                     "\r\n",
                     links);
    if (n <= 0 || (size_t)n >= cap) return -1;
    return n;
}

int arws_early_hints_send(void *conn, const char *links) {
    if (!conn || !links || links[0] == '\0') return 0;
    /* 103 is serialized as HTTP/1.1 here; framed protocols have their own
     * early-hints path and must never receive raw HTTP/1.1 bytes. */
    if (server_conn_proto_version((ClientConnection *)conn) != ARWS_PROTO_HTTP1) {
        return 0;
    }

    char buf[2048];
    int n = arws_early_hints_build(buf, sizeof(buf), links);
    if (n < 0) return -1;

    /* Raw transport write: 103 must reach the wire before the final response
     * and is never captured by the protocol response buffer. */
    if (server_conn_proto_write((ClientConnection *)conn, buf, (size_t)n) < 0) {
        return -1;
    }
    return 0;
}
