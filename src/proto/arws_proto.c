/*
 * Copyright (c) 2026 ALRIGROUP and its affiliates.
 * Engineered and maintained by ALRI Development.
 *
 * This code is licensed under the ARGLP - ALRI GROUP LICENSE PERMISSIVE
 * found in the LICENSE file in the root directory of this source tree
 * and at: https://github.com/alrigroup/licenses
 */

#include "arws_proto.h"
#include "aros_hal.h"

#include <string.h>

/* ALPN wire format (RFC 7301): 1-byte length + protocol bytes. */
static const uint8_t k_alpn_h2[] = {
    2, 'h', '2'
};

static const uint8_t k_alpn_h2_h3[] = {
    2, 'h', '3',
    2, 'h', '2'
};

ArwsProtoVersion arws_proto_alpn_select(const void *ssl) {
    const uint8_t *proto = NULL;
    size_t len = 0;

    if (!ssl) return ARWS_PROTO_HTTP1;
    ar_ssl_get_alpn_selected((void *)ssl, &proto, &len);
    if (!proto || len == 0) return ARWS_PROTO_HTTP1;
    if (len == 2 && memcmp(proto, "h2", 2) == 0) return ARWS_PROTO_HTTP2;
    if (len == 2 && memcmp(proto, "h3", 2) == 0) return ARWS_PROTO_HTTP3;
    return ARWS_PROTO_HTTP1;
}

const uint8_t *arws_proto_alpn_wire(int enable_h3, size_t *out_len) {
    if (out_len) *out_len = 0;
    if (enable_h3) {
        if (out_len) *out_len = sizeof(k_alpn_h2_h3);
        return k_alpn_h2_h3;
    }
    if (out_len) *out_len = sizeof(k_alpn_h2);
    return k_alpn_h2;
}
