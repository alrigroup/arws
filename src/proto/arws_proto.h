/*
 * Copyright (c) 2026 ALRIGROUP and its affiliates.
 * Engineered and maintained by ALRI Development.
 *
 * This code is licensed under the ARGLP - ALRI GROUP LICENSE PERMISSIVE
 * found in the LICENSE file in the root directory of this source tree
 * and at: https://github.com/alrigroup/licenses
 */

#ifndef ARWS_PROTO_H
#define ARWS_PROTO_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------------- */
/* SPEC-07 limits and wire contracts                                          */
/* ------------------------------------------------------------------------- */

#define ARWS_H2_MAX_CONCURRENT_STREAMS 100U
#define ARWS_H2_MAX_HEADER_LIST_SIZE   32768U
#define ARWS_H2_MAX_RST_PER_SEC        50U   /* Mitigacao CVE-2023-44487 (Rapid Reset) */
#define ARWS_H3_MAX_AMPLIFICATION      3U    /* Limite RFC 9000 antes de Retry token */

#define ARWS_H3_MAX_UDP_PAYLOAD        1350U
/* Retry token: epoch(8) + odcid_len(1) + odcid(20) + HMAC-SHA256(32) + pad.
 * Binding the ODCID lets the stateless Retry reconstruct original_dcid and
 * retry_source_connection_id per RFC 9000 section 7.3. */
#define ARWS_H3_TOKEN_LEN              64U
#define ARWS_H3_TOKEN_LIFETIME_NS      (10ULL * 1000ULL * 1000ULL * 1000ULL)

typedef enum {
    ARWS_PROTO_HTTP1 = 1,
    ARWS_PROTO_HTTP2 = 2,
    ARWS_PROTO_HTTP3 = 3
} ArwsProtoVersion;

/* ------------------------------------------------------------------------- */
/* Request / Response views given to the application handler                  */
/* ------------------------------------------------------------------------- */

typedef struct {
    ArwsProtoVersion version;
    uint32_t stream_id;
    const char *method;
    const char *path;          /* path only, no query string */
    const char *query;         /* query string or NULL */
    const char *authority;     /* :authority / Host, or NULL */
    const char *const *header_names;
    const char *const *header_values;
    size_t header_count;
    const void *body;
    size_t body_len;
} ArwsProtoRequest;

typedef struct {
    int status;                /* HTTP status code, e.g. 200 */
    const char *content_type;  /* may be NULL */
    /* Extra headers as a preformatted block "Name: value\r\n" lines. May be NULL. */
    const char *extra_headers;
    size_t extra_headers_len;
    const void *body;          /* may be NULL for empty body */
    size_t body_len;
} ArwsProtoResponse;

/* Returns 0 on success, -1 on fatal error. The handler must fill `resp`. */
typedef int (*ArwsProtoHandler)(void *conn_ctx, const ArwsProtoRequest *req,
                                ArwsProtoResponse *resp, void *user_data);

/* ------------------------------------------------------------------------- */
/* HTTP/2 session (nghttp2, memory callbacks fed by the worker ArPoll)        */
/* ------------------------------------------------------------------------- */

typedef struct ArwsH2Session ArwsH2Session;

typedef struct {
    ArwsProtoHandler handler;
    void *user_data;           /* opaque, handed back to handler */
    void *conn_ctx;            /* opaque connection object, handed to handler */
} ArwsH2SessionConfig;

ArwsH2Session *arws_h2_session_new(const ArwsH2SessionConfig *cfg);
void arws_h2_session_free(ArwsH2Session *s);

/* Feed bytes received from the transport. Returns 1 if output is pending,
 * 0 if all consumed and idle, -1 on protocol/fatal error. */
int arws_h2_session_read(ArwsH2Session *s, const void *data, size_t len);

/* Copy pending outbound bytes into buf (up to cap). Returns >0 bytes copied,
 * 0 when nothing is pending, -1 on fatal error. */
ssize_t arws_h2_session_write(ArwsH2Session *s, void *buf, size_t cap);

int arws_h2_session_want_write(const ArwsH2Session *s);
int arws_h2_session_is_closed(const ArwsH2Session *s);

/* ------------------------------------------------------------------------- */
/* HTTP/3 server (ngtcp2 + nghttp3 over UDP SO_REUSEPORT)                     */
/* ------------------------------------------------------------------------- */

typedef struct ArwsH3Server ArwsH3Server;

typedef struct {
    const char *bind_addr;     /* e.g. "0.0.0.0", may be NULL */
    int port;                  /* UDP port */
    const char *cert_path;     /* PEM certificate path */
    const char *key_path;      /* PEM private key path */
    ArwsProtoHandler handler;
    void *user_data;
} ArwsH3ServerConfig;

ArwsH3Server *arws_h3_server_new(const ArwsH3ServerConfig *cfg);
void arws_h3_server_free(ArwsH3Server *s);

/* UDP socket owned by the server (registered in the worker ArPoll). */
int arws_h3_server_fd(const ArwsH3Server *s);

/* Read all pending UDP datagrams and feed them to ngtcp2.
 * Returns 1 if outbound datagrams are pending, 0 idle, -1 fatal. */
int arws_h3_server_recv(ArwsH3Server *s, uint64_t now_ns);

/* Flush all pending datagrams. Returns bytes sent, 0 idle, -1 fatal. */
int arws_h3_server_flush(ArwsH3Server *s, uint64_t now_ns);

/* Timer handling for QUIC loss detection / PTO. */
uint64_t arws_h3_server_next_expiry(const ArwsH3Server *s);
void arws_h3_server_on_timer(ArwsH3Server *s, uint64_t now_ns);

/* Anti-amplification / Retry token helpers (exported for unit tests).
 * The token is stateless: it embeds the original DCID and is bound to the
 * client address and the server Retry SCID via HMAC-SHA256. */
int arws_h3_token_issue(uint8_t out[ARWS_H3_TOKEN_LEN], const void *addr,
                        size_t addr_len, const void *odcid, size_t odcid_len,
                        const void *retry_scid, size_t retry_scid_len,
                        uint64_t now_ns);
int arws_h3_token_verify(const uint8_t token[ARWS_H3_TOKEN_LEN],
                         const void *addr, size_t addr_len,
                         const void *retry_scid, size_t retry_scid_len,
                         uint8_t *out_odcid, size_t *out_odcid_len,
                         uint64_t now_ns);
int arws_h3_amplification_allowed(uint64_t bytes_received, uint64_t bytes_sent);

/* ------------------------------------------------------------------------- */
/* 103 Early Hints                                                            */
/* ------------------------------------------------------------------------- */

/* Build a complete "HTTP/1.1 103 Early Hints\r\nLink: ...\r\n\r\n" block.
 * `links` is a comma-separated list of Link header values. Returns the number
 * of bytes written (excluding NUL) or -1 on invalid input / truncation. */
int arws_early_hints_build(char *out, size_t cap, const char *links);

/* Emit 103 Early Hints on a raw HTTP/1.1 transport (bypasses HTTP/2 framing).
 * Returns 0 on success, -1 on failure. No-op if links is NULL/empty. */
int arws_early_hints_send(void *conn, const char *links);

/* Default preload hint used for ARWE HTML routes. */
#define ARWS_EARLY_HINTS_ARWE_ENGINE \
    "</arwe-engine.js>; rel=preload; as=script"

/* ------------------------------------------------------------------------- */
/* ALPN negotiation                                                           */
/* ------------------------------------------------------------------------- */

/* Inspect the selected ALPN protocol on a TLS object (void * = ar_ssl_t).
 * Returns ARWS_PROTO_HTTP2 for "h2", ARWS_PROTO_HTTP3 for "h3",
 * ARWS_PROTO_HTTP1 otherwise (also on NULL / no ALPN). */
ArwsProtoVersion arws_proto_alpn_select(const void *ssl);

/* ALPN wire-format server preference list. Enable H3 only when the UDP listener
 * is actually bound. */
const uint8_t *arws_proto_alpn_wire(int enable_h3, size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif /* ARWS_PROTO_H */
