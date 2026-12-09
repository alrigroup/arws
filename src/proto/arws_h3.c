/*
 * Copyright (c) 2026 ALRIGROUP and its affiliates.
 * Engineered and maintained by ALRI Development.
 *
 * This code is licensed under the ARGLP - ALRI GROUP LICENSE PERMISSIVE
 * found in the LICENSE file in the root directory of this source tree
 * and at: https://github.com/alrigroup/licenses
 */

/*
 * arws_h3.c - HTTP/3 server for ARWS.
 *
 * Minimal but real QUIC + HTTP/3 server built on ngtcp2 1.26.x,
 * nghttp3 1.19.x and the OpenSSL libngtcp2_crypto_ossl backend.
 *
 * Design notes:
 *   - One UDP socket, SO_REUSEPORT, one ngtcp2_conn per remote 4-tuple.
 *   - All state is owned by the ArwsH3Server; the worker ArPoll only needs
 *     the fd plus the timer helpers exported in arws_proto.h.
 *   - Fail-closed: every allocation/protocol failure tears down the affected
 *     connection (or the whole server) without leaking or continuing on
 *     partial state.
 *   - No strcpy/strcat/sprintf/atoi/select/FD_SET.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "arws_proto.h"
#include "aros_hal.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>

#include <nghttp3/nghttp3.h>
#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_ossl.h>

/* ------------------------------------------------------------------------- */
/* Tunables                                                                   */
/* ------------------------------------------------------------------------- */

#define ARWS_H3_MAX_CONNS              1024U
#define ARWS_H3_MAX_STREAMS            256U
#define ARWS_H3_MAX_REQ_HEADERS        64U
#define ARWS_H3_MAX_RESP_HEADERS       96U
#define ARWS_H3_MAX_RESP_OWNED         (ARWS_H3_MAX_RESP_HEADERS * 2U)
#define ARWS_H3_MAX_REQ_BODY           (16U * 1024U * 1024U)
#define ARWS_H3_MAX_RESP_BODY          (64U * 1024U * 1024U)
#define ARWS_H3_MAX_WRITE_ITERS        256U
#define ARWS_H3_SCID_LEN               16U
#define ARWS_H3_HEADER_VALUE_MAX       4096U
#define ARWS_H3_TOKEN_ADDR_MAX         256U
#define ARWS_H3_TOKEN_EPOCH_NS         ARWS_H3_TOKEN_LIFETIME_NS
#define ARWS_H3_TOKEN_ODCID_MAX        20U
#define ARWS_H3_TOKEN_OFF_ODCIDLEN     8U
#define ARWS_H3_TOKEN_OFF_ODCID        9U
#define ARWS_H3_TOKEN_OFF_MAC          (ARWS_H3_TOKEN_OFF_ODCID + ARWS_H3_TOKEN_ODCID_MAX)
#define ARWS_H3_TOKEN_MSG_MAX          (ARWS_H3_TOKEN_ADDR_MAX + 8U + 1U + \
                                        ARWS_H3_TOKEN_ODCID_MAX + 1U + \
                                        ARWS_H3_TOKEN_ODCID_MAX)
#define ARWS_H3_RECV_BATCH             8U
#define ARWS_H3_RECV_BUF               2048U
#define ARWS_H3_SEND_BATCH             8U

/* HTTP/3 application error codes (RFC 9114 section 8.1). */
#define ARWS_H3_NO_ERROR               0x0100U
#define ARWS_H3_INTERNAL_ERROR         0x0102U
#define ARWS_H3_REQUEST_CANCELLED      0x010cU

/* ------------------------------------------------------------------------- */
/* Internal types                                                             */
/* ------------------------------------------------------------------------- */

typedef struct ArwsH3Stream {
    struct ArwsH3Stream *next;
    int64_t id;

    unsigned int h3_closed : 1;
    unsigned int ngtcp2_closed : 1;
    unsigned int headers_done : 1;
    unsigned int req_ready : 1;
    unsigned int dispatched : 1;
    unsigned int resp_submitted : 1;

    char *method;
    char *path_raw;   /* owned; path/query point inside it */
    char *path;
    char *query;
    char *authority;

    char *hdr_names[ARWS_H3_MAX_REQ_HEADERS];
    char *hdr_values[ARWS_H3_MAX_REQ_HEADERS];
    size_t hdr_count;
    size_t hdr_bytes;

    uint8_t *body;
    size_t body_len;
    size_t body_cap;

    uint8_t *resp_body;
    size_t resp_body_len;
    size_t resp_body_off;
    nghttp3_data_reader resp_dr;

    nghttp3_nv resp_nv[ARWS_H3_MAX_RESP_HEADERS];
    size_t resp_nvlen;
    char *resp_owned[ARWS_H3_MAX_RESP_OWNED];
    size_t resp_owned_count;
} ArwsH3Stream;

typedef struct ArwsH3Conn {
    struct ArwsH3Conn *next;
    struct ArwsH3Conn *prev;
    ArwsH3Server *srv;

    ngtcp2_conn *conn;
    nghttp3_conn *h3;
    SSL *ssl;
    ngtcp2_crypto_ossl_ctx *ossl_ctx;
    ngtcp2_crypto_conn_ref conn_ref;

    struct sockaddr_storage remote;
    socklen_t remote_len;

    ngtcp2_path_storage path_storage;

    ArwsH3Stream *streams;
    size_t stream_count;

    uint64_t bytes_received;
    uint64_t bytes_sent;
    uint64_t ts;

    unsigned int handshake_done : 1;
    unsigned int h3_bound : 1;
    unsigned int pending : 1;
    unsigned int dead : 1;
    unsigned int closing : 1;
} ArwsH3Conn;

struct ArwsH3Server {
    int fd;
    SSL_CTX *ssl_ctx;
    ArwsProtoHandler handler;
    void *user_data;

    struct sockaddr_storage local;
    socklen_t local_len;

    uint8_t secret[32];

    ArwsH3Conn *conns;
    size_t conn_count;
};

/* ------------------------------------------------------------------------- */
/* Small utilities                                                            */
/* ------------------------------------------------------------------------- */

static int fill_random(uint8_t *buf, size_t len)
{
    size_t off = 0;

    if (len == 0) {
        return 0;
    }

    while (off < len) {
        ssize_t n = getrandom(buf + off, len - off, 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (n == 0) {
            break;
        }
        off += (size_t)n;
    }

    if (off == len) {
        return 0;
    }

    if (len <= (size_t)INT32_MAX && RAND_bytes(buf, (int)len) == 1) {
        return 0;
    }

    return -1;
}

static int ct_equal(const void *a, const void *b, size_t len)
{
    const uint8_t *pa = (const uint8_t *)a;
    const uint8_t *pb = (const uint8_t *)b;
    uint8_t diff = 0;
    size_t i;

    for (i = 0; i < len; i++) {
        diff = (uint8_t)(diff | (uint8_t)(pa[i] ^ pb[i]));
    }

    return diff == 0;
}

static char *xstrndup(const void *data, size_t len)
{
    char *p;

    if (len == SIZE_MAX) {
        return NULL;
    }

    p = (char *)malloc(len + 1U);
    if (p == NULL) {
        return NULL;
    }

    if (len != 0 && data != NULL) {
        memcpy(p, data, len);
    }
    p[len] = '\0';

    return p;
}

static int debug_enabled(void)
{
    static int cached = -1;

    if (cached < 0) {
        const char *env = getenv("ARWS_H3_DEBUG");
        cached = (env != NULL && env[0] != '\0') ? 1 : 0;
    }

    return cached;
}

static void h3_debug_log(const char *fmt, ...)
{
    va_list ap;

    if (!debug_enabled()) {
        return;
    }

    va_start(ap, fmt);
    (void)vfprintf(stderr, fmt, ap);
    va_end(ap);
    (void)fputc('\n', stderr);
}

static void quic_log_write(void *user_data, char *msg, size_t len)
{
    (void)user_data;

    if (!debug_enabled()) {
        return;
    }

    (void)fwrite(msg, 1U, len, stderr);
    (void)fputc('\n', stderr);
}

/* ------------------------------------------------------------------------- */
/* Rotating HMAC-SHA256 tokens                                                */
/* ------------------------------------------------------------------------- */

static pthread_once_t g_token_once = PTHREAD_ONCE_INIT;
static uint8_t g_token_master[32];
static int g_token_master_ok;

static void token_master_init(void)
{
    if (fill_random(g_token_master, sizeof(g_token_master)) == 0) {
        g_token_master_ok = 1;
    } else {
        memset(g_token_master, 0, sizeof(g_token_master));
        g_token_master_ok = 0;
    }
}

static void store_le64(uint8_t out[8], uint64_t v)
{
    size_t i;

    for (i = 0; i < 8U; i++) {
        out[i] = (uint8_t)(v >> (i * 8U));
    }
}

static uint64_t load_le64(const uint8_t in[8])
{
    uint64_t v = 0;
    size_t i;

    for (i = 0; i < 8U; i++) {
        v |= (uint64_t)in[i] << (i * 8U);
    }

    return v;
}

static int hmac_sha256(const void *key, size_t key_len, const void *data,
                       size_t data_len, uint8_t out[32])
{
    size_t out_len = 0;
    unsigned char *rv;

    rv = EVP_Q_mac(NULL, "HMAC", NULL, "SHA256", NULL, key, key_len,
                   (const unsigned char *)data, data_len, out, 32U, &out_len);
    if (rv == NULL || out_len != 32U) {
        return -1;
    }

    return 0;
}

static int token_epoch_key(uint64_t epoch, uint8_t out[32])
{
    static const char domain[] = "ARWS-H3-TOKEN-v1";
    uint8_t msg[sizeof(domain) - 1U + 8U];

    memcpy(msg, domain, sizeof(domain) - 1U);
    store_le64(msg + sizeof(domain) - 1U, epoch);

    return hmac_sha256(g_token_master, sizeof(g_token_master), msg,
                       sizeof(msg), out);
}

static int token_mac(const uint8_t key[32], const void *addr, size_t addr_len,
                     uint64_t epoch, const void *odcid, size_t odcid_len,
                     const void *retry_scid, size_t retry_scid_len,
                     uint8_t out[32])
{
    uint8_t msg[ARWS_H3_TOKEN_MSG_MAX];
    size_t off = 0;

    if (addr_len > ARWS_H3_TOKEN_ADDR_MAX ||
        odcid_len > ARWS_H3_TOKEN_ODCID_MAX ||
        retry_scid_len > ARWS_H3_TOKEN_ODCID_MAX) {
        return -1;
    }
    if (addr_len != 0 && addr == NULL) {
        return -1;
    }

    if (addr_len != 0) {
        memcpy(msg + off, addr, addr_len);
    }
    off += addr_len;

    store_le64(msg + off, epoch);
    off += 8U;

    msg[off++] = (uint8_t)odcid_len;
    memset(msg + off, 0, ARWS_H3_TOKEN_ODCID_MAX);
    if (odcid_len != 0 && odcid != NULL) {
        memcpy(msg + off, odcid, odcid_len);
    }
    off += ARWS_H3_TOKEN_ODCID_MAX;

    msg[off++] = (uint8_t)retry_scid_len;
    memset(msg + off, 0, ARWS_H3_TOKEN_ODCID_MAX);
    if (retry_scid_len != 0 && retry_scid != NULL) {
        memcpy(msg + off, retry_scid, retry_scid_len);
    }
    off += ARWS_H3_TOKEN_ODCID_MAX;

    return hmac_sha256(key, 32U, msg, off, out);
}

int arws_h3_token_issue(uint8_t out[ARWS_H3_TOKEN_LEN], const void *addr,
                        size_t addr_len, const void *odcid, size_t odcid_len,
                        const void *retry_scid, size_t retry_scid_len,
                        uint64_t now_ns)
{
    uint8_t key[32];
    uint8_t mac[32];
    uint64_t epoch;

    if (out == NULL || addr == NULL || addr_len == 0 ||
        addr_len > ARWS_H3_TOKEN_ADDR_MAX ||
        odcid == NULL || odcid_len == 0 ||
        odcid_len > ARWS_H3_TOKEN_ODCID_MAX ||
        retry_scid == NULL || retry_scid_len == 0 ||
        retry_scid_len > ARWS_H3_TOKEN_ODCID_MAX) {
        return -1;
    }

    (void)pthread_once(&g_token_once, token_master_init);
    if (!g_token_master_ok) {
        return -1;
    }

    epoch = now_ns / (uint64_t)ARWS_H3_TOKEN_EPOCH_NS;
    if (token_epoch_key(epoch, key) != 0) {
        return -1;
    }
    if (token_mac(key, addr, addr_len, epoch, odcid, odcid_len,
                  retry_scid, retry_scid_len, mac) != 0) {
        return -1;
    }

    memset(out, 0, ARWS_H3_TOKEN_LEN);
    store_le64(out, epoch);
    out[ARWS_H3_TOKEN_OFF_ODCIDLEN] = (uint8_t)odcid_len;
    memcpy(out + ARWS_H3_TOKEN_OFF_ODCID, odcid, odcid_len);
    memcpy(out + ARWS_H3_TOKEN_OFF_MAC, mac, sizeof(mac));

    OPENSSL_cleanse(key, sizeof(key));
    OPENSSL_cleanse(mac, sizeof(mac));

    return 0;
}

int arws_h3_token_verify(const uint8_t token[ARWS_H3_TOKEN_LEN],
                         const void *addr, size_t addr_len,
                         const void *retry_scid, size_t retry_scid_len,
                         uint8_t *out_odcid, size_t *out_odcid_len,
                         uint64_t now_ns)
{
    uint8_t key[32];
    uint8_t mac[32];
    uint8_t odcid[ARWS_H3_TOKEN_ODCID_MAX];
    uint64_t epoch;
    uint64_t current;
    size_t odcid_len;
    int rv = -1;

    if (token == NULL || addr == NULL || addr_len == 0 ||
        addr_len > ARWS_H3_TOKEN_ADDR_MAX ||
        retry_scid == NULL || retry_scid_len == 0 ||
        retry_scid_len > ARWS_H3_TOKEN_ODCID_MAX ||
        out_odcid == NULL || out_odcid_len == NULL) {
        return -1;
    }

    (void)pthread_once(&g_token_once, token_master_init);
    if (!g_token_master_ok) {
        return -1;
    }

    epoch = load_le64(token);
    current = now_ns / (uint64_t)ARWS_H3_TOKEN_EPOCH_NS;

    /* A token is valid only inside the 10 second epoch that issued it. */
    if (epoch != current) {
        return -1;
    }

    odcid_len = token[ARWS_H3_TOKEN_OFF_ODCIDLEN];
    if (odcid_len == 0 || odcid_len > ARWS_H3_TOKEN_ODCID_MAX) {
        return -1;
    }
    memcpy(odcid, token + ARWS_H3_TOKEN_OFF_ODCID, odcid_len);

    if (token_epoch_key(epoch, key) != 0) {
        return -1;
    }
    if (token_mac(key, addr, addr_len, epoch, odcid, odcid_len,
                  retry_scid, retry_scid_len, mac) != 0) {
        goto out;
    }

    if (ct_equal(token + ARWS_H3_TOKEN_OFF_MAC, mac, sizeof(mac))) {
        memcpy(out_odcid, odcid, odcid_len);
        *out_odcid_len = odcid_len;
        rv = 0;
    }

out:
    OPENSSL_cleanse(key, sizeof(key));
    OPENSSL_cleanse(mac, sizeof(mac));
    OPENSSL_cleanse(odcid, sizeof(odcid));
    return rv;
}

int arws_h3_amplification_allowed(uint64_t bytes_received, uint64_t bytes_sent)
{
    uint64_t limit;

    if (bytes_received > UINT64_MAX / (uint64_t)ARWS_H3_MAX_AMPLIFICATION) {
        limit = UINT64_MAX;
    } else {
        limit = bytes_received * (uint64_t)ARWS_H3_MAX_AMPLIFICATION;
    }

    return bytes_sent <= limit ? 1 : 0;
}

/* ------------------------------------------------------------------------- */
/* Stream state                                                               */
/* ------------------------------------------------------------------------- */

static ArwsH3Stream *stream_find(const ArwsH3Conn *c, int64_t id)
{
    ArwsH3Stream *st;

    for (st = c->streams; st != NULL; st = st->next) {
        if (st->id == id) {
            return st;
        }
    }

    return NULL;
}

static void stream_free(ArwsH3Stream *st)
{
    size_t i;

    if (st == NULL) {
        return;
    }

    free(st->method);
    free(st->path_raw);
    free(st->authority);

    for (i = 0; i < st->hdr_count; i++) {
        free(st->hdr_names[i]);
        free(st->hdr_values[i]);
    }

    for (i = 0; i < st->resp_owned_count; i++) {
        free(st->resp_owned[i]);
    }

    free(st->body);
    free(st->resp_body);
    free(st);
}

static ArwsH3Stream *stream_get(ArwsH3Conn *c, int64_t id, int create)
{
    ArwsH3Stream *st = stream_find(c, id);

    if (st != NULL || !create) {
        return st;
    }

    if (c->stream_count >= ARWS_H3_MAX_STREAMS) {
        return NULL;
    }

    st = (ArwsH3Stream *)calloc(1U, sizeof(*st));
    if (st == NULL) {
        return NULL;
    }

    st->id = id;
    st->next = c->streams;
    c->streams = st;
    c->stream_count++;

    return st;
}

static char *stream_own(ArwsH3Stream *st, const void *data, size_t len)
{
    char *p;

    if (st->resp_owned_count >= ARWS_H3_MAX_RESP_OWNED) {
        return NULL;
    }

    p = xstrndup(data, len);
    if (p == NULL) {
        return NULL;
    }

    st->resp_owned[st->resp_owned_count++] = p;
    return p;
}

static int stream_add_resp_nv(ArwsH3Stream *st, const char *name,
                              size_t name_len, const char *value,
                              size_t value_len)
{
    nghttp3_nv *nv;
    char *n;
    char *v;

    if (st->resp_nvlen >= ARWS_H3_MAX_RESP_HEADERS) {
        return -1;
    }

    n = stream_own(st, name, name_len);
    v = stream_own(st, value, value_len);
    if (n == NULL || v == NULL) {
        return -1;
    }

    nv = &st->resp_nv[st->resp_nvlen++];
    nv->name = (const uint8_t *)n;
    nv->namelen = name_len;
    nv->value = (const uint8_t *)v;
    nv->valuelen = value_len;
    nv->flags = NGHTTP3_NV_FLAG_NONE;

    return 0;
}

static int stream_add_req_header(ArwsH3Stream *st, const uint8_t *name,
                                 size_t name_len, const uint8_t *value,
                                 size_t value_len)
{
    char *n;
    char *v;

    if (st->hdr_count >= ARWS_H3_MAX_REQ_HEADERS) {
        return -1;
    }
    if (st->hdr_bytes > (size_t)ARWS_H2_MAX_HEADER_LIST_SIZE ||
        name_len > (size_t)ARWS_H2_MAX_HEADER_LIST_SIZE - st->hdr_bytes ||
        value_len > (size_t)ARWS_H2_MAX_HEADER_LIST_SIZE -
                        st->hdr_bytes - name_len) {
        return -1;
    }

    n = xstrndup(name, name_len);
    v = xstrndup(value, value_len);
    if (n == NULL || v == NULL) {
        free(n);
        free(v);
        return -1;
    }

    st->hdr_names[st->hdr_count] = n;
    st->hdr_values[st->hdr_count] = v;
    st->hdr_count++;
    st->hdr_bytes += name_len + value_len;

    return 0;
}

static int stream_append_body(ArwsH3Stream *st, const uint8_t *data,
                              size_t len)
{
    size_t need;
    uint8_t *p;

    if (len == 0) {
        return 0;
    }
    if (st->body_len > ARWS_H3_MAX_REQ_BODY ||
        len > ARWS_H3_MAX_REQ_BODY - st->body_len) {
        return -1;
    }

    need = st->body_len + len;
    if (need > st->body_cap) {
        size_t cap = st->body_cap == 0 ? 4096U : st->body_cap;
        while (cap < need) {
            if (cap > ARWS_H3_MAX_REQ_BODY / 2U) {
                cap = ARWS_H3_MAX_REQ_BODY;
                break;
            }
            cap *= 2U;
        }
        p = (uint8_t *)realloc(st->body, cap);
        if (p == NULL) {
            return -1;
        }
        st->body = p;
        st->body_cap = cap;
    }

    memcpy(st->body + st->body_len, data, len);
    st->body_len = need;

    return 0;
}

/* ------------------------------------------------------------------------- */
/* Response submission                                                        */
/* ------------------------------------------------------------------------- */

static nghttp3_ssize h3_read_data(nghttp3_conn *h3, int64_t stream_id,
                                  nghttp3_vec *vec, size_t veccnt,
                                  uint32_t *pflags, void *conn_user_data,
                                  void *stream_user_data)
{
    ArwsH3Conn *c = (ArwsH3Conn *)conn_user_data;
    ArwsH3Stream *st;
    size_t off;

    (void)h3;
    (void)stream_user_data;

    if (veccnt == 0U) {
        return NGHTTP3_ERR_CALLBACK_FAILURE;
    }

    st = stream_find(c, stream_id);
    if (st == NULL || st->resp_body == NULL) {
        return NGHTTP3_ERR_CALLBACK_FAILURE;
    }

    off = st->resp_body_off;
    if (off >= st->resp_body_len) {
        *pflags = NGHTTP3_DATA_FLAG_EOF;
        return 0;
    }

    vec[0].base = st->resp_body + off;
    vec[0].len = st->resp_body_len - off;
    st->resp_body_off = st->resp_body_len;
    *pflags = NGHTTP3_DATA_FLAG_EOF;

    return 1;
}

static int resp_has_header(const ArwsH3Stream *st, const char *name,
                           size_t name_len)
{
    size_t i;

    for (i = 0; i < st->resp_nvlen; i++) {
        if (st->resp_nv[i].namelen == name_len &&
            memcmp(st->resp_nv[i].name, name, name_len) == 0) {
            return 1;
        }
    }

    return 0;
}

/* Connection-specific fields are forbidden in HTTP/3 (RFC 9114 4.2). */
static int h3_header_forbidden(const char *name, size_t len)
{
    static const char *const forbidden[] = {
        "connection", "proxy-connection", "keep-alive", "transfer-encoding",
        "upgrade",
    };
    size_t i;

    for (i = 0; i < sizeof(forbidden) / sizeof(forbidden[0]); i++) {
        size_t flen = strlen(forbidden[i]);

        if (flen == len && memcmp(forbidden[i], name, len) == 0) {
            return 1;
        }
    }

    return 0;
}

static int parse_extra_headers(ArwsH3Stream *st, const char *block,
                               size_t len)
{
    size_t i = 0;

    while (i < len) {
        size_t line_end = i;
        size_t llen;
        size_t colon;
        size_t nstart;
        size_t nend;
        size_t vstart;
        size_t vend;
        size_t nlen;
        size_t vlen;
        char namebuf[65];

        while (line_end < len && block[line_end] != '\n') {
            line_end++;
        }

        llen = line_end - i;
        if (llen > 0U && block[i + llen - 1U] == '\r') {
            llen--;
        }

        if (llen > 0U) {
            const char *line = block + i;

            colon = 0;
            while (colon < llen && line[colon] != ':') {
                colon++;
            }

            if (colon < llen) {
                nstart = 0;
                nend = colon;
                while (nstart < nend &&
                       (line[nstart] == ' ' || line[nstart] == '\t')) {
                    nstart++;
                }
                while (nend > nstart &&
                       (line[nend - 1U] == ' ' || line[nend - 1U] == '\t')) {
                    nend--;
                }

                vstart = colon + 1U;
                while (vstart < llen &&
                       (line[vstart] == ' ' || line[vstart] == '\t')) {
                    vstart++;
                }
                vend = llen;
                while (vend > vstart &&
                       (line[vend - 1U] == ' ' || line[vend - 1U] == '\t')) {
                    vend--;
                }

                nlen = nend - nstart;
                vlen = vend - vstart;

                if (nlen > 0U && nlen <= 64U &&
                    vlen <= ARWS_H3_HEADER_VALUE_MAX &&
                    line[nstart] != ':') {
                    size_t k;

                    for (k = 0; k < nlen; k++) {
                        unsigned char ch = (unsigned char)line[nstart + k];
                        if (ch >= (unsigned char)'A' &&
                            ch <= (unsigned char)'Z') {
                            ch = (unsigned char)(ch - (unsigned char)'A' +
                                                 (unsigned char)'a');
                        }
                        namebuf[k] = (char)ch;
                    }
                    namebuf[nlen] = '\0';

                    if (nghttp3_check_header_name(
                            (const uint8_t *)namebuf, nlen) != 0 &&
                        nghttp3_check_header_value(
                            (const uint8_t *)(line + vstart), vlen) != 0 &&
                        !h3_header_forbidden(namebuf, nlen) &&
                        !resp_has_header(st, namebuf, nlen)) {
                        if (stream_add_resp_nv(st, namebuf, nlen,
                                               line + vstart, vlen) != 0) {
                            return -1;
                        }
                    }
                }
            }
        }

        i = line_end < len ? line_end + 1U : len;
    }

    return 0;
}

static int stream_submit_response(ArwsH3Conn *c, ArwsH3Stream *st,
                                  const ArwsProtoResponse *resp)
{
    int status = resp->status;
    const char *content_type = resp->content_type;
    const void *body = resp->body;
    size_t body_len = resp->body_len;
    int is_head = (st->method != NULL && strcmp(st->method, "HEAD") == 0);
    int have_body = 0;
    char statusbuf[8];
    char clenbuf[32];
    int n;

    if (status < 100 || status > 599) {
        status = 500;
    }
    if (body_len > 0U && body == NULL) {
        status = 500;
        content_type = NULL;
        body = NULL;
        body_len = 0U;
    }
    if (body_len > ARWS_H3_MAX_RESP_BODY) {
        status = 500;
        content_type = NULL;
        body = NULL;
        body_len = 0U;
    }

    /* 1xx, 204 and 304 responses never carry a message body. */
    if (status < 200 || status == 204 || status == 304) {
        body = NULL;
        body_len = 0U;
    }
    if (status == 204 || status == 304) {
        content_type = NULL;
    }

    st->resp_nvlen = 0;
    st->resp_owned_count = 0;
    st->resp_body_off = 0;

    n = snprintf(statusbuf, sizeof(statusbuf), "%d", status);
    if (n < 0 || (size_t)n >= sizeof(statusbuf)) {
        return -1;
    }
    if (stream_add_resp_nv(st, ":status", 7U, statusbuf, (size_t)n) != 0) {
        return -1;
    }

    if (content_type != NULL && content_type[0] != '\0') {
        size_t ctlen = strlen(content_type);
        if (ctlen > ARWS_H3_HEADER_VALUE_MAX) {
            return -1;
        }
        if (stream_add_resp_nv(st, "content-type", 12U, content_type,
                               ctlen) != 0) {
            return -1;
        }
    }

    if (body_len > 0U || is_head) {
        n = snprintf(clenbuf, sizeof(clenbuf), "%zu", body_len);
        if (n < 0 || (size_t)n >= sizeof(clenbuf)) {
            return -1;
        }
        if (stream_add_resp_nv(st, "content-length", 14U, clenbuf,
                               (size_t)n) != 0) {
            return -1;
        }
    }

    if (resp->extra_headers != NULL && resp->extra_headers_len > 0U) {
        if (parse_extra_headers(st, resp->extra_headers,
                                resp->extra_headers_len) != 0) {
            return -1;
        }
    }

    if (!is_head && body_len > 0U) {
        st->resp_body = (uint8_t *)malloc(body_len);
        if (st->resp_body == NULL) {
            return -1;
        }
        memcpy(st->resp_body, body, body_len);
        st->resp_body_len = body_len;
        st->resp_dr.read_data = h3_read_data;
        have_body = 1;
    }

    if (nghttp3_conn_submit_response(c->h3, st->id, st->resp_nv,
                                     st->resp_nvlen,
                                     have_body ? &st->resp_dr : NULL) != 0) {
        free(st->resp_body);
        st->resp_body = NULL;
        st->resp_body_len = 0;
        return -1;
    }

    st->resp_submitted = 1;
    c->pending = 1;

    return 0;
}

static void conn_gc_streams(ArwsH3Conn *c)
{
    ArwsH3Stream **pp = &c->streams;

    while (*pp != NULL) {
        ArwsH3Stream *st = *pp;

        if (st->h3_closed) {
            *pp = st->next;
            c->stream_count--;
            stream_free(st);
            continue;
        }
        pp = &st->next;
    }
}

/* ------------------------------------------------------------------------- */
/* HTTP/3 callbacks                                                           */
/* ------------------------------------------------------------------------- */

static int h3_recv_data(nghttp3_conn *h3, int64_t stream_id,
                        const uint8_t *data, size_t datalen,
                        void *conn_user_data, void *stream_user_data)
{
    ArwsH3Conn *c = (ArwsH3Conn *)conn_user_data;
    ArwsH3Stream *st;

    (void)h3;
    (void)stream_user_data;

    st = stream_get(c, stream_id, 1);
    if (st == NULL) {
        h3_debug_log("h3_recv_data: stream_get failed");
        return NGHTTP3_ERR_CALLBACK_FAILURE;
    }

    if (stream_append_body(st, data, datalen) != 0) {
        h3_debug_log("h3_recv_data: append failed len=%zu", datalen);
        return NGHTTP3_ERR_CALLBACK_FAILURE;
    }

    /* Body bytes are not accounted for by nghttp3_conn_read_stream2(). */
    if (datalen > 0U) {
        (void)ngtcp2_conn_extend_max_stream_offset(c->conn, stream_id,
                                                   (uint64_t)datalen);
        ngtcp2_conn_extend_max_offset(c->conn, (uint64_t)datalen);
    }

    return 0;
}

static int h3_deferred_consume(nghttp3_conn *h3, int64_t stream_id,
                               size_t consumed, void *conn_user_data,
                               void *stream_user_data)
{
    ArwsH3Conn *c = (ArwsH3Conn *)conn_user_data;

    (void)h3;
    (void)stream_user_data;

    if (consumed > 0U) {
        (void)ngtcp2_conn_extend_max_stream_offset(c->conn, stream_id,
                                                   (uint64_t)consumed);
        ngtcp2_conn_extend_max_offset(c->conn, (uint64_t)consumed);
    }

    return 0;
}

static int h3_begin_headers(nghttp3_conn *h3, int64_t stream_id,
                            void *conn_user_data, void *stream_user_data)
{
    ArwsH3Conn *c = (ArwsH3Conn *)conn_user_data;
    ArwsH3Stream *st;

    (void)h3;
    (void)stream_user_data;

    st = stream_get(c, stream_id, 1);
    if (st == NULL) {
        h3_debug_log("h3_begin_headers: stream_get failed");
        return NGHTTP3_ERR_CALLBACK_FAILURE;
    }

    return 0;
}

static int h3_recv_header(nghttp3_conn *h3, int64_t stream_id, int32_t token,
                          nghttp3_rcbuf *name, nghttp3_rcbuf *value,
                          uint8_t flags, void *conn_user_data,
                          void *stream_user_data)
{
    ArwsH3Conn *c = (ArwsH3Conn *)conn_user_data;
    ArwsH3Stream *st;
    nghttp3_vec nv;
    nghttp3_vec vv;

    (void)h3;
    (void)token;
    (void)flags;
    (void)stream_user_data;

    st = stream_get(c, stream_id, 1);
    if (st == NULL) {
        return NGHTTP3_ERR_CALLBACK_FAILURE;
    }

    nv = nghttp3_rcbuf_get_buf(name);
    vv = nghttp3_rcbuf_get_buf(value);

    if (nv.len > 0U && nv.base[0] == (uint8_t)':') {
        if (nv.len == 7U && memcmp(nv.base, ":method", 7U) == 0) {
            if (st->method != NULL) {
                return NGHTTP3_ERR_CALLBACK_FAILURE;
            }
            st->method = xstrndup(vv.base, vv.len);
            return st->method != NULL ? 0 : NGHTTP3_ERR_CALLBACK_FAILURE;
        }
        if (nv.len == 5U && memcmp(nv.base, ":path", 5U) == 0) {
            if (st->path_raw != NULL) {
                return NGHTTP3_ERR_CALLBACK_FAILURE;
            }
            st->path_raw = xstrndup(vv.base, vv.len);
            return st->path_raw != NULL ? 0 : NGHTTP3_ERR_CALLBACK_FAILURE;
        }
        if (nv.len == 10U && memcmp(nv.base, ":authority", 10U) == 0) {
            if (st->authority != NULL) {
                return NGHTTP3_ERR_CALLBACK_FAILURE;
            }
            st->authority = xstrndup(vv.base, vv.len);
            return st->authority != NULL ? 0 : NGHTTP3_ERR_CALLBACK_FAILURE;
        }
        /* :scheme and any other pseudo header are accepted and ignored. */
        return 0;
    }

    if (nghttp3_check_header_name(nv.base, nv.len) == 0 ||
        nghttp3_check_header_value(vv.base, vv.len) == 0) {
        h3_debug_log("reject header name/value len=%zu/%zu", nv.len, vv.len);
        return NGHTTP3_ERR_CALLBACK_FAILURE;
    }

    if (stream_add_req_header(st, nv.base, nv.len, vv.base, vv.len) != 0) {
        h3_debug_log("stream_add_req_header failed");
        return NGHTTP3_ERR_CALLBACK_FAILURE;
    }

    return 0;
}

static int h3_end_headers(nghttp3_conn *h3, int64_t stream_id, int fin,
                          void *conn_user_data, void *stream_user_data)
{
    ArwsH3Conn *c = (ArwsH3Conn *)conn_user_data;
    ArwsH3Stream *st;

    (void)h3;
    (void)stream_user_data;

    st = stream_get(c, stream_id, 1);
    if (st == NULL) {
        h3_debug_log("h3_end_headers: stream_get failed");
        return NGHTTP3_ERR_CALLBACK_FAILURE;
    }

    st->headers_done = 1;
    if (fin != 0) {
        st->req_ready = 1;
    }

    return 0;
}

static int h3_end_stream(nghttp3_conn *h3, int64_t stream_id,
                         void *conn_user_data, void *stream_user_data)
{
    ArwsH3Conn *c = (ArwsH3Conn *)conn_user_data;
    ArwsH3Stream *st;

    (void)h3;
    (void)stream_user_data;

    st = stream_get(c, stream_id, 0);
    if (st != NULL) {
        st->req_ready = 1;
    }

    return 0;
}

static int h3_stream_close(nghttp3_conn *h3, uint32_t flags, int64_t stream_id,
                           uint64_t rx_app_error_code,
                           uint64_t tx_app_error_code, void *conn_user_data,
                           void *stream_user_data)
{
    ArwsH3Conn *c = (ArwsH3Conn *)conn_user_data;
    ArwsH3Stream *st;

    (void)h3;
    (void)flags;
    (void)rx_app_error_code;
    (void)tx_app_error_code;
    (void)stream_user_data;

    st = stream_find(c, stream_id);
    if (st != NULL) {
        st->h3_closed = 1;
    }

    return 0;
}

static int h3_reset_stream(nghttp3_conn *h3, int64_t stream_id,
                           uint64_t app_error_code, void *conn_user_data,
                           void *stream_user_data)
{
    ArwsH3Conn *c = (ArwsH3Conn *)conn_user_data;

    (void)h3;
    (void)stream_user_data;

    (void)ngtcp2_conn_shutdown_stream_write(c->conn, 0U, stream_id,
                                            app_error_code);
    return 0;
}

static int h3_stop_sending(nghttp3_conn *h3, int64_t stream_id,
                           uint64_t app_error_code, void *conn_user_data,
                           void *stream_user_data)
{
    ArwsH3Conn *c = (ArwsH3Conn *)conn_user_data;

    (void)h3;
    (void)stream_user_data;

    (void)ngtcp2_conn_shutdown_stream_read(c->conn, 0U, stream_id,
                                           app_error_code);
    return 0;
}

static int h3_acked_stream_data(nghttp3_conn *h3, int64_t stream_id,
                                uint64_t datalen, void *conn_user_data,
                                void *stream_user_data)
{
    /* nghttp3 has accounted the acknowledged bytes; response buffers are
     * owned by ArwsH3Stream and released when the stream closes. */
    (void)h3;
    (void)stream_id;
    (void)datalen;
    (void)conn_user_data;
    (void)stream_user_data;
    return 0;
}

static int h3_shutdown(nghttp3_conn *h3, int64_t id, void *conn_user_data)
{
    (void)h3;
    (void)id;
    (void)conn_user_data;
    return 0;
}

static int h3_recv_settings(nghttp3_conn *h3,
                            const nghttp3_proto_settings *settings,
                            void *conn_user_data)
{
    (void)h3;
    (void)settings;
    (void)conn_user_data;
    return 0;
}

static void h3_rand(uint8_t *dest, size_t destlen)
{
    if (fill_random(dest, destlen) != 0) {
        memset(dest, 0, destlen);
    }
}

/* ------------------------------------------------------------------------- */
/* QUIC callbacks                                                             */
/* ------------------------------------------------------------------------- */

static void quic_rand(uint8_t *dest, size_t destlen,
                      const ngtcp2_rand_ctx *rand_ctx)
{
    (void)rand_ctx;
    if (fill_random(dest, destlen) != 0) {
        memset(dest, 0, destlen);
    }
}

static int quic_get_new_connection_id(ngtcp2_conn *conn, ngtcp2_cid *cid,
                                      ngtcp2_stateless_reset_token *token,
                                      size_t cidlen, void *user_data)
{
    ArwsH3Conn *c = (ArwsH3Conn *)user_data;
    uint8_t buf[NGTCP2_MAX_CIDLEN];

    (void)conn;

    if (cidlen > sizeof(buf) || cidlen == 0U) {
        return NGTCP2_ERR_CALLBACK_FAILURE;
    }
    if (fill_random(buf, cidlen) != 0) {
        return NGTCP2_ERR_CALLBACK_FAILURE;
    }

    ngtcp2_cid_init(cid, buf, cidlen);
    if (ngtcp2_crypto_generate_stateless_reset_token(
            token->data, c->srv->secret, sizeof(c->srv->secret), cid) != 0) {
        return NGTCP2_ERR_CALLBACK_FAILURE;
    }

    return 0;
}

static int quic_handshake_completed(ngtcp2_conn *conn, void *user_data)
{
    ArwsH3Conn *c = (ArwsH3Conn *)user_data;

    (void)conn;

    c->handshake_done = 1;
    c->pending = 1;

    return 0;
}

static int quic_recv_stream_data(ngtcp2_conn *conn, uint32_t flags,
                                 int64_t stream_id, uint64_t offset,
                                 const uint8_t *data, size_t datalen,
                                 void *user_data, void *stream_user_data)
{
    ArwsH3Conn *c = (ArwsH3Conn *)user_data;
    nghttp3_ssize consumed;
    int fin = (flags & NGTCP2_STREAM_DATA_FLAG_FIN) != 0U;

    (void)conn;
    (void)offset;
    (void)stream_user_data;

    consumed = nghttp3_conn_read_stream2(c->h3, stream_id, data, datalen, fin,
                                         c->ts);
    if (consumed < 0) {
        h3_debug_log("nghttp3_conn_read_stream2: %s",
                     nghttp3_strerror((int)consumed));
        return NGTCP2_ERR_CALLBACK_FAILURE;
    }

    if (consumed > 0) {
        (void)ngtcp2_conn_extend_max_stream_offset(c->conn, stream_id,
                                                   (uint64_t)consumed);
        ngtcp2_conn_extend_max_offset(c->conn, (uint64_t)consumed);
    }

    c->pending = 1;
    return 0;
}

static int quic_stream_open(ngtcp2_conn *conn, int64_t stream_id,
                            void *user_data)
{
    ArwsH3Conn *c = (ArwsH3Conn *)user_data;

    (void)conn;

    /* Only client initiated bidirectional streams carry HTTP requests. */
    if ((stream_id & 0x3) == 0 && stream_get(c, stream_id, 1) == NULL) {
        return NGTCP2_ERR_CALLBACK_FAILURE;
    }

    return 0;
}

static int quic_stream_close(ngtcp2_conn *conn, uint32_t flags,
                             int64_t stream_id, uint64_t rx_app_error_code,
                             uint64_t tx_app_error_code, void *user_data,
                             void *stream_user_data)
{
    ArwsH3Conn *c = (ArwsH3Conn *)user_data;
    ArwsH3Stream *st;
    uint32_t h3flags = 0;

    (void)conn;
    (void)stream_user_data;

    if ((flags & NGTCP2_STREAM_CLOSE2_FLAG_RX_APP_ERROR_CODE_SET) != 0U) {
        h3flags |= NGHTTP3_STREAM_CLOSE_FLAG_RX_APP_ERROR_CODE_SET;
    }
    if ((flags & NGTCP2_STREAM_CLOSE2_FLAG_TX_APP_ERROR_CODE_SET) != 0U) {
        h3flags |= NGHTTP3_STREAM_CLOSE_FLAG_TX_APP_ERROR_CODE_SET;
    }

    (void)nghttp3_conn_close_stream2(c->h3, h3flags, stream_id,
                                     rx_app_error_code, tx_app_error_code);

    st = stream_find(c, stream_id);
    if (st != NULL) {
        st->ngtcp2_closed = 1;
    }

    return 0;
}

static int quic_acked_stream_data(ngtcp2_conn *conn, int64_t stream_id,
                                  uint64_t offset, size_t datalen,
                                  void *user_data, void *stream_user_data)
{
    ArwsH3Conn *c = (ArwsH3Conn *)user_data;

    (void)conn;
    (void)stream_user_data;

    (void)nghttp3_conn_add_ack_offset(c->h3, stream_id, offset + datalen);
    return 0;
}

static int quic_extend_max_stream_data(ngtcp2_conn *conn, int64_t stream_id,
                                       uint64_t max_data, void *user_data,
                                       void *stream_user_data)
{
    ArwsH3Conn *c = (ArwsH3Conn *)user_data;

    (void)conn;
    (void)max_data;
    (void)stream_user_data;

    if (c->h3 != NULL) {
        (void)nghttp3_conn_unblock_stream(c->h3, stream_id);
    }

    return 0;
}

static int quic_stream_reset(ngtcp2_conn *conn, int64_t stream_id,
                             uint64_t final_size, uint64_t app_error_code,
                             void *user_data, void *stream_user_data)
{
    ArwsH3Conn *c = (ArwsH3Conn *)user_data;

    (void)conn;
    (void)final_size;
    (void)stream_user_data;

    (void)nghttp3_conn_shutdown_stream_read(c->h3, stream_id);
    (void)app_error_code;

    return 0;
}

static int quic_recv_stop_sending(ngtcp2_conn *conn, int64_t stream_id,
                                  uint64_t app_error_code, void *user_data,
                                  void *stream_user_data)
{
    ArwsH3Conn *c = (ArwsH3Conn *)user_data;

    (void)conn;
    (void)stream_user_data;

    (void)nghttp3_conn_shutdown_stream_write(c->h3, stream_id);
    (void)app_error_code;

    return 0;
}

static ngtcp2_conn *quic_get_conn(ngtcp2_crypto_conn_ref *conn_ref)
{
    ArwsH3Conn *c = (ArwsH3Conn *)conn_ref->user_data;

    return c->conn;
}

/* ------------------------------------------------------------------------- */
/* Connection lifecycle                                                       */
/* ------------------------------------------------------------------------- */

static int conn_set_path(ArwsH3Conn *c, const struct sockaddr *sa,
                         socklen_t salen)
{
    if (salen == 0 || salen > sizeof(ngtcp2_sockaddr_union) ||
        c->srv->local_len > sizeof(ngtcp2_sockaddr_union)) {
        return -1;
    }

    memset(&c->path_storage, 0, sizeof(c->path_storage));
    memset(&c->remote, 0, sizeof(c->remote));

    memcpy(&c->path_storage.local_addrbuf, &c->srv->local,
           (size_t)c->srv->local_len);
    memcpy(&c->path_storage.remote_addrbuf, sa, (size_t)salen);
    memcpy(&c->remote, sa, (size_t)salen);
    c->remote_len = salen;

    c->path_storage.path.local.addr = &c->path_storage.local_addrbuf.sa;
    c->path_storage.path.local.addrlen = c->srv->local_len;
    c->path_storage.path.remote.addr = &c->path_storage.remote_addrbuf.sa;
    c->path_storage.path.remote.addrlen = salen;
    c->path_storage.path.user_data = c;

    return 0;
}

static int conn_bind_h3(ArwsH3Conn *c)
{
    int64_t ctrl_id;
    int64_t qenc_id;
    int64_t qdec_id;

    if (c->h3_bound) {
        return 0;
    }
    if (ngtcp2_conn_get_streams_uni_left2(c->conn) < 3U) {
        return -1;
    }

    if (ngtcp2_conn_open_uni_stream(c->conn, &ctrl_id, NULL) != 0) {
        return -1;
    }
    if (nghttp3_conn_bind_control_stream(c->h3, ctrl_id) != 0) {
        return -1;
    }

    if (ngtcp2_conn_open_uni_stream(c->conn, &qenc_id, NULL) != 0) {
        return -1;
    }
    if (ngtcp2_conn_open_uni_stream(c->conn, &qdec_id, NULL) != 0) {
        return -1;
    }
    if (nghttp3_conn_bind_qpack_streams(c->h3, qenc_id, qdec_id) != 0) {
        return -1;
    }

    c->h3_bound = 1;
    c->pending = 1;

    return 0;
}

static int stream_dispatch(ArwsH3Conn *c, ArwsH3Stream *st)
{
    ArwsProtoRequest req;
    ArwsProtoResponse resp;
    int rv;

    if (st->dispatched) {
        return 0;
    }
    st->dispatched = 1;

    if (!st->headers_done) {
        return -1;
    }

    if (st->path_raw != NULL) {
        char *q = strchr(st->path_raw, '?');

        if (q != NULL) {
            *q = '\0';
            st->query = q + 1;
            if (st->query[0] == '\0') {
                st->query = NULL;
            }
        }
        st->path = st->path_raw;
        if (st->path[0] == '\0') {
            st->path = (char *)"/";
        }
    } else {
        st->path = (char *)"/";
    }

    memset(&req, 0, sizeof(req));
    req.version = ARWS_PROTO_HTTP3;
    req.stream_id = (uint32_t)((uint64_t)st->id & 0xffffffffU);
    req.method = st->method != NULL ? st->method : "";
    req.path = st->path;
    req.query = st->query;
    req.authority = st->authority;
    req.header_names = (const char *const *)st->hdr_names;
    req.header_values = (const char *const *)st->hdr_values;
    req.header_count = st->hdr_count;
    req.body = st->body;
    req.body_len = st->body_len;

    memset(&resp, 0, sizeof(resp));
    rv = c->srv->handler(NULL, &req, &resp, c->srv->user_data);
    if (rv != 0) {
        static const char err_body[] = "internal error";

        h3_debug_log("handler failed for stream %lld",
                     (long long)st->id);
        memset(&resp, 0, sizeof(resp));
        resp.status = 500;
        resp.content_type = "text/plain";
        resp.body = err_body;
        resp.body_len = sizeof(err_body) - 1U;
    }

    if (stream_submit_response(c, st, &resp) != 0) {
        return -1;
    }

    return 0;
}

static void conn_post_read(ArwsH3Conn *c)
{
    ArwsH3Stream *st;

    if (c->dead) {
        return;
    }

    if (c->handshake_done && !c->h3_bound) {
        if (conn_bind_h3(c) != 0) {
            h3_debug_log("conn_bind_h3 failed");
            c->dead = 1;
            return;
        }
    }

    for (st = c->streams; st != NULL; st = st->next) {
        if (st->req_ready && !st->dispatched && !st->h3_closed) {
            if (stream_dispatch(c, st) != 0) {
                (void)ngtcp2_conn_shutdown_stream(c->conn, 0U, st->id,
                                                  ARWS_H3_INTERNAL_ERROR);
                (void)nghttp3_conn_shutdown_stream_write(c->h3, st->id);
            }
        }
    }

    conn_gc_streams(c);
}

static void conn_free(ArwsH3Conn *c)
{
    ArwsH3Stream *st;

    if (c == NULL) {
        return;
    }

    st = c->streams;
    while (st != NULL) {
        ArwsH3Stream *next = st->next;
        stream_free(st);
        st = next;
    }

    if (c->h3 != NULL) {
        nghttp3_conn_del(c->h3);
    }
    if (c->conn != NULL) {
        ngtcp2_conn_del(c->conn);
    }
    if (c->ossl_ctx != NULL) {
        ngtcp2_crypto_ossl_ctx_del(c->ossl_ctx);
    }
    if (c->ssl != NULL) {
        SSL_set_app_data(c->ssl, NULL);
        SSL_free(c->ssl);
    }

    free(c);
}

static ArwsH3Conn *conn_new(ArwsH3Server *s, const struct sockaddr *sa,
                            socklen_t salen, const ngtcp2_pkt_hd *hd,
                            const ngtcp2_cid *odcid,
                            const ngtcp2_cid *retry_scid,
                            uint64_t now_ns)
{
    ArwsH3Conn *c;
    ngtcp2_cid dcid;
    ngtcp2_cid scid;
    uint8_t scidbuf[NGTCP2_MAX_CIDLEN];
    ngtcp2_settings settings;
    ngtcp2_transport_params params;
    ngtcp2_callbacks callbacks;
    nghttp3_callbacks h3cb;
    nghttp3_settings h3settings;

    if (s->conn_count >= ARWS_H3_MAX_CONNS) {
        return NULL;
    }
    if (hd->scid.datalen == 0U || hd->scid.datalen > NGTCP2_MAX_CIDLEN) {
        return NULL;
    }

    c = (ArwsH3Conn *)calloc(1U, sizeof(*c));
    if (c == NULL) {
        return NULL;
    }
    c->srv = s;
    c->ts = now_ns;

    if (conn_set_path(c, sa, salen) != 0) {
        free(c);
        return NULL;
    }

    ngtcp2_cid_init(&dcid, hd->scid.data, hd->scid.datalen);
    if (fill_random(scidbuf, ARWS_H3_SCID_LEN) != 0) {
        free(c);
        return NULL;
    }
    ngtcp2_cid_init(&scid, scidbuf, ARWS_H3_SCID_LEN);

    ngtcp2_settings_default(&settings);
    settings.initial_ts = now_ns;
    settings.max_tx_udp_payload_size = ARWS_H3_MAX_UDP_PAYLOAD;
    settings.no_pmtud = 1;
    settings.handshake_timeout = 10U * NGTCP2_SECONDS;
    settings.initial_rtt = NGTCP2_DEFAULT_INITIAL_RTT;
    settings.cc_algo = NGTCP2_CC_ALGO_CUBIC;
    settings.log_write = quic_log_write;

    ngtcp2_transport_params_default(&params);
    params.initial_max_stream_data_bidi_local = 256U * 1024U;
    params.initial_max_stream_data_bidi_remote = 256U * 1024U;
    params.initial_max_stream_data_uni = 256U * 1024U;
    params.initial_max_data = 1024U * 1024U;
    params.initial_max_streams_bidi = ARWS_H2_MAX_CONCURRENT_STREAMS;
    params.initial_max_streams_uni = 8U;
    params.max_idle_timeout = 30U * NGTCP2_SECONDS;
    params.max_udp_payload_size = 1452U;
    params.active_connection_id_limit = 4U;
    params.max_ack_delay = NGTCP2_DEFAULT_MAX_ACK_DELAY;
    if (odcid != NULL && odcid->datalen != 0U) {
        params.original_dcid = *odcid;
    } else {
        params.original_dcid = hd->dcid;
    }
    params.original_dcid_present = 1;
    if (retry_scid != NULL && retry_scid->datalen != 0U) {
        params.retry_scid = *retry_scid;
        params.retry_scid_present = 1;
    }
    params.disable_active_migration = 1;
    params.stateless_reset_token_present = 1;
    if (ngtcp2_crypto_generate_stateless_reset_token(
            params.stateless_reset_token, s->secret, sizeof(s->secret),
            &scid) != 0) {
        free(c);
        return NULL;
    }

    memset(&callbacks, 0, sizeof(callbacks));
    callbacks.recv_client_initial = ngtcp2_crypto_recv_client_initial_cb;
    callbacks.recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb;
    callbacks.encrypt = ngtcp2_crypto_encrypt_cb;
    callbacks.decrypt = ngtcp2_crypto_decrypt_cb;
    callbacks.hp_mask = ngtcp2_crypto_hp_mask_cb;
    callbacks.update_key = ngtcp2_crypto_update_key_cb;
    callbacks.delete_crypto_aead_ctx =
        ngtcp2_crypto_delete_crypto_aead_ctx_cb;
    callbacks.delete_crypto_cipher_ctx =
        ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
    callbacks.get_path_challenge_data2 =
        ngtcp2_crypto_get_path_challenge_data2_cb;
    callbacks.version_negotiation = ngtcp2_crypto_version_negotiation_cb;
    callbacks.rand = quic_rand;
    callbacks.get_new_connection_id2 = quic_get_new_connection_id;
    callbacks.handshake_completed = quic_handshake_completed;
    callbacks.recv_stream_data = quic_recv_stream_data;
    callbacks.stream_open = quic_stream_open;
    callbacks.stream_close2 = quic_stream_close;
    callbacks.acked_stream_data_offset = quic_acked_stream_data;
    callbacks.extend_max_stream_data = quic_extend_max_stream_data;
    callbacks.stream_reset = quic_stream_reset;
    callbacks.recv_stop_sending = quic_recv_stop_sending;

    if (ngtcp2_conn_server_new(&c->conn, &dcid, &scid,
                               &c->path_storage.path, hd->version, &callbacks,
                               &settings, &params, NULL, c) != 0) {
        free(c);
        return NULL;
    }

    c->conn_ref.get_conn = quic_get_conn;
    c->conn_ref.user_data = c;

    c->ssl = SSL_new(s->ssl_ctx);
    if (c->ssl == NULL) {
        conn_free(c);
        return NULL;
    }
    SSL_set_accept_state(c->ssl);
    SSL_set_app_data(c->ssl, &c->conn_ref);
    if (ngtcp2_crypto_ossl_configure_server_session(c->ssl) != 0) {
        conn_free(c);
        return NULL;
    }
    if (ngtcp2_crypto_ossl_ctx_new(&c->ossl_ctx, c->ssl) != 0) {
        conn_free(c);
        return NULL;
    }
    ngtcp2_conn_set_tls_native_handle(c->conn, c->ossl_ctx);

    memset(&h3cb, 0, sizeof(h3cb));
    h3cb.recv_data = h3_recv_data;
    h3cb.deferred_consume = h3_deferred_consume;
    h3cb.begin_headers = h3_begin_headers;
    h3cb.recv_header = h3_recv_header;
    h3cb.end_headers = h3_end_headers;
    h3cb.end_stream = h3_end_stream;
    h3cb.stream_close2 = h3_stream_close;
    h3cb.reset_stream = h3_reset_stream;
    h3cb.stop_sending = h3_stop_sending;
    h3cb.acked_stream_data = h3_acked_stream_data;
    h3cb.shutdown = h3_shutdown;
    h3cb.recv_settings2 = h3_recv_settings;
    h3cb.rand = h3_rand;

    nghttp3_settings_default(&h3settings);
    h3settings.max_field_section_size = ARWS_H2_MAX_HEADER_LIST_SIZE;

    if (nghttp3_conn_server_new(&c->h3, &h3cb, &h3settings, NULL, c) != 0) {
        conn_free(c);
        return NULL;
    }

    nghttp3_conn_set_max_client_streams_bidi(c->h3,
                                             ARWS_H2_MAX_CONCURRENT_STREAMS);
    nghttp3_conn_set_max_concurrent_streams(c->h3, ARWS_H3_MAX_STREAMS);

    c->next = s->conns;
    if (s->conns != NULL) {
        s->conns->prev = c;
    }
    s->conns = c;
    s->conn_count++;

    return c;
}

static void server_remove_conn(ArwsH3Server *s, ArwsH3Conn *c)
{
    if (c->prev != NULL) {
        c->prev->next = c->next;
    } else {
        s->conns = c->next;
    }
    if (c->next != NULL) {
        c->next->prev = c->prev;
    }
    if (s->conn_count > 0U) {
        s->conn_count--;
    }
    conn_free(c);
}

static void server_gc(ArwsH3Server *s)
{
    ArwsH3Conn *c = s->conns;

    while (c != NULL) {
        ArwsH3Conn *next = c->next;

        if (c->dead) {
            server_remove_conn(s, c);
        }
        c = next;
    }
}

static int conn_write_close(ArwsH3Conn *c, uint64_t now_ns, int liberr)
{
    uint8_t buf[ARWS_H3_MAX_UDP_PAYLOAD];
    ngtcp2_ccerr ccerr;
    ngtcp2_ssize nwrite;

    ngtcp2_ccerr_default(&ccerr);
    if (liberr != 0) {
        ngtcp2_ccerr_set_liberr(&ccerr, liberr, NULL, 0);
    }

    nwrite = ngtcp2_conn_write_connection_close(c->conn, NULL, NULL, buf,
                                                sizeof(buf), &ccerr, now_ns);
    if (nwrite <= 0) {
        c->closing = 1;
        return -1;
    }

    if (!arws_h3_amplification_allowed(c->bytes_received,
                                       c->bytes_sent + (uint64_t)nwrite)) {
        c->closing = 1;
        return -1;
    }

    {
        struct iovec iov;
        struct mmsghdr msg;
        int sent;

        memset(&msg, 0, sizeof(msg));
        iov.iov_base = buf;
        iov.iov_len = (size_t)nwrite;
        msg.msg_hdr.msg_name = &c->remote;
        msg.msg_hdr.msg_namelen = c->remote_len;
        msg.msg_hdr.msg_iov = &iov;
        msg.msg_hdr.msg_iovlen = 1;
        sent = sendmmsg(c->srv->fd, &msg, 1, 0);
        if (sent > 0) {
            c->bytes_sent += (uint64_t)nwrite;
        }
    }

    c->closing = 1;
    return 0;
}

/* ------------------------------------------------------------------------- */
/* Sending                                                                    */
/* ------------------------------------------------------------------------- */

static int conn_flush(ArwsH3Conn *c, uint64_t now_ns, uint64_t *bytes_sent)
{
    unsigned int packets = 0;
    int made_progress = 0;

    if (c->dead || c->closing) {
        return 0;
    }

    while (packets < ARWS_H3_MAX_WRITE_ITERS) {
        struct mmsghdr msgs[ARWS_H3_SEND_BATCH];
        struct iovec iov[ARWS_H3_SEND_BATCH];
        uint8_t bufs[ARWS_H3_SEND_BATCH][ARWS_H3_MAX_UDP_PAYLOAD];
        unsigned int nbatch = 0;
        unsigned int i;
        int batch_done = 0;

        memset(msgs, 0, sizeof(msgs));

        while (nbatch < ARWS_H3_SEND_BATCH) {
            int64_t stream_id = -1;
            int fin = 0;
            nghttp3_vec h3vec[8];
            nghttp3_ssize h3veccnt = 0;
            ngtcp2_vec vec[8];
            size_t veccnt = 0;
            size_t k;
            int have_data = 0;
            uint32_t flags = NGTCP2_WRITE_STREAM_FLAG_NONE;
            ngtcp2_ssize pdatalen = 0;
            ngtcp2_ssize nwrite;

            if (c->h3 != NULL && c->h3_bound) {
                h3veccnt = nghttp3_conn_writev_stream(c->h3, &stream_id, &fin,
                                                      h3vec, 8U);
                if (h3veccnt < 0) {
                    h3_debug_log("nghttp3_conn_writev_stream: %s",
                                 nghttp3_strerror((int)h3veccnt));
                    return -1;
                }
                if (h3veccnt > 0) {
                    have_data = 1;
                    for (k = 0; k < (size_t)h3veccnt && k < 8U; k++) {
                        vec[k].base = h3vec[k].base;
                        vec[k].len = h3vec[k].len;
                    }
                    veccnt = k;
                } else if (stream_id != -1 && fin != 0) {
                    /* Zero length final chunk. */
                    have_data = 1;
                }
            }

            if (fin != 0) {
                flags |= NGTCP2_WRITE_STREAM_FLAG_FIN;
            }

            nwrite = ngtcp2_conn_writev_stream(
                c->conn, NULL, NULL, bufs[nbatch], sizeof(bufs[nbatch]),
                &pdatalen, flags, have_data ? stream_id : -1,
                have_data ? vec : NULL, veccnt, now_ns);

            if (nwrite < 0) {
                if (nwrite == NGTCP2_ERR_STREAM_DATA_BLOCKED ||
                    nwrite == NGTCP2_ERR_STREAM_NOT_FOUND) {
                    if (have_data) {
                        nghttp3_conn_block_stream(c->h3, stream_id);
                    }
                    break;
                }
                if (nwrite == NGTCP2_ERR_STREAM_SHUT_WR) {
                    if (have_data) {
                        nghttp3_conn_shutdown_stream_write(c->h3, stream_id);
                    }
                    break;
                }
                h3_debug_log("ngtcp2_conn_writev_stream: %s",
                             ngtcp2_strerror((int)nwrite));
                return -1;
            }

            if (nwrite == 0) {
                batch_done = 1;
                break;
            }

            if (!arws_h3_amplification_allowed(
                    c->bytes_received, c->bytes_sent + (uint64_t)nwrite)) {
                /* The packet was generated and is now owned by ngtcp2.
                 * Commit the stream offset; loss detection retransmits it
                 * once the client sends more bytes. */
                if (have_data && pdatalen >= 0) {
                    if (nghttp3_conn_add_write_offset(c->h3, stream_id,
                                                      (size_t)pdatalen) != 0) {
                        h3_debug_log("nghttp3_conn_add_write_offset failed");
                        return -1;
                    }
                }
                ngtcp2_conn_update_pkt_tx_time(c->conn, now_ns);
                c->pending = 1;
                return 0;
            }

            if (have_data && pdatalen >= 0) {
                if (nghttp3_conn_add_write_offset(c->h3, stream_id,
                                                  (size_t)pdatalen) != 0) {
                    h3_debug_log("nghttp3_conn_add_write_offset failed");
                    return -1;
                }
            }
            ngtcp2_conn_update_pkt_tx_time(c->conn, now_ns);

            iov[nbatch].iov_base = bufs[nbatch];
            iov[nbatch].iov_len = (size_t)nwrite;
            msgs[nbatch].msg_hdr.msg_name = &c->remote;
            msgs[nbatch].msg_hdr.msg_namelen = c->remote_len;
            msgs[nbatch].msg_hdr.msg_iov = &iov[nbatch];
            msgs[nbatch].msg_hdr.msg_iovlen = 1;
            nbatch++;

            if (have_data && pdatalen == 0 && h3veccnt > 0) {
                /* No stream bytes were accepted; avoid a tight loop. */
                c->pending = 1;
                batch_done = 1;
                break;
            }
        }

        if (nbatch == 0) {
            break;
        }

        {
            int sent = sendmmsg(c->srv->fd, msgs, nbatch, 0);
            if (sent < 0) {
                if (errno == EINTR || errno == EAGAIN ||
                    errno == EWOULDBLOCK) {
                    c->pending = 1;
                    return 0;
                }
                h3_debug_log("sendmmsg: %s", strerror(errno));
                return -1;
            }
            for (i = 0; i < (unsigned int)sent && i < nbatch; i++) {
                c->bytes_sent += (uint64_t)msgs[i].msg_len;
                *bytes_sent += (uint64_t)msgs[i].msg_len;
            }
            if ((unsigned int)sent < nbatch) {
                c->pending = 1;
                return 0;
            }
        }

        packets += nbatch;
        made_progress = 1;

        if (batch_done) {
            break;
        }
    }

    if (packets >= ARWS_H3_MAX_WRITE_ITERS) {
        c->pending = 1;
    } else {
        c->pending = made_progress ? 1 : 0;
    }

    return 0;
}

/* ------------------------------------------------------------------------- */
/* Server lifecycle                                                           */
/* ------------------------------------------------------------------------- */

static pthread_once_t g_ossl_once = PTHREAD_ONCE_INIT;
static int g_ossl_ok;

static void ossl_init_once(void)
{
    g_ossl_ok = ngtcp2_crypto_ossl_init() == 0 ? 1 : 0;
}

static int alpn_select_cb(SSL *ssl, const unsigned char **out,
                          unsigned char *outlen, const unsigned char *in,
                          unsigned int inlen, void *arg)
{
    unsigned int i = 0;

    (void)ssl;
    (void)arg;

    while (i < inlen) {
        unsigned int l = in[i];

        if (l == 0U || i + 1U + l > inlen) {
            break;
        }
        if (l == 2U && memcmp(in + i + 1U, "h3", 2U) == 0) {
            *out = in + i + 1U;
            *outlen = (unsigned char)l;
            return SSL_TLSEXT_ERR_OK;
        }
        i += 1U + l;
    }

    return SSL_TLSEXT_ERR_ALERT_FATAL;
}

static int server_socket(ArwsH3Server *s, const char *bind_addr, int port)
{
    const char *addr = (bind_addr != NULL && bind_addr[0] != '\0')
                           ? bind_addr
                           : "0.0.0.0";
    int fd;

    if (port <= 0 || port > 65535) {
        return -1;
    }

    /* HAL owns socket creation/policy; datagram send/recv still uses the
     * POSIX primitives because the HAL exposes only stream send/recv. */
    fd = ar_socket_create(SOCK_DGRAM);
    if (fd < 0) {
        return -1;
    }
    if (ar_socket_reuseaddr(fd, 1) < 0 ||
        ar_socket_reuseport(fd, 1) < 0 ||
        ar_socket_set_nonblock(fd) < 0 ||
        ar_socket_bind(fd, addr, (uint16_t)port) != 0) {
        ar_socket_close(fd);
        return -1;
    }

    s->local_len = (socklen_t)sizeof(s->local);
    if (getsockname(fd, (struct sockaddr *)&s->local, &s->local_len) != 0) {
        ar_socket_close(fd);
        return -1;
    }

    return fd;
}

ArwsH3Server *arws_h3_server_new(const ArwsH3ServerConfig *cfg)
{
    ArwsH3Server *s;
    int min_ver;

    if (cfg == NULL || cfg->handler == NULL || cfg->cert_path == NULL ||
        cfg->key_path == NULL) {
        return NULL;
    }

    (void)pthread_once(&g_ossl_once, ossl_init_once);
    if (!g_ossl_ok) {
        return NULL;
    }

    s = (ArwsH3Server *)calloc(1U, sizeof(*s));
    if (s == NULL) {
        return NULL;
    }
    s->fd = -1;
    s->handler = cfg->handler;
    s->user_data = cfg->user_data;

    if (fill_random(s->secret, sizeof(s->secret)) != 0) {
        free(s);
        return NULL;
    }

    s->ssl_ctx = SSL_CTX_new(TLS_server_method());
    if (s->ssl_ctx == NULL) {
        free(s);
        return NULL;
    }

    min_ver = SSL_CTX_set_min_proto_version(s->ssl_ctx, TLS1_3_VERSION);
    if (min_ver != 1 ||
        SSL_CTX_set_max_proto_version(s->ssl_ctx, TLS1_3_VERSION) != 1) {
        SSL_CTX_free(s->ssl_ctx);
        free(s);
        return NULL;
    }

    if (SSL_CTX_use_certificate_chain_file(s->ssl_ctx, cfg->cert_path) != 1) {
        SSL_CTX_free(s->ssl_ctx);
        free(s);
        return NULL;
    }
    if (SSL_CTX_use_PrivateKey_file(s->ssl_ctx, cfg->key_path,
                                    SSL_FILETYPE_PEM) != 1) {
        SSL_CTX_free(s->ssl_ctx);
        free(s);
        return NULL;
    }
    if (SSL_CTX_check_private_key(s->ssl_ctx) != 1) {
        SSL_CTX_free(s->ssl_ctx);
        free(s);
        return NULL;
    }

    SSL_CTX_set_alpn_select_cb(s->ssl_ctx, alpn_select_cb, NULL);

    s->fd = server_socket(s, cfg->bind_addr, cfg->port);
    if (s->fd < 0) {
        SSL_CTX_free(s->ssl_ctx);
        free(s);
        return NULL;
    }

    return s;
}

void arws_h3_server_free(ArwsH3Server *s)
{
    if (s == NULL) {
        return;
    }

    while (s->conns != NULL) {
        ArwsH3Conn *next = s->conns->next;
        conn_free(s->conns);
        s->conns = next;
    }

    if (s->fd >= 0) {
        ar_socket_close(s->fd);
        s->fd = -1;
    }
    if (s->ssl_ctx != NULL) {
        SSL_CTX_free(s->ssl_ctx);
    }

    free(s);
}

int arws_h3_server_fd(const ArwsH3Server *s)
{
    return s != NULL ? s->fd : -1;
}

/* ------------------------------------------------------------------------- */
/* Receive path                                                               */
/* ------------------------------------------------------------------------- */

static ArwsH3Conn *server_find_conn(ArwsH3Server *s, const struct sockaddr *sa,
                                    socklen_t salen)
{
    ArwsH3Conn *c;

    for (c = s->conns; c != NULL; c = c->next) {
        if (!c->dead && c->remote_len == salen &&
            memcmp(&c->remote, sa, (size_t)salen) == 0) {
            return c;
        }
    }

    return NULL;
}

/* Send a stateless Retry (RFC 9000 section 8.1.2). The token is our rotating
 * HMAC-SHA256 token and embeds the original DCID so the next Initial can be
 * rebuilt with original_destination_connection_id + retry_source_connection_id. */
static int h3_send_retry(ArwsH3Server *s, const struct sockaddr *sa,
                         socklen_t salen, const ngtcp2_pkt_hd *hd,
                         uint64_t now_ns)
{
    uint8_t token[ARWS_H3_TOKEN_LEN];
    uint8_t scidbuf[ARWS_H3_SCID_LEN];
    uint8_t buf[ARWS_H3_MAX_UDP_PAYLOAD];
    ngtcp2_cid retry_scid;
    ngtcp2_ssize nwrite;
    struct iovec iov;
    struct mmsghdr msg;
    int sent;

    if (hd->dcid.datalen < NGTCP2_MIN_INITIAL_DCIDLEN) {
        return -1;
    }
    if (fill_random(scidbuf, sizeof(scidbuf)) != 0) {
        return -1;
    }
    ngtcp2_cid_init(&retry_scid, scidbuf, sizeof(scidbuf));

    if (arws_h3_token_issue(token, sa, (size_t)salen, hd->dcid.data,
                            hd->dcid.datalen, retry_scid.data,
                            retry_scid.datalen, now_ns) != 0) {
        return -1;
    }

    nwrite = ngtcp2_crypto_write_retry(buf, sizeof(buf), hd->version,
                                       &hd->scid, &retry_scid, &hd->dcid,
                                       token, sizeof(token));
    if (nwrite <= 0) {
        return -1;
    }

    memset(&msg, 0, sizeof(msg));
    iov.iov_base = buf;
    iov.iov_len = (size_t)nwrite;
    msg.msg_hdr.msg_name = (void *)sa;
    msg.msg_hdr.msg_namelen = salen;
    msg.msg_hdr.msg_iov = &iov;
    msg.msg_hdr.msg_iovlen = 1;
    sent = sendmmsg(s->fd, &msg, 1, 0);

    return sent > 0 ? 0 : -1;
}

int arws_h3_server_recv(ArwsH3Server *s, uint64_t now_ns)
{
    int pending = 0;
    ArwsH3Conn *it;

    if (s == NULL || s->fd < 0) {
        return -1;
    }

    for (;;) {
        struct mmsghdr msgs[ARWS_H3_RECV_BATCH];
        struct iovec iov[ARWS_H3_RECV_BATCH];
        struct sockaddr_storage addrs[ARWS_H3_RECV_BATCH];
        uint8_t bufs[ARWS_H3_RECV_BATCH][ARWS_H3_RECV_BUF];
        int nmsgs;
        int mi;

        memset(msgs, 0, sizeof(msgs));
        for (mi = 0; mi < (int)ARWS_H3_RECV_BATCH; mi++) {
            iov[mi].iov_base = bufs[mi];
            iov[mi].iov_len = sizeof(bufs[mi]);
            msgs[mi].msg_hdr.msg_name = &addrs[mi];
            msgs[mi].msg_hdr.msg_namelen = (socklen_t)sizeof(addrs[mi]);
            msgs[mi].msg_hdr.msg_iov = &iov[mi];
            msgs[mi].msg_hdr.msg_iovlen = 1;
        }

        nmsgs = recvmmsg(s->fd, msgs, ARWS_H3_RECV_BATCH, MSG_DONTWAIT, NULL);
        if (nmsgs < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                break;
            }
            return -1;
        }
        if (nmsgs == 0) {
            break;
        }

        for (mi = 0; mi < nmsgs; mi++) {
            struct sockaddr_storage *ss = &addrs[mi];
            socklen_t sslen = msgs[mi].msg_hdr.msg_namelen;
            size_t nread = (size_t)msgs[mi].msg_len;
            uint8_t *pkt = bufs[mi];
            ArwsH3Conn *c;
            ngtcp2_pkt_hd hd;
            int rv;

            if (nread == 0 ||
                (msgs[mi].msg_hdr.msg_flags & MSG_TRUNC) != 0) {
                continue;
            }

            c = server_find_conn(s, (struct sockaddr *)ss, sslen);
            if (c == NULL) {
                if (ngtcp2_accept(&hd, pkt, nread) != 0) {
                    continue;
                }
                if (hd.tokenlen == 0) {
                    /* Address validation first: no connection state yet. */
                    (void)h3_send_retry(s, (struct sockaddr *)ss, sslen,
                                        &hd, now_ns);
                    continue;
                }
                {
                    uint8_t odcidbuf[ARWS_H3_TOKEN_ODCID_MAX];
                    size_t odcid_len = 0;
                    ngtcp2_cid odcid;
                    ngtcp2_cid retry_scid;

                    if (hd.tokenlen != ARWS_H3_TOKEN_LEN ||
                        arws_h3_token_verify(hd.token,
                                             ss, (size_t)sslen,
                                             hd.dcid.data, hd.dcid.datalen,
                                             odcidbuf, &odcid_len,
                                             now_ns) != 0 ||
                        odcid_len < NGTCP2_MIN_INITIAL_DCIDLEN) {
                        (void)h3_send_retry(s, (struct sockaddr *)ss, sslen,
                                            &hd, now_ns);
                        continue;
                    }
                    ngtcp2_cid_init(&odcid, odcidbuf, odcid_len);
                    /* The DCID of the token-bearing Initial is the Retry SCID. */
                    retry_scid = hd.dcid;
                    c = conn_new(s, (struct sockaddr *)ss, sslen, &hd,
                                 &odcid, &retry_scid, now_ns);
                    if (c == NULL) {
                        continue;
                    }
                }
            }

            c->bytes_received += (uint64_t)nread;
            c->ts = now_ns;

            rv = ngtcp2_conn_read_pkt(c->conn, &c->path_storage.path, NULL,
                                      pkt, nread, now_ns);
            if (rv != 0) {
                if (rv == NGTCP2_ERR_DRAINING || rv == NGTCP2_ERR_CLOSING ||
                    rv == NGTCP2_ERR_DROP_CONN || rv == NGTCP2_ERR_RETRY) {
                    c->dead = 1;
                } else {
                    h3_debug_log("ngtcp2_conn_read_pkt: %s",
                                 ngtcp2_strerror(rv));
                    (void)conn_write_close(c, now_ns, rv);
                    c->dead = 1;
                }
                continue;
            }

            c->pending = 1;
            conn_post_read(c);
        }
    }

    server_gc(s);

    for (it = s->conns; it != NULL; it = it->next) {
        if (it->pending && !it->dead) {
            pending = 1;
            break;
        }
    }

    return pending;
}

int arws_h3_server_flush(ArwsH3Server *s, uint64_t now_ns)
{
    ArwsH3Conn *c;
    uint64_t total = 0;
    int rv = 0;

    if (s == NULL || s->fd < 0) {
        return -1;
    }

    c = s->conns;
    while (c != NULL) {
        ArwsH3Conn *next = c->next;

        if (!c->dead && !c->closing) {
            uint64_t sent = 0;

            if (conn_flush(c, now_ns, &sent) != 0) {
                h3_debug_log("conn_flush failed");
                (void)conn_write_close(c, now_ns, 0);
                c->dead = 1;
                rv = -1;
            }
            total += sent;
        }

        c = next;
    }

    server_gc(s);

    if (rv != 0) {
        return -1;
    }
    if (total == 0) {
        return 0;
    }
    if (total > (uint64_t)INT32_MAX) {
        return INT32_MAX;
    }

    return (int)total;
}

uint64_t arws_h3_server_next_expiry(const ArwsH3Server *s)
{
    const ArwsH3Conn *c;
    uint64_t best = UINT64_MAX;

    if (s == NULL) {
        return 0;
    }

    for (c = s->conns; c != NULL; c = c->next) {
        uint64_t expiry;

        if (c->dead) {
            continue;
        }
        expiry = ngtcp2_conn_get_expiry2(c->conn);
        if (expiry < best) {
            best = expiry;
        }
    }

    return best == UINT64_MAX ? 0 : best;
}

void arws_h3_server_on_timer(ArwsH3Server *s, uint64_t now_ns)
{
    ArwsH3Conn *c;

    if (s == NULL) {
        return;
    }

    c = s->conns;
    while (c != NULL) {
        ArwsH3Conn *next = c->next;
        uint64_t expiry;

        if (c->dead) {
            c = next;
            continue;
        }

        expiry = ngtcp2_conn_get_expiry2(c->conn);
        if (expiry != UINT64_MAX && now_ns >= expiry) {
            int rv = ngtcp2_conn_handle_expiry(c->conn, now_ns);

            if (rv != 0) {
                if (rv == NGTCP2_ERR_IDLE_CLOSE ||
                    rv == NGTCP2_ERR_DRAINING ||
                    rv == NGTCP2_ERR_CLOSING) {
                    c->dead = 1;
                } else {
                    h3_debug_log("ngtcp2_conn_handle_expiry: %s",
                                 ngtcp2_strerror(rv));
                    (void)conn_write_close(c, now_ns, rv);
                    c->dead = 1;
                }
            } else {
                c->pending = 1;
            }
        }

        c = next;
    }

    server_gc(s);
}
