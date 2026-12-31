/*
 * Copyright (c) 2026 ALRIGROUP and its affiliates.
 * Engineered and maintained by ALRI Development.
 *
 * This code is licensed under the ARGLP - ALRI GROUP LICENSE PERMISSIVE
 * found in the LICENSE file in the root directory of this source tree
 * and at: https://github.com/alrigroup/licenses
 */

#include "arws_proto.h"
#include "../arws_body_limit.h"
#include "aros_hal.h"

#include <nghttp2/nghttp2.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ARWS_H2_MAX_STREAMS     128
#define ARWS_H2_MAX_REQ_HEADERS 64

typedef struct {
    size_t name_off;
    size_t name_len;
    size_t value_off;
    size_t value_len;
} H2HeaderRef;

typedef struct {
    int32_t id;
    int active;
    int refused;
    int dispatched;

    char *arena;
    size_t arena_len;
    size_t arena_cap;

    size_t method_off, method_len;
    int method_set;
    size_t path_off, path_len;
    int path_set;
    size_t auth_off, auth_len;
    int auth_set;

    H2HeaderRef hdrs[ARWS_H2_MAX_REQ_HEADERS];
    size_t hdr_count;
    size_t hdr_bytes;

    uint8_t *body;
    size_t body_len;
    size_t body_cap;
    int body_overflow;

    uint8_t *resp_body;
    size_t resp_len;
    size_t resp_off;
} H2Stream;

struct ArwsH2Session {
    nghttp2_session *session;
    ArwsH2SessionConfig cfg;

    uint8_t *out;
    size_t out_len;
    size_t out_off;
    size_t out_cap;

    int closed;
    int goaway_sent;

    uint64_t rst_window_start_ms;
    uint32_t rst_count;

    uint32_t active_streams;

    H2Stream streams[ARWS_H2_MAX_STREAMS];
};

/* ------------------------------------------------------------------------- */
/* Small helpers                                                              */
/* ------------------------------------------------------------------------- */

static int h2_ascii_ieq(const char *a, size_t alen, const char *b) {
    size_t blen = strlen(b);
    if (alen != blen) return 0;
    for (size_t i = 0; i < alen; i++) {
        char ca = a[i];
        char cb = b[i];
        if (ca >= 'A' && ca <= 'Z') ca = (char)(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z') cb = (char)(cb - 'A' + 'a');
        if (ca != cb) return 0;
    }
    return 1;
}

static int h2_is_hop_by_hop(const char *name, size_t len) {
    return h2_ascii_ieq(name, len, "connection") ||
           h2_ascii_ieq(name, len, "keep-alive") ||
           h2_ascii_ieq(name, len, "proxy-connection") ||
           h2_ascii_ieq(name, len, "transfer-encoding") ||
           h2_ascii_ieq(name, len, "upgrade") ||
           h2_ascii_ieq(name, len, "content-length") ||
           h2_ascii_ieq(name, len, "host");
}

static int h2_arena_reserve(H2Stream *st, size_t extra) {
    if (st->arena_len + extra + 1 <= st->arena_cap) return 0;
    size_t want = st->arena_cap ? st->arena_cap : 2048;
    while (want < st->arena_len + extra + 1) {
        if (want > (size_t)-1 / 2) return -1;
        want *= 2;
    }
    char *nb = (char *)realloc(st->arena, want);
    if (!nb) return -1;
    st->arena = nb;
    st->arena_cap = want;
    return 0;
}

static int h2_arena_put(H2Stream *st, const uint8_t *data, size_t len, size_t *out_off) {
    if (len > ARWS_H2_MAX_HEADER_LIST_SIZE) return -1;
    if (h2_arena_reserve(st, len) != 0) return -1;
    size_t off = st->arena_len;
    if (len) memcpy(st->arena + off, data, len);
    st->arena[off + len] = '\0';
    st->arena_len += len + 1;
    if (out_off) *out_off = off;
    return 0;
}

static void h2_stream_reset(H2Stream *st, int32_t id) {
    free(st->body);
    free(st->resp_body);
    st->body = NULL;
    st->resp_body = NULL;
    st->body_len = 0;
    st->body_cap = 0;
    st->body_overflow = 0;
    st->resp_len = 0;
    st->resp_off = 0;
    st->arena_len = 0;
    st->method_off = st->method_len = 0;
    st->method_set = 0;
    st->path_off = st->path_len = 0;
    st->path_set = 0;
    st->auth_off = st->auth_len = 0;
    st->auth_set = 0;
    st->hdr_count = 0;
    st->hdr_bytes = 0;
    st->refused = 0;
    st->dispatched = 0;
    st->active = 1;
    st->id = id;
}

static H2Stream *h2_find_stream(ArwsH2Session *s, int32_t id) {
    for (size_t i = 0; i < ARWS_H2_MAX_STREAMS; i++) {
        if (s->streams[i].active && s->streams[i].id == id) return &s->streams[i];
    }
    return NULL;
}

static H2Stream *h2_alloc_stream(ArwsH2Session *s, int32_t id) {
    for (size_t i = 0; i < ARWS_H2_MAX_STREAMS; i++) {
        if (!s->streams[i].active) {
            h2_stream_reset(&s->streams[i], id);
            return &s->streams[i];
        }
    }
    return NULL;
}

static int h2_ensure_out(ArwsH2Session *s, size_t need) {
    if (need <= s->out_cap) return 0;
    size_t want = s->out_cap ? s->out_cap : 4096;
    while (want < need) {
        if (want > (size_t)-1 / 2) return -1;
        want *= 2;
    }
    uint8_t *nb = (uint8_t *)realloc(s->out, want);
    if (!nb) return -1;
    s->out = nb;
    s->out_cap = want;
    return 0;
}

/* ------------------------------------------------------------------------- */
/* Rapid Reset mitigation                                                     */
/* ------------------------------------------------------------------------- */

static void h2_submit_goaway(ArwsH2Session *s, uint32_t error_code) {
    if (s->goaway_sent) return;
    s->goaway_sent = 1;
    s->closed = 1;
    int32_t last = nghttp2_session_get_last_proc_stream_id(s->session);
    (void)nghttp2_submit_goaway(s->session, NGHTTP2_FLAG_NONE, last,
                                error_code, NULL, 0);
}

static void h2_note_rst(ArwsH2Session *s) {
    uint64_t now = ar_time_ms();
    if (s->rst_window_start_ms == 0 || now < s->rst_window_start_ms ||
        now - s->rst_window_start_ms >= 1000) {
        s->rst_window_start_ms = now;
        s->rst_count = 0;
    }
    s->rst_count++;
    if (s->rst_count > ARWS_H2_MAX_RST_PER_SEC) {
        h2_submit_goaway(s, NGHTTP2_ENHANCE_YOUR_CALM);
    }
}

/* ------------------------------------------------------------------------- */
/* Response body data provider                                               */
/* ------------------------------------------------------------------------- */

static nghttp2_ssize h2_body_read_cb(nghttp2_session *session, int32_t stream_id,
                                     uint8_t *buf, size_t length, uint32_t *data_flags,
                                     nghttp2_data_source *source, void *user_data) {
    (void)session;
    (void)stream_id;
    (void)user_data;
    H2Stream *st = (H2Stream *)source->ptr;
    if (!st) return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;

    size_t remaining = st->resp_len - st->resp_off;
    size_t n = (remaining < length) ? remaining : length;
    if (n) memcpy(buf, st->resp_body + st->resp_off, n);
    st->resp_off += n;
    if (st->resp_off >= st->resp_len) {
        *data_flags |= NGHTTP2_DATA_FLAG_EOF;
        free(st->resp_body);
        st->resp_body = NULL;
        st->resp_len = 0;
        st->resp_off = 0;
    }
    return (nghttp2_ssize)n;
}

/* ------------------------------------------------------------------------- */
/* Dispatch a completed request to the application handler                    */
/* ------------------------------------------------------------------------- */

static void h2_dispatch_stream(ArwsH2Session *s, H2Stream *st) {
    if (!st || st->dispatched || st->refused) return;
    st->dispatched = 1;

    if (!st->method_set || !st->path_set) {
        (void)nghttp2_submit_rst_stream(s->session, NGHTTP2_FLAG_NONE, st->id,
                                        NGHTTP2_PROTOCOL_ERROR);
        return;
    }

    const char *method = st->arena + st->method_off;
    char *path = st->arena + st->path_off;
    ArwsProtoResponse resp;
    memset(&resp, 0, sizeof(resp));
    resp.status = 200;
    const char *query = NULL;
    char *qmark = strchr(path, '?');
    if (qmark) {
        *qmark = '\0';
        query = qmark + 1;
    }
    const char *authority = st->auth_set ? (st->arena + st->auth_off) : NULL;

    if (st->body_overflow) {
        resp.status = 413;
        resp.content_type = "text/plain; charset=utf-8";
        resp.body = "Payload Too Large";
        resp.body_len = 17;
        goto submit;
    }

    const char *names[ARWS_H2_MAX_REQ_HEADERS];
    const char *values[ARWS_H2_MAX_REQ_HEADERS];
    for (size_t i = 0; i < st->hdr_count; i++) {
        names[i] = st->arena + st->hdrs[i].name_off;
        values[i] = st->arena + st->hdrs[i].value_off;
    }

    ArwsProtoRequest req;
    memset(&req, 0, sizeof(req));
    req.version = ARWS_PROTO_HTTP2;
    req.stream_id = (uint32_t)st->id;
    req.method = method;
    req.path = path;
    req.query = query;
    req.authority = authority;
    req.header_names = names;
    req.header_values = values;
    req.header_count = st->hdr_count;
    req.body = st->body;
    req.body_len = st->body_len;

    if (s->cfg.handler) {
        if (s->cfg.handler(s->cfg.conn_ctx, &req, &resp, s->cfg.user_data) != 0) {
            (void)nghttp2_submit_rst_stream(s->session, NGHTTP2_FLAG_NONE, st->id,
                                            NGHTTP2_INTERNAL_ERROR);
            return;
        }
    } else {
        resp.content_type = "text/plain; charset=utf-8";
        resp.body = "Not Implemented";
        resp.body_len = 15;
        resp.status = 501;
    }

submit:
    if (s->closed) return;

    nghttp2_nv nva[ARWS_H2_MAX_REQ_HEADERS + 8];
    size_t nvlen = 0;

    char status_buf[8];
    int sn = snprintf(status_buf, sizeof(status_buf), "%d",
                      (resp.status >= 100 && resp.status <= 999) ? resp.status : 500);
    if (sn <= 0 || (size_t)sn >= sizeof(status_buf)) return;

    nva[nvlen].name = (uint8_t *)":status";
    nva[nvlen].value = (uint8_t *)status_buf;
    nva[nvlen].namelen = 7;
    nva[nvlen].valuelen = (size_t)sn;
    nva[nvlen].flags = NGHTTP2_NV_FLAG_NONE;
    nvlen++;

    if (resp.content_type) {
        nva[nvlen].name = (uint8_t *)"content-type";
        nva[nvlen].value = (uint8_t *)(uintptr_t)resp.content_type;
        nva[nvlen].namelen = 12;
        nva[nvlen].valuelen = strlen(resp.content_type);
        nva[nvlen].flags = NGHTTP2_NV_FLAG_NONE;
        nvlen++;
    }

    /* Extra headers: "Name: value\r\n" block. Hop-by-hop and duplicate
     * framing headers are dropped so the peer never sees ambiguous framing. */
    if (resp.extra_headers && resp.extra_headers_len > 0 && nvlen < ARWS_H2_MAX_REQ_HEADERS + 6) {
        const char *p = resp.extra_headers;
        const char *end = resp.extra_headers + resp.extra_headers_len;
        while (p < end && nvlen < ARWS_H2_MAX_REQ_HEADERS + 6) {
            const char *nl = memchr(p, '\n', (size_t)(end - p));
            const char *line_end = nl ? nl : end;
            size_t line_len = (size_t)(line_end - p);
            if (line_len && p[line_len - 1] == '\r') line_len--;
            if (line_len > 0) {
                const char *colon = memchr(p, ':', line_len);
                if (colon && colon > p) {
                    size_t name_len = (size_t)(colon - p);
                    const char *v = colon + 1;
                    size_t v_len = line_len - name_len - 1;
                    while (v_len && (*v == ' ' || *v == '\t')) { v++; v_len--; }
                    if (!h2_is_hop_by_hop(p, name_len) && name_len <= 64) {
                        nva[nvlen].name = (uint8_t *)(uintptr_t)p;
                        nva[nvlen].value = (uint8_t *)(uintptr_t)v;
                        nva[nvlen].namelen = name_len;
                        nva[nvlen].valuelen = v_len;
                        nva[nvlen].flags = NGHTTP2_NV_FLAG_NONE;
                        nvlen++;
                    }
                }
            }
            p = nl ? nl + 1 : end;
        }
    }

    /* content-length reflects the representation; HEAD sends no DATA. */
    char clen[32];
    size_t body_len = (resp.body && resp.body_len) ? resp.body_len : 0;
    int is_head = h2_ascii_ieq(method, strlen(method), "HEAD");
    size_t send_len = is_head ? 0 : body_len;
    int cn = snprintf(clen, sizeof(clen), "%zu", body_len);
    if (cn <= 0 || (size_t)cn >= sizeof(clen)) return;
    nva[nvlen].name = (uint8_t *)"content-length";
    nva[nvlen].value = (uint8_t *)clen;
    nva[nvlen].namelen = 14;
    nva[nvlen].valuelen = (size_t)cn;
    nva[nvlen].flags = NGHTTP2_NV_FLAG_NONE;
    nvlen++;

    if (send_len == 0) {
        (void)nghttp2_submit_response2(s->session, st->id, nva, nvlen, NULL);
        return;
    }

    /* Copy the body into stream-owned storage: the caller's buffer is reused
     * as soon as this callback returns and DATA may be flushed later. */
    uint8_t *copy = (uint8_t *)malloc(send_len);
    if (!copy) {
        (void)nghttp2_submit_rst_stream(s->session, NGHTTP2_FLAG_NONE, st->id,
                                        NGHTTP2_INTERNAL_ERROR);
        return;
    }
    memcpy(copy, resp.body, send_len);
    st->resp_body = copy;
    st->resp_len = send_len;
    st->resp_off = 0;

    nghttp2_data_provider2 prd;
    memset(&prd, 0, sizeof(prd));
    prd.source.ptr = st;
    prd.read_callback = h2_body_read_cb;

    (void)nghttp2_submit_response2(s->session, st->id, nva, nvlen, &prd);
}

/* ------------------------------------------------------------------------- */
/* nghttp2 callbacks                                                          */
/* ------------------------------------------------------------------------- */

static int on_begin_headers(nghttp2_session *session, const nghttp2_frame *frame,
                            void *user_data) {
    (void)session;
    ArwsH2Session *s = (ArwsH2Session *)user_data;
    if (frame->hd.type != NGHTTP2_HEADERS) return 0;
    if (frame->headers.cat != NGHTTP2_HCAT_REQUEST) return 0;

    H2Stream *st = h2_alloc_stream(s, frame->hd.stream_id);
    if (!st) {
        (void)nghttp2_submit_rst_stream(s->session, NGHTTP2_FLAG_NONE,
                                        frame->hd.stream_id, NGHTTP2_REFUSED_STREAM);
        return 0;
    }

    if (s->active_streams >= ARWS_H2_MAX_CONCURRENT_STREAMS) {
        st->refused = 1;
        (void)nghttp2_submit_rst_stream(s->session, NGHTTP2_FLAG_NONE,
                                        frame->hd.stream_id, NGHTTP2_REFUSED_STREAM);
        return 0;
    }
    s->active_streams++;
    return 0;
}

static int on_header(nghttp2_session *session, const nghttp2_frame *frame,
                     const uint8_t *name, size_t namelen,
                     const uint8_t *value, size_t valuelen,
                     uint8_t flags, void *user_data) {
    (void)session;
    (void)flags;
    ArwsH2Session *s = (ArwsH2Session *)user_data;
    if (frame->hd.type != NGHTTP2_HEADERS) return 0;
    if (frame->headers.cat != NGHTTP2_HCAT_REQUEST) return 0;

    H2Stream *st = h2_find_stream(s, frame->hd.stream_id);
    if (!st || st->refused) return 0;

    st->hdr_bytes += namelen + valuelen + 32;
    if (st->hdr_bytes > ARWS_H2_MAX_HEADER_LIST_SIZE) {
        st->refused = 1;
        (void)nghttp2_submit_rst_stream(s->session, NGHTTP2_FLAG_NONE,
                                        frame->hd.stream_id, NGHTTP2_ENHANCE_YOUR_CALM);
        return 0;
    }

    if (namelen > 0 && name[0] == ':') {
        size_t off = 0;
        if (h2_ascii_ieq((const char *)name, namelen, ":method")) {
            if (h2_arena_put(st, value, valuelen, &off) != 0) return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
            st->method_off = off;
            st->method_len = valuelen;
            st->method_set = 1;
        } else if (h2_ascii_ieq((const char *)name, namelen, ":path")) {
            if (h2_arena_put(st, value, valuelen, &off) != 0) return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
            st->path_off = off;
            st->path_len = valuelen;
            st->path_set = 1;
        } else if (h2_ascii_ieq((const char *)name, namelen, ":authority")) {
            if (h2_arena_put(st, value, valuelen, &off) != 0) return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
            st->auth_off = off;
            st->auth_len = valuelen;
            st->auth_set = 1;
        }
        /* :scheme and unknown pseudo-headers are validated by nghttp2. */
        return 0;
    }

    if (h2_is_hop_by_hop((const char *)name, namelen)) return 0;
    if (st->hdr_count >= ARWS_H2_MAX_REQ_HEADERS) {
        st->refused = 1;
        (void)nghttp2_submit_rst_stream(s->session, NGHTTP2_FLAG_NONE,
                                        frame->hd.stream_id, NGHTTP2_ENHANCE_YOUR_CALM);
        return 0;
    }

    size_t noff = 0, voff = 0;
    if (h2_arena_put(st, name, namelen, &noff) != 0 ||
        h2_arena_put(st, value, valuelen, &voff) != 0) {
        return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
    }
    H2HeaderRef *ref = &st->hdrs[st->hdr_count++];
    ref->name_off = noff;
    ref->name_len = namelen;
    ref->value_off = voff;
    ref->value_len = valuelen;
    return 0;
}

static int on_data_chunk_recv(nghttp2_session *session, uint8_t flags,
                              int32_t stream_id, const uint8_t *data, size_t len,
                              void *user_data) {
    (void)session;
    (void)flags;
    ArwsH2Session *s = (ArwsH2Session *)user_data;
    H2Stream *st = h2_find_stream(s, stream_id);
    if (!st || st->refused) return 0;

    size_t max_body = arws_route_max_body_bytes(st->path_set ? (st->arena + st->path_off) : NULL);
    if (len > max_body || st->body_len > max_body - len) {
        st->body_overflow = 1;
        return 0;
    }
    if (st->body_len + len > st->body_cap) {
        size_t need = st->body_len + len;
        size_t want = st->body_cap ? st->body_cap : 1024;
        while (want < need) {
            if (want > max_body / 2) {
                want = max_body;
                break;
            }
            want *= 2;
        }
        uint8_t *nb = (uint8_t *)realloc(st->body, want);
        if (!nb) return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
        st->body = nb;
        st->body_cap = want;
    }
    memcpy(st->body + st->body_len, data, len);
    st->body_len += len;
    return 0;
}

static int on_frame_recv(nghttp2_session *session, const nghttp2_frame *frame,
                         void *user_data) {
    (void)session;
    ArwsH2Session *s = (ArwsH2Session *)user_data;

    if (frame->hd.type == NGHTTP2_HEADERS &&
        frame->headers.cat == NGHTTP2_HCAT_REQUEST) {
        if (frame->hd.flags & NGHTTP2_FLAG_END_STREAM) {
            H2Stream *st = h2_find_stream(s, frame->hd.stream_id);
            if (st) h2_dispatch_stream(s, st);
        }
        return 0;
    }

    if (frame->hd.type == NGHTTP2_DATA) {
        if (frame->hd.flags & NGHTTP2_FLAG_END_STREAM) {
            H2Stream *st = h2_find_stream(s, frame->hd.stream_id);
            if (st) h2_dispatch_stream(s, st);
        }
        return 0;
    }

    if (frame->hd.type == NGHTTP2_SETTINGS) {
        /* Settings are accepted; nghttp2 handles ACK generation. */
        return 0;
    }

    return 0;
}

static int on_stream_close(nghttp2_session *session, int32_t stream_id,
                           uint32_t error_code, void *user_data) {
    (void)session;
    ArwsH2Session *s = (ArwsH2Session *)user_data;
    H2Stream *st = h2_find_stream(s, stream_id);
    if (!st) return 0;

    /* Any non-zero error code means the stream was reset by the peer. */
    if (error_code != NGHTTP2_NO_ERROR) {
        h2_note_rst(s);
    }

    if (!st->refused && s->active_streams > 0) s->active_streams--;

    free(st->body);
    free(st->resp_body);
    st->body = NULL;
    st->resp_body = NULL;
    st->body_len = 0;
    st->body_cap = 0;
    st->resp_len = 0;
    st->resp_off = 0;
    st->arena_len = 0;
    st->active = 0;
    st->id = -1;
    return 0;
}

/* ------------------------------------------------------------------------- */
/* Public API                                                                 */
/* ------------------------------------------------------------------------- */

ArwsH2Session *arws_h2_session_new(const ArwsH2SessionConfig *cfg) {
    if (!cfg) return NULL;

    ArwsH2Session *s = (ArwsH2Session *)calloc(1, sizeof(*s));
    if (!s) return NULL;
    s->cfg = *cfg;
    for (size_t i = 0; i < ARWS_H2_MAX_STREAMS; i++) s->streams[i].id = -1;

    nghttp2_session_callbacks *cbs = NULL;
    if (nghttp2_session_callbacks_new(&cbs) != 0) {
        free(s);
        return NULL;
    }
    nghttp2_session_callbacks_set_on_begin_headers_callback(cbs, on_begin_headers);
    nghttp2_session_callbacks_set_on_header_callback(cbs, on_header);
    nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cbs, on_data_chunk_recv);
    nghttp2_session_callbacks_set_on_frame_recv_callback(cbs, on_frame_recv);
    nghttp2_session_callbacks_set_on_stream_close_callback(cbs, on_stream_close);

    if (nghttp2_session_server_new(&s->session, cbs, s) != 0) {
        nghttp2_session_callbacks_del(cbs);
        free(s);
        return NULL;
    }
    nghttp2_session_callbacks_del(cbs);

    nghttp2_settings_entry iv[2];
    iv[0].settings_id = NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS;
    iv[0].value = ARWS_H2_MAX_CONCURRENT_STREAMS;
    iv[1].settings_id = NGHTTP2_SETTINGS_MAX_HEADER_LIST_SIZE;
    iv[1].value = ARWS_H2_MAX_HEADER_LIST_SIZE;
    if (nghttp2_submit_settings(s->session, NGHTTP2_FLAG_NONE, iv, 2) != 0) {
        nghttp2_session_del(s->session);
        free(s);
        return NULL;
    }

    return s;
}

void arws_h2_session_free(ArwsH2Session *s) {
    if (!s) return;
    for (size_t i = 0; i < ARWS_H2_MAX_STREAMS; i++) {
        free(s->streams[i].arena);
        free(s->streams[i].body);
        free(s->streams[i].resp_body);
    }
    if (s->session) nghttp2_session_del(s->session);
    free(s->out);
    free(s);
}

int arws_h2_session_read(ArwsH2Session *s, const void *data, size_t len) {
    if (!s || !s->session) return -1;
    if (!data && len) return -1;
    if (s->closed) return 0;

    nghttp2_ssize n = nghttp2_session_mem_recv2(s->session,
                                                (const uint8_t *)data, len);
    if (n < 0 || (size_t)n != len) {
        s->closed = 1;
        return -1;
    }
    return arws_h2_session_want_write(s) ? 1 : 0;
}

ssize_t arws_h2_session_write(ArwsH2Session *s, void *buf, size_t cap) {
    if (!s || !s->session || !buf || cap == 0) return -1;

    while (s->out_off >= s->out_len) {
        if (s->closed && !arws_h2_session_want_write(s)) return 0;

        const uint8_t *chunk = NULL;
        nghttp2_ssize n = nghttp2_session_mem_send(s->session, &chunk);
        if (n < 0) {
            s->closed = 1;
            return -1;
        }
        if (n == 0) return 0;
        if (h2_ensure_out(s, (size_t)n) != 0) return -1;
        memcpy(s->out, chunk, (size_t)n);
        s->out_len = (size_t)n;
        s->out_off = 0;
    }

    size_t avail = s->out_len - s->out_off;
    size_t n = (avail < cap) ? avail : cap;
    memcpy(buf, s->out + s->out_off, n);
    s->out_off += n;
    if (s->out_off >= s->out_len) {
        s->out_off = 0;
        s->out_len = 0;
    }
    return (ssize_t)n;
}

int arws_h2_session_want_write(const ArwsH2Session *s) {
    if (!s || !s->session) return 0;
    if (s->out_off < s->out_len) return 1;
    return nghttp2_session_want_write(s->session) ? 1 : 0;
}

int arws_h2_session_is_closed(const ArwsH2Session *s) {
    if (!s) return 1;
    return s->closed;
}
