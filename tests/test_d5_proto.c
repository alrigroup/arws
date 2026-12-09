/*
 * Copyright (c) 2026 ALRIGROUP and its affiliates.
 * Engineered and maintained by ALRI Development.
 *
 * This code is licensed under the ARGLP - ALRI GROUP LICENSE PERMISSIVE
 * found in the LICENSE file in the root directory of this source tree
 * and at: https://github.com/alrigroup/licenses
 */

/* D5 / SPEC-07 protocol tests: HTTP/2 round-trip, Rapid Reset mitigation,
 * ALPN preference and 103 Early Hints serialization. */

#include "arws_proto.h"
#include "server.h"

#include <nghttp2/nghttp2.h>

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* The early-hints module references this symbol from server.c. The unit test
 * links without the HTTP/1.1 engine, so provide an inert stub. */
int server_conn_proto_write(ClientConnection *conn, const void *buf, size_t len) {
    (void)conn;
    (void)buf;
    (void)len;
    return 0;
}

int server_conn_proto_version(const ClientConnection *conn) {
    (void)conn;
    return (int)ARWS_PROTO_HTTP1;
}

static int g_ok = 0;

/* ------------------------------------------------------------------------- */
/* Test handler                                                               */
/* ------------------------------------------------------------------------- */

typedef struct {
    char method[16];
    char path[256];
    char authority[128];
    int calls;
    int last_body_len;
} HandlerState;

static int test_handler(void *conn_ctx, const ArwsProtoRequest *req,
                        ArwsProtoResponse *resp, void *user_data) {
    (void)conn_ctx;
    HandlerState *hs = (HandlerState *)user_data;
    if (!hs || !req || !resp) return -1;
    hs->calls++;
    snprintf(hs->method, sizeof(hs->method), "%s", req->method ? req->method : "");
    snprintf(hs->path, sizeof(hs->path), "%s", req->path ? req->path : "");
    snprintf(hs->authority, sizeof(hs->authority), "%s", req->authority ? req->authority : "");
    hs->last_body_len = (int)req->body_len;

    static const char body[] = "hello-h2";
    resp->status = 200;
    resp->content_type = "text/plain; charset=utf-8";
    resp->extra_headers = "x-test: d5\r\n";
    resp->extra_headers_len = 13;
    resp->body = body;
    resp->body_len = sizeof(body) - 1;
    return 0;
}

/* ------------------------------------------------------------------------- */
/* Client capture                                                             */
/* ------------------------------------------------------------------------- */

typedef struct {
    char status[8];
    char content_type[128];
    char extra_value[64];
    char body[512];
    size_t body_len;
    int saw_goaway;
    uint32_t goaway_error;
    int frames;
} ClientState;

static int c_on_header(nghttp2_session *session, const nghttp2_frame *frame,
                       const uint8_t *name, size_t namelen,
                       const uint8_t *value, size_t valuelen,
                       uint8_t flags, void *user_data) {
    (void)session;
    (void)flags;
    ClientState *cs = (ClientState *)user_data;
    if (frame->hd.type != NGHTTP2_HEADERS) return 0;
    if (namelen == 7 && memcmp(name, ":status", 7) == 0) {
        size_t n = valuelen < sizeof(cs->status) - 1 ? valuelen : sizeof(cs->status) - 1;
        memcpy(cs->status, value, n);
        cs->status[n] = '\0';
    } else if (namelen == 12 && memcmp(name, "content-type", 12) == 0) {
        size_t n = valuelen < sizeof(cs->content_type) - 1 ? valuelen : sizeof(cs->content_type) - 1;
        memcpy(cs->content_type, value, n);
        cs->content_type[n] = '\0';
    } else if (namelen == 6 && memcmp(name, "x-test", 6) == 0) {
        size_t n = valuelen < sizeof(cs->extra_value) - 1 ? valuelen : sizeof(cs->extra_value) - 1;
        memcpy(cs->extra_value, value, n);
        cs->extra_value[n] = '\0';
    }
    return 0;
}

static int c_on_data(nghttp2_session *session, uint8_t flags, int32_t stream_id,
                     const uint8_t *data, size_t len, void *user_data) {
    (void)session;
    (void)flags;
    (void)stream_id;
    ClientState *cs = (ClientState *)user_data;
    if (cs->body_len + len < sizeof(cs->body)) {
        memcpy(cs->body + cs->body_len, data, len);
        cs->body_len += len;
        cs->body[cs->body_len] = '\0';
    }
    return 0;
}

static int c_on_frame(nghttp2_session *session, const nghttp2_frame *frame,
                      void *user_data) {
    (void)session;
    ClientState *cs = (ClientState *)user_data;
    cs->frames++;
    if (frame->hd.type == NGHTTP2_GOAWAY) {
        cs->saw_goaway = 1;
        cs->goaway_error = frame->goaway.error_code;
    }
    return 0;
}

static nghttp2_session *make_client(ClientState *cs, nghttp2_session_callbacks **out_cbs) {
    nghttp2_session_callbacks *cbs = NULL;
    if (nghttp2_session_callbacks_new(&cbs) != 0) return NULL;
    nghttp2_session_callbacks_set_on_header_callback(cbs, c_on_header);
    nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cbs, c_on_data);
    nghttp2_session_callbacks_set_on_frame_recv_callback(cbs, c_on_frame);
    nghttp2_session *client = NULL;
    if (nghttp2_session_client_new(&client, cbs, cs) != 0) {
        nghttp2_session_callbacks_del(cbs);
        return NULL;
    }
    *out_cbs = cbs;
    return client;
}

static int client_flush_to_server(nghttp2_session *client, ArwsH2Session *server) {
    for (;;) {
        const uint8_t *data = NULL;
        ssize_t n = nghttp2_session_mem_send(client, &data);
        if (n < 0) return -1;
        if (n == 0) return 0;
        if (arws_h2_session_read(server, data, (size_t)n) < 0) return -1;
    }
}

static int server_flush_to_client(ArwsH2Session *server, nghttp2_session *client) {
    for (;;) {
        char buf[4096];
        ssize_t n = arws_h2_session_write(server, buf, sizeof(buf));
        if (n < 0) return -1;
        if (n == 0) return 0;
        if (nghttp2_session_mem_recv(client, (const uint8_t *)buf, (size_t)n) < 0) return -1;
    }
}

/* ------------------------------------------------------------------------- */
/* Tests                                                                      */
/* ------------------------------------------------------------------------- */

static void test_early_hints(void) {
    char buf[512];
    int n = arws_early_hints_build(buf, sizeof(buf),
                                   "</arwe-engine.js>; rel=preload; as=script");
    assert(n > 0);
    assert(strstr(buf, "HTTP/1.1 103 Early Hints\r\n") == buf);
    assert(strstr(buf, "Link: </arwe-engine.js>; rel=preload; as=script\r\n") != NULL);
    assert(strcmp(buf + n - 4, "\r\n\r\n") == 0);

    /* CRLF injection must be rejected. */
    assert(arws_early_hints_build(buf, sizeof(buf), "</x>; rel=preload\r\nX-Evil: 1") == -1);
    /* Truncation must fail closed. */
    char tiny[16];
    assert(arws_early_hints_build(tiny, sizeof(tiny), "</arwe-engine.js>; rel=preload") == -1);
    /* Empty input is rejected. */
    assert(arws_early_hints_build(buf, sizeof(buf), NULL) == -1);

    g_ok++;
    printf("[PASS] test_early_hints\n");
}

static void test_alpn(void) {
    size_t len = 0;
    const uint8_t *wire = arws_proto_alpn_wire(0, &len);
    assert(wire != NULL);
    assert(len == 3);
    assert(wire[0] == 2 && memcmp(wire + 1, "h2", 2) == 0);

    wire = arws_proto_alpn_wire(1, &len);
    assert(wire != NULL);
    assert(len == 6);
    assert(wire[0] == 2 && memcmp(wire + 1, "h3", 2) == 0);
    assert(wire[3] == 2 && memcmp(wire + 4, "h2", 2) == 0);

    assert(arws_proto_alpn_select(NULL) == ARWS_PROTO_HTTP1);

    g_ok++;
    printf("[PASS] test_alpn\n");
}

static void test_h2_roundtrip(void) {
    HandlerState hs;
    memset(&hs, 0, sizeof(hs));

    ArwsH2SessionConfig sc;
    memset(&sc, 0, sizeof(sc));
    sc.handler = test_handler;
    sc.user_data = &hs;
    ArwsH2Session *server = arws_h2_session_new(&sc);
    assert(server != NULL);

    ClientState cs;
    memset(&cs, 0, sizeof(cs));
    nghttp2_session_callbacks *cbs = NULL;
    nghttp2_session *client = make_client(&cs, &cbs);
    assert(client != NULL);

    nghttp2_settings_entry iv = { NGHTTP2_SETTINGS_ENABLE_PUSH, 0 };
    assert(nghttp2_submit_settings(client, NGHTTP2_FLAG_NONE, &iv, 1) == 0);

    nghttp2_nv nva[4];
    nva[0].name = (uint8_t *)":method";
    nva[0].value = (uint8_t *)"GET";
    nva[0].namelen = 7; nva[0].valuelen = 3; nva[0].flags = NGHTTP2_NV_FLAG_NONE;
    nva[1].name = (uint8_t *)":scheme";
    nva[1].value = (uint8_t *)"https";
    nva[1].namelen = 7; nva[1].valuelen = 5; nva[1].flags = NGHTTP2_NV_FLAG_NONE;
    nva[2].name = (uint8_t *)":path";
    nva[2].value = (uint8_t *)"/hello?x=1";
    nva[2].namelen = 5; nva[2].valuelen = 10; nva[2].flags = NGHTTP2_NV_FLAG_NONE;
    nva[3].name = (uint8_t *)":authority";
    nva[3].value = (uint8_t *)"arws.test";
    nva[3].namelen = 10; nva[3].valuelen = 9; nva[3].flags = NGHTTP2_NV_FLAG_NONE;

    /* nghttp2 >= 1.71 returns the assigned stream ID (> 0) on success. */
    assert(nghttp2_submit_request(client, NULL, nva, 4, NULL, NULL) > 0);

    assert(client_flush_to_server(client, server) == 0);
    assert(server_flush_to_client(server, client) == 0);

    assert(strcmp(cs.status, "200") == 0);
    assert(strcmp(cs.content_type, "text/plain; charset=utf-8") == 0);
    assert(strcmp(cs.extra_value, "d5") == 0);
    assert(strcmp(cs.body, "hello-h2") == 0);
    assert(hs.calls == 1);
    assert(strcmp(hs.method, "GET") == 0);
    assert(strcmp(hs.path, "/hello") == 0);
    assert(strcmp(hs.authority, "arws.test") == 0);

    nghttp2_session_del(client);
    nghttp2_session_callbacks_del(cbs);
    arws_h2_session_free(server);

    g_ok++;
    printf("[PASS] test_h2_roundtrip\n");
}

static void test_h2_rapid_reset(void) {
    HandlerState hs;
    memset(&hs, 0, sizeof(hs));

    ArwsH2SessionConfig sc;
    memset(&sc, 0, sizeof(sc));
    sc.handler = test_handler;
    sc.user_data = &hs;
    ArwsH2Session *server = arws_h2_session_new(&sc);
    assert(server != NULL);

    ClientState cs;
    memset(&cs, 0, sizeof(cs));
    nghttp2_session_callbacks *cbs = NULL;
    nghttp2_session *client = make_client(&cs, &cbs);
    assert(client != NULL);

    assert(nghttp2_submit_settings(client, NGHTTP2_FLAG_NONE, NULL, 0) == 0);
    assert(client_flush_to_server(client, server) == 0);

    enum { N = (int)ARWS_H2_MAX_RST_PER_SEC + 10 };
    int32_t ids[N];
    for (int i = 0; i < N; i++) {
        ids[i] = (int32_t)nghttp2_session_get_next_stream_id(client);
        nghttp2_nv nv[4];
        nv[0].name = (uint8_t *)":method";
        nv[0].value = (uint8_t *)"GET";
        nv[0].namelen = 7; nv[0].valuelen = 3; nv[0].flags = NGHTTP2_NV_FLAG_NONE;
        nv[1].name = (uint8_t *)":scheme";
        nv[1].value = (uint8_t *)"https";
        nv[1].namelen = 7; nv[1].valuelen = 5; nv[1].flags = NGHTTP2_NV_FLAG_NONE;
        nv[2].name = (uint8_t *)":path";
        nv[2].value = (uint8_t *)"/";
        nv[2].namelen = 5; nv[2].valuelen = 1; nv[2].flags = NGHTTP2_NV_FLAG_NONE;
        nv[3].name = (uint8_t *)":authority";
        nv[3].value = (uint8_t *)"arws.test";
        nv[3].namelen = 10; nv[3].valuelen = 9; nv[3].flags = NGHTTP2_NV_FLAG_NONE;
        assert(nghttp2_submit_request(client, NULL, nv, 4, NULL, NULL) > 0);
    }
    assert(client_flush_to_server(client, server) == 0);

    for (int i = 0; i < N; i++) {
        assert(nghttp2_submit_rst_stream(client, NGHTTP2_FLAG_NONE, ids[i],
                                         NGHTTP2_CANCEL) == 0);
    }
    assert(client_flush_to_server(client, server) == 0);

    /* The server must emit GOAWAY(ENHANCE_YOUR_CALM) once the RST rate exceeds
     * ARWS_H2_MAX_RST_PER_SEC inside the 1s window (CVE-2023-44487). */
    (void)server_flush_to_client(server, client);
    assert(cs.saw_goaway == 1);
    assert(cs.goaway_error == NGHTTP2_ENHANCE_YOUR_CALM);

    nghttp2_session_del(client);
    nghttp2_session_callbacks_del(cbs);
    arws_h2_session_free(server);

    g_ok++;
    printf("[PASS] test_h2_rapid_reset\n");
}

static void test_h2_head_has_no_body(void) {
    HandlerState hs;
    memset(&hs, 0, sizeof(hs));

    ArwsH2SessionConfig sc;
    memset(&sc, 0, sizeof(sc));
    sc.handler = test_handler;
    sc.user_data = &hs;
    ArwsH2Session *server = arws_h2_session_new(&sc);
    assert(server != NULL);

    ClientState cs;
    memset(&cs, 0, sizeof(cs));
    nghttp2_session_callbacks *cbs = NULL;
    nghttp2_session *client = make_client(&cs, &cbs);
    assert(client != NULL);

    assert(nghttp2_submit_settings(client, NGHTTP2_FLAG_NONE, NULL, 0) == 0);

    nghttp2_nv nv[4];
    nv[0].name = (uint8_t *)":method";
    nv[0].value = (uint8_t *)"HEAD";
    nv[0].namelen = 7; nv[0].valuelen = 4; nv[0].flags = NGHTTP2_NV_FLAG_NONE;
    nv[1].name = (uint8_t *)":scheme";
    nv[1].value = (uint8_t *)"https";
    nv[1].namelen = 7; nv[1].valuelen = 5; nv[1].flags = NGHTTP2_NV_FLAG_NONE;
    nv[2].name = (uint8_t *)":path";
    nv[2].value = (uint8_t *)"/head";
    nv[2].namelen = 5; nv[2].valuelen = 5; nv[2].flags = NGHTTP2_NV_FLAG_NONE;
    nv[3].name = (uint8_t *)":authority";
    nv[3].value = (uint8_t *)"arws.test";
    nv[3].namelen = 10; nv[3].valuelen = 9; nv[3].flags = NGHTTP2_NV_FLAG_NONE;

    assert(nghttp2_submit_request(client, NULL, nv, 4, NULL, NULL) > 0);
    assert(client_flush_to_server(client, server) == 0);
    assert(server_flush_to_client(server, client) == 0);

    if (strcmp(cs.status, "200") != 0) {
        fprintf(stderr, "[debug] HEAD status='%s' frames=%d body_len=%zu calls=%d\n",
                cs.status, cs.frames, cs.body_len, hs.calls);
    }
    assert(strcmp(cs.status, "200") == 0);
    assert(cs.body_len == 0);

    nghttp2_session_del(client);
    nghttp2_session_callbacks_del(cbs);
    arws_h2_session_free(server);

    g_ok++;
    printf("[PASS] test_h2_head_has_no_body\n");
}

static void test_h3_retry_token(void) {
    uint8_t token[ARWS_H3_TOKEN_LEN];
    uint8_t odcid_out[20];
    size_t odcid_out_len = 0;
    uint8_t addr[16] = { 0x7f, 0, 0, 1 };
    uint8_t odcid[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    uint8_t scid[16] = { 9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 1, 2, 3, 4, 5, 6 };
    uint64_t now = 1234567890123456ULL;

    assert(arws_h3_token_issue(token, addr, sizeof(addr), odcid,
                               sizeof(odcid), scid, sizeof(scid), now) == 0);
    assert(arws_h3_token_verify(token, addr, sizeof(addr), scid,
                                sizeof(scid), odcid_out, &odcid_out_len,
                                now) == 0);
    assert(odcid_out_len == sizeof(odcid));
    assert(memcmp(odcid_out, odcid, sizeof(odcid)) == 0);

    /* Wrong client address is rejected. */
    addr[3] = 2;
    assert(arws_h3_token_verify(token, addr, sizeof(addr), scid,
                                sizeof(scid), odcid_out, &odcid_out_len,
                                now) != 0);
    addr[3] = 1;

    /* Wrong Retry SCID (connection binding) is rejected. */
    scid[0] ^= 0xff;
    assert(arws_h3_token_verify(token, addr, sizeof(addr), scid,
                                sizeof(scid), odcid_out, &odcid_out_len,
                                now) != 0);
    scid[0] ^= 0xff;

    /* Tampered MAC is rejected. */
    token[ARWS_H3_TOKEN_LEN - 8] ^= 0x01;
    assert(arws_h3_token_verify(token, addr, sizeof(addr), scid,
                                sizeof(scid), odcid_out, &odcid_out_len,
                                now) != 0);
    token[ARWS_H3_TOKEN_LEN - 8] ^= 0x01;

    /* Token expires outside its 10 second epoch. */
    assert(arws_h3_token_verify(token, addr, sizeof(addr), scid,
                                sizeof(scid), odcid_out, &odcid_out_len,
                                now + ARWS_H3_TOKEN_LIFETIME_NS) != 0);

    g_ok++;
    printf("[PASS] test_h3_retry_token\n");
}

int main(void) {
    printf("=== ARWS D5 / SPEC-07 Protocol Tests ===\n");
    test_early_hints();
    test_alpn();
    test_h2_roundtrip();
    test_h2_rapid_reset();
    test_h2_head_has_no_body();
    test_h3_retry_token();
    printf("All %d D5 protocol tests passed.\n", g_ok);
    return 0;
}
