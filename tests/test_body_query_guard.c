/*
 * Copyright (c) ALRIGROUP and its affiliates.
 *
 * This code is licensed under the ARGLR - ALRI GROUP LICENSE RESERVED
 * found in the LICENSE file in the root directory of this source tree
 * and at: https://github.com/alrigroup/licenses/tree/main
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "arws_body_limit.h"
#include "arws_guard.h"
#include "server.h"

/* Pull server.c internals directly for white-box unit testing of
 * parse_query_params() and parse_http_headers() without needing a full
 * listening daemon. */
#include "../src/server.c"

static int g_failures = 0;

static void check(int cond, const char *what) {
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", what);
        g_failures++;
    } else {
        printf("ok:   %s\n", what);
    }
}

static void test_query_preservation(void) {
    HttpRequest req;
    memset(&req, 0, sizeof(req));

    char raw_q[] = "service=git-receive-pack&depth=1";
    req.query_params = raw_q;
    parse_query_params(&req);

    check(strcmp(req.query_params, "service=git-receive-pack&depth=1") == 0,
          "req->query_params remains intact after parse_query_params()");
    const char *svc = get_query_param(&req, "service");
    const char *depth = get_query_param(&req, "depth");
    check(svc != NULL && strcmp(svc, "git-receive-pack") == 0,
          "get_query_param returns service=git-receive-pack");
    check(depth != NULL && strcmp(depth, "1") == 0,
          "get_query_param returns depth=1");
}

static void test_route_body_limits(void) {
    check(arws_route_max_body_bytes("/api/v1/items") == ARWS_BODY_MAX_DEFAULT,
          "generic route uses 64 KB default");
    check(arws_route_max_body_bytes("/arapi/myaccount/avatar") == ARWS_BODY_MAX_AVATAR,
          "/arapi/myaccount/avatar uses 8 MB limit");
    check(arws_route_max_body_bytes("/api/v1/account/avatar") == ARWS_BODY_MAX_AVATAR,
          "/api/v1/account/avatar uses 8 MB limit");
    check(arws_route_max_body_bytes("/owner/repo.git/git-receive-pack") == ARWS_BODY_MAX_GIT,
          "*.git/git-receive-pack uses 100 MB limit");
    check(arws_route_max_body_bytes("/owner/repo.git/git-upload-pack") == ARWS_BODY_MAX_GIT,
          "*.git/git-upload-pack uses 100 MB limit");
    check(arws_route_max_body_bytes("/owner/repo.git/git-receive-pack?foo=bar") == ARWS_BODY_MAX_GIT,
          "H2 :path with query still matches Git 100 MB limit");
}

static int parse_raw_request(ArwsConnSlot *slot, const char *raw) {
    memset(slot, 0, sizeof(*slot));
    slot->fd = -1;
    snprintf(slot->peer_ip, sizeof(slot->peer_ip), "127.0.0.1");
    size_t len = strlen(raw);
    memcpy(slot->read_buf, raw, len + 1);
    slot->read_len = len;
    char *hdr_end = strstr(slot->read_buf, "\r\n\r\n");
    if (!hdr_end) return -99;
    return parse_http_headers(slot, (size_t)(hdr_end - slot->read_buf));
}

static void cleanup_slot(ArwsConnSlot *slot) {
    if (slot->heap_body) {
        ar_mem_free(slot->heap_body);
        slot->heap_body = NULL;
        slot->heap_body_cap = 0;
    }
}

static void test_http1_large_body_and_413(void) {
    ArwsConnSlot *slot = (ArwsConnSlot *)calloc(1, sizeof(ArwsConnSlot));
    check(slot != NULL, "alloc ArwsConnSlot");
    if (!slot) return;

    /* 1. Query preservation through full parse_http_headers */
    int r = parse_raw_request(
        slot,
        "GET /owner/repo.git/info/refs?service=git-receive-pack HTTP/1.1\r\n"
        "Host: git.alrigroup.com\r\n\r\n");
    check(r == 0, "parse_http_headers accepts git info/refs with query");
    check(slot->req.query_params != NULL &&
          strcmp(slot->req.query_params, "service=git-receive-pack") == 0,
          "parse_http_headers preserves full query_params string");
    check(get_query_param(&slot->req, "service") != NULL &&
          strcmp(get_query_param(&slot->req, "service"), "git-receive-pack") == 0,
          "parse_http_headers populates parsed_query");
    cleanup_slot(slot);

    /* 2. Large body (> 16 KB, 200 KB) accepted on git-receive-pack via heap_body */
    r = parse_raw_request(
        slot,
        "POST /owner/repo.git/git-receive-pack HTTP/1.1\r\n"
        "Host: git.alrigroup.com\r\n"
        "Content-Length: 204800\r\n\r\n");
    check(r == 0, "git-receive-pack accepts 200 KB body (> 16 KB wall)");
    check(slot->using_heap_body == 1 && slot->heap_body != NULL && slot->heap_body_cap >= 204801,
          "200 KB git-receive-pack allocates dynamic heap_body");
    cleanup_slot(slot);

    /* 3. Above 100 MB cap on git-receive-pack fails closed with -3 (413) */
    r = parse_raw_request(
        slot,
        "POST /owner/repo.git/git-receive-pack HTTP/1.1\r\n"
        "Host: git.alrigroup.com\r\n"
        "Content-Length: 104857601\r\n\r\n");
    check(r == -3, "git-receive-pack rejects 100 MB + 1 with 413 (-3)");
    cleanup_slot(slot);

    /* 4. Avatar upload accepts 2 MB (> 64 KB) and rejects 8 MB + 1 with 413 */
    r = parse_raw_request(
        slot,
        "POST /arapi/myaccount/avatar HTTP/1.1\r\n"
        "Host: alrigroup.com\r\n"
        "Content-Length: 2097152\r\n\r\n");
    check(r == 0 && slot->using_heap_body == 1, "avatar accepts 2 MB body");
    cleanup_slot(slot);

    r = parse_raw_request(
        slot,
        "POST /api/v1/account/avatar HTTP/1.1\r\n"
        "Host: alrigroup.com\r\n"
        "Content-Length: 8388609\r\n\r\n");
    check(r == -3, "avatar rejects 8 MB + 1 with 413 (-3)");
    cleanup_slot(slot);

    /* 5. Generic route accepts 64 KB and rejects 64 KB + 1 with 413 */
    r = parse_raw_request(
        slot,
        "POST /api/v1/notes HTTP/1.1\r\n"
        "Host: alrigroup.com\r\n"
        "Content-Length: 65536\r\n\r\n");
    check(r == 0 && slot->using_heap_body == 1, "generic route accepts 64 KB body");
    cleanup_slot(slot);

    r = parse_raw_request(
        slot,
        "POST /api/v1/notes HTTP/1.1\r\n"
        "Host: alrigroup.com\r\n"
        "Content-Length: 65537\r\n\r\n");
    check(r == -3, "generic route rejects 64 KB + 1 with 413 (-3)");
    cleanup_slot(slot);

    /* 6. Content-Length overflow rejected with -1 (400 Bad Request) */
    r = parse_raw_request(
        slot,
        "POST /owner/repo.git/git-receive-pack HTTP/1.1\r\n"
        "Host: git.alrigroup.com\r\n"
        "Content-Length: 99999999999999999999999999\r\n\r\n");
    check(r == -1, "Content-Length integer overflow rejected with 400 (-1)");
    cleanup_slot(slot);

    free(slot);
}

static void test_rust_guard_ffi(void) {
    /* Valid path + query with %2f and %2e in query */
    const char *p1 = "/owner/repo.git/info/refs";
    const char *q1 = "service=git-receive-pack&ref=%2frefs%2fheads%2fmain&v=1%2e0";
    check(arws_guard_validate_path_query(p1, strlen(p1), q1, strlen(q1)) == 1,
          "arws-guard FFI accepts valid path and query with %2f/%2e");

    /* Blocked path patterns */
    const char *bad_paths[] = {
        "/../etc/passwd",
        "/a/%2e%2e/b",
        "/a/%2f/b",
        "/a/%5c/b",
        "/a/%00/b",
        "/a/%252e%252e/b",
        "/a\\b"
    };
    for (size_t i = 0; i < sizeof(bad_paths) / sizeof(bad_paths[0]); i++) {
        check(arws_guard_validate_path_query(bad_paths[i], strlen(bad_paths[i]), NULL, 0) == 0,
              "arws-guard FFI rejects malicious path");
    }

    /* Blocked query patterns */
    const char *q_nul = "a=%00b";
    const char *q_ctrl = "a=\x01b";
    check(arws_guard_validate_path_query("/ok", 3, q_nul, strlen(q_nul)) == 0,
          "arws-guard FFI rejects %00 in query");
    check(arws_guard_validate_path_query("/ok", 3, q_ctrl, strlen(q_ctrl)) == 0,
          "arws-guard FFI rejects control byte in query");

    /* Safe Content-Length parsing */
    uint64_t out = 0;
    check(arws_guard_parse_content_length("104857600", 9, &out) == 0 && out == 104857600ULL,
          "arws-guard FFI parses 100 MB Content-Length");
    check(arws_guard_parse_content_length("18446744073709551616", 20, &out) == -1,
          "arws-guard FFI rejects u64 overflow");
    check(arws_guard_parse_content_length("-5", 2, &out) == -1,
          "arws-guard FFI rejects negative Content-Length");
    check(arws_guard_parse_content_length("", 0, &out) == -1,
          "arws-guard FFI rejects empty Content-Length");
}

int main(void) {
    test_query_preservation();
    test_route_body_limits();
    test_http1_large_body_and_413();
    test_rust_guard_ffi();

    if (g_failures > 0) {
        fprintf(stderr, "FAILED (%d failures)\n", g_failures);
        return 1;
    }
    printf("ALL TESTS PASSED\n");
    return 0;
}
