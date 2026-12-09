/*
 * Copyright (c) ALRIGROUP and its affiliates.
 *
 * This code is licensed under the ARGLP - ALRI GROUP LICENSE PERMISSIVE
 * found in the LICENSE file in the root directory of this source tree
 * and at: https://github.com/alrigroup/licenses
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <sys/socket.h>
#include <unistd.h>

/* Expose static functions for unit testing. */
#define static
#include <string.h>
#include <strings.h>
#include <netdb.h>
#include "../src/arws_cache.c"
#include "../src/arws_ratelimit.c"
#include "../src/router_ex.c"
#include "../src/arws_gateway.c"

/* gateway.h declarations already come with arws_gateway.c via its own header. */

static int failures = 0;

static void check(int cond, const char *what) {
    if (!cond) {
        printf("FAIL: %s\n", what);
        failures++;
    } else {
        printf("ok:   %s\n", what);
    }
}

/* ---------------- Found 5: cache ---------------- */

static void test_cache_empty_key(void) {
    ArwsCacheLease lease;
    memset(&lease, 0, sizeof(lease));
    check(!arws_cache_acquire("", &lease), "cache_acquire rejects empty key");

    check(arws_cache_set("", (const unsigned char *)"x", 1) == -1,
          "cache_set rejects empty key");

    char out[16];
    check(arws_cache_make_key(out, sizeof(out), "GET", "h", "/p", NULL) >= 0,
          "cache_make_key builds a normal key");
    /* Pass the size through a volatile so the compiler cannot prove the
     * truncation at build time and emit -Wformat-truncation; the runtime
     * fail-closed path is what we are actually testing. */
    volatile int tiny = 2;
    check(arws_cache_make_key(out, tiny, "GET", "h", "/p", NULL) == -1,
          "cache_make_key errors on truncation (fail-closed)");
    check(out[0] == '\0', "cache_make_key output is empty on truncation");
}

static void test_cache_make_key_truncation(void) {
    char out[8];
    volatile int size = (int)sizeof(out);
    check(arws_cache_make_key(out, size, "GET", "host", "/long/path", "q") == -1,
          "cache_make_key fail-closed on truncation");
    check(out[0] == '\0', "cache_make_key output cleared on truncation");
}

/* ---------------- Found 9: rate limit ---------------- */

static void test_ratelimit_empty_ip(void) {
    check(arws_ratelimit_check("", "h", "/p") == 0, "ratelimit_check fail-closed for empty ip");
    check(arws_ratelimit_check(NULL, "h", "/p") == 0, "ratelimit_check fail-closed for NULL ip");
    check(arws_ratelimit_is_blocked("") == 1, "ratelimit_is_blocked fail-closed for empty ip");
    check(arws_ratelimit_is_blocked(NULL) == 1, "ratelimit_is_blocked fail-closed for NULL ip");

    arws_ratelimit_block_ip("", 60);
    arws_ratelimit_block_ip(NULL, 60);
    arws_ratelimit_block_ip("1.2.3.4", -1);
    check(arws_ratelimit_is_blocked("1.2.3.4") == 0, "ratelimit empty/negative block ignored");

    arws_ratelimit_block_ip("1.2.3.4", 60);
    check(arws_ratelimit_is_blocked("1.2.3.4") == 1, "ratelimit blocked ip is blocked");
}

static void test_ratelimit_pthread_once(void) {
    /* Calling check/is_blocked multiple times exercises pthread_once path. */
    for (int i = 0; i < 3; i++) {
        check(arws_ratelimit_check("10.0.0.1", "h", "/p") == 1,
              "ratelimit_check allows unknown ip (pthread_once stable)");
    }
}

/* ---------------- Found 11: router + memfd lifecycle ---------------- */

static void test_route_field_validation(void) {
    check(route_prefix_ok("/api") == 1, "route_prefix_ok accepts /api");
    check(route_prefix_ok("*") == 1, "route_prefix_ok accepts *");
    check(route_prefix_ok("/a/b") == 1, "route_prefix_ok accepts /a/b");
    check(route_prefix_ok("api") == 0, "route_prefix_ok rejects no leading slash");
    check(route_prefix_ok("/a/..") == 0, "route_prefix_ok rejects ..");
    check(route_prefix_ok("/a%2fb") == 1, "route_prefix_ok accepts literal %2f (raw string)");
    check(route_field_ok("GET", 16) == 1, "route_field_ok accepts GET");
    check(route_field_ok("GET\r", 16) == 0, "route_field_ok rejects CR");
    check(route_field_ok("GET\n", 16) == 0, "route_field_ok rejects LF");
    check(route_field_ok("AVERYLONGMETHODNAMEEXCEEDINGBOUNDS", 16) == 0,
          "route_field_ok rejects overlong method");
}

static void test_memfd_ref_lifecycle(void) {
    int fds[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0) {
        ArwsMemfdRef *r = arws_memfd_ref_create(fds[0]);
        check(r != NULL, "memfd_ref_create returns a ref");
        if (r) {
            check(arws_memfd_ref_fd(r) == fds[0], "memfd_ref_fd returns the fd");
            ArwsMemfdRef *a = arws_memfd_ref_acquire(r);
            check(a != NULL, "memfd_ref_acquire returns a ref");
            arws_memfd_ref_release(a);
            arws_memfd_ref_release(r);
            /* Last release closes fds[0]; fds[1] still open. */
            check(arws_memfd_ref_fd(NULL) == -1, "memfd_ref_fd of NULL is -1");
        }
        close(fds[1]);
    } else {
        printf("skip: socketpair unavailable\n");
    }
}

static void test_router_memfd_route(void) {
    /* arws_route_init ensures route_write_mutex exists via pthread_once. */
    arws_route_init();

    int fds[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0) {
        ArwsMemfdRef *ref = arws_memfd_ref_create(fds[0]);
        check(ref != NULL, "memfd ref created for router test");
        if (ref) {
            int rc = arws_add_memfd_route_ref(ref, "/mem/api", "GET", "h",
                                              "production", 0, 1024, 0x11223344U,
                                              AR_MEMFD_CACHE_IMMUTABLE, 0,
                                              "application/octet-stream");
            check(rc == 0, "arws_add_memfd_route_ref installs a route");

            ClientConnection *fake_conn = NULL;
            HttpRequest req = {0};
            char method[] = "GET";
            char path[] = "/mem/api";
            req.method = method; req.path = path;
            req.host[0] = 'h'; req.host[1] = '\0';
            ArwsRoute out;
            memset(&out, 0, sizeof(out));
            int m = arws_route_match(fake_conn, &req, "production", &out);
            check(m == 1, "arws_route_match finds memfd route");
            check(out.memfd_ref != NULL, "matched route carries memfd_ref");
            check(arws_memfd_ref_fd(out.memfd_ref) == fds[0],
                  "matched memfd_ref fd is the registered fd");
            if (out.memfd_ref) arws_memfd_ref_release(out.memfd_ref);

            /* Replace the same route: old ref must be released, new kept. */
            ArwsMemfdRef *ref2 = arws_memfd_ref_create(fds[1]);
            if (ref2) {
                rc = arws_add_memfd_route_ref(ref2, "/mem/api", "GET", "h",
                                              "production", 0, 2048, 0x55667788U,
                                              AR_MEMFD_CACHE_NO_CACHE, 0, "text/plain");
                check(rc == 0, "arws_add_memfd_route_ref replaces an existing route");
                arws_memfd_ref_release(ref2);
            }

            arws_memfd_ref_release(ref);
            close(fds[0]);
            close(fds[1]);
        }
    } else {
        printf("skip: socketpair unavailable\n");
    }

    arws_route_cleanup();
}

static void test_gw_path_safe(void) {
    check(gw_path_safe("/api/v1") == 1, "gw_path_safe accepts normal path");
    check(gw_path_safe("/a/../b") == 0, "gw_path_safe rejects ..");
    check(gw_path_safe("/a%2f..%2fb") == 0, "gw_path_safe rejects encoded .. traversal");
    check(gw_path_safe("/a%0db") == 0, "gw_path_safe rejects %0d");
    check(gw_path_safe("/a%0ab") == 0, "gw_path_safe rejects %0a");
    check(gw_path_safe("/a%00b") == 0, "gw_path_safe rejects %00");
    check(gw_path_safe("/a%5cb") == 0, "gw_path_safe rejects %5c backslash");
    check(gw_path_safe("*") == 0, "gw_path_safe rejects * as path");
    check(gw_path_safe(NULL) == 0, "gw_path_safe rejects NULL");
    check(gw_prefix_safe("*") == 1, "gw_prefix_safe accepts *");
    check(gw_prefix_safe("/*") == 1, "gw_prefix_safe accepts /*");
    check(gw_prefix_safe("/api") == 1, "gw_prefix_safe accepts /api");
    check(gw_prefix_safe(NULL) == 0, "gw_prefix_safe rejects NULL");
}

static void test_gw_parse_long(void) {
    long v = 0;
    check(gw_parse_long("42", 0, 100, &v) == 0 && v == 42, "gw_parse_long parses 42");
    check(gw_parse_long("", 0, 100, &v) == -1, "gw_parse_long rejects empty");
    check(gw_parse_long("abc", 0, 100, &v) == -1, "gw_parse_long rejects non-numeric");
    check(gw_parse_long("42x", 0, 100, &v) == -1, "gw_parse_long rejects trailing junk");
    check(gw_parse_long("200", 0, 100, &v) == -1, "gw_parse_long rejects out of range");
    check(gw_parse_long("999999999999999999999", 0, 100, &v) == -1,
          "gw_parse_long rejects overflow");
}

int main(void) {
    printf("== D3 unit: cache (found 5) ==\n");
    test_cache_empty_key();
    test_cache_make_key_truncation();

    printf("\n== D3 unit: rate limit (found 9) ==\n");
    test_ratelimit_empty_ip();
    test_ratelimit_pthread_once();

    printf("\n== D3 unit: router + memfd lifecycle (found 11/4) ==\n");
    test_route_field_validation();
    test_memfd_ref_lifecycle();
    test_router_memfd_route();

    printf("\n== D3 unit: path safety (found 2/10) ==\n");
    test_gw_path_safe();
    test_gw_parse_long();

    printf("\n== D3 unit: %d failures ==\n", failures);
    return failures ? 1 : 0;
}
