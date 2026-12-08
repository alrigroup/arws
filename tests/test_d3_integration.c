/*
 * Copyright (c) ALRIGROUP and its affiliates.
 *
 * This code is licensed under the ARGLP - ALRI GROUP LICENSE PERMISSIVE
 * found in the LICENSE file in the root directory of this source tree
 * and at: https://github.com/alrigroup/licenses
 */

/* D3 integration: loads libarws.arlib and exercises arws_init / memfd route
 * lifecycle / arws_route_cleanup / arws_stop against the real built library. */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <sys/socket.h>
#include <unistd.h>

#include "arws_gateway.h"
#include "ar_ipc.h"

static int failures = 0;

static void check(int cond, const char *what) {
    if (!cond) {
        printf("FAIL: %s\n", what);
        failures++;
    } else {
        printf("ok:   %s\n", what);
    }
}

int main(void) {
    /* arws_init brings up the gateway subsystems (route table, rate limit,
     * cache, etc.) without binding any socket. */
    check(arws_init() == 0, "arws_init returns 0");

    int fds[2];
    check(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0, "socketpair creates a memfd-like pair");

    ArwsMemfdRef *ref = arws_memfd_ref_create(fds[0]);
    check(ref != NULL, "arws_memfd_ref_create returns a ref");
    if (ref) {
        check(arws_memfd_ref_fd(ref) == fds[0], "arws_memfd_ref_fd returns the fd");
        ArwsMemfdRef *a = arws_memfd_ref_acquire(ref);
        check(a != NULL, "arws_memfd_ref_acquire returns a ref");
        arws_memfd_ref_release(a);

        int rc = arws_add_memfd_route_ref(ref, "/int/api", "GET", "h",
                                          "production", 0, 4096, 0xdeadbeefU,
                                          AR_MEMFD_CACHE_IMMUTABLE, 0,
                                          "application/octet-stream");
        check(rc == 0, "arws_add_memfd_route_ref installs a route via the library");

        arws_memfd_ref_release(ref);
    }

    arws_route_cleanup();
    check(1, "arws_route_cleanup runs without crashing");

    arws_stop();
    check(1, "arws_stop runs without crashing");

    if (fds[0] >= 0) close(fds[0]);
    if (fds[1] >= 0) close(fds[1]);

    printf("\n== D3 integration: %d failures ==\n", failures);
    return failures ? 1 : 0;
}
