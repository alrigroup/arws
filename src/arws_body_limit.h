/*
 * Copyright (c) ALRIGROUP and its affiliates.
 *
 * This code is licensed under the ARGLR - ALRI GROUP LICENSE RESERVED
 * found in the LICENSE file in the root directory of this source tree
 * and at: https://github.com/alrigroup/licenses/tree/main
 */

#ifndef ARWS_BODY_LIMIT_H
#define ARWS_BODY_LIMIT_H

#include <stddef.h>
#include <string.h>

#define ARWS_BODY_MAX_DEFAULT  (64U * 1024U)               /* 64 KB */
#define ARWS_BODY_MAX_AVATAR   (8U * 1024U * 1024U)        /* 8 MB */
#define ARWS_BODY_MAX_GIT      (100U * 1024U * 1024U)      /* 100 MB */

static inline int arws_path_ends_with_n(const char *path, size_t plen, const char *suffix) {
    size_t slen = strlen(suffix);
    if (plen < slen) return 0;
    return memcmp(path + (plen - slen), suffix, slen) == 0;
}

/* Route-aware request body size ceiling (fail-closed 413 above this limit).
 * Handles both bare paths ("/owner/repo.git/git-receive-pack") and raw
 * request-targets with query strings (":path" in HTTP/2). */
static inline size_t arws_route_max_body_bytes(const char *path) {
    if (!path || path[0] == '\0') return ARWS_BODY_MAX_DEFAULT;

    size_t plen = 0;
    while (path[plen] != '\0' && path[plen] != '?') plen++;

    /* Git Smart HTTP endpoints */
    if (arws_path_ends_with_n(path, plen, ".git/git-receive-pack") ||
        arws_path_ends_with_n(path, plen, ".git/git-upload-pack")) {
        return ARWS_BODY_MAX_GIT;
    }

    /* Avatar upload endpoints */
    if ((plen == 23 && memcmp(path, "/arapi/myaccount/avatar", 23) == 0) ||
        (plen > 23 && memcmp(path, "/arapi/myaccount/avatar/", 24) == 0) ||
        (plen == 22 && memcmp(path, "/api/v1/account/avatar", 22) == 0) ||
        (plen > 22 && memcmp(path, "/api/v1/account/avatar/", 23) == 0)) {
        return ARWS_BODY_MAX_AVATAR;
    }

    return ARWS_BODY_MAX_DEFAULT;
}

#endif /* ARWS_BODY_LIMIT_H */
