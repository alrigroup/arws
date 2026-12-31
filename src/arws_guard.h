/*
 * Copyright (c) ALRIGROUP and its affiliates.
 *
 * This code is licensed under the ARGLR - ALRI GROUP LICENSE RESERVED
 * found in the LICENSE file in the root directory of this source tree
 * and at: https://github.com/alrigroup/licenses/tree/main
 */

#ifndef ARWS_GUARD_H
#define ARWS_GUARD_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Returns 1 if path and optional query pass memory-safe validation, 0 if rejected. */
int arws_guard_validate_path_query(const char *path, size_t path_len,
                                   const char *query, size_t query_len);

/* Returns 0 on valid base-10 uint64 Content-Length (written to *out), -1 on error. */
int arws_guard_parse_content_length(const char *val, size_t val_len, uint64_t *out);

#ifdef __cplusplus
}
#endif

#endif /* ARWS_GUARD_H */
