/*
 * Copyright (c) 2026 ALRIGROUP
 * Engineered and maintained by ALRI Development
 *
 * This code is licensed under the ARGLR - ALRI GROUP LICENSE RESERVED
 * found in the LICENSE file in the root directory of this source tree
 * and at: https://github.com/alrigroup/licenses/tree/main
 */

#ifndef ARWS_CONN_WHEEL_H
#define ARWS_CONN_WHEEL_H

#include <stdint.h>

#define ARWS_WHEEL_TICK_MS 100U
#define ARWS_WHEEL_BUCKETS 256U /* 25.6 seconds max range */

typedef struct {
    int32_t prev_idx;
    int32_t next_idx;
    int16_t bucket;
    uint64_t expire_tick;
} ArwsWheelNode;

typedef struct {
    int32_t buckets[ARWS_WHEEL_BUCKETS];
    uint64_t current_tick;
    uint32_t current_bucket;
} ArwsConnWheel;

typedef ArwsWheelNode *(*ArwsWheelGetNodeFn)(void *ctx, int32_t slot_idx);

void arws_wheel_init(ArwsConnWheel *wheel, uint64_t now_ms);

void arws_wheel_schedule(ArwsConnWheel *wheel,
                         void *ctx,
                         ArwsWheelGetNodeFn get_node,
                         int32_t slot_idx,
                         uint32_t timeout_ms,
                         uint64_t now_ms);

void arws_wheel_cancel(ArwsConnWheel *wheel,
                       void *ctx,
                       ArwsWheelGetNodeFn get_node,
                       int32_t slot_idx);

int arws_wheel_tick(ArwsConnWheel *wheel,
                    void *ctx,
                    ArwsWheelGetNodeFn get_node,
                    uint64_t now_ms,
                    int32_t *expired_slots,
                    int max_expired);

#endif /* ARWS_CONN_WHEEL_H */
