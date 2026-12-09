/*
 * Copyright (c) 2026 ALRIGROUP
 * Engineered and maintained by ALRI Development
 *
 * This code is licensed under the ARGLR - ALRI GROUP LICENSE RESERVED
 * found in the LICENSE file in the root directory of this source tree
 * and at: https://github.com/alrigroup/licenses/tree/main
 */

#include "arws_conn_wheel.h"
#include <stddef.h>

void arws_wheel_init(ArwsConnWheel *wheel, uint64_t now_ms) {
    if (!wheel) return;
    for (uint32_t i = 0; i < ARWS_WHEEL_BUCKETS; i++) {
        wheel->buckets[i] = -1;
    }
    wheel->current_tick = now_ms / ARWS_WHEEL_TICK_MS;
    wheel->current_bucket = (uint32_t)(wheel->current_tick % ARWS_WHEEL_BUCKETS);
}

void arws_wheel_cancel(ArwsConnWheel *wheel,
                       void *ctx,
                       ArwsWheelGetNodeFn get_node,
                       int32_t slot_idx) {
    if (!wheel || !get_node || slot_idx < 0) return;
    ArwsWheelNode *node = get_node(ctx, slot_idx);
    if (!node || node->bucket < 0 || (uint32_t)node->bucket >= ARWS_WHEEL_BUCKETS) return;

    int16_t b = node->bucket;
    if (node->prev_idx >= 0) {
        ArwsWheelNode *prev = get_node(ctx, node->prev_idx);
        if (prev) prev->next_idx = node->next_idx;
    } else {
        wheel->buckets[b] = node->next_idx;
    }

    if (node->next_idx >= 0) {
        ArwsWheelNode *next = get_node(ctx, node->next_idx);
        if (next) next->prev_idx = node->prev_idx;
    }

    node->prev_idx = -1;
    node->next_idx = -1;
    node->bucket = -1;
}

void arws_wheel_schedule(ArwsConnWheel *wheel,
                         void *ctx,
                         ArwsWheelGetNodeFn get_node,
                         int32_t slot_idx,
                         uint32_t timeout_ms,
                         uint64_t now_ms) {
    if (!wheel || !get_node || slot_idx < 0) return;

    arws_wheel_cancel(wheel, ctx, get_node, slot_idx);

    uint64_t ticks = ((uint64_t)timeout_ms + ARWS_WHEEL_TICK_MS - 1ULL) / ARWS_WHEEL_TICK_MS;
    if (ticks == 0) ticks = 1;
    if (ticks >= ARWS_WHEEL_BUCKETS) ticks = ARWS_WHEEL_BUCKETS - 1ULL;

    uint64_t now_tick = now_ms / ARWS_WHEEL_TICK_MS;
    uint64_t delta = (now_tick > wheel->current_tick) ? (now_tick - wheel->current_tick) : 0;

    if (delta >= ARWS_WHEEL_BUCKETS) {
        /* Sync wheel forward and coalesce only overdue nodes into the next tick bucket */
        uint32_t overdue_bucket = (uint32_t)((now_tick + 1ULL) % ARWS_WHEEL_BUCKETS);
        int32_t overdue_head = -1;
        int32_t saved_heads[ARWS_WHEEL_BUCKETS];
        for (uint32_t b = 0; b < ARWS_WHEEL_BUCKETS; b++) {
            saved_heads[b] = wheel->buckets[b];
            wheel->buckets[b] = -1;
        }
        for (uint32_t b = 0; b < ARWS_WHEEL_BUCKETS; b++) {
            int32_t idx = saved_heads[b];
            while (idx >= 0) {
                ArwsWheelNode *n = get_node(ctx, idx);
                if (!n) break;
                int32_t next = n->next_idx;
                uint32_t target_b = (n->expire_tick <= now_tick + 1ULL)
                                    ? overdue_bucket
                                    : (uint32_t)(n->expire_tick % ARWS_WHEEL_BUCKETS);
                if (target_b == overdue_bucket) {
                    n->prev_idx = -1;
                    n->next_idx = overdue_head;
                    n->bucket = (int16_t)overdue_bucket;
                    if (overdue_head >= 0) {
                        ArwsWheelNode *oh = get_node(ctx, overdue_head);
                        if (oh) oh->prev_idx = idx;
                    }
                    overdue_head = idx;
                } else {
                    int32_t cur_h = wheel->buckets[target_b];
                    n->prev_idx = -1;
                    n->next_idx = cur_h;
                    n->bucket = (int16_t)target_b;
                    if (cur_h >= 0) {
                        ArwsWheelNode *ch = get_node(ctx, cur_h);
                        if (ch) ch->prev_idx = idx;
                    }
                    wheel->buckets[target_b] = idx;
                }
                idx = next;
            }
        }
        if (overdue_head >= 0) {
            int32_t cur_h = wheel->buckets[overdue_bucket];
            if (cur_h >= 0) {
                int32_t tail = overdue_head;
                ArwsWheelNode *tn = get_node(ctx, tail);
                while (tn && tn->next_idx >= 0) {
                    tail = tn->next_idx;
                    tn = get_node(ctx, tail);
                }
                if (tn) {
                    tn->next_idx = cur_h;
                    ArwsWheelNode *ch = get_node(ctx, cur_h);
                    if (ch) ch->prev_idx = tail;
                }
            }
            wheel->buckets[overdue_bucket] = overdue_head;
        }
        wheel->current_tick = now_tick;
        wheel->current_bucket = (uint32_t)(now_tick % ARWS_WHEEL_BUCKETS);
        delta = 0;
    }

    uint32_t target_bucket = (uint32_t)((wheel->current_bucket + delta + ticks) % ARWS_WHEEL_BUCKETS);

    ArwsWheelNode *node = get_node(ctx, slot_idx);
    if (!node) return;

    int32_t head = wheel->buckets[target_bucket];
    node->prev_idx = -1;
    node->next_idx = head;
    node->bucket = (int16_t)target_bucket;
    node->expire_tick = now_tick + ticks;

    if (head >= 0) {
        ArwsWheelNode *head_node = get_node(ctx, head);
        if (head_node) head_node->prev_idx = slot_idx;
    }
    wheel->buckets[target_bucket] = slot_idx;
}

int arws_wheel_tick(ArwsConnWheel *wheel,
                    void *ctx,
                    ArwsWheelGetNodeFn get_node,
                    uint64_t now_ms,
                    int32_t *expired_slots,
                    int max_expired) {
    if (!wheel || !get_node || !expired_slots || max_expired <= 0) return 0;

    uint64_t now_tick = now_ms / ARWS_WHEEL_TICK_MS;
    int count = 0;

    while (wheel->current_tick < now_tick && count < max_expired) {
        uint32_t next_bucket = (wheel->current_bucket + 1U) % ARWS_WHEEL_BUCKETS;
        int32_t idx = wheel->buckets[next_bucket];
        int hit_future = 0;
        while (idx >= 0 && count < max_expired) {
            ArwsWheelNode *node = get_node(ctx, idx);
            int32_t next = node ? node->next_idx : -1;
            if (node && node->expire_tick > wheel->current_tick + 1ULL) {
                hit_future = 1;
                idx = next;
                continue;
            }
            arws_wheel_cancel(wheel, ctx, get_node, idx);
            expired_slots[count++] = idx;
            idx = next;
        }
        if (wheel->buckets[next_bucket] >= 0 && !hit_future) {
            /* Bucket not yet drained (hit max_expired); do not advance tick/bucket */
            break;
        }
        wheel->current_tick++;
        wheel->current_bucket = next_bucket;
    }

    return count;
}
