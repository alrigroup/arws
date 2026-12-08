#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "arws_conn_wheel.h"

#define NSLOTS 64

typedef struct { ArwsWheelNode node; int live; } Slot;

static ArwsWheelNode *get_node(void *ctx, int32_t idx) {
    Slot *s = (Slot *)ctx;
    if (idx < 0 || idx >= NSLOTS) return NULL;
    return &s[idx].node;
}

static int reset(Slot *slots, ArwsConnWheel *wheel, uint64_t now_ms) {
    memset(slots, 0, sizeof(Slot) * NSLOTS);
    for (int i = 0; i < NSLOTS; i++) slots[i].node.bucket = -1;
    arws_wheel_init(wheel, now_ms);
    return 0;
}

int main(void) {
    Slot slots[NSLOTS];
    ArwsConnWheel wheel;
    int32_t exp[256];
    int fired, f1, f2, f3, total;

    /* 1) 5000ms expires exactly at 5000ms */
    reset(slots, &wheel, 0);
    arws_wheel_schedule(&wheel, slots, get_node, 0, 5000, 0);
    fired = 0;
    for (uint64_t t = 100; t <= 5000; t += 100) {
        int n = arws_wheel_tick(&wheel, slots, get_node, t, exp, 256);
        for (int i = 0; i < n; i++) {
            if (exp[i] == 0) {
                if (t != 5000) { printf("FAIL: slot0 fired at %llu\n", (unsigned long long)t); return 1; }
                fired = 1;
            }
        }
    }
    if (!fired) { printf("FAIL: slot0 never fired\n"); return 1; }

    /* 2) independent timeouts */
    reset(slots, &wheel, 0);
    arws_wheel_schedule(&wheel, slots, get_node, 1, 1000, 0);
    arws_wheel_schedule(&wheel, slots, get_node, 2, 3000, 0);
    arws_wheel_schedule(&wheel, slots, get_node, 3, 15000, 0);
    f1 = f2 = f3 = 0;
    for (uint64_t t = 100; t <= 16000; t += 100) {
        int n = arws_wheel_tick(&wheel, slots, get_node, t, exp, 256);
        for (int i = 0; i < n; i++) {
            if (exp[i] == 1) { f1++; if (t != 1000) { printf("FAIL slot1 t=%llu\n", (unsigned long long)t); return 1; } }
            if (exp[i] == 2) { f2++; if (t != 3000) { printf("FAIL slot2 t=%llu\n", (unsigned long long)t); return 1; } }
            if (exp[i] == 3) { f3++; if (t != 15000) { printf("FAIL slot3 t=%llu\n", (unsigned long long)t); return 1; } }
        }
    }
    if (f1 != 1 || f2 != 1 || f3 != 1) { printf("FAIL counts %d %d %d\n", f1, f2, f3); return 1; }

    /* 3) cancel removes the node */
    reset(slots, &wheel, 0);
    arws_wheel_schedule(&wheel, slots, get_node, 4, 5000, 0);
    arws_wheel_cancel(&wheel, slots, get_node, 4);
    for (uint64_t t = 100; t <= 10000; t += 100) {
        (void)arws_wheel_tick(&wheel, slots, get_node, t, exp, 256);
    }
    if (slots[4].node.bucket != -1) { printf("FAIL: canceled slot still linked\n"); return 1; }

    /* 4) large clock jump coalesces without losing the new timer */
    reset(slots, &wheel, 0);
    arws_wheel_schedule(&wheel, slots, get_node, 5, 5000, 0);
    arws_wheel_schedule(&wheel, slots, get_node, 6, 20000, 0);
    arws_wheel_schedule(&wheel, slots, get_node, 7, 3000, 300000);
    fired = 0;
    for (uint64_t t = 300100; t <= 305000; t += 100) {
        int n = arws_wheel_tick(&wheel, slots, get_node, t, exp, 256);
        for (int i = 0; i < n; i++) {
            if (exp[i] == 7) {
                fired = 1;
                if (t > 303100) { printf("FAIL: slot7 late t=%llu\n", (unsigned long long)t); return 1; }
            }
        }
    }
    if (!fired) { printf("FAIL: slot7 never fired after jump\n"); return 1; }

    /* 5) max_expired drains across calls without losing slots */
    reset(slots, &wheel, 0);
    for (int i = 10; i < 20; i++) arws_wheel_schedule(&wheel, slots, get_node, i, 1000, 0);
    total = 0;
    for (uint64_t t = 100; t <= 1000; t += 100) {
        for (;;) {
            int n = arws_wheel_tick(&wheel, slots, get_node, t, exp, 3);
            total += n;
            if (n < 3) break;
        }
    }
    if (total < 10) { printf("FAIL: lost slots with max_expired=3 (total=%d)\n", total); return 1; }

    printf("ALL WHEEL TESTS PASSED\n");
    return 0;
}
