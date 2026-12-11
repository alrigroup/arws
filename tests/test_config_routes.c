/*
 * Regression test for ARWS static route parsing.
 *
 * The config loader used to drop the leading '/' from quoted route keys
 * ("host/path" = target), so every nested static route failed the router's
 * route_prefix_ok() check and was silently discarded.
 *
 * This test links arws_config.c directly and stubs the router + platform
 * primitives, so it runs without the full libarws toolchain.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include "arws_config.h"
#include "arws_gateway.h"
#include "aros_hal.h"

static int failures = 0;

static void check(int cond, const char *what) {
    if (!cond) {
        printf("FAIL: %s\n", what);
        failures++;
    } else {
        printf("ok:   %s\n", what);
    }
}

/* ---- router stubs: record what the config loader installed ---- */
typedef struct {
    char prefix[128];
    char host[128];
    char target[256];
    int stream;
    int redirect;
} recorded_route_t;

static recorded_route_t routes[32];
static int route_count = 0;

static void record_route(const char *prefix, const char *host, const char *target,
                         int stream, int redirect) {
    if (route_count >= (int)(sizeof(routes) / sizeof(routes[0]))) return;
    snprintf(routes[route_count].prefix, sizeof(routes[route_count].prefix), "%s", prefix);
    snprintf(routes[route_count].host, sizeof(routes[route_count].host), "%s", host);
    snprintf(routes[route_count].target, sizeof(routes[route_count].target), "%s", target);
    routes[route_count].stream = stream;
    routes[route_count].redirect = redirect;
    route_count++;
}

int arws_add_proxy_route(const char *prefix, const char *method,
                         const char *host, const char *mode,
                         const char *target_url) {
    (void)method; (void)mode;
    record_route(prefix, host, target_url, 0, 0);
    return 0;
}

int arws_add_stream_route(const char *prefix, const char *method,
                          const char *host, const char *mode,
                          const char *target_url) {
    (void)method; (void)mode;
    record_route(prefix, host, target_url, 1, 0);
    return 0;
}

int arws_add_redirect_route(const char *prefix, const char *method,
                            const char *host, const char *mode,
                            const char *target_url) {
    (void)method; (void)mode;
    record_route(prefix, host, target_url, 0, 1);
    return 0;
}

/* ---- platform stubs ---- */
static int dummy_mutex = 0;
void *ar_mutex_create(void) { return &dummy_mutex; }
int ar_mutex_lock(void *m) { (void)m; return 0; }
int ar_mutex_unlock(void *m) { (void)m; return 0; }
void *ar_thread_create(void *(*fn)(void *), void *arg) { (void)fn; (void)arg; return NULL; }
int ar_thread_detach(void *thread) { (void)thread; return 0; }
void ar_sleep_ms(uint32_t ms) { (void)ms; }
void alri_print(const char *format, ...) { (void)format; }
void alri_print_force(const char *format, ...) { (void)format; }

static int count_substr(const char *hay, const char *needle) {
    int count = 0;
    size_t nlen = strlen(needle);
    for (const char *p = hay; p && *p; ) {
        const char *hit = strstr(p, needle);
        if (!hit) break;
        count++;
        p = hit + nlen;
    }
    return count;
}

static int count_route_lines(const char *dump, const char *kind, const char *needle) {
    int count = 0;
    size_t klen = strlen(kind);
    const char *line = dump;
    while (line && *line) {
        const char *nl = strchr(line, '\n');
        size_t len = nl ? (size_t)(nl - line) : strlen(line);
        char buf[512];
        if (len < sizeof(buf) && strncmp(line, kind, klen) == 0) {
            memcpy(buf, line, len);
            buf[len] = '\0';
            if (strstr(buf, needle)) count++;
        }
        if (!nl) break;
        line = nl + 1;
    }
    return count;
}

static recorded_route_t *find_route(const char *prefix) {
    for (int i = 0; i < route_count; i++) {
        if (strcmp(routes[i].prefix, prefix) == 0) return &routes[i];
    }
    return NULL;
}

int main(void) {
    const char *cfg_path = "/tmp/opencode/arws_cfg/test.arws.cfg";
    FILE *f = fopen(cfg_path, "w");
    if (!f) {
        perror(cfg_path);
        return 1;
    }
    fprintf(f,
            "mode=production\n"
            "port=443\n"
            "bind=0.0.0.0\n"
            "global_mode=production\n"
            "\n"
            "\"opendocs.alrigroup.com/arapi/opendocs/*\" = http://127.0.0.1:9680\n"
            "\"opendocs.alrigroup.com/\" = http://127.0.0.1:3016\n"
            "\"opendocs.alrigroup.com/assets/*\" = http://127.0.0.1:3016\n"
            "\"opendocs.alrigroup.com/stream/*\" = stream http://127.0.0.1:9680\n"
            "\"opendocs.alrigroup.com/old/*\" = redirect https://example.com/new\n"
            "\"api.alrigroup.com/v1/items\" = http://127.0.0.1:9000\n"
            "\"api.alrigroup.com/v1/items\" = http://127.0.0.1:9000\n"
            "\"api.alrigroup.com/v1/items\" = maintenance\n"
            "\"*/arapi/auth/*\" = http://127.0.0.1:9650\n"
            "\"*/arapi/enterprise\" = http://127.0.0.1:9670\n");
    fclose(f);

    check(arws_config_load(cfg_path) == 0, "config loads");

    recorded_route_t *nested = find_route("/arapi/opendocs/*");
    check(nested != NULL, "nested static route keeps leading slash");
    if (nested) {
        check(strcmp(nested->host, "opendocs.alrigroup.com") == 0, "nested route host preserved");
        check(strcmp(nested->target, "http://127.0.0.1:9680") == 0, "nested route target preserved");
    }

    check(find_route("/") != NULL, "root route keeps '/'");
    check(find_route("/assets/*") != NULL, "asset wildcard route keeps leading slash");
    check(find_route("/stream/*") != NULL, "stream route keeps leading slash");
    check(find_route("/old/*") != NULL, "redirect route keeps leading slash");
    check(find_route("/v1/items") != NULL, "exact route keeps leading slash");
    check(find_route("/arapi/auth/*") != NULL, "wildcard-host nested route keeps leading slash");
    check(find_route("/arapi/enterprise") != NULL, "wildcard-host exact route keeps leading slash");

    check(strcmp(arws_config_get_effective_mode("api.alrigroup.com", "/v1/items", "127.0.0.1"),
                 "maintenance") == 0,
          "mode override applies to the same leading-slash path");

    char dump[16384];
    arws_config_dump_routes(dump, sizeof(dump));
    check(count_substr(dump, "path=/v1/items") == 0,
          "stored route keys stay canonical (no leading slash)");
    check(count_route_lines(dump, "proxy", "path=v1/items") == 1,
          "duplicate route lines collapse to one stored route");

    printf("\n== config route parsing: %d failures ==\n", failures);
    return failures ? 1 : 0;
}
