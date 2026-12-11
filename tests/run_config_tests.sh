#!/usr/bin/env bash
# Regression test for quoted static routes in arws.cfg.
# Usage: tests/run_config_tests.sh   (env: CC, ALRIOS_ROOT)
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cc="${CC:-gcc}"
alrios_root="${ALRIOS_ROOT:-$root/../ALRIOS}"
if [ ! -d "$alrios_root" ]; then
    alrios_root="$root/../ALRIOS_Core/alrios"
fi
out="${TMPDIR:-/tmp}/arws_config_tests"

mkdir -p "$out"
# shellcheck disable=SC2086
"$cc" -std=c11 -O1 -g -Wall -Wextra -D_GNU_SOURCE -D_POSIX_C_SOURCE=200809L \
    -I"$root/src" \
    -I"$alrios_root/include" \
    -I"$alrios_root/arcore/include" \
    -I"$alrios_root/src/libraries/log" \
    -o "$out/test_config_routes" \
    "$root/tests/test_config_routes.c" "$root/src/arws_config.c" "$root/src/cJSON.c" \
    -lpthread

"$out/test_config_routes"
