#!/usr/bin/env bash
# D2 (ARWS I/O Engine) — timing wheel regression test.
# Usage: tests/run_d2_tests.sh   (env: CC, SAN, TMPDIR)
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cc="${CC:-gcc}"
san="${SAN:- -fsanitize=address,undefined -fno-omit-frame-pointer }"
out="${TMPDIR:-/tmp}/arws_d2_tests"

mkdir -p "$out"
# shellcheck disable=SC2086
"$cc" -std=c11 -O1 -g -Wall -Wextra -Wpedantic -Werror $san \
    -I"$root/src" \
    -o "$out/test_conn_wheel" \
    "$root/tests/test_conn_wheel.c" "$root/src/arws_conn_wheel.c"

ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=print_stacktrace=1 "$out/test_conn_wheel"
