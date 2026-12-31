#!/usr/bin/env bash
# Regression tests for query_params preservation, dynamic route body limits (413),
# and Rust arws-guard staticlib FFI integration.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cc="${CC:-gcc}"
alrios_root="${ALRIOS_ROOT:-$root/../ALRIOS}"
if [ ! -d "$alrios_root" ]; then
    alrios_root="$root/../ALRIOS_Core/alrios"
fi
out="${TMPDIR:-/tmp}/arws_body_query_guard_tests"

mkdir -p "$out"

# Build Rust staticlib first
cargo build --release --manifest-path "$root/crates/arws-guard/Cargo.toml"

"$cc" -std=c11 -O2 -Wall -Wextra -Wpedantic -Werror \
    -D_GNU_SOURCE -D_POSIX_C_SOURCE=200809L -DARWS_USE_RUST_GUARD \
    -I"$root/src" \
    -I"$alrios_root/include" \
    -I"$alrios_root/arcore/include" \
    -I"$alrios_root/src/libraries/log" \
    -o "$out/test_body_query_guard" \
    "$root/tests/test_body_query_guard.c" \
    "$root/src/arws_conn_wheel.c" \
    "$root/src/arws_ratelimit.c" \
    "$root/src/arws_proxy.c" \
    "$root/src/arws_stream_proxy.c" \
    "$root/src/cJSON.c" \
    "$root/src/proto/arws_proto.c" \
    "$root/src/proto/arws_h2.c" \
    "$root/src/proto/arws_h3.c" \
    "$root/crates/arws-guard/target/release/libarws_guard.a" \
    -L"$alrios_root/arcore/lib" \
    -L"$alrios_root/build-linux/src" \
    -larkernel -larhal -larlog -laripc_v2 -larfds -lnghttp2 -lngtcp2_crypto_ossl -lngtcp2 -lnghttp3 -lssl -lcrypto -lpthread -ldl -lm

"$out/test_body_query_guard"
