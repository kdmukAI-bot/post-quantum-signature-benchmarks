#!/usr/bin/env bash
# Speed exploration: build harness/linux/x_slh/x_neon_bench.c (four-lane NEON SHA-256
# against OpenSSL's NEON block function) in the sdk-pi02w image.
#
#   x_pi_neon_bench.sh [extra gcc options]     output: harness/linux/build/x-neon-bench/
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
IMAGE="ghcr.io/kdmukai-bot/seedsigner-raspi-lvgl/sdk-pi02w:ss-os-0.8.0-81-gbfbd791"
mkdir -p "$ROOT/harness/linux/build/x-neon-bench"
docker run --rm --user "$(id -u):$(id -g)" -v "$ROOT:/work" -w /work/harness/linux "$IMAGE" \
    /output/host/bin/arm-Buildroot-linux-gnueabihf-gcc -O3 -std=gnu17 -Wall "$@" \
    -Ishim -Ix_slh -o build/x-neon-bench/x_neon_bench x_slh/x_neon_bench.c \
    -Wa,--noexecstack -Dsha256_block_data_order_neon=pqb_sha256_blocks \
    shim/openssl-neon/sha256-neon.S
echo "harness/linux/build/x-neon-bench/x_neon_bench"
