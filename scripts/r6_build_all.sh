#!/usr/bin/env bash
# Round 6: build the SHRINCS draft's benchmark (SBIP=1, PQB_SBIP=1) for every board, in
# each board's Docker image.
#
#   r6_build_all.sh <host|pi0w|pi02w|p4|s3|rp2350> ...
#
# One build per level, one core, with the options that the earlier rounds' SLH-DSA and
# SPHINCS+ 2^40 rows used for that level (methods.html, Levels):
#   pi0w    L1 COMPRESS=soft SHA_API=direct; L2 OpenSSL through its API, shared library;
#           L3 COMPRESS=asmrevbe SHA_API=native OPT=o3-lto
#   pi02w   the same L1; L2 with libcrypto linked statically; L3 COMPRESS=asmneonbe
#           SHA_API=native OPT=o3-lto
#   p4, s3  scripts/r3_esp_build_all.sh's options for SHRINCS-B on one core
#   rp2350  L1 soft; L2 sdk; L3 reg, hot placement, -O3, and the leaner SHA-256 context
#           code
# The Pi boards also get a memory build of each level (MEM=1). Output:
# harness/linux/build/r6-*-sbip, harness/esp-idf/build/<p4|s3>-r6-L<level>, and
# harness/pico/build/r6-L<level>.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
SDK="ghcr.io/kdmukai-bot/seedsigner-raspi-lvgl"
TAG="ss-os-0.8.0-81-gbfbd791"

pi() {  # image, make target, make options
    local image="$1" target="$2"
    shift 2
    echo "== $target $*"
    docker run --rm --user "$(id -u):$(id -g)" -v "$ROOT:/work" -w /work/harness/linux \
        "$image" make TARGET="$target" ROUND=r6 SBIP=1 -j4 "$@" > "$ROOT/build/r6-$target.log" 2>&1 \
        || { tail -30 "$ROOT/build/r6-$target.log"; exit 1; }
}

pi_all() {  # image, make target, level-2 options, level-3 compression
    pi "$1" "$2" COMPRESS=soft SHA_API=direct all cbench
    pi "$1" "$2" $3 all
    pi "$1" "$2" COMPRESS="$4" SHA_API=native OPT=o3-lto all
    pi "$1" "$2" COMPRESS=soft SHA_API=direct MEM=1 all
    pi "$1" "$2" MEM=1 all  # shared libcrypto: see docs/knowledge/peak-memory-measurement.md
    pi "$1" "$2" COMPRESS="$4" SHA_API=native OPT=o3-lto MEM=1 all
}

esp() {  # board, level, options
    local board="$1" level="$2"
    shift 2
    echo "== $board L$level"
    bash "$HERE/esp_opt_build.sh" "build-$board-r6-L$level" "esp32$board" -DPQB_SBIP=1 \
        -DPQB_SHRINCS=B -DPQB_SHA_API=direct -DPQB_DUAL_CORE=0 -DPQB_RUNS=10 "$@"
}

rp() {  # level, options
    local level="$1"
    shift
    echo "== rp2350 L$level"
    bash "$HERE/r4_rp2350_build.sh" "r6-L$level" -DPQB_SBIP=1 -DPQB_SHRINCS=B -DPQB_DUAL_CORE=0 \
        -DPQB_RUNS=10 "$@" | tail -1
}

mkdir -p "$ROOT/build"
for board in "$@"; do
    case "$board" in
    host) make -C "$ROOT/harness/linux" ROUND=r6 SBIP=1 -j4 ;;
    pi0w) pi_all "$SDK/sdk-armv6:$TAG" armv6 "" asmrevbe ;;
    pi02w) pi_all "$SDK/sdk-pi02w:$TAG" pi02w OPT=static asmneonbe ;;
    p4|s3)
        esp "$board" 1 -DPQB_SLH_COMPRESS=soft -DPQB_TAG=r6-L1
        esp "$board" 2 -DPQB_SLH_COMPRESS=hw -DPQB_TAG=r6-L2
        esp "$board" 3 -DPQB_SLH_COMPRESS=hwshadow -DPQB_DIRECT_FAST=1 -DPQB_IRAM=1 \
            -DPQB_COPTS=-O3 -DPQB_TAG=r6-L3-opt-iram-cache-fast-O3 \
            "-DSDKCONFIG_DEFAULTS=sdkconfig.defaults;sdkconfig.opt-cache"
        ;;
    rp2350)
        rp 1 -DPQB_SLH_COMPRESS=soft -DPQB_TAG=r6-L1
        rp 2 -DPQB_SLH_COMPRESS=sdk -DPQB_TAG=r6-L2
        rp 3 -DPQB_SLH_COMPRESS=reg -DPQB_PLACEMENT=hot -DPQB_OPT=O3 -DPQB_CTX_FAST=1 \
            -DPQB_TAG=r6-L3
        ;;
    *) echo "unknown board: $board (host, pi0w, pi02w, p4, s3, rp2350)" >&2; exit 2 ;;
    esac
done
