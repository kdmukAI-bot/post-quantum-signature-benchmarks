#!/usr/bin/env bash
# Round 5: build the elliptic-curve builds of every board, in each board's Docker image.
#
#   r5_build_all.sh <pi0w|pi02w|p4|s3|rp2350> ...
#
# Output: harness/linux/build/r5-<target>-shrincsB-openssl-ecc*, harness/esp-idf/
# build/<board>-ecc-*, and harness/pico/build/r5-ecc-*. The build's name is the `variant`
# column of its rows in results/summary.csv (round r5); the Pi boards' level 1 and 2
# figures both come from the build without a suffix. Options: the headers of
# harness/linux/Makefile and harness/pico/CMakeLists.txt, and
# harness/esp-idf/main/CMakeLists.txt. Run them with scripts/r5_pi_*.sh and r5_pi02w_*.sh
# (plans in scripts/r5_plans/), r2_esp_run.sh, and r4_rp2350_run.sh (job set ecc:100).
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
        "$image" make TARGET="$target" ROUND=r5 ECC=1 -j4 "$@"
}

pi_all() {  # image, make target
    pi "$1" "$2" all cbench
    pi "$1" "$2" ECC_ASM=1 ECC_FIXED=1
    pi "$1" "$2" ECC_ASM=1 ECC_FIXED=1 ECC_WINDOW=6
    pi "$1" "$2" ECC_ASM=1 ECC_FIXED=1 SECP_COMB_BLOCKS=43
    pi "$1" "$2" SECP_COMB_BLOCKS=2 SECP_COMB_TEETH=5
    pi "$1" "$2" SECP_WINDOW=8
    pi "$1" "$2" SECP_WINDOW=11
    pi "$1" "$2" ECC_WOLF=arm32
}

esp() {  # board, name, sdkconfig overlays after sdkconfig.ecc, options
    local board="$1" name="$2" overlays="$3"
    shift 3
    echo "== $board $name"
    bash "$HERE/esp_opt_build.sh" "build-$board-ecc-$name" "esp32$board" -DPQB_ECC=1 \
        "-DSDKCONFIG_DEFAULTS=sdkconfig.defaults;sdkconfig.ecc$overlays" \
        "-DPQB_TAG=ecc-$name" "$@"
}

rp() {  # name, options
    local name="$1"
    shift
    echo "== rp2350 $name"
    bash "$HERE/r4_rp2350_build.sh" "r5-ecc-$name" -DPQB_ECC=1 "-DPQB_TAG=ecc-$name" "$@"
}

SW=";sdkconfig.ecc-l3;sdkconfig.ecc-l3-swmpi"
SWC="$SW;sdkconfig.opt-cache"
L3X=(-DPQB_ECC_IRAM=1 -DPQB_ECC_WINDOW=6 -DPQB_ECC_WOLF=c32)
RPL3=(-DPQB_ECC_ASM=1 -DPQB_ECC_FIXED=1)

for board in "$@"; do
    case "$board" in
    pi0w) pi_all "$SDK/sdk-armv6:$TAG" armv6 ;;
    pi02w)
        pi_all "$SDK/sdk-pi02w:$TAG" pi02w
        pi "$SDK/sdk-pi02w:$TAG" pi02w SECP_ASM=arm32
        pi "$SDK/sdk-pi02w:$TAG" pi02w SECP_ASM=arm32 SECP_COMB_BLOCKS=43
        ;;
    p4)
        esp p4 l1 ";sdkconfig.ecc-l1"
        esp p4 l2 ""
        esp p4 l3hw ";sdkconfig.ecc-l3" -DPQB_SECP_COMB=43,6
        esp p4 l3sw "$SW" -DPQB_SECP_COMB=43,6
        esp p4 l3sw-wolf "$SW" -DPQB_ECC_WOLF=c32
        esp p4 l3x-a "$SWC" -DPQB_ECC_IRAM=1 -DPQB_ECC_WINDOW=6
        esp p4 l3x-b "$SWC" -DPQB_ECC_IRAM=2 -DPQB_ECC_WINDOW=6 -DPQB_SECP_WINDOW=12
        esp p4 l3x-wolf "$SWC" "${L3X[@]}"
        esp p4 l3x-wolf-o3 "$SWC" "${L3X[@]}" -DPQB_COPTS=-O3
        ;;
    s3)
        esp s3 l1 ";sdkconfig.ecc-l1"
        esp s3 l2 ""
        esp s3 l3hw ";sdkconfig.ecc-l3"
        esp s3 l3sw "$SW"
        esp s3 l3sw-wolf "$SW" -DPQB_ECC_WOLF=c32
        esp s3 l3sw-wolf-cache "$SWC" -DPQB_ECC_WOLF=c32
        esp s3 l3sw-wolf-iram "$SW" -DPQB_ECC_IRAM=1 -DPQB_ECC_WOLF=c32
        esp s3 l3x-b10 "$SWC" -DPQB_ECC_IRAM=2 -DPQB_ECC_WINDOW=6 -DPQB_SECP_WINDOW=10
        esp s3 l3x-wolf "$SWC" "${L3X[@]}"
        # A 32 KiB task stack for wolfSSL: the default 48 KiB does not fit at -O3.
        esp s3 l3x-wolf-o3-st32 "$SWC" "${L3X[@]}" "-DPQB_COPTS=-O3;-DPQB_STACK_WOLF=32768"
        ;;
    rp2350)
        rp l1
        rp l3 "${RPL3[@]}"
        rp l3-w6 "${RPL3[@]}" -DPQB_ECC_WINDOW=6
        rp l3-comb2x5 "${RPL3[@]}" -DPQB_SECP_COMB=2,5
        rp l3-sram-table "${RPL3[@]}" -DPQB_ECC_SRAM=table
        rp l3-wolf "${RPL3[@]}" -DPQB_ECC_WOLF=cortexm
        rp l3-sram-code-wolf "${RPL3[@]}" -DPQB_ECC_SRAM=code -DPQB_ECC_WOLF=cortexm
        rp l3-sram-code-wolf-o3 "${RPL3[@]}" -DPQB_ECC_SRAM=code -DPQB_ECC_WOLF=cortexm \
            -DPQB_OPT=O3
        # The same with wolfSSL's table of precomputed points in SRAM as well.
        rp l3-sram-code-wolf-o3-wtab "${RPL3[@]}" -DPQB_ECC_SRAM=code -DPQB_ECC_WOLF=cortexm \
            -DPQB_OPT=O3 -DPQB_ECC_WOLF_TABLE_SRAM=1
        ;;
    *) echo "unknown board: $board (pi0w, pi02w, p4, s3, rp2350)" >&2; exit 2 ;;
    esac
done
