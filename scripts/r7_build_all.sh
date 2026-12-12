#!/usr/bin/env bash
# Round 7: build the optimized code (methods.html, Optimized code) for the boards that run
# it in this harness, in each board's Docker image. The ESP32-P4's optimized code, and the
# Pi Zero's timing with the progress bar, come from the prototype application
# (seedsigner-p2mr-prototype), not from these builds.
#
#   r7_build_all.sh <pi02w|pi0w|s3|rp2350> ...
#
# Each build adds options of its own, all off by default, to its board's level-3 options
# (methods.html, Levels):
#   pi02w   XSLH=1 TOP_LEAVES=1 XCHAIN=mix XBLOCK=mix (scripts/x_pi_build.sh); one or four
#           threads at run time (PQB_X_THREADS)
#   pi0w    XSLH=1 TOP_LEAVES=1 XCHAIN=arm, without and with the GPU (XGPU=1)
#           (scripts/x_gpu_sign_build.sh)
#   s3      SHRINCS: PQB_SLH_COMPRESS=hwchain with PQB_HWCHAIN=4, PQB_HWC_*, and
#           PQB_TOP_LEAVES, on one core and two (PQB_HWC_DUAL); P-521: PQB_P521_* on round
#           5's level-3 mbedTLS build, on one core and two (PQB_P521_DUAL)
#   rp2350  PQB_SLH_COMPRESS=xrp with PQB_TOP_LEAVES, on one core and two (PQB_XRP_DC)
# The captures behind the report name these builds x15 (the Pi boards' ARM builds), xg
# (the Pi Zero's GPU build), x-final1-tl, x-final2-tl, x-ecc-final3, and x-ecc-final4
# (ESP32-S3), and x-rp-best1 and x-rp-best2 (RP2350), with the same options. Output:
# harness/linux/build/r7-*, harness/esp-idf/build/s3-r7-*, and harness/pico/build/r7-*.
#
# Run them with scripts/x_pi.sh and scripts/x_gpu_sign_run.sh (Pi boards, operation
# sphincs40_sign), scripts/r2_esp_run.sh (ESP32-S3, job sets spxk:10 and p521x:100), and
# scripts/r4_rp2350_run.sh (RP2350, job set sbipsl:10).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"

S3_SL=(-DPQB_SBIP=1 -DPQB_SHRINCS=B -DPQB_SHA_API=direct -DPQB_DUAL_CORE=0 -DPQB_RUNS=10
       -DPQB_SLH_COMPRESS=hwchain -DPQB_DIRECT_FAST=1 -DPQB_IRAM=1 -DPQB_COPTS=-O3
       -DPQB_SPX_SET=1 "-DSDKCONFIG_DEFAULTS=sdkconfig.defaults;sdkconfig.opt-cache"
       -DPQB_HWCHAIN=4 -DPQB_HWC_VREAD=1 -DPQB_HWC_FB=8 -DPQB_HWC_TP=1 -DPQB_TOP_LEAVES=1)
S3_ECC=(-DPQB_ECC=1 -DPQB_ECC_IRAM=2 -DPQB_ECC_WINDOW=6 -DPQB_SECP_WINDOW=10
        -DPQB_SPX_SET=1 -DPQB_RUNS=100
        "-DSDKCONFIG_DEFAULTS=sdkconfig.defaults;sdkconfig.ecc;sdkconfig.ecc-l3;sdkconfig.ecc-l3-swmpi;sdkconfig.opt-cache"
        -DPQB_P521_INV=1 -DPQB_P521_MUL=1 -DPQB_P521_CSEL=1 -DPQB_P521_HWMUL=1
        -DPQB_P521_MODP=1)
RP_SL=(-DPQB_SBIP=1 -DPQB_SHRINCS=B -DPQB_DUAL_CORE=0 -DPQB_RUNS=10 -DPQB_SLH_COMPRESS=xrp
       -DPQB_PLACEMENT=hot -DPQB_OPT=O3 -DPQB_CTX_FAST=1 -DPQB_SPX_SET=1 -DPQB_TOP_LEAVES=1
       -DPQB_SBIP_SL_SPEED=1)

s3() {  # name, options
    local name="$1"
    shift
    echo "== s3 $name"
    bash "$HERE/esp_opt_build.sh" "build-s3-r7-$name" esp32s3 "-DPQB_TAG=r7-$name" "$@"
}

rp() {  # name, options
    local name="$1"
    shift
    echo "== rp2350 $name"
    bash "$HERE/r4_rp2350_build.sh" "r7-$name" "-DPQB_TAG=r7-$name" "$@"
}

for board in "$@"; do
    case "$board" in
    pi02w)
        echo "== pi02w"
        bash "$HERE/x_pi_build.sh" pi02w ROUND=r7 XSLH=1 TOP_LEAVES=1 XCHAIN=mix XBLOCK=mix \
            all xbench
        ;;
    pi0w)
        echo "== pi0w, without and with the GPU"
        BOARD=pi0w ROUND=r7 bash "$HERE/x_gpu_sign_build.sh"
        ;;
    s3)
        s3 sl1 "${S3_SL[@]}"
        s3 sl2 "${S3_SL[@]}" -DPQB_HWC_DUAL=3 -DPQB_HWC_DUAL_FORS=1536
        s3 p521-1 "${S3_ECC[@]}" -DPQB_COPTS=-DPQB_P521_HWWORDS=15
        s3 p521-2 "${S3_ECC[@]}" -DPQB_P521_DUAL=1 \
            "-DPQB_COPTS=-DPQB_P521_HWWORDS=15;-DPQB_P521_SPLIT=295"
        ;;
    rp2350)
        rp sl1 "${RP_SL[@]}"
        rp sl2 "${RP_SL[@]}" -DPQB_XRP_DC=1 -DPQB_FALLBACK=asm
        ;;
    *) echo "unknown board: $board (pi02w, pi0w, s3, rp2350)" >&2; exit 2 ;;
    esac
done
