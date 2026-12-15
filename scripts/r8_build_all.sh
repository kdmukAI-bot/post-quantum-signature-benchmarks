#!/usr/bin/env bash
# Round 8: optimized verification. Builds each board's level-3 elliptic-curve build of
# round 5 (scripts/r5_build_all.sh) again, now with this harness's own P-521 verification
# (op own_p521_verify, harness/common/ecc/p521_verify.c), in each board's Docker image.
# Every build also has wolfSSL's P-521 ops, so the new op can be set against level 3's
# verification in the same binary.
#
#   r8_build_all.sh <pi0w|pi02w|p4|s3|rp2350> ...
#
# Each is the board's level-3 build of round 5 (results/summary.csv, round r5, variants
# wolfarm32, l3x-wolf-o3, and l3-sram-code-wolf-o3-wtab) with the new verifier's code and
# table in internal RAM too, except on the ESP32-S3: there the libraries' code doesn't fit
# in internal RAM beside the verifier's, so only the verifier's is, and its wolfSSL figure
# here is not level 3's (that is round 5's l3x-wolf-o3-st32).
#
# Output: harness/linux/build/r8-<target>-shrincsB-openssl-ecc-wolfarm32,
# harness/esp-idf/build/<p4|s3>-r8-p521v, and harness/pico/build/r8-p521v. Run them with
# scripts/x_pi.sh and the plans in scripts/r8_plans/, scripts/r2_esp_run.sh, and
# scripts/r4_rp2350_run.sh (job set p521v:100).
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
        "$image" make TARGET="$target" ROUND=r8 ECC=1 -j4 "$@"
}

esp() {  # board, name, options
    local board="$1" name="$2"
    shift 2
    echo "== $board $name"
    bash "$HERE/esp_opt_build.sh" "build-$board-r8-$name" "esp32$board" -DPQB_ECC=1 \
        "-DSDKCONFIG_DEFAULTS=sdkconfig.defaults;sdkconfig.ecc;sdkconfig.ecc-l3;sdkconfig.ecc-l3-swmpi;sdkconfig.opt-cache" \
        "-DPQB_TAG=r8-$name" "$@"
}

rp() {  # name, options
    local name="$1"
    shift
    echo "== rp2350 $name"
    bash "$HERE/r4_rp2350_build.sh" "r8-$name" -DPQB_ECC=1 "-DPQB_TAG=r8-$name" "$@"
}

L3X=(-DPQB_ECC_IRAM=1 -DPQB_ECC_WINDOW=6 -DPQB_ECC_WOLF=c32)

for board in "$@"; do
    case "$board" in
    pi0w) pi "$SDK/sdk-armv6:$TAG" armv6 ECC_WOLF=arm32 ;;
    pi02w) pi "$SDK/sdk-pi02w:$TAG" pi02w ECC_WOLF=arm32 ;;
    # The verifier's default product and square: on the ESP32-P4 the row-by-row square
    # and the RSA unit (PQB_P521V_RSA) were both slower (a product on the unit, with its
    # operands written and read back, cost more than one on the processor).
    p4) esp p4 p521v "${L3X[@]}" -DPQB_P521V_IRAM=1 -DPQB_COPTS=-O3 ;;
    # A 32 KiB task stack for wolfSSL: the default 48 KiB does not fit at -O3. The
    # verifier's products in pairs, one of each on the RSA unit, and its square row by
    # row (faster than its default square on the Xtensa core, which has no carry flag).
    s3)
        esp s3 p521v -DPQB_ECC_WINDOW=6 -DPQB_ECC_WOLF=c32 -DPQB_P521V_IRAM=1 \
            -DPQB_P521V_RSA=1 "-DPQB_COPTS=-O3;-DPQB_STACK_WOLF=32768;-DP521V_SQR_ROWS"
        ;;
    rp2350)
        rp p521v -DPQB_ECC_ASM=1 -DPQB_ECC_FIXED=1 -DPQB_ECC_SRAM=code -DPQB_ECC_WOLF=cortexm \
            -DPQB_OPT=O3 -DPQB_ECC_WOLF_TABLE_SRAM=1
        ;;
    *) echo "unknown board: $board (pi0w, pi02w, p4, s3, rp2350)" >&2; exit 2 ;;
    esac
done
