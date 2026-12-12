#!/usr/bin/env bash
# GPU exploration on the Pi Zero 2 W and the Pi Zero W: build the SPHINCS+ 2^40 signer
# with the WOTS+ chains of the hypertree's leaves on the VideoCore IV QPUs (XGPU=1), and
# the same build without them as the same-session ARM baseline. Both use the options of
# the board's best ARM build: on the Pi Zero 2 W x15 ...-top-xslh-chainmix-blockmix, on
# the Pi Zero W x15 ...-top-xslh-chainarm (stack protector on), as x_pi_build.sh adds
# them.
#
#   [BOARD=pi0w] [ROUND=r7] x_gpu_sign_build.sh [make options...]
#
# BOARD is pi02w (default) or pi0w; ROUND names the output (default xg). Output:
# harness/linux/build/<ROUND>-<target>-... and ...-xgpu (pq_bench).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SDK="ghcr.io/kdmukai-bot/seedsigner-raspi-lvgl"
BOARD="${BOARD:-pi02w}"
ROUND="${ROUND:-xg}"
case "$BOARD" in
pi02w)
    IMAGE="$SDK/sdk-pi02w:ss-os-0.8.0-81-gbfbd791"
    FLAGS="TARGET=pi02w ROUND=$ROUND COMPRESS=asmneonbe SHA_API=native OPT=o3-lto TOP_LEAVES=1 XSLH=1 XCHAIN=mix XBLOCK=mix"
    ;;
pi0w)
    IMAGE="$SDK/sdk-armv6:ss-os-0.8.0-81-gbfbd791"
    FLAGS="TARGET=armv6 ROUND=$ROUND COMPRESS=asmrevbe SHA_API=native OPT=o3-lto TOP_LEAVES=1 XSLH=1 XCHAIN=arm"
    ;;
*) echo "unknown BOARD $BOARD (pi02w or pi0w)" >&2; exit 2 ;;
esac
T="${FLAGS%% *}"
T="${T#TARGET=}"
"$ROOT/scripts/x_gpu_build.sh" x_gpu_sha > /dev/null
# The kernel header is not a Makefile prerequisite: rebuild the GPU object every time.
rm -f "$ROOT"/harness/linux/build/"$ROUND"-"$T"-*-xgpu/obj/linux/x_gpu/xs_gpu.o
mkdir -p "$ROOT/build"
LOG="$ROOT/build/x-gpu-sign-build-$BOARD.log"
for extra in "" "XGPU=1"; do
    # shellcheck disable=SC2086
    docker run --rm --user "$(id -u):$(id -g)" -v "$ROOT:/work" -w /work/harness/linux \
        "$IMAGE" make $FLAGS $extra -j6 "$@" > "$LOG" 2>&1 \
        || { tail -30 "$LOG"; exit 1; }
done
rm -f "$LOG"
ls -l "$ROOT"/harness/linux/build/"$ROUND"-"$T"-*"${FLAGS##*=}"/pq_bench \
    "$ROOT"/harness/linux/build/"$ROUND"-"$T"-*"${FLAGS##*=}"-xgpu/pq_bench
