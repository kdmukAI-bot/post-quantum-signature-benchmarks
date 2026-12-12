#!/usr/bin/env bash
# GPU (VideoCore IV QPU) exploration on the Pi Zero 2 W and the Pi Zero W: run the kernel
# generators in harness/linux/x_gpu/ on this machine (they also simulate their kernels),
# then compile the test programs in the board's SDK image, as x_pi_build.sh does for the
# ARM builds.
#
#   [BOARD=pi0w] x_gpu_build.sh [program...]   default: x_gpu_gate x_gpu_sha
#
# BOARD is pi02w (default) or pi0w. Output: harness/linux/build/x-gpu/<program> for the
# Pi Zero 2 W, harness/linux/build/x-gpu-pi0w/<program> for the Pi Zero W; the generated
# kernel headers (the same for both boards) in harness/linux/build/x-gpu/gen.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SRC="$ROOT/harness/linux/x_gpu"
GEN="$ROOT/harness/linux/build/x-gpu/gen"
# The generators need only the standard library and qpu_asm.py beside them.
PY="${PYTHON:-python3}"
SDK="ghcr.io/kdmukai-bot/seedsigner-raspi-lvgl"
BOARD="${BOARD:-pi02w}"
case "$BOARD" in
pi02w) IMAGE="$SDK/sdk-pi02w:ss-os-0.8.0-81-gbfbd791" OUTREL=build/x-gpu ;;
pi0w) IMAGE="$SDK/sdk-armv6:ss-os-0.8.0-81-gbfbd791" OUTREL=build/x-gpu-pi0w ;;
*) echo "unknown BOARD $BOARD (pi02w or pi0w)" >&2; exit 2 ;;
esac
OUT="$ROOT/harness/linux/$OUTREL"
CC=/output/host/bin/arm-Buildroot-linux-gnueabihf-gcc
mkdir -p "$GEN" "$OUT"
progs=("$@")
[ ${#progs[@]} -gt 0 ] || progs=(x_gpu_gate x_gpu_sha)
for p in "${progs[@]}"; do
    case "$p" in
    x_gpu_gate) (cd "$SRC" && "$PY" gen_gate.py "$GEN/x_gpu_gate_code.h") ;;
    x_gpu_sha) (cd "$SRC" && "$PY" gen_sha.py "$GEN") ;;
    x_gpu_probe) (cd "$SRC" && "$PY" gen_probe.py "$GEN") ;;
    x_gpu_pin | x_gpu_info) ;;
    *) echo "unknown program $p" >&2; exit 2 ;;
    esac
done
cmd=""
for p in "${progs[@]}"; do
    cmd+="$CC -O2 -Wall -Wextra -Wno-unused-function -I/work/harness/linux/x_gpu \
-I/work/harness/linux/build/x-gpu/gen -o /work/harness/linux/$OUTREL/$p \
/work/harness/linux/x_gpu/$p.c -lpthread && "
done
docker run --rm --user "$(id -u):$(id -g)" -v "$ROOT:/work" -w /work "$IMAGE" \
    sh -c "${cmd} true"
for p in "${progs[@]}"; do
    ls -l "$OUT/$p"
done
