#!/usr/bin/env bash
# Speed exploration (SLH-DSA signing on the Pi boards): build harness/linux in a board's
# SDK image with ROUND=x, unless the options name another, and the given make options, as
# r6_build_all.sh does for round 6.
#
#   x_pi_build.sh <pi0w|pi02w|host> [make options...]
#
# Level-3 options are added first (the same as the published level-3 builds), so the
# arguments only name what differs: pi0w COMPRESS=asmrevbe, pi02w COMPRESS=asmneonbe, both
# with SHA_API=native OPT=o3-lto; a later option of the same name overrides them. Output:
# harness/linux/build/<ROUND>-<target>-..., log in build/x-<board>-<pid>.log, kept only if
# the build fails.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SDK="ghcr.io/kdmukai-bot/seedsigner-raspi-lvgl"
TAG="ss-os-0.8.0-81-gbfbd791"
BOARD="$1"
shift
case "$BOARD" in
pi0w) IMAGE="$SDK/sdk-armv6:$TAG" TARGET=armv6 L3="COMPRESS=asmrevbe" ;;
pi02w) IMAGE="$SDK/sdk-pi02w:$TAG" TARGET=pi02w L3="COMPRESS=asmneonbe" ;;
host) IMAGE="" TARGET=host L3="" ;;
*) echo "unknown board: $BOARD (pi0w, pi02w, host)" >&2; exit 2 ;;
esac
mkdir -p "$ROOT/build"
LOG="$ROOT/build/x-$BOARD-$$.log"
if [ -z "$IMAGE" ]; then
    make -C "$ROOT/harness/linux" ROUND=x -j8 "$@" > "$LOG" 2>&1 \
        || { tail -30 "$LOG"; exit 1; }
else
    # shellcheck disable=SC2086
    docker run --rm --user "$(id -u):$(id -g)" -v "$ROOT:/work" -w /work/harness/linux \
        "$IMAGE" make TARGET="$TARGET" ROUND=x $L3 SHA_API=native OPT=o3-lto -j6 "$@" \
        > "$LOG" 2>&1 || { tail -30 "$LOG"; exit 1; }
fi
grep -o 'build/[^ /]*/pq_bench' "$LOG" | sort -u | tail -1
rm -f "$LOG"
