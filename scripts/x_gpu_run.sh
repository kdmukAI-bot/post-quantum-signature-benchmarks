#!/usr/bin/env bash
# GPU exploration on the Pi Zero 2 W or the Pi Zero W: copy one program from the board's
# x_gpu_build.sh output to /mnt/data/pq-bench/x-gpu/ on the board (SHA-256 checked), set
# the board's date from this machine (no real-time clock), stop the SeedSigner app, run
# the program with the given arguments, and start the app again however the run ends. The
# board's clocks, temperature, and throttling flags are logged before and after (vcgencmd
# on the Pi Zero 2 W; x_gpu_info, copied along, on the Pi Zero W, whose image has no
# vcgencmd). On the Pi Zero W the run is refused above 75 C. Variables named X_GPU_* in
# this environment are passed to the program. Output: printed, and saved as
# var/speed-exploration/<pi-zero-2w-gpu|pi-zero-w-gpu>/<label>-<stamp>.txt.
#
#   [BOARD=pi0w] x_gpu_run.sh <label> <program> [args...]
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BOARD="${BOARD:-pi02w}"
case "$BOARD" in
pi02w) HOST=pi02w BIN="$ROOT/harness/linux/build/x-gpu" LOGS=pi-zero-2w-gpu ;;
pi0w) HOST=seedsigner BIN="$ROOT/harness/linux/build/x-gpu-pi0w" LOGS=pi-zero-w-gpu ;;
*) echo "unknown BOARD $BOARD (pi02w or pi0w)" >&2; exit 2 ;;
esac
DIR=/mnt/data/pq-bench/x-gpu
label="$1"
prog="$2"
shift 2
mkdir -p "$ROOT/var/speed-exploration/$LOGS"
out="$ROOT/var/speed-exploration/$LOGS/$label-$(date +%Y%m%d_%H%M%S).txt"
on() { ssh -o BatchMode=yes -o ConnectTimeout=15 "$HOST" "$@"; }
put() {
    on "cat > $DIR/$1.tmp && chmod +x $DIR/$1.tmp && mv $DIR/$1.tmp $DIR/$1" < "$BIN/$1"
    [ "$(sha256sum "$BIN/$1" | cut -d' ' -f1)" = "$(on "sha256sum $DIR/$1" | cut -d' ' -f1)" ] \
        || { echo "checksum mismatch: $1" >&2; exit 1; }
}
sum="$(sha256sum "$BIN/$prog" | cut -d' ' -f1)"
envs="$(env | grep -E '^X_GPU_[A-Z0-9_]+=[A-Za-z0-9._-]*$' | tr '\n' ' ' || true)"
on "mkdir -p $DIR"
put "$prog"
[ "$BOARD" != pi0w ] || [ "$prog" = x_gpu_info ] || put x_gpu_info
{
echo "# $label: ${envs}$prog $*  (sha256 $sum)"
on "date -s @$(date +%s) > /dev/null; $envs BOARD=$BOARD sh -s" -- "$prog" "$@" <<'REMOTE'
prog="$1"; shift
cd /mnt/data/pq-bench/x-gpu
if [ "$BOARD" = pi0w ]; then
    st() { echo "## $1: $(date -u '+%F %T UTC') load $(cut -d' ' -f1-3 /proc/loadavg) $(./x_gpu_info)"; }
    t="$(./x_gpu_info temp)"
    if [ "$t" -ge 75 ]; then
        st "STOP: SoC at $t C"
        exit 3
    fi
else
    st() { echo "## $1: $(date -u '+%F %T UTC') load $(cut -d' ' -f1-3 /proc/loadavg)" \
      "arm $(vcgencmd measure_clock arm | cut -d= -f2) v3d $(vcgencmd measure_clock v3d | cut -d= -f2)" \
      "core $(vcgencmd measure_clock core | cut -d= -f2) $(vcgencmd get_throttled) $(vcgencmd measure_temp)"; }
fi
seedsigner stop > /dev/null 2>&1
trap 'seedsigner start > /dev/null 2>&1; echo "## app started: $(seedsigner status 2>&1)"' EXIT
sleep 1
st before
./"$prog" "$@"
echo "## exit status $?"
st after
REMOTE
} 2>&1 | tee "$out"
echo "saved $out"
