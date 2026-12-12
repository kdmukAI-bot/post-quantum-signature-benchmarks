#!/usr/bin/env bash
# GPU exploration on the Pi Zero 2 W or the Pi Zero W: time sphincs40_sign with the builds
# of x_gpu_sign_build.sh (the ARM baseline "arm" and the QPU build "gpu"), and check every
# signature against the host reference (same SHA-256 per message, verified=1) with
# x_pi_summary.py. Copies both pq_bench binaries to /mnt/data/pq-bench/x-gpu/sign/
# (SHA-256 checked), sets the board's date, stops the SeedSigner app, runs the jobs in the
# order given, and starts the app again however the run ends. Before each job it waits
# (up to two minutes) for the SoC to cool below 60 C, and it stops if the firmware reports
# throttling or frequency capping right now (get_throttled bits 0 to 3) or, on the Pi
# Zero W, if the SoC is at 75 C or more. The Pi Zero W's image has no vcgencmd: there
# x_gpu_info (copied along) reads the clocks and the temperature through /dev/vcio.
#
#   [BOARD=pi0w] x_gpu_sign_run.sh <label> <n> <job>...
#
# A job is <arm|gpu>:<threads>[:core0][:f<N>][:F<0|1>][:k<N>][:p<0|1>][:c][:a<list>], for
# example gpu:1, arm:4, or gpu:4:a128,96,0; ":core0" runs it on core 0 only (x_gpu_pin;
# one core for everything, the helper thread included; Pi Zero 2 W only), ":f<N>" sets
# PQB_X_GPU_TEST_FAIL=N (a forced GPU failure, to test the ARM fallback), ":F<0|1>" sets
# PQB_X_GPU_FORS (FORS leaves on the GPU), ":k<N>" PQB_X_GPU_FORS_CHUNK (groups of 16
# FORS leaves per pair of launches), ":p<0|1>" PQB_X_GPU_PRESLEEP, ":c" sets
# PQB_X_GPU_CHECK=1 (the ARM recomputes the GPU's FORS leaves and reports differences),
# and ":a<list>", last, sets PQB_X_GPU_ARM_LEAVES (the leaves the ARM keeps per block, by
# layer; see x_gpu/xs_gpu.c). Jobs on the gpu build print the GPU-side timings of each
# signature (PQB_X_GPU_STATS=1). Output:
# var/speed-exploration/<pi-zero-2w-gpu|pi-zero-w-gpu>/sign-<label>-<stamp>/ (CSV per
# job, log).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BOARD="${BOARD:-pi02w}"
case "$BOARD" in
pi02w)
    HOST=pi02w LOGS=pi-zero-2w-gpu TOOL=x_gpu_pin TOOLDIR=x-gpu
    B=xg-pi02w-shrincsB-asmneonbe-apinative-opto3-lto-top-xslh-chainmix-blockmix
    ;;
pi0w)
    HOST=seedsigner LOGS=pi-zero-w-gpu TOOL=x_gpu_info TOOLDIR=x-gpu-pi0w
    B=xg-armv6-shrincsB-asmrevbe-apinative-opto3-lto-top-xslh-chainarm
    ;;
*) echo "unknown BOARD $BOARD (pi02w or pi0w)" >&2; exit 2 ;;
esac
DIR=/mnt/data/pq-bench/x-gpu/sign
REF="$ROOT/var/speed-exploration/pi-zero/host-ref-sphincs40_sign.csv"
label="$1"
n="$2"
shift 2
out="$ROOT/var/speed-exploration/$LOGS/sign-$label-$(date +%Y%m%d_%H%M%S)"
mkdir -p "$out"
on() { ssh -o BatchMode=yes -o ConnectTimeout=15 "$HOST" "$@"; }
on "mkdir -p $DIR/arm $DIR/gpu $DIR/results"
for k in arm gpu; do
    src="$ROOT/harness/linux/build/$B/pq_bench"
    [ $k = arm ] || src="$ROOT/harness/linux/build/$B-xgpu/pq_bench"
    on "cat > $DIR/$k/pq_bench.tmp && chmod +x $DIR/$k/pq_bench.tmp && mv $DIR/$k/pq_bench.tmp $DIR/$k/pq_bench" < "$src"
    [ "$(sha256sum "$src" | cut -d' ' -f1)" = "$(on "sha256sum $DIR/$k/pq_bench" | cut -d' ' -f1)" ] \
        || { echo "checksum mismatch: $k" >&2; exit 1; }
done
tool="$ROOT/harness/linux/build/$TOOLDIR/$TOOL"
on "cat > $DIR/$TOOL.tmp && chmod +x $DIR/$TOOL.tmp && mv $DIR/$TOOL.tmp $DIR/$TOOL" < "$tool"
[ "$(sha256sum "$tool" | cut -d' ' -f1)" = "$(on "sha256sum $DIR/$TOOL" | cut -d' ' -f1)" ] \
    || { echo "checksum mismatch: $TOOL" >&2; exit 1; }
{
echo "# sign-$label: n=$n jobs: $*"
on "date -s @$(date +%s) > /dev/null; BOARD=$BOARD sh -s" -- "$n" "$@" <<'REMOTE'
n="$1"; shift
cd /mnt/data/pq-bench/x-gpu/sign
rm -f results/*
HDR="board,build,op,swn,run,wall_s,cpu_s,out_bytes,out_sha256,verified,stack_peak_bytes,heap_peak_bytes,heap_min_free_bytes,grind"
if [ "$BOARD" = pi0w ]; then
    st() { echo "## $1: $(date -u '+%F %T UTC') load $(cut -d' ' -f1-3 /proc/loadavg) $(./x_gpu_info)"; }
    temp() { ./x_gpu_info temp; }
    throttled_now() { echo $(( 0x$(cat /sys/devices/platform/soc/soc:firmware/get_throttled) & 15 )); }
    HOT=75
else
    st() { echo "## $1: $(date -u '+%F %T UTC') load $(cut -d' ' -f1-3 /proc/loadavg)" \
      "arm $(vcgencmd measure_clock arm | cut -d= -f2) v3d $(vcgencmd measure_clock v3d | cut -d= -f2)" \
      "$(vcgencmd get_throttled) $(vcgencmd measure_temp)"; }
    temp() { vcgencmd measure_temp | tr -dc 0-9 | cut -c1-2; }
    throttled_now() { echo $(( $(vcgencmd get_throttled | cut -d= -f2) & 15 )); }
    HOT=200
fi
seedsigner stop > /dev/null 2>&1
trap 'seedsigner start > /dev/null 2>&1; echo "## app started: $(seedsigner status 2>&1)"' EXIT
sleep 1
st before
i=0
for job in "$@"; do
    i=$((i + 1))
    k="${job%%:*}"; rest="${job#*:}"; t="${rest%%:*}"
    ts=""; case "$job" in *:core0*) ts="./x_gpu_pin 0" ;; esac
    al=""; case "$job" in *:a[0-9]*) al="PQB_X_GPU_ARM_LEAVES=${job##*:a}" ;; esac
    fl=""; case "$job" in *:f[0-9]*) fl="${job##*:f}"; fl="PQB_X_GPU_TEST_FAIL=${fl%%:*}" ;; esac
    fo=""; case "$job" in *:F[01]*) fo="${job##*:F}"; fo="PQB_X_GPU_FORS=${fo%%:*}" ;; esac
    ps=""; case "$job" in *:p[01]*) ps="${job##*:p}"; ps="PQB_X_GPU_PRESLEEP=${ps%%:*}" ;; esac
    kc=""; case "$job" in *:k[0-9]*) kc="${job##*:k}"; kc="PQB_X_GPU_FORS_CHUNK=${kc%%:*}" ;; esac
    ck=""; case "$job:" in *:c:*) ck="PQB_X_GPU_CHECK=1" ;; esac
    f="results/$i-$(echo "$job" | tr ':' '-').csv"
    echo "$HDR" > "$f"
    w=0
    while [ "$(temp)" -ge 60 ] && [ $w -lt 24 ]; do
        sleep 5; w=$((w + 1))
    done
    if [ "$(throttled_now)" -ne 0 ]; then
        st "STOP: throttled or capped now, before $job"
        break
    fi
    if [ "$(temp)" -ge "$HOT" ]; then
        st "STOP: SoC at $(temp) C, before $job"
        break
    fi
    st "start $job (waited $((w * 5)) s to cool)"
    env $al $fl $fo $ps $kc $ck PQB_X_THREADS="$t" PQB_X_GPU_STATS=1 $ts ./"$k"/pq_bench --board "$BOARD" \
        --build "xg $(echo "$job" | tr , /)" --op sphincs40_sign -n "$n" >> "$f" 2> "$f.err" < /dev/null
    echo "## $job exit status $?"
    if [ "$k" = gpu ]; then
        echo "## GPU lines ending in ok: $(grep -c ' ok$' "$f.err") of $(grep -c '^x_gpu: ARM' "$f.err")"
        if [ -n "$ck" ]; then
            echo "## check lines: $(grep -c '^x_gpu check' "$f.err"), with differences: $(grep '^x_gpu check' "$f.err" | grep -vc ': 0 of')"
        fi
        grep -v -e ' ok$' -e '^x_gpu check: .*: 0 of' "$f.err" | head -5
        head -2 "$f.err"; tail -1 "$f.err"
    else
        head -5 "$f.err"
    fi
done
st after
REMOTE
} 2>&1 | tee "$out/log.txt"
on "cd $DIR/results && tar cf - ." | tar xf - -C "$out"
python3 "$ROOT/scripts/x_pi_summary.py" "$REF" "$out"/*.csv | tee -a "$out/log.txt"
echo "saved $out"
