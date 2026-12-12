#!/bin/sh
# Speed exploration: resumable run queue for the Pi Zero W and the Pi Zero 2 W.
# scripts/r6_pi_queue.sh with a fifth plan field for environment settings, and a results
# directory of its own. scripts/x_pi.sh copies it to the board and starts it:
#
#   BOARD=<pi0w|pi02w> nohup sh ./x_pi_queue.sh plans/<plan> >queue.out 2>&1 </dev/null &
#
# The plan has one job per line, fields separated by '|':
#   <build dir under bin/>|<build label for the CSV>|<op>|<n>[|<VAR=value ...>]
# The optional fifth field is passed to pq_bench through env (for example
# "PQB_X_THREADS=4"). Blank lines and lines starting with '#' are skipped.
#
# Each line writes results/<board>-<build>-<op>-n<n>[-<env>]-<stamp>.csv, first as
# .partial, renamed when the line completes; the line is then appended to <plan>.done. A
# rerun skips lines listed there. results/queue.log records each line's start and end
# with the load average and the throttling flags. The clock check (CPU cycle counter
# against wall time, bin/clock/compress_bench) runs at both ends of the queue. While the
# queue runs, the SeedSigner app is stopped; it is started again when the queue ends,
# however it ends (EXIT trap). A nonzero throttling value stops the queue.
set -u
cd "$(dirname "$0")"
PLAN="$1"
: "${BOARD:?pi0w or pi02w}"
DONE="$PLAN.done"
CLOCK_BIN="${CLOCK_BIN:-bin/clock/compress_bench}"
APP_STOP="${APP_STOP:-seedsigner stop}"
APP_START="${APP_START:-seedsigner start}"
RES="${RESULTS:-results}"
mkdir -p "$RES"
touch "$DONE"
LOG="$RES/queue.log"
CLOCK_LOG="$RES/clock_checks.txt"
HDR="board,build,op,swn,run,wall_s,cpu_s,out_bytes,out_sha256,verified,stack_peak_bytes,heap_peak_bytes,heap_min_free_bytes,grind"
THROTTLED=/sys/devices/platform/soc/soc:firmware/get_throttled

throttle_flags() {
    [ -r "$THROTTLED" ] && cat "$THROTTLED" 2>/dev/null
}

clock() {
    [ -s "$CLOCK_LOG" ] || echo "# compress_bench columns: item,n,reps,ns_per_op_median,ns_per_op_min,cycles_per_op_median,mhz,check" > "$CLOCK_LOG"
    local res
    if [ -x "$CLOCK_BIN" ]; then
        res="$("$CLOCK_BIN" 20000 3 | grep -E '^(# perf|compress|compress_soft|asm_blocks),?' | tr '\n' ' ')"
    else
        res="$CLOCK_BIN not found"
    fi
    echo "$(date '+%F %T') clock check ($1, app stopped, load $(cut -d' ' -f1-3 /proc/loadavg)): $res| throttled=$(throttle_flags)" >> "$CLOCK_LOG"
}

for f in "$RES"/*.partial; do
    [ -e "$f" ] && mv "$f" "${f%.partial}.aborted"
done

$APP_STOP
trap 'clock "queue end"; $APP_START; echo "$(date "+%F %T") queue exit, app started" >> "$LOG"' EXIT
sleep 2
clock "queue start"
echo "$(date '+%F %T') queue start plan=$PLAN load=$(cut -d' ' -f1-3 /proc/loadavg) throttled=$(throttle_flags)" >> "$LOG"

while IFS='|' read -r bin label op n envs; do
    case "$bin" in ''|'#'*) continue ;; esac
    line="$bin|$label|$op|$n|$envs"
    if grep -qxF "$line" "$DONE"; then
        continue
    fi
    tf="$(throttle_flags)"
    if [ -n "$tf" ] && [ "$tf" != 0 ]; then
        echo "$(date '+%F %T') THROTTLED before $line (get_throttled=$tf); queue stopped" >> "$LOG"
        exit 3
    fi
    stamp="$(date +%Y%m%d_%H%M%S)"
    etag="$(echo "$envs" | tr -c 'A-Za-z0-9=\n' '_' | sed 's/^PQB_//; s/=//g')"
    out="$RES/$BOARD-$bin-$op-n$n${etag:+-$etag}-$stamp.csv"
    echo "$(date '+%F %T') start $line load=$(cut -d' ' -f1-3 /proc/loadavg)" >> "$LOG"
    echo "$HDR" > "$out.partial"
    # shellcheck disable=SC2086
    env $envs ./bin/"$bin"/pq_bench --board "$BOARD" --build "$label" --op "$op" -n "$n" \
        >> "$out.partial" 2>> "$LOG" < /dev/null
    status=$?
    tf="$(throttle_flags)"
    if [ -n "$tf" ] && [ "$tf" != 0 ]; then
        mv "$out.partial" "$out.throttled"
        echo "$(date '+%F %T') THROTTLED during $line (get_throttled=$tf); queue stopped" >> "$LOG"
        exit 3
    fi
    if [ "$status" -eq 0 ]; then
        mv "$out.partial" "$out"
        echo "$line" >> "$DONE"
        echo "$(date '+%F %T') done $line -> $out load=$(cut -d' ' -f1-3 /proc/loadavg)" >> "$LOG"
    else
        mv "$out.partial" "${out}.failed"
        echo "$(date '+%F %T') FAILED $line (exit status $status) -> $out.failed" >> "$LOG"
    fi
done < "$PLAN"
echo "$(date '+%F %T') queue end" >> "$LOG"
