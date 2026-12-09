#!/bin/sh
# Round 6: resumable run queue for the Pi Zero W and the Pi Zero 2 W (the SHRINCS draft).
# scripts/r5_pi02w_queue.sh with the board as a variable, and without the ECC settings
# line and the screening jobs. scripts/r6_pi.sh copies it to the board and starts it:
#
#   BOARD=<pi0w|pi02w> nohup sh ./r6_pi_queue.sh plans/<plan> > queue.out 2>&1 < /dev/null &
#
# The plan has one job per line, fields separated by '|':
#   <build dir under bin/>|<build label for the CSV>|<op>|<n>
# Blank lines and lines starting with '#' are skipped.
#
# Each line writes results/<board>-<level>-<build>-<op>-n<n>-<stamp>.csv, first as
# .partial, renamed when the line completes; the line is then appended to <plan>.done. A
# rerun skips lines listed there, so the queue can be killed and restarted; a .partial
# file left by an interrupted line is renamed .aborted and the line runs again. A line
# whose pq_bench fails is renamed .failed and not retried within the same pass.
# results/queue.log records each line's start and end with the load average and the
# hardware state: CPU frequency, governor, temperature, and the firmware's throttling
# flags ("na" where the image does not expose them). The clock check (CPU cycle counter
# against wall time) runs at both ends of the queue and appends to
# results/clock_checks.txt.
#
# Throttling: the queue reads the firmware's get_throttled flags before and after every
# line. A nonzero value stops the queue, and the line it happened in runs again on a
# restart.
#
# While the queue runs, the SeedSigner app is stopped and the cpufreq governor, on images
# that have one, is "performance". Both are restored when the queue ends, however it ends
# (EXIT trap).
set -u
cd "$(dirname "$0")"
PLAN="$1"
: "${BOARD:?pi0w or pi02w}"
DONE="$PLAN.done"
CLOCK_BIN="${CLOCK_BIN:-bin/clock/compress_bench}"
APP_STOP="${APP_STOP:-seedsigner stop}"
APP_START="${APP_START:-seedsigner start}"
GOVERNOR="${GOVERNOR:-performance}"
STOP_ON_THROTTLE="${STOP_ON_THROTTLE:-1}"
RES="${RESULTS:-results}"
mkdir -p "$RES"
touch "$DONE"
LOG="$RES/queue.log"
CLOCK_LOG="$RES/clock_checks.txt"
HDR="board,build,op,swn,run,wall_s,cpu_s,out_bytes,out_sha256,verified,stack_peak_bytes,heap_peak_bytes,heap_min_free_bytes,grind"
THROTTLED=/sys/devices/platform/soc/soc:firmware/get_throttled

rd() { cat "$1" 2>/dev/null || echo na; }

# The firmware's throttling flags (hex): bits 0 to 3 are current under-voltage, frequency
# capping, throttling, and soft temperature limit; bits 16 to 19 record the same since
# boot. Prints the value, or nothing on an image without the interface.
throttle_flags() {
    [ -r "$THROTTLED" ] && cat "$THROTTLED" 2>/dev/null
}

hw() {
    local f="" g=""
    for c in /sys/devices/system/cpu/cpu[0-9]*; do
        f="$f$(rd "$c/cpufreq/scaling_cur_freq"),"
        g="$g$(rd "$c/cpufreq/scaling_governor"),"
    done
    local arm="na" vt="na"
    if command -v vcgencmd > /dev/null 2>&1; then
        arm="$(vcgencmd measure_clock arm 2>/dev/null | cut -d= -f2)"
        vt="$(vcgencmd measure_temp 2>/dev/null | cut -d= -f2)"
    fi
    echo "khz=${f%,} gov=${g%,} temp_mC=$(rd /sys/class/thermal/thermal_zone0/temp) throttled=$(rd "$THROTTLED") arm_hz=$arm vc_temp=$vt"
}

clock() {
    [ -s "$CLOCK_LOG" ] || echo "# compress_bench columns: item,n,reps,ns_per_op_median,ns_per_op_min,cycles_per_op_median,mhz,check" > "$CLOCK_LOG"
    local before res after
    before="$(hw)"
    if [ -x "$CLOCK_BIN" ]; then
        res="$("$CLOCK_BIN" 20000 3 | grep -E '^(# perf|compress|compress_soft|asm_blocks),?' | tr '\n' ' ')"
    else
        res="$CLOCK_BIN not found"
    fi
    after="$(hw)"
    echo "$(date '+%F %T') clock check ($1, app stopped, load $(cut -d' ' -f1-3 /proc/loadavg)): $res| before: $before | after: $after" >> "$CLOCK_LOG"
}

SAVED_GOV=""
set_governor() {
    [ "$GOVERNOR" = keep ] && return
    for c in /sys/devices/system/cpu/cpu[0-9]*/cpufreq; do
        [ -w "$c/scaling_governor" ] || continue
        SAVED_GOV="$SAVED_GOV $c=$(cat "$c/scaling_governor")"
        echo "$GOVERNOR" > "$c/scaling_governor"
    done
}
restore_governor() {
    for e in $SAVED_GOV; do
        echo "${e#*=}" > "${e%%=*}/scaling_governor"
    done
}

for f in "$RES"/*.partial; do
    [ -e "$f" ] && mv "$f" "${f%.partial}.aborted"
done

$APP_STOP
trap 'clock "queue end"; restore_governor; $APP_START; echo "$(date "+%F %T") queue exit, governors restored, app started; $(hw)" >> "$LOG"' EXIT
set_governor
sleep 2
clock "queue start"
echo "$(date '+%F %T') queue start plan=$PLAN governor=$GOVERNOR saved=[${SAVED_GOV# }] $(hw)" >> "$LOG"

while IFS='|' read -r bin label op n; do
    case "$bin" in ''|'#'*) continue ;; esac
    line="$bin|$label|$op|$n"
    if grep -qxF "$line" "$DONE"; then
        continue
    fi
    tf="$(throttle_flags)"
    if [ "$STOP_ON_THROTTLE" = 1 ] && [ -n "$tf" ] && [ "$tf" != 0 ]; then
        echo "$(date '+%F %T') THROTTLED before $line (get_throttled=$tf); queue stopped" >> "$LOG"
        exit 3
    fi
    stamp="$(date +%Y%m%d_%H%M%S)"
    out="$RES/$BOARD-${label%% *}-${bin#r6-*-}-$op-n$n-$stamp.csv"
    echo "$(date '+%F %T') start $line load=$(cut -d' ' -f1-3 /proc/loadavg) $(hw)" >> "$LOG"
    echo "$HDR" > "$out.partial"
    ./bin/"$bin"/pq_bench --board "$BOARD" --build "$label" --op "$op" -n "$n" \
        >> "$out.partial" 2>> "$LOG" < /dev/null
    status=$?
    tf="$(throttle_flags)"
    if [ "$STOP_ON_THROTTLE" = 1 ] && [ -n "$tf" ] && [ "$tf" != 0 ]; then
        mv "$out.partial" "$out.throttled"
        echo "$(date '+%F %T') THROTTLED during $line (get_throttled=$tf) -> $out.throttled; queue stopped $(hw)" >> "$LOG"
        exit 3
    fi
    if [ "$status" -eq 0 ]; then
        mv "$out.partial" "$out"
        echo "$line" >> "$DONE"
        echo "$(date '+%F %T') done $line -> $out $(hw)" >> "$LOG"
    else
        mv "$out.partial" "${out}.failed"
        echo "$(date '+%F %T') FAILED $line (exit status $status) -> $out.failed" >> "$LOG"
    fi
done < "$PLAN"
echo "$(date '+%F %T') queue end $(hw)" >> "$LOG"
