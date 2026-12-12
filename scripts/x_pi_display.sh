#!/usr/bin/env bash
# Speed exploration, display on: signing timed while the loading screen's progress bar
# redraws (scripts/x_pi_display_queue.py, scripts/x_pi_display_load.py). Everything goes
# to /mnt/data/pq-bench/display-on on the board.
#
#   x_pi_display.sh <pi0w|pi02w> deploy PLAN
#       copy the display module, both scripts, the plan, and every build the plan names
#       (from harness/linux/build/<build>/pq_bench) to bin/; check every hash on the board
#   x_pi_display.sh <pi0w|pi02w> start PLAN
#       set the board's date from this machine, then start the queue
#   x_pi_display.sh <pi0w|pi02w> status PLAN
#   x_pi_display.sh <pi0w|pi02w> fetch
#       results into var/speed-exploration/pi-zero/display-on/<board>/
#
# The display module is the benchmark build of seedsigner_lvgl_screens (the prototype's
# loading screen with the progress bar, plus a frame counter and the progress timer's
# setters): seedsigner-raspi-lvgl with
# harness/linux/display/seedsigner-raspi-lvgl-bench.patch applied (its header gives the
# base commits and the build). SO_DIR is the folder that holds the Pi Zero's build of it,
# with the Pi Zero 2 W's in SO_DIR/pi02w/; SO= gives the module's own path instead.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BOARD="$1"
DIR=/mnt/data/pq-bench/display-on
SO_DIR="${SO_DIR:-}"
SO_NAME=seedsigner_lvgl_screens.cpython-312-arm-linux-gnueabihf.so
case "$BOARD" in
# Sensors: the Pi Zero W's image has no working vcgencmd; x_gpu_info reads the
# temperature through /dev/vcio. On one core, no temperature checks during a job.
pi0w) HOST=seedsigner; SO="${SO:-$SO_DIR/$SO_NAME}"
      SENSORS="TEMP_CMD='/mnt/data/pq-bench/x-gpu/x_gpu_info temp' INFO_CMD=/mnt/data/pq-bench/x-gpu/x_gpu_info WATCH_S=0 COOL_C=${COOL_C:-50}" ;;
pi02w) HOST=pi02w; SO="${SO:-$SO_DIR/pi02w/$SO_NAME}"; SENSORS="COOL_C=${COOL_C:-50}" ;;
*) echo "unknown board: $BOARD" >&2; exit 2 ;;
esac
on() { ssh -o BatchMode=yes "$HOST" "$@"; }

case "$2" in
deploy)
    plan="$3"
    [ -f "$SO" ] || { echo "no display module at '$SO': set SO_DIR or SO (see the header)" >&2; exit 2; }
    stage="$(mktemp -d)"
    trap 'rm -rf "$stage"' EXIT
    mkdir -p "$stage/lib" "$stage/plans" "$stage/bin"
    cp "$SO" "$stage/lib/$SO_NAME"
    cp "$ROOT/scripts/x_pi_display_queue.py" "$ROOT/scripts/x_pi_display_load.py" "$stage/"
    cp "$plan" "$stage/plans/"
    for b in $(grep -v -e '^#' -e '^$' "$plan" | cut -d'|' -f1 | sort -u | grep -v '^-$'); do
        mkdir -p "$stage/bin/$b"
        cp "$ROOT/harness/linux/build/$b/pq_bench" "$stage/bin/$b/"
    done
    (cd "$stage" && find . -type f ! -name SHA256SUMS -exec sha256sum {} + > SHA256SUMS)
    on "mkdir -p $DIR"
    tar cf - -C "$stage" . | on "cd $DIR && tar xf - && sha256sum -c SHA256SUMS | grep -v ': OK\$'; true"
    ;;
start)
    name="$(basename "$3")"
    on "date -s @$(date +%s) > /dev/null && date -u"
    on "cd $DIR && BOARD=$BOARD $SENSORS nohup python3 x_pi_display_queue.py plans/$name > queue.out 2>&1 < /dev/null &"
    ;;
status)
    name="$(basename "$3")"
    on "cd $DIR && date && wc -l < plans/$name.done && grep -c -v -e '^#' -e '^\$' plans/$name && tail -4 results/queue.log; cat queue.out"
    ;;
fetch)
    out="$ROOT/var/speed-exploration/pi-zero/display-on/$BOARD"
    mkdir -p "$out"
    on "cd $DIR/results && tar cf - \$(ls | grep -v -e '\.partial\$')" | tar xf - -C "$out"
    ls "$out" | wc -l
    ;;
*) echo "deploy, start, status, or fetch" >&2; exit 2 ;;
esac
