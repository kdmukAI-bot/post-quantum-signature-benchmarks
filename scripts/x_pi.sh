#!/usr/bin/env bash
# Speed exploration on the Pi Zero W and the Pi Zero 2 W: copy builds and a plan, run the
# queue (scripts/x_pi_queue.sh), and fetch the results. Everything goes to
# /mnt/data/pq-bench/x on the board, never to the published rounds' folders.
#
#   x_pi.sh <pi0w|pi02w> deploy PLAN     copy every build PLAN names (and the first
#                                        one's compress_bench, if it has one, as the
#                                        clock check) plus the plan, and compare SHA-256
#                                        on both sides
#   x_pi.sh <pi0w|pi02w> start PLAN      set the board's date from this machine
#                                        (neither board has a real-time clock), then
#                                        start the queue
#   x_pi.sh <pi0w|pi02w> status PLAN
#   x_pi.sh <pi0w|pi02w> fetch           results into
#                                        var/speed-exploration/pi-zero/<board>/
#
# PLAN is a path to a plan file (format in x_pi_queue.sh); it is copied as plans/<name>.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BOARD="$1"
DIR=/mnt/data/pq-bench/x
case "$BOARD" in
pi0w) HOST=seedsigner ;;
pi02w) HOST=pi02w ;;
*) echo "unknown board: $BOARD" >&2; exit 2 ;;
esac
on() { ssh -o BatchMode=yes "$HOST" "$@"; }

case "$2" in
deploy)
    plan="$3"
    stage="$(mktemp -d)"
    trap 'rm -rf "$stage"' EXIT
    mkdir -p "$stage/bin" "$stage/plans"
    first=""
    for b in $(grep -v -e '^#' -e '^$' "$plan" | cut -d'|' -f1 | sort -u); do
        mkdir "$stage/bin/$b"
        cp "$ROOT/harness/linux/build/$b/pq_bench" "$stage/bin/$b/"
        [ -n "$first" ] || first="$b"
    done
    cb="$ROOT/harness/linux/build/$first/compress_bench"
    if [ -e "$cb" ]; then
        mkdir -p "$stage/bin/clock"
        cp "$cb" "$stage/bin/clock/"
    fi
    cp "$ROOT/scripts/x_pi_queue.sh" "$stage/"
    cp "$plan" "$stage/plans/"
    (cd "$stage" && find . -type f ! -name SHA256SUMS -exec sha256sum {} + > SHA256SUMS)
    on "mkdir -p $DIR"
    tar cf - -C "$stage" . | on "cd $DIR && tar xf - && sha256sum -c SHA256SUMS | grep -v ': OK$'; true"
    ;;
start)
    name="$(basename "$3")"
    on "date -s @$(date +%s) > /dev/null && date -u"
    on "cd $DIR && BOARD=$BOARD nohup sh ./x_pi_queue.sh plans/$name > queue.out 2>&1 < /dev/null &"
    ;;
status)
    name="$(basename "$3")"
    on "cd $DIR && date && wc -l < plans/$name.done && grep -c -v -e '^#' -e '^\$' plans/$name && tail -3 results/queue.log; cat queue.out"
    ;;
fetch)
    out="$ROOT/var/speed-exploration/pi-zero/$BOARD"
    mkdir -p "$out"
    on "cd $DIR/results && tar cf - \$(ls | grep -v -e '\.partial\$')" | tar xf - -C "$out"
    ls "$out" | wc -l
    ;;
*) echo "deploy, start, status, or fetch" >&2; exit 2 ;;
esac
