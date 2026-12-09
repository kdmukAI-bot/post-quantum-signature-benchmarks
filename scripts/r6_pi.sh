#!/usr/bin/env bash
# Round 6 on the Pi Zero W and the Pi Zero 2 W: copy the builds, run the queue, and fetch
# the results.
#
#   r6_pi.sh <pi0w|pi02w> <deploy|start|status|fetch>
#
# deploy copies every build named in scripts/r6_plans/<board>.plan, the level-1 build's
# compress_bench (the queue's clock check), the queue script, and the plan to
# /mnt/data/pq-bench/r6, and compares the SHA-256 of every file on both sides. start runs
# the queue under nohup. fetch copies results/ into results/raw/<board>/r6/, except lines
# in progress, and never overwrites a file that exists (the queue log gets a new name each
# time, and clock_checks.txt, which only grows, is copied whole). The boards have no SFTP
# server, so files go over ssh as a tar stream. They have no real-time clock either: check
# "date" on the board before starting.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BOARD="$1"
DIR=/mnt/data/pq-bench/r6
case "$BOARD" in
pi0w) HOST=seedsigner ARCH=armv6 ;;
pi02w) HOST=pi02w ARCH=pi02w ;;
*) echo "unknown board: $BOARD" >&2; exit 2 ;;
esac
on() { ssh -o BatchMode=yes "$HOST" "$@"; }

case "$2" in
deploy)
    stage="$(mktemp -d)"
    trap 'rm -rf "$stage"' EXIT
    mkdir -p "$stage/bin/clock" "$stage/plans"
    plan="$ROOT/scripts/r6_plans/$BOARD.plan"
    for b in $(grep -v -e '^#' -e '^$' "$plan" | cut -d'|' -f1 | sort -u); do
        mkdir "$stage/bin/$b"
        cp "$ROOT/harness/linux/build/$b/pq_bench" "$stage/bin/$b/"
    done
    cp "$ROOT/harness/linux/build/r6-$ARCH-shrincsB-soft-apidirect-sbip/compress_bench" \
        "$stage/bin/clock/"
    cp "$ROOT/scripts/r6_pi_queue.sh" "$stage/"
    cp "$plan" "$stage/plans/"
    (cd "$stage" && find . -type f ! -name SHA256SUMS -exec sha256sum {} + > SHA256SUMS)
    on "mkdir -p $DIR"
    tar cf - -C "$stage" . | on "cd $DIR && tar xf - && sha256sum -c SHA256SUMS"
    ;;
start)
    on "cd $DIR && BOARD=$BOARD nohup sh ./r6_pi_queue.sh plans/$BOARD.plan > queue.out 2>&1 < /dev/null &"
    ;;
status)
    on "cd $DIR && date && cat plans/$BOARD.plan.done | wc -l && grep -c '^r6' plans/$BOARD.plan && tail -2 results/queue.log; cat queue.out"
    ;;
fetch)
    out="$ROOT/results/raw/$BOARD/r6"
    mkdir -p "$out"
    on "cd $DIR/results && tar cf - \$(ls | grep -v -e '\.partial\$' -e '^queue.log\$' -e '^clock_checks')" \
        | tar xf - -C "$out" --skip-old-files
    on "cat $DIR/results/queue.log" > "$out/queue-$(date +%Y%m%d_%H%M%S).log"
    on "cat $DIR/results/clock_checks.txt" > "$out/clock_checks.txt"
    ls "$out" | wc -l
    ;;
*) echo "deploy, start, status, or fetch" >&2; exit 2 ;;
esac
