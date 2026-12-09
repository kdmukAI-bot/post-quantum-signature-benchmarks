#!/usr/bin/env bash
# Round 5: copy the Pi Zero W queue results (/mnt/data/pq-bench/r5/results/) into
# results/raw/pi0w/r5/, except lines still in progress (*.partial). A copy of
# scripts/r3_pi_fetch.sh with r3 replaced by r5. Never overwrites a file that already
# exists locally (tar --skip-old-files), so it can be run as often as needed during a
# queue; the queue log (queue.log) is copied as queue-<time>.log each time.
#
#   r5_pi_fetch.sh
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
HOST="${PI_HOST:-seedsigner}"
OUT="$ROOT/results/raw/pi0w/r5"
mkdir -p "$OUT"
ssh -o BatchMode=yes "$HOST" \
    "cd /mnt/data/pq-bench/r5/results && tar cf - \$(ls | grep -v -e '\.partial\$' -e '^queue.log\$')" \
    | tar xf - -C "$OUT" --skip-old-files
ssh -o BatchMode=yes "$HOST" "cat /mnt/data/pq-bench/r5/results/queue.log" \
    > "$OUT/queue-$(date +%Y%m%d_%H%M%S).log" || true
ls -la "$OUT" | tail -5
