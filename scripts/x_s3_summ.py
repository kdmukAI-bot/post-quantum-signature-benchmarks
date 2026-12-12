#!/usr/bin/env python3
"""
Speed exploration on the ESP32-S3: summarize harness/esp-idf logs and check their outputs.

Usage: x_s3_summ.py LOG [LOG ...]

For each log, prints one line per op: the build tag, op, run count, mean, min, and max
wall time, and whether every row's out_sha256 equals the host reference
(results/raw/r6/reference.csv) and reports verified=1. The mbedTLS P-521 ops, absent from
that file, are checked against the outputs of the round-5 ESP32-S3 log in REF_LOGS. Exit
status 1 if any row has no reference, differs from it, or failed verification.
"""
import csv
import statistics
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REFERENCE = ROOT / "results/raw/r6/reference.csv"
REF_LOGS = sorted(ROOT.glob("results/raw/r5/s3-ecc-l3x-b10-ecc-n100-*.log"))


def rows(path):
    with open(path, newline="", errors="replace") as f:
        lines = [ln for ln in f if ln.startswith("board,") or ln.startswith("esp32")]
    return [r for r in csv.DictReader(lines) if r.get("op") and r.get("run")]


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    ref = {}
    for r in rows_ref():
        ref.setdefault((r["op"], int(r["run"])), r["out_sha256"])
    for path in REF_LOGS:
        for r in rows(path):
            if r["op"].startswith("mbedtls_p521_"):
                ref.setdefault((r["op"], int(r["run"])), r["out_sha256"])
    bad = 0
    for path in sys.argv[1:]:
        groups = {}
        for r in rows(path):
            groups.setdefault((r["build"].split()[-1], r["op"]), []).append(r)
        for (tag, op), rs in groups.items():
            t = [float(r["wall_s"]) for r in rs]
            ok = 0
            for r in rs:
                want = ref.get((op, int(r["run"])))
                if want == r["out_sha256"] and r["verified"] == "1":
                    ok += 1
            bad += len(rs) - ok
            print(f"{tag:28s} {op:18s} n={len(rs):2d} mean={statistics.mean(t):.6f} "
                  f"min={min(t):.6f} max={max(t):.6f} match={ok}/{len(rs)}")
    return 1 if bad else 0


FIELDS = ("board,build,op,swn,run,wall_s,cpu_s,out_bytes,out_sha256,verified,"
          "stack_peak_bytes,heap_peak_bytes,heap_min_free_bytes,grind").split(",")


def rows_ref():
    # The reference file has no header line
    with open(REFERENCE, newline="") as f:
        return [r for r in csv.DictReader(f, fieldnames=FIELDS) if r.get("op") != "op"]


if __name__ == "__main__":
    sys.exit(main())
