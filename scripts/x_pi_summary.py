#!/usr/bin/env python3
"""
Speed exploration: summarize pq_bench result CSVs (wall and CPU time per file) and check
every row against a host reference CSV (same out_sha256 for the same op and run, and
verified=1), as scripts/check_outputs.py does.

Usage: x_pi_summary.py REFERENCE_CSV RESULT_CSV...
"""
import csv
import statistics
import sys


def load(path):
    with open(path, newline="") as f:
        return [r for r in csv.DictReader(f) if r.get("op")]


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        return 2
    ref = {}
    for r in load(sys.argv[1]):
        ref.setdefault((r["op"], int(r["run"])), r["out_sha256"])
    status = 0
    for path in sys.argv[2:]:
        rows = load(path)
        if not rows:
            print(f"{path}: no rows")
            status = 1
            continue
        bad = 0
        for r in rows:
            k = (r["op"], int(r["run"]))
            if k not in ref or ref[k] != r["out_sha256"] or r["verified"] != "1":
                bad += 1
        wall = [float(r["wall_s"]) for r in rows]
        cpu = [float(r["cpu_s"]) for r in rows]
        sd = statistics.stdev(wall) if len(wall) > 1 else 0.0
        check = "match" if not bad else f"{bad} MISMATCH"
        print(
            f"{rows[0]['build']} | {rows[0]['op']} n={len(rows)} | wall mean {statistics.mean(wall):.4f} "
            f"median {statistics.median(wall):.4f} min {min(wall):.4f} max {max(wall):.4f} "
            f"sd {sd:.4f} | cpu mean {statistics.mean(cpu):.4f} | {check}"
        )
        if bad:
            status = 1
    return status


if __name__ == "__main__":
    sys.exit(main())
