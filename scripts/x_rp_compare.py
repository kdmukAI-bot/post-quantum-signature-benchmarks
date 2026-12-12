#!/usr/bin/env python3
"""Speed exploration on the RP2350: compare benchmark logs against a reference log.

    x_rp_compare.py <reference log> <log> [<log> ...]

For every op in each log: run count, mean and spread of wall_s, how many runs verified,
and how many outputs (out_sha256, the SHA-256 of the signature or key) equal the
reference log's output for the same op and run index. An output that differs, or a run
that did not verify, is listed. Exit status 1 if any output differs or any run failed to
verify.
"""
import csv
import statistics
import sys


def read_rows(path):
    rows = []
    with open(path, newline="") as f:
        lines = [line for line in f if line.strip() and not line.startswith("#")]
    for row in csv.DictReader(lines):
        if row.get("board") != "rp2350":
            continue
        rows.append(row)
    return rows


def main():
    if len(sys.argv) < 3:
        print(__doc__.strip())
        return 2
    ref = dict(((r["op"], r["run"]), r["out_sha256"]) for r in read_rows(sys.argv[1]))
    status = 0
    for path in sys.argv[2:]:
        rows = read_rows(path)
        print(path)
        ops = []
        for r in rows:
            if r["op"] not in ops:
                ops.append(r["op"])
        for op in ops:
            mine = [r for r in rows if r["op"] == op]
            walls = [float(r["wall_s"]) for r in mine]
            verified = sum(1 for r in mine if r["verified"] == "1")
            compared = [r for r in mine if (op, r["run"]) in ref]
            same = sum(1 for r in compared if ref[(op, r["run"])] == r["out_sha256"])
            print(
                f"  {op:22s} n={len(mine):3d} mean={statistics.mean(walls):.6f} s"
                f" min={min(walls):.6f} max={max(walls):.6f} verified={verified}/{len(mine)}"
                f" same_as_ref={same}/{len(compared)}"
                f" stack={max(int(r['stack_peak_bytes']) for r in mine)}"
                f" heap_peak={max(int(r['heap_peak_bytes']) for r in mine)}"
            )
            for r in compared:
                if ref[(op, r["run"])] != r["out_sha256"]:
                    print(f"    DIFFERENT output: run {r['run']}")
                    status = 1
            if verified != len(mine):
                print("    NOT VERIFIED: runs "
                      + " ".join(r["run"] for r in mine if r["verified"] != "1"))
                status = 1
    return status


if __name__ == "__main__":
    sys.exit(main())
