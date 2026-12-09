#!/usr/bin/env python3
"""
Round 6 correctness check: every row of every capture must have the same output as the host
build for the same operation and run, and must not report a failed verification.

    check_sbip.py --reference results/raw/r6/reference.csv CAPTURE [CAPTURE ...]

The reference is the file that scripts/check_shrincs_draft.py --write-reference saves, after
it has compared the host build with the SHRINCS draft's own code byte for byte. CAPTURE is
an ESP32 or RP2350 log or a Pi CSV. The grind column (the WOTS+C counter) must match too.
Exit status 0 only if every row passes.
"""
import argparse
import collections
import sys

COLS = ("board", "build", "op", "swn", "run", "wall_s", "cpu_s", "out_bytes", "out_sha256",
        "verified", "stack", "heap", "heap_min_free", "grind")


def read_rows(path):
    with open(path, errors="replace") as f:
        for line in f:
            parts = line.strip().split(",")
            if len(parts) == len(COLS) and parts[0] != "board" and not line.startswith("#"):
                yield dict(zip(COLS, parts))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--reference", required=True)
    parser.add_argument("captures", nargs="+")
    args = parser.parse_args()

    expected = dict(((r["op"], r["run"]), r) for r in read_rows(args.reference))
    counts = collections.Counter()
    bad = 0
    for path in args.captures:
        rows = list(read_rows(path))
        if not rows:
            print(f"no rows: {path}")
            bad += 1
        for r in rows:
            ref = expected.get((r["op"], r["run"]))
            same = ref and all(r[c] == ref[c] for c in ("out_bytes", "out_sha256", "verified", "grind"))
            if not same or r["verified"] == "0":
                bad += 1
                print(f"MISMATCH {path}: {r['op']} run {r['run']} verified={r['verified']}")
            counts[r["board"]] += 1
    total = ", ".join(f"{board} {n}" for board, n in sorted(counts.items()))
    print(f"{'FAILED' if bad else 'OK'}: {sum(counts.values())} rows ({total}), {bad} problems")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
