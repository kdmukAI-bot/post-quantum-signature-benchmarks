"""Round 8 (optimized verification) for the report: reads the round's captures, checks
every output, and builds Table 10b, Table 11's optimized row for P-521 verification, the
round's summary.csv rows, and the figures quoted in the text.

The round times this benchmark's own ECDSA verification over P-521
(harness/common/ecc/p521_verify.c; ops own_p521_verify and own_p521_verify_dual) on the
keys, messages, and signatures of round 5's mbedtls_p521_verify. Each build also runs
wolfSSL's verification (wolfssl_p521_verify), the code of level 3's figure on every board,
which shows how far the new build's code layout moves level 3's time.

Captures (results/raw/r8/<device>/), from scripts/r8_build_all.sh's builds:
  pi02w, pi0w   the benchmark harness's CSVs (plans in scripts/r8_plans/), one per op
  esp32p4, esp32s3, rp2350   the harness's logs (job set p521v)
  experiments/  builds tried and not used, with their cycle counts; not read here

Conditions:
  one   one core, no display
  two   two cores (own_p521_verify_dual): the base point's multiple on a second core, or
        on the Pi Zero 2 W a second thread; the Pi Zero has one core

Placeholders filled in draft_template.md (DEV a key of round5.DEVICES):
  {{r8.table10b}}         the table
  {{r8.row}}              Table 11's optimized row: two cores, the Pi Zero's one core
  {{r8.ms DEV COND}}      a figure in ms, three significant figures
  {{r8.range COND}}       the smallest and largest of the boards' figures, ms
  {{r8.speedups}}         level 3 over optimized code on one core, the smallest and largest
                          over the boards, two significant figures
  {{r8.dual}}             two cores against one: the smallest and largest saving, percent
  {{r8.layout}}           wolfSSL in these builds against its level-3 figure: the largest
                          difference, percent
  {{r8.checked}}          the number of outputs checked against the host's
"""
import glob
import re
import statistics
import subprocess
import sys
from pathlib import Path

import numfmt
from round5 import DEVICES, seconds

ROOT = Path(__file__).resolve().parents[2]
RAW = ROOT / "results" / "raw" / "r8"
N = 100
OPS = {"one": "own_p521_verify", "two": "own_p521_verify_dual"}
WOLF = "wolfssl_p521_verify"
ONE_CORE = ["pi0w"]  # boards with no second core


def harness_rows(path):
    """The run rows of a harness CSV or log (the # lines and the header left out)."""
    rows = []
    with open(path, errors="replace") as f:
        for line in f:
            p = line.rstrip("\n").split(",")
            if len(p) >= 10 and p[4].isdigit():
                rows.append(dict(op=p[2], run=int(p[4]), wall=float(p[5]),
                                 cpu=float(p[6]) if p[6] else None, verified=p[9]))
    return rows


class Cell:
    """One op on one board: its runs (seconds) and where they came from."""

    def __init__(self, rows, source):
        self.values = [r["wall"] for r in rows]
        self.cpu = [r["cpu"] for r in rows if r["cpu"] is not None]
        self.source = source
        self.value = statistics.mean(self.values)


def load():
    """{(device, op): Cell} and the capture files read."""
    cells, files = {}, []
    for dev in DEVICES:
        paths = sorted(glob.glob(str(RAW / dev / "*")))
        if not paths:
            sys.exit(f"round 8: no captures in {RAW / dev}")
        for path in paths:
            text = Path(path).read_text(errors="replace")
            if re.search(r"^#error", text, re.M):
                sys.exit(f"round 8: {path} reports an error")
            files.append(path)
            by = {}
            for r in harness_rows(path):
                by.setdefault(r["op"], []).append(r)
            for op, rows in by.items():
                if sorted(r["run"] for r in rows) != list(range(N)):
                    sys.exit(f"round 8: {path} {op} lacks runs 0 to {N - 1}")
                if any(r["verified"] != "1" for r in rows):
                    sys.exit(f"round 8: {path} {op}: a run did not verify")
                if (dev, op) in cells:
                    sys.exit(f"round 8: {dev} {op} in two captures")
                cells[dev, op] = Cell(rows, Path(path).name)
        need = [OPS["one"], WOLF] + ([] if dev in ONE_CORE else [OPS["two"]])
        for op in need:
            if (dev, op) not in cells:
                sys.exit(f"round 8: no {op} rows for {dev}")
    return cells, files


def check(files):
    """The correctness gate: every output equals the host's recomputation."""
    r = subprocess.run([sys.executable, "-I", str(ROOT / "scripts" / "check_ecc.py"), *files],
                       capture_output=True, text=True)
    last = (r.stdout.strip().split("\n") or [""])[-1]
    m = re.search(r"(\d+) of (\d+) rows match", last)
    # The round runs only the verification jobs, so check_ecc.py's list of the ops every
    # build shares is not expected to be complete: every row must match, nothing more.
    if not m or m.group(1) != m.group(2):
        sys.exit("round 8: check_ecc.py failed:\n" + r.stdout[-2000:] + r.stderr[-2000:])
    print(f"round 8: {len(files)} captures checked: {m.group(0)}")
    return int(m.group(2))


def three(secs):
    return numfmt.rsig(f"{secs * 1e3:.6f}")


class Round8:
    def __init__(self, round5):
        self.r5 = round5
        self.cells, files = load()
        self.n_checked = check(files)

    def get(self, dev, cond):
        if cond == "two" and dev in ONE_CORE:
            return None
        return self.cells[dev, OPS[cond]]

    def level3(self, dev):
        """Round 5's level-3 cell for P-521 verification (milliseconds)"""
        return self.r5.need(dev, 3, "p521_verify")

    # Tables

    def table10b(self):
        devs = list(DEVICES)
        out = ["| Setup | " + " | ".join(DEVICES[d][0] for d in devs) + " |",
               "|---" * (len(devs) + 1) + "|"]
        libs = set(self.level3(d).lib for d in devs)
        out.append("| Level 3, one core" + (" (wolfSSL)" if libs == {"wolfssl"} else "")
                   + " | " + " | ".join(numfmt.rsig(self.level3(d).text()) for d in devs)
                   + " |")
        for cond, label in (("one", "Optimized code, one core"),
                            ("two", "Optimized code, two cores")):
            out.append(f"| {label} | " + " | ".join(
                three(self.get(d, cond).value) if self.get(d, cond) else "one core only"
                for d in devs) + " |")
        out.append("| Level 3 ÷ optimized code, one core | " + " | ".join(
            numfmt.ratio(self.level3(d).mean / 1e3 / self.get(d, "one").value)
            for d in devs) + " |")
        return "\n".join(out)

    def row(self):
        return " | ".join(seconds((self.get(d, "two") or self.get(d, "one")).value)
                          for d in DEVICES)

    # Figures in the text

    def ms(self, dev, cond):
        return three(self.get(dev, cond).value)

    def range(self, cond):
        vs = [self.get(d, cond).value for d in DEVICES if self.get(d, cond)]
        return f"{three(min(vs))} to {three(max(vs))}"

    def speedups(self):
        xs = [self.level3(d).mean / 1e3 / self.get(d, "one").value for d in DEVICES]
        return " to ".join(numfmt.rsig(f"{x:.6f}", sig=2) for x in (min(xs), max(xs)))

    def dual(self):
        xs = [100 * (1 - self.get(d, "two").value / self.get(d, "one").value)
              for d in DEVICES if self.get(d, "two")]
        return " to ".join(f"{x:.0f}" for x in (min(xs), max(xs)))

    def layout(self):
        xs = [abs(self.cells[d, WOLF].value * 1e3 / self.level3(d).mean - 1) * 100
              for d in DEVICES]
        return numfmt.rsig(f"{max(xs):.6f}", sig=1, mode="ceil")

    def fill(self, text):
        def one_(m):
            name, *args = m.group(1).split()
            if name in ("table10b", "row", "speedups", "dual", "layout"):
                return getattr(self, name)()
            if name in ("ms", "range"):
                return getattr(self, name)(*args)
            if name == "checked":
                return f"{self.n_checked:,}"
            raise ValueError(m.group(0))
        return re.sub(r"\{\{r8\.([^}]+)\}\}", one_, text)

    # summary.csv

    def summary_rows(self, cols):
        rows = []
        for (dev, op), c in sorted(self.cells.items(), key=lambda kv: (
                list(DEVICES).index(kv[0][0]), kv[0][1])):
            own = op.startswith("own_")
            two = op == OPS["two"]
            row = dict((k, "") for k in cols)
            row.update(
                round="r8", device=dev, level="optimized" if own else "3",
                safeguards="default", family="elliptic-curve", scheme="ECDSA",
                parameter_set="P-521",
                implementation="this repository" if own else "wolfssl@v5.9.4-stable",
                operation="verify",
                variant=("two cores" if two else "one core") + "; " + c.source
                + ("" if own else "; level-3 code in the round-8 build"),
                cores=2 if two else 1, n=len(c.values), inputs="0-99", statistic="mean",
                value_s=f"{c.value:.6f}", mean_s=f"{c.value:.6f}",
                median_s=f"{statistics.median(c.values):.6f}",
                min_s=f"{min(c.values):.6f}", max_s=f"{max(c.values):.6f}",
                sd_s=f"{statistics.stdev(c.values):.6f}",
                cpu_mean_s=f"{statistics.mean(c.cpu):.6f}" if len(c.cpu) == len(c.values)
                else "",
                verified="all", matches_host="yes")
            rows.append(row)
        return rows
