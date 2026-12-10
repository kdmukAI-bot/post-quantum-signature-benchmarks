"""Round 6 (the current SHRINCS draft) for the report, and Table 1, which compares the
draft's stateless path with hardware wallets.

Table 1 divides the Jade Plus's signing time by each device's: our boards' level-3, one-core
SPHINCS+ 2^40 figures from results/summary.csv, and the wallets' as Blockstream and Coinkite
published them (the files of WALLET_SOURCES in results/published/). Everything else here
comes from the round's captures, one core, for a stateful tree T of TREES:
  results/raw/r6/<p4|s3|rp2350>-r6-L<level>-<job set>-n<n>-<time>.log
  results/raw/<pi0w|pi02w>/r6/<device>-r6-L<level>-<build>-<op>-n<n>-<time>.csv
                                         a build with "-mem-" in its name is a memory build

A figure without a complete capture shows "pending".

Figures are means, except signing with the tree in memory. Its time varies with the number
of WOTS+C counters tried, so the figure is the expected value: a line fitted to time against
attempts, read at the exact expected number of attempts (ATTEMPTS).

Placeholders filled in draft_template.md (DEV is a key of round5.DEVICES or WALLETS; OP is
an op of the harness without its "sbip_" prefix):
  {{r6.table1}}                 the chart's table (drawn by build_pages.py)
  {{r6.table27}} ... {{r6.table30}}   the stateful tables
  {{r6.sl DEV}}                 stateless signing in seconds, two significant figures
  {{r6.slrange boards}}, {{r6.slrange blockstream}}   the smallest and largest of those,
                                over our boards or the wallets Blockstream timed
  {{r6.faster DEV / DEV}}       how many times as fast the first device signs statelessly
  {{r6.row OP}}                 the five boards' level-3 figures as Table 2's cells
  {{r6.range LEVEL OP}}         the smallest and largest of the boards' figures (ms),
                                three significant figures
  {{r6.ratios LEVEL OP / LEVEL OP}}   the smallest and largest ratio over the boards
  {{r6.rows}}                   the number of rows that the correctness check passed
  {{r6.attempts}}, {{r6.sample KIND}}, {{r6.shift}}   footnote 49's figures on the attempts
  {{r6.control DEV LEVEL}}      how far (percent) a whole stateless signature is from the
                                earlier rounds' SPHINCS+ 2^40 figure at that level
  {{r6.sldiff}}                 the largest of those at level 3, over the boards
"""
import csv
import glob
import os
import re
import statistics
import subprocess
import sys
from pathlib import Path

import numfmt
from round5 import DEVICES, MCUS, RES_MS, seconds

ROOT = Path(__file__).resolve().parents[2]
RAW = ROOT / "results" / "raw"
PUBLISHED = ROOT / "results" / "published"
# Column in the CSV: name in the tables.
BLOCKSTREAM = {
    "jade_plus": "Jade Plus",
    "trezor_safe_3": "Trezor Safe 3/5/7",
    "ledger_nano_gen5_splus": "Ledger Nano gen5/S+",
    "bitbox02_nova": "BitBox02 Nova",
}
COINKITE = {"coldcard": "COLDCARD Mk4/Mk5/Q"}
WALLET_SOURCES = (("blockstream_2026-08-19.csv", BLOCKSTREAM),
                  ("coinkite_2026-12-08.csv", COINKITE))
WALLETS = {**BLOCKSTREAM, **COINKITE}
BASE = "jade_plus"

# Tree: name in the tables, number of one-time keys (signatures).
TREES = {
    "u31": ("UXMSS, depth 31", 32),
    "u255": ("UXMSS, depth 255", 256),
    "b8": ("BXMSS, depth 8", 256),
    "b10": ("BXMSS, depth 10", 1024),
    "b12": ("BXMSS, depth 12", 4096),
}
PENDING = "pending"


def node_bytes(tree):
    """The size of every node of a tree below its root, 16 bytes each."""
    return 16 * (2 * TREES[tree][1] - 2)


def expected_attempts(chains=32, w=16, total=240):
    """The mean number of counters tried until a random base-w string sums to the total."""
    ways = [1]
    for _ in range(chains):
        ways = [sum(ways[s - d] for d in range(w) if 0 <= s - d < len(ways))
                for s in range(len(ways) + w - 1)]
    return w ** chains / ways[total]


ATTEMPTS = expected_attempts()


def wallet_signing():
    """The published SPHINCS+ 2^40 signing times (seconds), by wallet."""
    times = dict()
    for name, wallets in WALLET_SOURCES:
        with open(PUBLISHED / name) as f:
            for r in csv.DictReader(line for line in f if not line.startswith("#")):
                if r["op"] == "sphincs40_sign":
                    times.update((w, float(r[w])) for w in wallets)
                    break
            else:
                sys.exit(f"no sphincs40_sign row in {name}")
    return times


def two(x):
    return numfmt.rsig(f"{x:.6f}", sig=2)


class Cell:
    """One operation at one level on one board: its runs and statistics (milliseconds)."""

    def __init__(self, op, rows):
        self.op, self.rows, self.n = op, rows, len(rows)
        self.wall = [r["wall_ms"] for r in rows]
        self.mean = statistics.mean(self.wall)
        self.se = statistics.stdev(self.wall) / self.n ** 0.5
        self.value, self.expected = self.mean, op.startswith("signk_")
        if self.expected:
            self.fit()

    def fit(self):
        """Least squares, time = fixed + attempts x per-attempt, read at ATTEMPTS."""
        x = [r["attempts"] for r in self.rows]
        mx = statistics.mean(x)
        sxx = sum((a - mx) ** 2 for a in x)
        slope = sum((a - mx) * (t - self.mean) for a, t in zip(x, self.wall)) / sxx
        left = [t - self.mean - slope * (a - mx) for a, t in zip(x, self.wall)]
        s2 = sum(e * e for e in left) / (self.n - 2)
        self.slope, self.worst = slope, max(abs(e) for e in left)
        self.value = self.mean + slope * (ATTEMPTS - mx)
        self.se = (s2 * (1 / self.n + (ATTEMPTS - mx) ** 2 / sxx)) ** 0.5

    def text(self):
        return numfmt.num(self.value, self.se, RES_MS)

    def peaks(self):
        """Peak stack and heap (bytes) of the operation itself. Run 0 is left out: it also
        loads the key, untimed, which builds the tree and frees the previous operation's. A
        tree kept in memory is allocated then, so its size is added here."""
        later = [r for r in self.rows if r["run"] > 0]
        kept = node_bytes(self.op.split("_")[1]) if self.op.startswith("signk_") else 0
        return (max(int(r["stack"]) for r in later),
                max(int(r["heap"]) for r in later) + kept)


def read_rows(path, device):
    rows = {}
    with open(path, errors="replace") as f:
        for line in f:
            if not line.startswith(device + ","):
                continue
            p = line.strip().split(",")
            if not p[2].startswith("sbip_"):
                continue
            grind = re.match(r"wots=(\d+)$", p[13])
            rows.setdefault(p[2][5:], []).append(dict(
                run=int(p[4]), wall_ms=float(p[5]) * 1e3, cpu=p[6], bytes=int(p[7]),
                verified=p[9], stack=p[10], heap=p[11],
                attempts=int(grind.group(1)) + 1 if grind else None))
    return rows


def complete(rows, path):
    runs = sorted(r["run"] for r in rows)
    if runs and runs == list(range(len(runs))):
        return True
    print(f"round 6: {os.path.relpath(path, ROOT)} has missing or repeated runs; left out")
    return False


def load():
    """{(device, level, op): Cell} for the timing builds, the same for the memory builds,
    and the files read. The latest complete capture of an operation counts."""
    cells, memory, files = {}, {}, []
    for dev, (_, short) in DEVICES.items():
        if short is None:
            pattern = RAW / dev / "r6" / f"{dev}-r6-L*.csv"
        else:
            pattern = RAW / "r6" / f"{short}-r6-L*.log"
        # The time stamp ends the name, so the latest capture of an operation comes last.
        for path in sorted(glob.glob(str(pattern)), key=lambda p: p[-19:]):
            name = os.path.basename(path)
            level = int(re.search(r"-r6-L(\d)-", name).group(1))
            if short is not None:
                # The console can echo a stray line before the job starts.
                job = Path(path).read_text(errors="replace").partition("#env,")[2]
                if "#done" not in job or re.search(r"^#error", job, re.M):
                    print(f"round 6: {os.path.relpath(path, ROOT)} is not complete; left out")
                    continue
            files.append(path)
            for op, rows in read_rows(path, dev).items():
                if complete(rows, path):
                    to = memory if "-mem-" in name else cells
                    to[dev, level, op] = Cell(op, rows)
    return cells, memory, files


def check(files):
    """The correctness gate: every output equals the host's, which equals the draft's own
    code (scripts/check_shrincs_draft.py). Returns the number of rows."""
    r = subprocess.run([sys.executable, "-I", str(ROOT / "scripts" / "check_sbip.py"),
                        "--reference", str(RAW / "r6" / "reference.csv"), *files],
                       capture_output=True, text=True)
    last = (r.stdout.strip().split("\n") or [""])[-1]
    if r.returncode != 0:
        sys.exit("round 6: check_sbip.py failed:\n" + r.stdout[-2000:] + r.stderr[-2000:])
    print(f"round 6: {len(files)} captures checked: {last}")
    return int(re.search(r"(\d+) rows", last).group(1))


class Round6:
    def __init__(self, shrincs, compiled):
        """shrincs: Round5.shrincs, the boards' stateless figures by (device, operation).
        compiled: the summary.csv rows of rounds 1 to 4."""
        self.earlier = {}
        for r in sorted(compiled, key=lambda r: r["round"]):
            if (r["scheme"], r["operation"], r["safeguards"], r["cores"]) == (
                    "SPHINCS+", "sign", "default", "1") and r["value_s"]:
                self.earlier[r["device"], r["level"]] = float(r["value_s"])
        self.sl = dict((d, shrincs[d, "sign"]) for d in DEVICES)
        self.sl.update(wallet_signing())
        self.cells, self.memory, self.files = load()
        self.checked = check(self.files)
        self.boards = [d for d in DEVICES if any(k[0] == d for k in self.cells)]

    def get(self, dev, level, op):
        """A board's cell, or None if the board has no captures at all."""
        c = self.cells.get((dev, level, op))
        if c is None and dev in self.boards:
            print(f"round 6: no figure for {dev} level {level} {op}")
        return c

    def over_boards(self, level, op):
        found = [self.get(d, int(level), op) for d in self.boards]
        return [c for c in found if c]

    # Tables

    def table1(self):
        names = dict((d, v[0]) for d, v in DEVICES.items())
        names.update(WALLETS)
        base = self.sl[BASE]
        out = [f"| Device | Relative to the {WALLETS[BASE]} [1] |", "|---|---|"]
        for d, t in sorted(self.sl.items(), key=lambda kv: kv[1]):
            if d == BASE:
                out.append(f"| {names[d]} (baseline) | 1.0x |")
            else:
                out.append(f"| {names[d]} | " + (f"+{two(base / t)}x |" if t < base else
                                                 f"−{two(t / base)}x |"))
        return "\n".join(out)

    def rowA(self, op):
        """One operation's cells for Table A (round5.py) and Table 2, at level 3."""
        found = [self.get(d, 3, op) for d in DEVICES]
        return [seconds(c.value / 1e3) if c else PENDING for c in found]

    def table27(self):
        ref = read_rows(RAW / "r6" / "reference.csv", "host")
        out = ["| Tree | Signatures per key | Signature size (bytes) | Tree in memory (bytes) |",
               "|---|---|---|---|"]
        for t, (name, leaves) in TREES.items():
            sizes = [r["bytes"] for r in ref[f"signk_{t}"]]
            if t == "u255":
                sizes = [ref[f"verify_{x}"][0]["bytes"] for x in ("first", "last")]
            size = f"{min(sizes):,}" + (f" to {max(sizes):,}" if max(sizes) > min(sizes) else "")
            out.append(f"| {name} | {leaves:,} | {size} | {node_bytes(t):,} |")
        return "\n".join(out)

    def table28(self):
        out = ["| Operation and tree | " + " | ".join(v[0] for v in DEVICES.values()) + " |",
               "|---" * (len(DEVICES) + 1) + "|"]

        def row(label, op):
            found = [self.get(d, 3, op) for d in DEVICES]
            out.append(f"| {label} | " + " | ".join(c.text() if c else PENDING for c in found)
                       + " |")

        for title, op in (("Signing, tree in memory (expected)", "signk"),
                          ("Signing, tree rebuilt", "sign"),
                          ("Building the tree, all nodes kept", "tree"),
                          ("Key generation, stateful and stateless parts", "keygen")):
            out.append(f"| **{title}** |" + "  |" * len(DEVICES))
            for t, (name, _) in TREES.items():
                row(name, f"{op}_{t}")
        out.append("| **Verification** |" + "  |" * len(DEVICES))
        row("UXMSS, depth 255: first signature, 548 bytes", "verify_first")
        row("UXMSS, depth 255: last signature, 4,619 bytes", "verify_last")
        for t in ("b8", "b10", "b12"):
            row(TREES[t][0], f"verify_{t}")
        return "\n".join(out)

    def table29(self):
        ops = ["signk_u255", "sign_u255", "keygen_u255", "verify_last"]
        out = ["| Level | Signing, tree in memory (expected) | Signing, tree rebuilt "
               "| Key generation | Verification, 4,619 bytes |", "|---" * 5 + "|"]
        for d, (name, _) in DEVICES.items():
            out.append(f"| **{name}** |  |  |  |  |")
            levels = [[self.get(d, level, op) for op in ops] for level in (1, 2, 3)]
            for level, found in enumerate(levels, 1):
                out.append(f"| Level {level} | "
                           + " | ".join(c.text() if c else PENDING for c in found) + " |")
            out.append("| Level 1 ÷ level 3 | " + " | ".join(
                numfmt.ratio(a.value / b.value) if a and b else PENDING
                for a, b in zip(levels[0], levels[2])) + " |")
        return "\n".join(out)

    def table30(self):
        heads = [f"{DEVICES[d][0]} {w}" for d in DEVICES for w in ("stack", "heap")]
        out = ["| Operation | " + " | ".join(heads) + " |", "|---" * (len(heads) + 1) + "|"]
        for label, op in (("Signing, tree in memory", "signk_u255"),
                          ("Signing, tree rebuilt", "sign_u255"),
                          ("Key generation", "keygen_u255"),
                          ("Verification, 4,619 bytes", "verify_last"),
                          ("Stateless signing", "sign_sl")):
            vals = []
            for d in DEVICES:
                c = (self.cells if d in MCUS else self.memory).get((d, 3, op))
                vals += [f"{x:,}" for x in c.peaks()] if c else [PENDING] * 2
            out.append(f"| {label} | " + " | ".join(vals) + " |")
        return "\n".join(out)

    # Figures in the text

    def slrange(self, which):
        ts = [self.sl[d] for d in (DEVICES if which == "boards" else BLOCKSTREAM)]
        return f"{two(min(ts))} to {two(max(ts))}"

    def range(self, level, op):
        vs = [c.value for c in self.over_boards(level, op)]
        return " to ".join(numfmt.rsig(f"{v:.6f}") for v in (min(vs), max(vs)))

    def ratios(self, a, b):
        xs = [x.value / y.value for x, y in zip(self.over_boards(*a), self.over_boards(*b))]
        return " to ".join(two(x) for x in (min(xs), max(xs)))

    def sldiff(self):
        found = [(self.get(d, 3, "sign_sl"), self.sl[d]) for d in self.boards]
        top = max(abs(c.value / 1e3 / sl - 1) for c, sl in found if c)
        return numfmt.rsig(f"{top * 100:.6f}", sig=1, mode="ceil")

    def sample(self, kind):
        """The mean attempts of the messages signed, smallest and largest over the trees."""
        xs = []
        for t in TREES:
            c = self.over_boards(3, f"{kind}_{t}")[0]
            xs.append(statistics.mean(r["attempts"] for r in c.rows))
        return f"{min(xs):.0f} to {max(xs):.0f}"

    def shift(self):
        """The largest change, over boards, levels, and trees, that reading the rebuilt-tree
        rows at ATTEMPTS would make (percent), with the in-memory rows' time per attempt."""
        top = 0
        for (dev, level, op), c in self.cells.items():
            fit = self.cells.get((dev, level, op.replace("sign_", "signk_")))
            if op.startswith("sign_") and op != "sign_sl" and fit:
                off = statistics.mean(r["attempts"] for r in c.rows) - ATTEMPTS
                top = max(top, abs(off * fit.slope) / c.mean)
        return numfmt.rsig(f"{top * 100:.6f}", sig=1, mode="ceil")

    def control(self, dev, level):
        """How far this round's whole stateless signature is from the earlier rounds' figure
        at that level (percent, two significant figures)."""
        c = self.get(dev, int(level), "sign_sl")
        off = abs(c.value / 1e3 / self.earlier[dev, str(level)] - 1) * 100
        return numfmt.rsig(f"{off:.6f}", sig=2, mode="ceil")

    def fill(self, text):
        def one(m):
            name, *args = m.group(1).split()
            if name.startswith("table") or name in ("sldiff", "shift"):
                return getattr(self, name)()
            if name == "row":
                return " | ".join(self.rowA(args[0]))
            if name == "control":
                return self.control(*args)
            if name == "sample":
                return self.sample(*args)
            if name == "attempts":
                return f"{ATTEMPTS:.1f}"
            if name == "rows":
                return f"{self.checked:,}"
            if name == "sl":
                return two(self.sl[args[0]])
            if name == "slrange":
                return self.slrange(*args)
            if name == "faster":
                return two(self.sl[args[2]] / self.sl[args[0]])
            if name == "range":
                return self.range(*args)
            if name == "ratios":
                cut = args.index("/")
                return self.ratios(args[:cut], args[cut + 1:])
            raise ValueError(m.group(0))
        return re.sub(r"\{\{r6\.([^}]+)\}\}", one, text)

    # summary.csv

    def summary_rows(self, cols):
        rows = []
        kinds = {"signk": ("sign", "tree-in-memory"), "sign": ("sign", "tree-rebuilt"),
                 "tree": ("tree", "all-nodes-kept"), "keygen": ("keygen", ""),
                 "verify": ("verify", "")}
        for dev in self.boards:
            for level in (1, 2, 3):
                for (d, lv, op), c in sorted(self.cells.items()):
                    if (d, lv) != (dev, level):
                        continue
                    kind, tree = op.split("_")
                    what, variant = kinds[kind]
                    if tree in ("first", "last"):
                        tree, variant = "u255", f"{tree}-signature"
                    if tree == "sl":
                        variant = "stateless"
                    s = [t / 1e3 for t in c.wall]
                    cpu = [float(r["cpu"]) for r in c.rows if r["cpu"]]
                    row = dict((k, "") for k in cols)
                    row.update(
                        round="r6", device=dev, level=level, safeguards="default",
                        family="hash-based", scheme="SHRINCS (draft)",
                        parameter_set="stateless" if tree == "sl" else tree.upper(),
                        implementation="slhdsa-c in jade-hbs@f5c90a5e" if tree == "sl" else
                        "shrincs_sf.c (shrincs-bip@e03720b)",
                        operation=what, variant=variant, cores=1, n=c.n,
                        inputs=f"0-{c.n - 1}",
                        statistic="expected" if c.expected else "mean",
                        value_s=f"{c.value / 1e3:.6f}", mean_s=f"{statistics.mean(s):.6f}",
                        median_s=f"{statistics.median(s):.6f}", min_s=f"{min(s):.6f}",
                        max_s=f"{max(s):.6f}", sd_s=f"{statistics.stdev(s):.6f}",
                        cpu_mean_s=f"{statistics.mean(cpu):.6f}" if len(cpu) == c.n else "",
                        verified="all" if c.rows[0]["verified"] == "1" else "n/a",
                        matches_host="yes")
                    if c.expected:
                        row.update(expected_s=f"{c.value / 1e3:.6f}",
                                   expected_se_s=f"{c.se / 1e3:.2g}",
                                   fit_model="shrincs draft stateful: time = fixed + k x wots "
                                             "attempts",
                                   fit_e=f"{ATTEMPTS:.3f}",
                                   fit_max_residual_s=f"{c.worst / 1e3:.6f}")
                    m = c if dev in MCUS else self.memory.get((dev, level, op))
                    if m:
                        stack, heap = m.peaks()
                        row.update(stack_peak_bytes=stack, heap_peak_bytes=heap,
                                   memory_source="timing-run" if m is c else "memory-build",
                                   memory_n=m.n - 1)
                    rows.append(row)
        return rows
