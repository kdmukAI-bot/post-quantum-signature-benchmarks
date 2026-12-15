"""Round 5 (elliptic curves) for the report: reads the round's captures, picks the figure
for each level, and builds Tables 1a and 1d to 1g (section 1's charts: each signature's
typical signing time, stateful SHRINCS and P-521 signing, and each signature's typical
verification and key generation time), Tables 2a to 2e (each board's fastest signing time
for each of the proposal's signatures), Tables 3, 4a, and 4b (P-521), Table 11, Tables 34
and 35 (secp256k1), the round's summary.csv rows, and the figures quoted in the text.
Table 11 sets the round's figures
beside the SPHINCS+ 2^40 figures of rounds 2 to 4 (the stateless path of the SHRINCS
draft), read from results/summary.csv, and round 6's figures for the stateful path
(round6.py, which fill.py sets as Round5.round6).

Captures:
  results/raw/r5/<p4|s3|rp2350>-[r5-]ecc-<build>-ecc-n100-<time>.log   one per build
  results/raw/<pi0w|pi02w>/r5/<device>-r5-L<level>-...-ecc[-<build>]-<op>-n100-<time>.csv
                                                                        one per operation

Levels (all figures are means of runs 0 to 99, one core):
  1  portable C: mbedTLS with its software big numbers; libsecp256k1 as built by default
  2  platform acceleration: on the ESP32 boards, mbedTLS with the chips' big-number (MPI)
     accelerator; on the Pi boards, the system OpenSSL; none on the RP2350
  3  the fastest of every build of the round for that operation, the level 1 and 2 builds
     included

Placeholders filled in draft_template.md (OP is a key of OPS, DEV a key of DEVICES):
  {{r5.table1a}}, {{r5.table1d}} ... {{r5.table1g}}, {{r5.table3}}, {{r5.table4a}},
  {{r5.table4b}}, {{r5.table11}}, {{r5.table34}}, {{r5.table35}}   the tables
  {{r5.board DEV}}                    Tables 2a to 2e: one board's fastest signing times
  {{r5.ms DEV LEVEL OP}}              the table's figure to three significant figures
  {{r5.ms3 DEV OP}}                   the same at level 3 with its unit, for Table 12
  {{r5.range LEVEL OP}}               the smallest and largest of the five boards' figures
  {{r5.times A LEVEL OP / B LEVEL OP}}  the ratio of two figures, two significant figures
  {{r5.lib DEV OP}}                   the library of the level-3 figure
  {{r5.ratios LEVEL OP / LEVEL OP}}   the smallest and largest ratio over the five boards
  {{r5.t8b DEV OP COND}}              Table 8b's figure, ms: OP sphincs40_keygen,
                                      sbip_keygen_u255, or sbip_sign_u255; COND l3, one,
                                      or all
  {{r5.t8brange OP COND}}             the smallest and largest of those over the boards
  {{r5.t8bfaster OP COND}}            level 3 on one core over COND, smallest and largest
  {{r5.card DEV kg|p521}}             section 3's callout cards (HTML)
  {{r5.share OP}}                     the largest share of a hybrid signature's time, over
                                      the five boards, that OP takes (percent)
  {{r5.rpram}}                        the RAM of SHRINCS and of each library a level-3
                                      figure uses, each once (KB)
  {{r5.rplibs}}                       those libraries, in words
"""
import csv
import glob
import math
import os
import re
import statistics
import subprocess
import sys
from pathlib import Path

import numfmt

ROOT = Path(__file__).resolve().parents[2]
RAW = ROOT / "results" / "raw"
N = 100
# Wall times are printed to 1 microsecond: the print resolution in milliseconds.
RES_MS = 0.001

# Device: name in the tables; capture prefix, or None for the Pi boards.
DEVICES = {
    "pi02w": ("Pi Zero 2 W", None),
    "pi0w": ("Pi Zero", None),
    "esp32p4": ("ESP32-P4", "p4"),
    "esp32s3": ("ESP32-S3", "s3"),
    "rp2350": ("RP2350", "rp2350"),
}
MCUS = ["esp32p4", "esp32s3", "rp2350"]

# Level of each build (builds not listed here are level 3), and builds left out:
LEVEL = {("esp32p4", "l1"): 1, ("esp32p4", "l2"): 2, ("esp32s3", "l1"): 1,
         ("esp32s3", "l2"): 2, ("rp2350", "l1"): 1}
SKIP = set([
    # The wolfSSL jobs' 48 KiB task stack did not fit in internal RAM, so they never ran;
    # l3x-wolf-o3-st32 is the same build with a 32 KiB stack.
    ("esp32s3", "l3x-wolf-o3"),
])

# The RP2350 builds that run all of their code, and read all of their tables, from flash.
RP_FLASH = ["l1", "l3", "l3-w6", "l3-comb2x5", "l3-wolf"]
RP_RAM_CSV = ROOT / "results" / "derived" / "rp2350_ram.csv"  # scripts/rp2350_ram.py

LIBS = {"libsecp": ("libsecp256k1", "libsecp256k1@v0.8.0"),
        "mbedtls": ("mbedTLS", "mbedtls@v3.6.6"),
        "openssl": ("OpenSSL", "openssl@3.4.1"),
        "wolfssl": ("wolfSSL", "wolfssl@v5.9.4-stable")}

# Each operation, as the harness ops that measure it: the libraries timed for it.
OPS = {
    "k1_keygen": ["libsecp_keygen"],
    "k1_ecdsa_sign": ["libsecp_ecdsa_sign"],
    "k1_ecdsa_verify": ["libsecp_ecdsa_verify"],
    "k1_schnorr_sign": ["libsecp_schnorr_sign"],
    "k1_schnorr_verify": ["libsecp_schnorr_verify"],
    "p521_keygen": ["mbedtls_p521_keygen", "openssl_p521_keygen", "wolfssl_p521_keygen"],
    "p521_sign": ["mbedtls_p521_sign", "openssl_p521_sign", "wolfssl_p521_sign"],
    "p521_verify": ["mbedtls_p521_verify", "openssl_p521_verify", "wolfssl_p521_verify"],
    # secp256k1 in the library that also has P-521, for a like-for-like comparison
    "mbed_k1_sign": ["mbedtls_k1_sign"],
    "mbed_k1_verify": ["mbedtls_k1_verify"],
}
# Level 2 exists only where a platform facility computes the operation.
LEVEL2 = {"p521_keygen", "p521_sign", "p521_verify"}



def seconds(x):
    """A duration in seconds as Tables A and 2 show it: three significant figures, in
    milliseconds below one second."""
    return (f"{numfmt.rsig(f'{x:.6f}')} s" if x >= 1 else
            f"{numfmt.rsig(f'{x * 1e3:.6f}')} ms")


def typical(xs):
    """A typical board's figure: the geometric mean of the boards' figures, which no one
    board dominates."""
    return math.exp(sum(math.log(x) for x in xs) / len(xs))


def rp_ram():
    """The RAM (bytes) that the RP2350's fastest builds spend on each part's code and
    tables."""
    with open(RP_RAM_CSV) as f:
        return dict((r["part"], int(r["ram_bytes"])) for r in csv.DictReader(f)
                    if r["part"] != "harness")


class Cell:
    """One operation of one build: its runs and statistics (milliseconds)."""

    def __init__(self, device, build, level, op, rows):
        self.device, self.build, self.level, self.op = device, build, level, op
        self.rows = rows
        self.lib = op.split("_")[0]
        self.wall = [r["wall_s"] * 1e3 for r in rows]
        self.mean = statistics.mean(self.wall)
        self.sd = statistics.stdev(self.wall)

    def text(self):
        return numfmt.num(self.mean, self.sd / N ** 0.5, RES_MS)

    def peak(self, col):
        return max(int(r[col]) for r in self.rows)


def read_rows(path, device):
    rows = {}
    with open(path, errors="replace") as f:
        for line in f:
            if not line.startswith(device + ","):
                continue
            p = next(csv.reader([line.strip()]))
            rows.setdefault(p[2], []).append(dict(
                run=int(p[4]), wall_s=float(p[5]), cpu_s=p[6], verified=p[9],
                stack=p[10], heap=p[11]))
    return rows


def load():
    """Every usable cell of the round: {(device, build, op): Cell}; also the capture files
    read, for the correctness check. Incomplete captures are left out with a notice."""
    cells, files = {}, []
    for dev, (_, short) in DEVICES.items():
        if short is None:
            pat = re.compile(rf"{dev}-r5-L(\d)-shrincsB-openssl-ecc-?(.*?)-?"
                             r"((?:libsecp|mbedtls|openssl|wolfssl)_\w+)-n100-")
            for path in sorted(glob.glob(str(RAW / dev / "r5" / f"{dev}-r5-*.csv"))):
                m = pat.match(os.path.basename(path))
                level, build, op = int(m.group(1)), m.group(2) or f"l{m.group(1)}", m.group(3)
                found = read_rows(path, dev).get(op, [])
                if not usable(found, path):
                    continue
                files.append(path)
                cells[dev, build, op] = Cell(dev, build, level, op, found)
            continue
        latest = {}
        for path in sorted(glob.glob(str(RAW / "r5" / f"{short}-*ecc-*-ecc-n100-*.log"))):
            m = re.match(rf"{short}-(?:r5-)?ecc-(.+?)-ecc-n100-", os.path.basename(path))
            if m and (dev, m.group(1)) not in SKIP:
                latest[m.group(1)] = path
        for build, path in latest.items():
            text = Path(path).read_text(errors="replace")
            if "#done" not in text or re.search(r"^#error", text, re.M):
                print(f"round 5: {os.path.relpath(path, ROOT)} is not complete; left out")
                continue
            files.append(path)
            for op, found in read_rows(path, dev).items():
                if usable(found, path):
                    cells[dev, build, op] = Cell(dev, build, LEVEL.get((dev, build), 3), op,
                                                 found)
    return cells, files


def usable(rows, path):
    if sorted(r["run"] for r in rows) == list(range(N)):
        return True
    print(f"round 5: {os.path.relpath(path, ROOT)} lacks runs 0 to {N - 1}; left out")
    return False


def check(files):
    """The correctness gate: every output equals the host's recomputation."""
    r = subprocess.run([sys.executable, "-I", str(ROOT / "scripts" / "check_ecc.py"), *files],
                       capture_output=True, text=True)
    last = (r.stdout.strip().split("\n") or [""])[-1]
    if r.returncode != 0:
        sys.exit("round 5: check_ecc.py failed:\n" + r.stdout[-2000:] + r.stderr[-2000:])
    print(f"round 5: {len(files)} captures checked: {last}")


class Round5:
    round6 = None
    round7 = None
    round8 = None

    def __init__(self, compiled):
        """compiled: the summary.csv rows of the earlier rounds."""
        self.cells, self.files = load()
        check(self.files)
        # Level-3 one-core seconds of the SHRINCS draft's stateless path, by device and
        # op; the latest round that timed the operation supplies the published figure.
        self.shrincs = {}
        # The same at levels 1 to 3, by device, level, and op, for section 3's steps.
        self.shrincs_levels = {}
        for r in sorted(compiled, key=lambda r: r["round"]):
            if (r["scheme"], r["safeguards"], r["cores"]) == ("SPHINCS+", "default", "1") \
                    and r["level"] in ("1", "2", "3") and r["value_s"]:
                self.shrincs_levels[r["device"], int(r["level"]), r["operation"]] = \
                    float(r["value_s"])
                if r["level"] == "3":
                    self.shrincs[r["device"], r["operation"]] = float(r["value_s"])

    def figure(self, dev, level, key):
        """The cell behind a device's figure for an operation at a level, or None."""
        ops = OPS[key]
        found = [c for (d, _, op), c in self.cells.items() if d == dev and op in ops]
        if level == 2 and key not in LEVEL2:
            return None
        if level in (1, 2):
            found = [c for c in found if c.level == level]
            if level == 1:
                found = [c for c in found if c.lib in ("mbedtls", "libsecp")]
        return min(found, key=lambda c: c.mean) if found else None

    def need(self, dev, level, key):
        c = self.figure(dev, level, key)
        if c is None:
            sys.exit(f"round 5: no figure for {dev} level {level} {key}")
        return c

    # Tables

    def table1a(self):
        """Each signature's typical signing time on our five boards, in ms, as a ranked
        chart: the geometric mean of the boards' times, so that no one board dominates.
        Each signature in its fastest measured setup: SHRINCS stateless signing with
        optimized code (Table 1b), stateful signing with the tree rebuilt with optimized
        code on all cores (Table 11), the others at level 3 on one core, as they were not
        optimized."""
        devs = list(DEVICES)
        ms = {
            "SHRINCS, stateless, optimized code":
                typical([self.round7.get(d, "top").value * 1e3 for d in devs]),
            "SHRINCS, stateful, tree rebuilt, optimized code": self.round7.typical_ms(
                "sbip_sign_u255"),
            "SHRINCS, stateful, tree in memory":
                typical([self.round6.get(d, 3, "signk_u255").value for d in devs]),
            "P-521": typical([self.need(d, 3, "p521_sign").mean for d in devs]),
            "secp256k1, for comparison":
                typical([self.need(d, 3, "k1_schnorr_sign").mean for d in devs]),
        }
        out = ["| Signature | Typical signing time, ms [60] |", "|---|---|"]
        for name, v in sorted(ms.items(), key=lambda kv: kv[1]):
            out.append(f"| {name} | {numfmt.rsig(f'{v:.6f}')} |")
        return "\n".join(out)

    def board(self, dev):
        """Tables 2a to 2e: one board's fastest signing time for each of the proposal's
        signatures, as a ranked chart, with the setup that gave each. SHRINCS stateless
        signing with optimized code in the setup the board would ship with (Table 1b);
        P-521 (ECDSA) with optimized code where it is faster than level 3, which leaves
        out the ESP32-P4 prototype's Schnorr signatures; stateful signing with the tree
        rebuilt with optimized code on all cores (the Pi Zero with its GPU); the rest at
        level 3 on one core, the fastest build of each, as no other code was optimized."""
        r6, r7 = self.round6, self.round7
        l3 = "level 3, one core"
        p521 = [(self.need(dev, 3, "p521_sign").mean / 1e3, f"ECDSA, {l3}")]
        if dev != "esp32p4":
            for cond, cores in (("one", "one core"), ("all", "two cores")):
                c = r7.get(dev, cond, "p521_sign")
                if c:
                    p521.append((c.value, f"ECDSA, optimized code, {cores}"))
        rows = [("SHRINCS, stateless", r7.get(dev, "top").value,
                 f"optimized code, {r7.setup(dev)}"),
                ("SHRINCS, stateful, tree in memory",
                 r6.get(dev, 3, "signk_u255").value / 1e3, l3),
                ("P-521",) + min(p521),
                ("secp256k1, for comparison",
                 self.need(dev, 3, "k1_schnorr_sign").mean / 1e3, f"Schnorr (BIP340), {l3}")]
        rows.append(("SHRINCS, stateful, tree rebuilt", r7.fast(dev, "sbip_sign_u255").value,
                     "optimized code, " + ("with the GPU" if dev == "pi0w" else
                                           "four threads" if dev == "pi02w" else "two cores")))
        out = ["| Signature | Signing time | Setup |", "|---|---|---|"]
        for name, secs, setup in sorted(rows, key=lambda r: r[1]):
            out.append(f"| {name} | {seconds(secs)} | {setup} |")
        return "\n".join(out)

    def table1f(self):
        """Each signature's typical verification time on our five boards, as a ranked
        chart, each in its fastest measured setup as in Table 1a: P-521 with this
        benchmark's own code on all cores (Table 11's optimized-code row), the rest at
        level 3 on one core, as they were not optimized."""
        return self.typical_chart("verification", {
            "SHRINCS, stateful, largest signature": ("r6", "verify_last"),
            "SHRINCS, stateless": ("hbs", "verify"),
            "P-521, optimized code": ("r8", "p521_verify"),
            "secp256k1, for comparison": ("ecc", "k1_schnorr_verify"),
        })

    def table1g(self):
        """Each signature's typical key generation time on our five boards, as a ranked
        chart, each in its fastest measured setup as in Table 1a: SHRINCS with optimized
        code on all cores (Table 11's optimized-code rows), the rest at level 3 on one
        core, as they were not optimized."""
        return self.typical_chart("key generation", {
            "SHRINCS, stateful and stateless parts, optimized code": ("r7", "sbip_keygen_u255"),
            "SHRINCS, stateless part alone, optimized code": ("r7", "sphincs40_keygen"),
            "P-521": ("ecc", "p521_keygen"),
            "secp256k1, for comparison": ("ecc", "k1_keygen"),
        })

    def typical_chart(self, what, rows):
        """A ranked chart of typical times, each with its unit. rows: label -> (source,
        key): r6 for round 6's stateful figures at level 3 (ms), hbs for the stateless
        figures at level 3 (s), ecc for this round's at level 3 (ms), r7 for optimized
        SHRINCS code on all cores (round7.fast, s), r8 for this benchmark's own P-521
        verification on all cores (s)."""
        devs = list(DEVICES)
        secs = dict()
        for label, (src, key) in rows.items():
            if src == "r7":
                xs = [self.round7.fast(d, key).value for d in devs]
            elif src == "r8":
                xs = [(self.round8.get(d, "two") or self.round8.get(d, "one")).value
                      for d in devs]
            elif src == "r6":
                xs = [self.round6.get(d, 3, key).value / 1e3 for d in devs]
            elif src == "hbs":
                xs = [self.shrincs[d, key] for d in devs]
            else:
                xs = [self.need(d, 3, key).mean / 1e3 for d in devs]
            secs[label] = typical(xs)
        out = [f"| Signature | Typical {what} time [61] |", "|---|---|"]
        for label, v in sorted(secs.items(), key=lambda kv: kv[1]):
            out.append(f"| {label} | {seconds(v)} |")
        return "\n".join(out)

    def table1d(self):
        """Stateful SHRINCS signing at level 3, one core, in ms, as a ranked chart in two
        groups: with the key's tree in memory, and with the tree computed again first."""
        out = ["| Device | Signing time, ms |", "|---|---|"]
        for label, op in (("Tree in memory", "signk_u255"), ("Tree rebuilt", "sign_u255")):
            out.append(f"| **{label}** |  |")
            found = dict((DEVICES[d][0], self.round6.get(d, 3, op)) for d in DEVICES)
            for name, c in sorted(found.items(), key=lambda kv: kv[1].value if kv[1] else 1e9):
                out.append(f"| {name} | {numfmt.rsig(f'{c.value:.6f}') if c else 'pending'} |")
        return "\n".join(out)

    def table1e(self):
        """P-521 (ECDSA) signing at level 3, one core, in ms, as a ranked chart."""
        ms = dict((DEVICES[d][0], self.need(d, 3, "p521_sign").mean) for d in DEVICES)
        out = ["| Device | Signing time, ms |", "|---|---|"]
        for name, v in sorted(ms.items(), key=lambda kv: kv[1]):
            out.append(f"| {name} | {numfmt.rsig(f'{v:.6f}')} |")
        return "\n".join(out)

    def table11(self):
        devs = list(DEVICES)
        out = ["| Signature | " + " | ".join(DEVICES[d][0] for d in devs) + " |",
               "|---" * (len(devs) + 1) + "|"]

        def ecc(d, key):
            return self.need(d, 3, key).mean / 1e3

        def row(label, value):
            out.append(f"| {label} | " + " | ".join(seconds(value(d)) for d in devs) + " |")

        def group(label):
            out.append(f"| **{label}** |" + "  |" * len(devs))

        def stateful(label, op):
            out.append(f"| {label} | " + " | ".join(self.round6.rowA(op)) + " |")

        def optimized(label, op):
            if self.round7:
                out.append(f"| {label}, optimized code, all cores [62] | " +
                           " | ".join(self.round7.fast_row(op)) + " |")

        group("Signing")
        stateful("SHRINCS, stateful, tree in memory", "signk_u255")
        stateful("SHRINCS, stateful, tree rebuilt", "sign_u255")
        optimized("SHRINCS, stateful, tree rebuilt", "sbip_sign_u255")
        row("SHRINCS, stateless [3]", lambda d: self.shrincs[d, "sign"])
        if self.round7:
            out.append("| SHRINCS, stateless, optimized code, all cores [58] | "
                       f"{self.round7.row()} |")
        row("P-521", lambda d: ecc(d, "p521_sign"))
        row("SHRINCS, stateless, + P-521 (sum)", lambda d: self.shrincs[d, "sign"] + ecc(d, "p521_sign"))
        row("secp256k1, for comparison", lambda d: ecc(d, "k1_schnorr_sign"))
        group("Verification")
        stateful("SHRINCS, stateful, largest signature", "verify_last")
        row("SHRINCS, stateless [3]", lambda d: self.shrincs[d, "verify"])
        row("P-521", lambda d: ecc(d, "p521_verify"))
        if self.round8:
            out.append(f"| P-521, optimized code, all cores [63] | {self.round8.row()} |")
        row("secp256k1, for comparison", lambda d: ecc(d, "k1_schnorr_verify"))
        group("Key generation")
        stateful("SHRINCS, stateful and stateless parts", "keygen_u255")
        optimized("SHRINCS, stateful and stateless parts", "sbip_keygen_u255")
        row("SHRINCS, stateless part alone [3]", lambda d: self.shrincs[d, "keygen"])
        optimized("SHRINCS, stateless part alone", "sphincs40_keygen")
        row("P-521", lambda d: ecc(d, "p521_keygen"))
        row("secp256k1, for comparison", lambda d: ecc(d, "k1_keygen"))
        return "\n".join(out)

    def table8b(self):
        """Section 4.3: SHRINCS key generation and stateful signing with the tree rebuilt,
        level 3 and optimized code, in ms, each board a column"""
        devs = list(DEVICES)
        out = ["| Operation | " + " | ".join(DEVICES[d][0] for d in devs) + " |",
               "|---" * (len(devs) + 1) + "|"]

        def row(label, op, cond):
            out.append(f"| {label} | "
                       + " | ".join(self.t8b(d, op, cond) for d in devs) + " |")

        for label, op in (
                ("Key generation, stateless part alone", "sphincs40_keygen"),
                ("Key generation, stateful and stateless parts", "sbip_keygen_u255"),
                ("Stateful signing, tree rebuilt", "sbip_sign_u255")):
            out.append(f"| **{label}** |" + "  |" * len(devs))
            row("Level 3, one core", op, "l3")
            row("Optimized code, one core [62]", op, "one")
            row("Optimized code, all cores [62]", op, "all")
        return "\n".join(out)

    T8B_LEVEL3 = {"sphincs40_keygen": ("hbs", "keygen"),
                  "sbip_keygen_u255": ("r6", "keygen_u255"),
                  "sbip_sign_u255": ("r6", "sign_u255")}

    def t8b_s(self, dev, op, cond):
        """Table 8b's figure in seconds: op one of T8B_LEVEL3's keys, cond l3 (level 3,
        one core), one (optimized code, one core), or all (optimized code, all cores; the
        Pi Zero with its GPU)"""
        if cond == "l3":
            src, key = self.T8B_LEVEL3[op]
            if src == "hbs":
                return self.shrincs[dev, key]
            return self.round6.get(dev, 3, key).value / 1e3
        if cond == "one":
            return self.round7.cells[dev, "one", op].value
        if cond == "all":
            return self.round7.fast(dev, op).value
        raise ValueError(cond)

    def t8b(self, dev, op, cond):
        """Table 8b's figure in ms, as the table prints it"""
        return numfmt.rsig(f"{self.t8b_s(dev, op, cond) * 1e3:.6f}")

    def t8brange(self, op, cond):
        """The smallest and largest of the boards' Table 8b figures, ms"""
        vs = sorted(self.t8b_s(d, op, cond) * 1e3 for d in DEVICES)
        return " to ".join(numfmt.rsig(f"{v:.6f}") for v in (vs[0], vs[-1]))

    def t8bfaster(self, op, cond):
        """Level 3 on one core over cond, the smallest and largest over the boards, two
        significant figures"""
        xs = sorted(self.t8b_s(d, op, "l3") / self.t8b_s(d, op, cond) for d in DEVICES)
        return " to ".join(numfmt.rsig(f"{x:.6f}", sig=2) for x in (xs[0], xs[-1]))

    # Section 3's charts of one board's key generation and P-521 verification, under a
    # title naming the board, so that a screenshot of one stands alone.
    KG_ALL = {"pi02w": "four threads", "pi0w": "with the GPU"}

    def level_steps(self, dev, kind):
        """(what, footnote mark, steps) for level_chart, its steps level 1, level 3, and
        optimized code on all cores, each (label, ms)."""
        from round7 import LEVEL_STEPS
        if kind in ("kg", "sf"):
            what, op, r6op = {
                "kg": ("SHRINCS key generation", "sbip_keygen_u255", "keygen_u255"),
                "sf": ("SHRINCS stateful signing", "sbip_sign_u255", "sign_u255")}[kind]
            # The Pis' level-3 steps name a "modified copy" of level 2's code, which these
            # charts leave out.
            l3_what = {"pi02w": "OpenSSL's NEON SHA-256 code, modified; -O3; LTO",
                       "pi0w": "OpenSSL's ARM assembly, modified; -O3; LTO"
                       }.get(dev, LEVEL_STEPS[dev][2])
            alln = self.KG_ALL.get(dev, "two cores")
            return what, "[62]", [
                (f"Level 1: {LEVEL_STEPS[dev][0]}", self.round6.get(dev, 1, r6op).value),
                (f"Level 3: {l3_what}", self.t8b_s(dev, op, "l3") * 1e3),
                (f"Optimized code, {alln}", self.t8b_s(dev, op, "all") * 1e3)]
        threads = dev == "pi02w"
        one = "one thread" if threads else "one core"
        two = "two threads" if threads else "two cores"
        if kind == "p521":
            cond, lab = ("two", two) if self.round8.get(dev, "two") else ("one", one)
            what, op, mark = "P-521 ECDSA verification", "p521_verify", "[63]"
            fast = self.round8.get(dev, cond).value * 1e3
        elif kind == "p521sign":  # the ESP32-S3's optimized signing (Table 10)
            what, op, mark, lab = "P-521 ECDSA signing", "p521_sign", "", two
            fast = self.round7.get(dev, "all", op).value * 1e3
        else:
            raise ValueError(kind)
        c1, c3 = self.need(dev, 1, op), self.need(dev, 3, op)
        return what, mark, [(f"Level 1: {LIBS[c1.lib][0]}, portable C", c1.mean),
                            (f"Level 3: {LIBS[c3.lib][0]}", c3.mean),
                            (f"Optimized code, {lab}", fast)]

    def level_chart(self, dev, kind):
        """{{r5.level_chart DEV kg|sf|p521|p521sign}}: one board's SHRINCS key generation
        or stateful signing with the tree rebuilt (Table 22's and Table 8b's figures),
        P-521 verification (Table 3's and Table 10b's), or the ESP32-S3's P-521 signing
        (Table 3's and Table 10's). A step chart like the stateless one above it: level 1
        (portable C), level 3, and optimized code on all cores, each bar labeled with its
        factor over the one before, under a title that gives level 1 over optimized code:
        "RP2350 optimizations: SHRINCS key generation, 13× improvement"."""
        what, mark, steps = self.level_steps(dev, kind)
        ms = lambda v: numfmt.rsig(f"{v:.6f}")
        gain = numfmt.rsig(f"{steps[0][1] / steps[-1][1]:.6f}", sig=2)
        # "RP2350 optimizations: SHRINCS stateful signing (tree rebuilt), 16× improvement",
        # with a no-break space that keeps "16×" and "improvement" on one line
        qual = " (tree rebuilt)" if kind == "sf" else ""
        title = (f"{DEVICES[dev][0]} optimizations: {what}{qual}, "
                 f"{gain}×&nbsp;improvement" + (f" {mark}" if mark else ""))
        out = [f"**{title}**", "", "| Step | Time, ms | Times as fast as the step before |",
               "|---|---|---|"]
        prev = None
        for name, v in steps:
            factor = numfmt.rsig(f"{prev / v:.6f}", sig=2) if prev else ""
            out.append(f"| {name} | {ms(v)} | {factor} |")
            prev = v
        return "\n".join(out)

    def table34(self):
        devs = list(DEVICES)
        out = ["| Operation | " + " | ".join(DEVICES[d][0] for d in devs) + " |",
               "|---" * (len(devs) + 1) + "|"]

        def row(label, key, lib=False):
            cells = []
            for d in devs:
                c = self.need(d, 3, key)
                cells.append(c.text() + (f" ({LIBS[c.lib][0]})" if lib else ""))
            out.append(f"| {label} | " + " | ".join(cells) + " |")

        row("Key generation", "k1_keygen")
        row("ECDSA signing", "k1_ecdsa_sign")
        row("Schnorr signing (BIP340)", "k1_schnorr_sign")
        row("ECDSA verification", "k1_ecdsa_verify")
        row("Schnorr verification (BIP340)", "k1_schnorr_verify")
        return "\n".join(out)

    def table3(self):
        keys = ["p521_keygen", "p521_sign", "p521_verify"]
        level2 = {"pi02w": "OpenSSL", "pi0w": "OpenSSL",
                  "esp32p4": "mbedTLS with the MPI accelerator",
                  "esp32s3": "mbedTLS with the MPI accelerator"}
        out = ["| Level and library | Key generation | Signing | Verification |",
               "|---|---|---|---|"]
        for d, (name, _) in DEVICES.items():
            out.append(f"| **{name}** |  |  |  |")
            l1 = [self.need(d, 1, k) for k in keys]
            out.append("| Level 1: mbedTLS, portable C | "
                       + " | ".join(c.text() for c in l1) + " |")
            if d in level2:
                out.append(f"| Level 2: {level2[d]} | "
                           + " | ".join(self.need(d, 2, k).text() for k in keys) + " |")
            else:
                out.append("| Level 2: no public-key accelerator | n/a | n/a | n/a |")
            l3 = [self.need(d, 3, k) for k in keys]
            libs = set(c.lib for c in l3)
            if len(libs) == 1:
                label = f"Level 3: {LIBS[l3[0].lib][0]}"
                vals = [c.text() for c in l3]
            else:
                label = "Level 3: fastest library"
                vals = [f"{c.text()} ({LIBS[c.lib][0]})" for c in l3]
            out.append(f"| {label} | " + " | ".join(vals) + " |")
            out.append("| Level 1 ÷ level 3 | " + " | ".join(
                numfmt.ratio(a.mean / b.mean) for a, b in zip(l1, l3)) + " |")
        return "\n".join(out)

    def table35(self):
        out = ["| Board | secp256k1, mbedTLS, level 1 | P-521, mbedTLS, level 1 | Ratio "
               "| secp256k1, fastest | P-521, fastest | Ratio |", "|---" * 7 + "|"]
        for d, (name, _) in DEVICES.items():
            a, b = self.need(d, 1, "mbed_k1_sign"), self.need(d, 1, "p521_sign")
            c, e = self.need(d, 3, "k1_ecdsa_sign"), self.need(d, 3, "p521_sign")
            out.append(f"| {name} | {a.text()} | {b.text()} | {numfmt.ratio(b.mean / a.mean)} "
                       f"| {c.text()} | {e.text()} | {numfmt.ratio(e.mean / c.mean)} |")
        return "\n".join(out)

    def table4a(self):
        heads = [f"{DEVICES[d][0]} {w}" for d in MCUS for w in ("stack", "heap")]
        out = ["| Operation | " + " | ".join(heads) + " |", "|---" * (len(heads) + 1) + "|"]
        for label, key in (("secp256k1 key generation", "k1_keygen"),
                           ("secp256k1 ECDSA signing", "k1_ecdsa_sign"),
                           ("P-521 key generation", "p521_keygen"),
                           ("P-521 ECDSA signing", "p521_sign"),
                           ("P-521 ECDSA verification", "p521_verify")):
            vals = []
            for d in MCUS:
                c = self.need(d, 3, key)
                vals += [f"{c.peak('stack'):,}", f"{c.peak('heap'):,}"]
            out.append(f"| {label} | " + " | ".join(vals) + " |")
        return "\n".join(out)

    def table4b(self):
        """The RP2350 with its code in flash against its fastest builds, and the RAM those
        take for code and tables. SHRINCS: levels 2 and 3."""
        dev = "rp2350"
        ram = rp_ram()
        out = ["| Operation | Code in flash | Fastest build (level 3) | Extra RAM for the "
               "fastest build |", "|---" * 4 + "|"]

        def row(label, slow, fast, part, libs=("", "")):
            out.append(f"| {label} | {seconds(slow)}{libs[0]} | {seconds(fast)}{libs[1]} "
                       f"| {ram[part] / 1024:.0f} KB |")

        for label, op in (("SHRINCS, stateful signing, tree in memory", "signk_u255"),
                          ("SHRINCS, stateful signing, tree rebuilt", "sign_u255")):
            row(label, *(self.round6.get(dev, n, op).value / 1e3 for n in (2, 3)),
                "hash-based")
        row("SHRINCS, stateless signing", self.round6.earlier[dev, "2"],
            self.shrincs[dev, "sign"], "hash-based")
        for label, key in (("P-521 signing", "p521_sign"),
                           ("P-521 verification", "p521_verify"),
                           ("secp256k1 signing (BIP340)", "k1_schnorr_sign")):
            slow = min((self.cells[dev, b, op] for b in RP_FLASH for op in OPS[key]
                        if (dev, b, op) in self.cells), key=lambda c: c.mean)
            fast = self.need(dev, 3, key)
            row(label, slow.mean / 1e3, fast.mean / 1e3, fast.lib,
                [f" ({LIBS[c.lib][0]})" for c in (slow, fast)])
        return "\n".join(out)

    # Figures in the text

    def rpram(self):
        """The RAM (bytes) of the RP2350's level-3 builds' code and tables: SHRINCS and
        each library that a level-3 figure of Table 3 or 34 uses, once; and those
        libraries in words."""
        ram = rp_ram()
        keys = [k for k in OPS if not k.startswith("mbed_")]
        libs = sorted(set(self.need("rp2350", 3, k).lib for k in keys))
        names = [LIBS[lib][0] for lib in libs]
        words = (" and ".join(names) if len(names) < 3 else
                 ", ".join(names[:-1]) + ", and " + names[-1])
        return ram["hash-based"] + sum(ram[lib] for lib in libs), words

    def ms(self, dev, level, key):
        return numfmt.rsig(self.need(dev, int(level), key).text())

    def range(self, level, key):
        cs = [self.need(d, int(level), key) for d in DEVICES]
        lo, hi = min(cs, key=lambda c: c.mean), max(cs, key=lambda c: c.mean)
        return f"{numfmt.rsig(lo.text())} to {numfmt.rsig(hi.text())}"

    def times(self, a, b):
        x = self.need(a[0], int(a[1]), a[2]).mean / self.need(b[0], int(b[1]), b[2]).mean
        return numfmt.rsig(f"{x:.6f}", sig=2)

    def ratios(self, a, b):
        xs = [self.need(d, int(a[0]), a[1]).mean / self.need(d, int(b[0]), b[1]).mean
              for d in DEVICES]
        return " to ".join(numfmt.rsig(f"{x:.6f}", sig=2) for x in (min(xs), max(xs)))

    def share(self, key):
        ecc = dict((d, self.need(d, 3, key).mean / 1e3) for d in DEVICES)
        top = max(ecc[d] / (ecc[d] + self.shrincs[d, "sign"]) for d in DEVICES)
        return numfmt.rsig(f"{top * 100:.6f}", sig=2, mode="ceil")

    def fill(self, text):
        def one(m):
            name, _, rest = m.group(1).partition(" ")
            args = rest.split()
            if name.startswith("table"):
                return getattr(self, name)()
            if name == "board":
                return self.board(*args)
            if name == "ms":
                return self.ms(*args)
            if name == "ms3":
                return f"{self.ms(args[0], 3, args[1])} ms"
            if name == "range":
                return self.range(*args)
            if name == "lib":
                return LIBS[self.need(args[0], 3, args[1]).lib][0]
            if name == "rpram":
                return f"{self.rpram()[0] / 1024:.0f}"
            if name == "rplibs":
                return self.rpram()[1]
            if name == "share":
                return self.share(*args)
            if name in ("t8b", "t8brange", "t8bfaster", "level_chart"):
                return getattr(self, name)(*args)
            if name in ("times", "ratios"):
                cut = args.index("/")
                return getattr(self, name)(args[:cut], args[cut + 1:])
            raise ValueError(m.group(0))
        return re.sub(r"\{\{r5\.([^}]+)\}\}", one, text)

    # summary.csv

    def summary_rows(self, cols):
        curve = {"k1": "secp256k1", "p521": "P-521"}
        rows = []
        for (dev, build, op), c in sorted(self.cells.items(), key=lambda kv: (
                list(DEVICES).index(kv[0][0]), kv[1].level, kv[0][1], kv[0][2])):
            m = re.match(r"(\w+?)_(?:(k1|p521)_)?(?:(ecdsa|schnorr)_)?(keygen|sign|verify)$", op)
            lib, cv, alg, what = m.groups()
            wall = [r["wall_s"] for r in c.rows]
            cpu = [float(r["cpu_s"]) for r in c.rows if r["cpu_s"]]
            row = dict((k, "") for k in cols)
            row.update(
                round="r5", device=dev, level=c.level, safeguards="default",
                family="elliptic-curve",
                scheme="Schnorr (BIP340)" if alg == "schnorr" else "ECDSA",
                parameter_set=curve[cv or "k1"], implementation=LIBS[lib][1],
                operation=what, variant=build, cores=1, n=len(wall), inputs="0-99",
                statistic="mean", value_s=f"{statistics.mean(wall):.6f}",
                mean_s=f"{statistics.mean(wall):.6f}",
                median_s=f"{statistics.median(wall):.6f}", min_s=f"{min(wall):.6f}",
                max_s=f"{max(wall):.6f}", sd_s=f"{statistics.stdev(wall):.6f}",
                cpu_mean_s=f"{statistics.mean(cpu):.6f}" if len(cpu) == len(wall) else "",
                verified="n/a" if what == "keygen" else "all", matches_host="yes")
            if c.rows[0]["stack"]:
                row.update(stack_peak_bytes=c.peak("stack"), heap_peak_bytes=c.peak("heap"),
                           memory_source="timing-run", memory_n=len(wall))
            rows.append(row)
        return rows
