"""Round 7 (optimized code) for the report: reads the round's captures, checks every
signature, and builds Tables 1b and 1c, the optimized row of Table 11, Tables 8 to 10,
the round's summary.csv rows, and the figures quoted in the text.

Optimized code changes the signing code itself (sections 3 and 4.3 of the report). Its
figures are kept apart from the levels, which time Blockstream's scheme code as
published.

Captures (results/raw/r7/<device>/):
  pi02w, pi0w   the benchmark harness's CSVs (one row per run)
  esp32s3, rp2350   the benchmark harness's logs (the same rows, among # lines)
  esp32p4   the same logs, and the prototype application's timing output:
            *boots*.txt (time_boots.py, one signature per boot and screen) and p521-*.log
            (time_p521.py, the median of 5 runs per boot and screen)
  Signing comes from the captures of the builds named x15, xg, x-final1-tl, x-final2-tl,
  x-rp-best1, and x-rp-best2; key generation and the stateful operations (KEYS), from
  those of scripts/r7_build_all.sh's r7 builds, which add the optimized stateful code. The
  ESP32-P4's r7 builds, which run the prototype's signing code, give all of these.
  pi0w/pi0w-prototype-app-timing.log   the prototype application on the Pi Zero
            (pi_timing.py: three processes, three runs of each case in each)
  host-ref-sphincs40_sign.csv   the unmodified code's signatures for inputs 0 to 99
  results/raw/r6/reference.csv  (round 6) the same code's outputs for KEYS, inputs 0 to 99

Conditions (the cond argument of the placeholders):
  one   one core, no display
  all   all of the board's cores, otherwise as "one"
  gpu   Pi Zero: the WOTS+ chains and FORS leaves on the VideoCore IV GPU, no display
  bar   the setup SeedSigner would ship: all cores (on the Pi Zero, the GPU) while a live
        progress bar is drawn about 10 times a second. Pi Zero 2 W, Pi Zero, ESP32-P4.
  top   "bar" where a board has it, otherwise "all": each board's headline figure
  appstill   the prototype application on a still screen: the Pi Zero with the GPU, the
             ESP32-P4 on two cores

Placeholders filled in draft_template.md (DEV a key of round5.DEVICES):
  {{r7.table1b}}, {{r7.table1c}}, {{r7.table8}} ... {{r7.table10}}   the tables
  {{r7.row}}                    Table 11's optimized row
  {{r7.overview}}, {{r7.path DEV}}   section 3's tables: each board's first and last
                                step, and one board's steps from level 1 to its
                                headline setup
  {{r7.gain DEV}}, {{r7.gains}}    a board's last step over its first, and the smallest
                                and largest of these over the boards
  {{r7.s DEV COND}}             a signing time in seconds, three significant figures
  {{r7.range COND}}             the smallest and largest of the boards' figures
  {{r7.speedups}}               level 3 over optimized code on one core, the smallest
                                and largest over the boards, two significant figures
  {{r7.faster DEV COND / WALLET}}  the wallet's published time over the board's
  {{r7.wallets}}                the Blockstream wallets' range of signing times, seconds
  {{r7.w WALLET}}               one wallet's published signing time, seconds
  {{r7.l3range}}                the boards' level-3 one-core range, seconds
  {{r7.v DEV COND OP}}, {{r7.ms DEV COND OP}}   any figure, in seconds or milliseconds
  {{r7.l3 DEV OP}}              the level-3 one-core stateless figure (OP sign or keygen)
  {{r7.ratio DEV COND / DEV COND}}
                                the ratio of two signing times, two significant figures
  {{r7.checked sl|keys|p521}}   the number of outputs checked against the reference:
                                stateless signatures, KEYS outputs, or P-521 outputs
  {{r7.fast DEV OP}}            OP's figure on all cores (the Pi Zero: with the GPU), s
  {{r7.fastrange OP}}           the boards' smallest and largest of these, ms
  {{r7.buildgap}}               optimized code: building the u255 tree against signing with
                                it rebuilt, the largest difference, percent
  {{r7.layout}}                 the r7 builds' signing against the signing captures, the
                                largest difference, percent
"""
import csv
import glob
import math
import os
import re
import statistics
import sys
from pathlib import Path

import numfmt
from round5 import DEVICES, seconds, typical
from round6 import BLOCKSTREAM, COINKITE, wallet_signing

ROOT = Path(__file__).resolve().parents[2]
RAW = ROOT / "results" / "raw" / "r7"
R5 = ROOT / "results" / "raw" / "r5"
CLOCK_MHZ = {"pi02w": 1000, "pi0w": 1000, "esp32p4": 400, "esp32s3": 240, "rp2350": 150}
# SHA-256 compressions per stateless signature: the SHRINCS draft's own count, and the
# same less the top tree's 512 leaves (35 secret values, 525 chain steps, and 10
# compressions of the WOTS+ public key each), which optimized code keeps from key
# generation.
HASHES = 1707229
HASHES_KEPT = HASHES - 512 * (35 + 525 + 10)
BAR_BOARDS = ["pi02w", "pi0w", "esp32p4"]
SIGN = ("sphincs40_sign",)
# Key generation (the stateless part alone, and both parts with the u255 tree), building
# the u255 tree to keep it, and stateful signing with the tree rebuilt.
KEYS = ("sphincs40_keygen", "sbip_keygen_u255", "sbip_tree_u255", "sbip_sign_u255")


class Cell:
    """One figure: its values (seconds), what they are, and where they came from."""

    def __init__(self, values, statistic, source, cpu=None, n=None):
        self.values = values
        self.statistic = statistic  # "mean", or "median" for the prototype's figures
        self.source = source
        self.cpu = cpu or []
        self.n = n or len(values)

    @property
    def value(self):
        return (statistics.median(self.values) if self.statistic == "median" else
                statistics.mean(self.values))


def harness_rows(path):
    """The run rows of a harness CSV or log: board, build, op, swn, run, wall_s, cpu_s,
    out_bytes, out_sha256, verified, ... (the # lines and the header left out)."""
    rows = []
    with open(path, errors="replace") as f:
        for line in f:
            p = line.rstrip("\n").split(",")
            if len(p) >= 10 and p[4].isdigit():
                rows.append(dict(op=p[2], run=int(p[4]), wall=float(p[5]),
                                 cpu=float(p[6]) if p[6] else None, sha=p[8],
                                 verified=p[9]))
    return rows


def one(pattern):
    found = sorted(glob.glob(str(RAW / pattern)))
    if not found:
        sys.exit(f"round 7: no capture matches {pattern}")
    return found


def prototype_lines(path, label):
    """The values (seconds) of an ESP32-P4 prototype line, one per boot, from
    time_boots.py ("#INFO still 1378 ms ...") or time_p521.py ("#INFO still sign_kp
    median 53.3 ms ...")."""
    vals = []
    for line in Path(path).read_text().splitlines():
        m = re.match(rf"#INFO {label.replace(' ', r'\s+')}\s+(?:median\s+)?([\d.]+) ms", line)
        if m:
            vals.append(float(m.group(1)) / 1e3)
    if not vals:
        sys.exit(f"round 7: no '{label}' line in {path}")
    return vals


def load():
    """{(device, cond, op): Cell}, the output checks: {capture: (equal, total)}, and the r7
    builds' own signing cells, {(device, cond): Cell} (see layout())."""
    ref = dict((("sphincs40_sign", r["run"]), r["sha"])
               for r in harness_rows(RAW / "host-ref-sphincs40_sign.csv"))
    ref.update(((r["op"], r["run"]), r["sha"])
               for r in harness_rows(ROOT / "results" / "raw" / "r6" / "reference.csv")
               if r["op"] in KEYS)
    cells, checks, rebuilt = {}, {}, {}

    def harness(dev, cond, pattern, ops, into=None):
        """Each of ops in the captures matching pattern, every output checked against
        the unmodified code's for the same input; signatures must also verify."""
        rows = [r for p in one(f"{dev}/{pattern}") for r in harness_rows(p)]
        for op in ops:
            found = [r for r in rows if r["op"] == op]
            if not found:
                sys.exit(f"round 7: no {op} rows in {dev}/{pattern}")
            ok = sum(1 for r in found if ref.get((op, r["run"])) == r["sha"]
                     and ("_sign" not in op or r["verified"] == "1"))
            checks[f"{dev}/{pattern} {op}"] = (ok, len(found))
            (cells if into is None else into)[dev, cond, op] = Cell(
                [r["wall"] for r in found], "mean", pattern,
                cpu=[r["cpu"] for r in found if r["cpu"] is not None])

    harness("pi02w", "one", "pi02w-x15-*-X_THREADS1-*.csv", SIGN)
    harness("pi02w", "all", "pi02w-x15-*-X_THREADS4-*.csv", SIGN)
    harness("pi02w", "bar", "*-t4-bar-100-*.csv", SIGN)
    harness("pi02w", "one", "pi02w-r7-*-X_THREADS1-*.csv", KEYS)
    harness("pi02w", "all", "pi02w-r7-*-X_THREADS4-*.csv", KEYS)
    harness("pi0w", "one", "pi0w-x15-*-X_THREADS1-*.csv", SIGN)
    harness("pi0w", "gpu", "pi0w-gpu-*.csv", SIGN)
    harness("pi0w", "one", "pi0w-r7-*-chainarm-s*.csv", KEYS)
    harness("pi0w", "gpu", "pi0w-r7-*-chainarm-xgpu-*.csv", KEYS)
    harness("esp32s3", "one", "s3-x-final1-tl-*.log", SIGN)
    harness("esp32s3", "all", "s3-x-final2-tl-*.log", SIGN)
    harness("esp32s3", "one", "s3-r7-sl1-sbipu-*.log", KEYS)
    harness("esp32s3", "all", "s3-r7-sl2-sbipu-*.log", KEYS)
    harness("rp2350", "one", "rp2350-x-rp-best1-*.log", SIGN)
    harness("rp2350", "all", "rp2350-x-rp-best2-*.log", SIGN)
    harness("rp2350", "one", "rp2350-r7-sl1-sbipu-*.log", KEYS)
    harness("rp2350", "all", "rp2350-r7-sl2-sbipu-*.log", KEYS)
    # The ESP32-P4 has no earlier harness build: its r7 builds give every figure.
    harness("esp32p4", "one", "p4-r7-sl1-spxk-*.log", SIGN)
    harness("esp32p4", "all", "p4-r7-sl2-spxk-*.log", SIGN)
    harness("esp32p4", "one", "p4-r7-sl1-sbipu-*.log", KEYS)
    harness("esp32p4", "all", "p4-r7-sl2-sbipu-*.log", KEYS)
    # The r7 builds sign too: their signatures are checked, and their times set against
    # the signing captures' (layout()). The Pi Zero's ARM build is left out, as its
    # signing capture ran on another kernel [56].
    for dev, cond, pattern in (
            ("pi02w", "one", "pi02w-r7-*-X_THREADS1-*.csv"),
            ("pi02w", "all", "pi02w-r7-*-X_THREADS4-*.csv"),
            ("pi0w", "gpu", "pi0w-r7-*-chainarm-xgpu-*.csv"),
            ("esp32s3", "one", "s3-r7-sl1-spxk-*.log"),
            ("esp32s3", "all", "s3-r7-sl2-spxk-*.log"),
            ("rp2350", "one", "rp2350-r7-sl1-sbipsl-*.log"),
            ("rp2350", "all", "rp2350-r7-sl2-sbipsl-*.log")):
        harness(dev, cond, pattern, SIGN, into=rebuilt)

    # The prototype application on the Pi Zero: SHRINCS on the GPU under the live bar.
    app = one("pi0w/pi0w-prototype-app-timing.log")[0]
    vals = [float(m.group(1)) / 1e3 for m in re.finditer(
        r"^\s+shrincs-bar-gpu\s+([\d.]+) ms", Path(app).read_text(), re.M)]
    cells["pi0w", "bar", "sphincs40_sign"] = Cell(vals, "mean", os.path.basename(app))
    vals = [float(m.group(1)) / 1e3 for m in re.finditer(
        r"^\s+shrincs-still-gpu\s+([\d.]+) ms", Path(app).read_text(), re.M)]
    cells["pi0w", "appstill", "sphincs40_sign"] = Cell(vals, "mean", os.path.basename(app))

    # The prototype application on the ESP32-P4, whose signing code the harness runs:
    # two cores on a still screen and under the live bar, and its P-521.
    p4 = RAW / "esp32p4"
    cells["esp32p4", "appstill", "sphincs40_sign"] = Cell(
        prototype_lines(p4 / "boots-twocore2.txt", "still"), "mean", "boots-twocore2.txt")
    cells["esp32p4", "bar", "sphincs40_sign"] = Cell(
        prototype_lines(p4 / "bar10-boots.txt", "bar"), "mean", "bar10-boots.txt")
    for cond, name in (("one", "p521-fps1.log"), ("all", "p521-fps2.log")):
        for op, label in (("p521_sign", "still sign_kp"), ("p521_verify", "still verify"),
                          ("p521_pubkey", "still pubkey")):
            cells["esp32p4", cond, op] = Cell(prototype_lines(p4 / name, label), "median", name)

    # P-521 on the ESP32-S3: ECDSA through mbedTLS with optimized arithmetic. Its outputs
    # must equal those of round 5's level-3 mbedTLS build for the same inputs.
    r5 = dict(((r["op"], r["run"]), r["sha"]) for r in
              harness_rows(sorted(glob.glob(str(R5 / "s3-ecc-l3x-b10-ecc-n100-*.log")))[-1]))
    for cond, pattern in (("one", "s3-x-ecc-final3-*.log"), ("all", "s3-x-ecc-final4-*.log")):
        rows = harness_rows(one(f"esp32s3/{pattern}")[0])
        for op in ("mbedtls_p521_sign", "mbedtls_p521_verify"):
            found = [r for r in rows if r["op"] == op]
            ok = sum(1 for r in found if r5.get((op, r["run"])) == r["sha"])
            checks[f"esp32s3/{pattern} {op}"] = (ok, len(found))
            cells["esp32s3", cond, op.replace("mbedtls_", "")] = Cell(
                [r["wall"] for r in found], "mean", pattern)
    for name, (ok, total) in checks.items():
        if ok != total:
            sys.exit(f"round 7: {name}: {total - ok} of {total} outputs differ from the reference")
    return cells, checks, rebuilt


def three(x):
    return numfmt.rsig(f"{x:.6f}")


def ranked(times):
    """A Table 1 chart's rows, fastest first: device name, then seconds."""
    out = ["| Device | Signing time, s [1] |", "|---|---|"]
    for name, secs in sorted(times.items(), key=lambda kv: kv[1]):
        out.append(f"| {name} | {three(secs)} |")
    return "\n".join(out)


# Section 3's steps: what each level does on each board, for the stateless signing that
# the steps time, short enough for a chart's label; section 2.1's level table has the
# rest.
ESP_STEPS = ("SHA-256 in portable C", "the SHA unit, through ESP-IDF's driver",
             "the SHA unit's registers directly; IRAM; larger caches; -O3")
LEVEL_STEPS = {
    "pi02w": ("SHA-256 in portable C", "OpenSSL's NEON SHA-256 code",
              "a modified copy, called directly; -O3; LTO"),
    "pi0w": ("SHA-256 in portable C", "OpenSSL's ARM assembly",
             "a modified copy that loads whole words; -O3; LTO"),
    "esp32p4": ESP_STEPS,
    "esp32s3": ESP_STEPS,
    "rp2350": ("SHA-256 in portable C", "the accelerator, through the SDK's driver",
               "the accelerator's registers directly; code in SRAM; -O3"),
}
# The last step: each board's headline setup (Table 1b), as "top" picks it.
TOP_STEPS = {
    "pi02w": "Four threads, live progress bar [58]",
    "pi0w": "With the GPU, live progress bar [56] [58]",
    "esp32p4": "Two cores, live progress bar [58]",
    "esp32s3": "Two cores, no display",
    "rp2350": "Two cores, no display",
}


class Round7:
    def __init__(self, shrincs, levels):
        """shrincs: Round5.shrincs, the level-3 one-core stateless figures by (device,
        op). levels: Round5.shrincs_levels, the same at levels 1 to 3 by (device, level,
        op)."""
        self.level3 = shrincs
        self.levels = levels
        self.cells, self.checks, self.rebuilt = load()
        self.wallets = wallet_signing()
        print(f"round 7: {sum(t for _, t in self.checks.values())} outputs checked, all equal "
              "to the reference")

    def get(self, dev, cond, op="sphincs40_sign"):
        if cond == "top":
            cond = "bar" if (dev, "bar", op) in self.cells else "all"
        return self.cells.get((dev, cond, op))

    # Tables

    def table1b(self):
        """Our boards' optimized code, in the setup each would ship with, and the
        COLDCARD."""
        times = dict((name, self.get(d, "top").value) for d, (name, _) in DEVICES.items())
        times.update((name, self.wallets[w]) for w, name in COINKITE.items())
        return ranked(times)

    def table1c(self):
        """Blockstream's tests of four signing devices."""
        return ranked(dict((name, self.wallets[w]) for w, name in BLOCKSTREAM.items()))

    def row(self):
        return " | ".join(seconds(self.get(d, "top").value) for d in DEVICES)

    def table8(self):
        out = ["| Board | Level 3, one core | Optimized, one core | Optimized, all cores | "
               "Optimized, with a live progress bar |", "|---" * 5 + "|"]
        cores = {"pi02w": "four threads", "pi0w": "", "esp32p4": "two cores",
                 "esp32s3": "two cores", "rp2350": "two cores"}
        for d, (name, _) in DEVICES.items():
            if d == "pi0w":
                allc = f"{three(self.get(d, 'gpu').value)} (with the GPU)"
            else:
                allc = f"{three(self.get(d, 'all').value)} ({cores[d]})"
            bar = self.get(d, "bar")
            label = {"esp32p4": f"{name} [52]", "pi0w": f"{name} [56]"}.get(d, name)
            out.append(f"| {label} | {three(self.level3[d, 'sign'])} | "
                       f"{three(self.get(d, 'one').value)} | {allc} | "
                       f"{three(bar.value) if bar else 'n/a'} |")
        return "\n".join(out)

    def table9(self):
        out = ["| Board | Clock | Level 3 | Optimized code |", "|---" * 4 + "|"]
        for d, (name, _) in DEVICES.items():
            mhz = CLOCK_MHZ[d]
            l3 = self.level3[d, "sign"] * mhz * 1e6 / HASHES
            opt = self.get(d, "one").value * mhz * 1e6 / HASHES_KEPT
            clock = "1 GHz" if mhz == 1000 else f"{mhz} MHz"
            out.append(f"| {name} | {clock} | {three(l3)} | {three(opt)} |")
        return "\n".join(out)

    def table10(self):
        def ms(dev, cond, op):
            c = self.get(dev, cond, op)
            if c.statistic == "median" and min(c.values) != max(c.values):
                return " to ".join(f"{v * 1e3:.1f}" for v in (min(c.values), max(c.values)))
            return f"{c.value * 1e3:.1f}" if c.value < 0.1 else f"{c.value * 1e3:.0f}"

        out = ["| Operation | Level 3, one core | Optimized, one core | Optimized, two cores |",
               "|---" * 4 + "|",
               "| **ESP32-S3, ECDSA, benchmark harness (means of 100 runs)** |  |  |  |"]
        for label, op, l3 in (("Signing", "p521_sign", "{{r5.ms esp32s3 3 p521_sign}}"),
                              ("Verification", "p521_verify", "{{r5.ms esp32s3 3 p521_verify}}")):
            out.append(f"| {label} | {l3} | {ms('esp32s3', 'one', op)} | "
                       f"{ms('esp32s3', 'all', op)} |")
        out.append("| **ESP32-P4 prototype, Schnorr signatures over P-521 [53] (medians of 5 "
                   "runs per boot, over 4 boots)** |  |  |  |")
        for label, op in (("Signing, including a verification", "p521_sign"),
                          ("Verification", "p521_verify"),
                          ("Public key from the secret key", "p521_pubkey")):
            out.append(f"| {label} | n/a | {ms('esp32p4', 'one', op)} | "
                       f"{ms('esp32p4', 'all', op)} |")
        return "\n".join(out)

    def steps(self, dev):
        """(label, seconds) for each step of a board's stateless signing: levels 1 to 3
        on one core, then optimized code on one core and in its headline setup."""
        out = [(f"Level {k}: {what}", self.levels[dev, k, "sign"])
               for k, what in enumerate(LEVEL_STEPS[dev], 1)]
        one = {"pi02w": "One thread", "pi0w": "The ARM core alone"}.get(dev, "One core")
        out.append((one, self.get(dev, "one").value))
        out.append((TOP_STEPS[dev], self.get(dev, "top").value))
        return out

    def setup(self, dev):
        """The setup of a board's headline stateless figure, for Tables 2a to 2e."""
        top = TOP_STEPS[dev]
        if dev == "esp32p4":
            top = top.replace(" [58]", " [52] [58]")
        return top[:1].lower() + top[1:]

    def path(self, dev):
        """Section 3: one board's steps, each with its time and its factor over the
        step before."""
        out = ["| Step | Signing time, s | Times as fast as the step before |",
               "|---|---|---|",
               "| **Blockstream's code as published** |  |  |"]
        prev = None
        for k, (label, secs) in enumerate(self.steps(dev)):
            if k == 3:
                out.append("| **Optimized code: the same signatures [54]** |  |  |")
            factor = numfmt.rsig(f"{prev / secs:.6f}", sig=2) if prev else ""
            out.append(f"| {label} | {three(secs)} | {factor} |")
            prev = secs
        return "\n".join(out)

    def overview(self):
        """Section 3: each board's first and last step, linked to its own part."""
        out = ["| Board | Portable C to final, s [58] | Times as<br>fast |", "|---|---|---|"]
        for d, (name, _) in DEVICES.items():
            first, last = self.steps(d)[0][1], self.steps(d)[-1][1]
            anchor = name.lower().replace(" ", "-")
            out.append(f"| [{name}](#{anchor}) | {three(first)} to {three(last)} | "
                       f"{numfmt.rsig(f'{first / last:.6f}', sig=2)} |")
        return "\n".join(out)

    def gain(self, dev):
        """A board's last step over its first, two significant figures."""
        st = self.steps(dev)
        return numfmt.rsig(f"{st[0][1] / st[-1][1]:.6f}", sig=2)

    def gains(self):
        xs = [self.steps(d)[0][1] / self.steps(d)[-1][1] for d in DEVICES]
        return " to ".join(numfmt.rsig(f"{x:.6f}", sig=2) for x in (min(xs), max(xs)))

    # Figures in the text

    def s(self, dev, cond):
        return three(self.get(dev, cond).value)

    def range(self, cond):
        vs = [self.get(d, cond).value for d in DEVICES if self.get(d, cond)]
        return f"{three(min(vs))} to {three(max(vs))}"

    def speedups(self):
        xs = [self.level3[d, "sign"] / self.get(d, "one").value for d in DEVICES]
        return " to ".join(numfmt.rsig(f"{x:.6f}", sig=2) for x in (min(xs), max(xs)))

    def v(self, dev, cond, op):
        return three(self.get(dev, cond, op).value)

    def ms(self, dev, cond, op):
        return three(self.get(dev, cond, op).value * 1e3)

    def l3(self, dev, op):
        return three(self.level3[dev, op])

    def ratio(self, a, b):
        return numfmt.rsig(f"{self.get(*a).value / self.get(*b).value:.6f}", sig=2)

    def checked(self, kind):
        def what(key):
            op = key.split()[-1]
            return "p521" if "p521" in op else "sl" if op == "sphincs40_sign" else "keys"
        return f"{sum(t for k, (_, t) in self.checks.items() if what(k) == kind):,}"

    def fast(self, dev, op):
        """op's cell on all of the board's cores; on the Pi Zero, with its GPU"""
        return self.cells[dev, "gpu" if dev == "pi0w" else "all", op]

    def layout(self):
        """The methods page: the largest difference, in percent rounded up to a tenth,
        between the signing captures and the r7 builds' signing of the same inputs. The
        signing code is the same; the r7 builds add key generation and stateful code,
        which moves where the linker places it."""
        gaps = [abs(c.value / self.cells[dev, cond, op].value - 1)
                for (dev, cond, op), c in self.rebuilt.items()]
        return f"{math.ceil(max(gaps) * 1000) / 10:.1f}"

    def buildgap(self):
        """Building the u255 tree whole, against signing with it rebuilt, with optimized
        code: the largest difference over the boards and setups, in percent, rounded
        up"""
        gaps = [abs(self.cells[d, c, "sbip_tree_u255"].value / sign.value - 1)
                for (d, c, op), sign in self.cells.items() if op == "sbip_sign_u255"]
        return str(math.ceil(max(gaps) * 100))

    def fastrange(self, op):
        """The smallest and largest of the boards' fast() figures for op, in ms"""
        vs = [self.fast(d, op).value * 1e3 for d in DEVICES]
        return f"{three(min(vs))} to {three(max(vs))}"

    def typical_ms(self, op):
        """Table 1a: the geometric mean of the boards' fast() figures for op, in ms"""
        return typical([self.fast(d, op).value * 1e3 for d in DEVICES])

    def fast_row(self, op):
        """Table 11's cells for op on all cores (fast()), in seconds"""
        return [seconds(self.fast(d, op).value) for d in DEVICES]

    def faster(self, dev, cond, wallet):
        return numfmt.rsig(f"{self.wallets[wallet] / self.get(dev, cond).value:.6f}", sig=2)

    def fill(self, text):
        def one_(m):
            name, *args = m.group(1).split()
            if name.startswith("table"):
                return getattr(self, name)()
            if name in ("row", "overview", "gains", "layout", "buildgap"):
                return getattr(self, name)()
            if name in ("path", "gain"):
                return getattr(self, name)(*args)
            if name == "s":
                return self.s(*args)
            if name == "range":
                return self.range(*args)
            if name == "speedups":
                return self.speedups()
            if name == "fastrange":
                return self.fastrange(*args)
            if name == "fast":
                return three(self.fast(*args).value)
            if name in ("v", "ms", "l3", "checked"):
                return getattr(self, name)(*args)
            if name == "ratio":
                cut = args.index("/")
                return self.ratio(args[:cut], args[cut + 1:])
            if name == "faster":
                return self.faster(args[0], args[1], args[3])
            if name == "w":
                return three(self.wallets[args[0]])
            if name == "l3range":
                ts = [self.level3[d, "sign"] for d in DEVICES]
                return f"{three(min(ts))} to {three(max(ts))}"
            if name == "wallets":
                ts = [self.wallets[w] for w in BLOCKSTREAM]
                return f"{three(min(ts))} to {three(max(ts))}"
            raise ValueError(m.group(0))
        # Table 10 carries round-5 placeholders, so round 7 fills before round 5.
        return re.sub(r"\{\{r7\.([^}]+)\}\}", one_, text)

    # summary.csv

    def summary_rows(self, cols):
        cores = {"one": 1, "all": {"pi02w": 4}, "gpu": 1, "appstill": {"pi0w": 1},
                 "bar": {"pi02w": 4, "pi0w": 1}}
        what = {"one": "one core", "all": "all cores", "gpu": "VideoCore IV GPU",
                "bar": "live progress bar, about 10 frames a second",
                "appstill": "still screen"}
        rows = []
        for (dev, cond, op), c in sorted(self.cells.items(), key=lambda kv: (
                list(DEVICES).index(kv[0][0]), kv[0][1], kv[0][2])):
            n = cores[cond] if isinstance(cores[cond], int) else cores[cond].get(dev, 2)
            p521 = op.startswith("p521")
            app = cond in ("bar", "appstill") and dev != "pi02w" or dev == "esp32p4" and p521
            gpu = "VideoCore IV GPU, " if (dev, cond) == ("pi0w", "appstill") else ""
            sbip = op.startswith("sbip_")
            # The u255 operations as round 6 names them in summary.csv
            kind = op.split("_")[1] if sbip else op.split("_")[-1].replace("sphincs40", "")
            tree = {"sign": "tree-rebuilt; ", "tree": "all-nodes-kept; "}.get(kind, "") if sbip else ""
            row = dict((k, "") for k in cols)
            row.update(
                round="r7", device=dev, level="optimized", safeguards="default",
                family="elliptic-curve" if p521 else "hash-based",
                scheme=(("Schnorr (P-521)" if dev == "esp32p4" else "ECDSA") if p521 else
                        "SHRINCS (draft)" if sbip else "SPHINCS+"),
                parameter_set="P-521" if p521 else "U255" if sbip else "2^40",
                implementation="seedsigner-p2mr-prototype" if app else "this repository",
                operation=kind,
                variant=f"{tree}{gpu}{what[cond]}; {c.source}", cores=n, n=c.n,
                inputs="prototype" if app else ("0-99" if c.n >= 100 else "0-9"),
                statistic=c.statistic, value_s=f"{c.value:.6f}",
                mean_s=f"{statistics.mean(c.values):.6f}",
                median_s=f"{statistics.median(c.values):.6f}",
                min_s=f"{min(c.values):.6f}", max_s=f"{max(c.values):.6f}",
                sd_s=f"{statistics.stdev(c.values):.6f}" if len(c.values) > 1 else "",
                cpu_mean_s=f"{statistics.mean(c.cpu):.6f}" if c.cpu else "",
                verified="all" if "_sign" in op else "n/a",
                matches_host="n/a" if app else "yes")
            rows.append(row)
        return rows
