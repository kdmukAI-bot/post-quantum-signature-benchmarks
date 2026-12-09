"""Round 5 (elliptic curves) for the report: reads the round's captures, picks the
figure for each level, and builds Table A, Tables 23 to 26b, the round's summary.csv rows,
and the figures quoted in the text. Table A sets the round's figures beside the SPHINCS+
2^40 figures of rounds 2 to 4 (the stateless path of the SHRINCS draft), read from
results/summary.csv, and round 6's figures for the stateful path (round6.py, which fill.py
sets as Round5.round6).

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
  {{r5.tableA}}, {{r5.table23}} ... {{r5.table26b}}  the tables
  {{r5.ms DEV LEVEL OP}}              the table's figure to three significant figures
  {{r5.ms3 DEV OP}}                   the same at level 3 with its unit, for Table 2
  {{r5.range LEVEL OP}}               the smallest and largest of the five boards' figures
  {{r5.times A LEVEL OP / B LEVEL OP}}  the ratio of two figures, two significant figures
  {{r5.lib DEV OP}}                   the library of the level-3 figure
  {{r5.ratios LEVEL OP / LEVEL OP}}   the smallest and largest ratio over the five boards
  {{r5.share OP}}                     the largest share of a hybrid signature's time, over
                                      the five boards, that OP takes (percent)
  {{r5.rpram}}                        the sum of Table 26b's RAM figures, each once (KB)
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


def rp_ram():
    """The RAM (bytes) that the RP2350's fastest builds spend on each part's code and tables."""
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

    def __init__(self, compiled):
        """compiled: the summary.csv rows of the earlier rounds."""
        self.cells, self.files = load()
        check(self.files)
        # Level-3 one-core seconds of the SHRINCS draft's stateless path, by device and op;
        # the latest round that timed the operation supplies the published figure.
        self.shrincs = {}
        for r in sorted(compiled, key=lambda r: r["round"]):
            if (r["scheme"], r["level"], r["safeguards"], r["cores"]) == (
                    "SPHINCS+", "3", "default", "1") and r["value_s"]:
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

    def tableA(self):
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

        group("Signing")
        stateful("SHRINCS, stateful, tree in memory", "signk_u255")
        stateful("SHRINCS, stateful, tree rebuilt", "sign_u255")
        row("SHRINCS, stateless [3]", lambda d: self.shrincs[d, "sign"])
        row("P-521", lambda d: ecc(d, "p521_sign"))
        row("SHRINCS, stateless, + P-521 (sum)", lambda d: self.shrincs[d, "sign"] + ecc(d, "p521_sign"))
        row("secp256k1, for comparison", lambda d: ecc(d, "k1_schnorr_sign"))
        group("Verification")
        stateful("SHRINCS, stateful, largest signature", "verify_last")
        row("SHRINCS, stateless [3]", lambda d: self.shrincs[d, "verify"])
        row("P-521", lambda d: ecc(d, "p521_verify"))
        row("secp256k1, for comparison", lambda d: ecc(d, "k1_schnorr_verify"))
        group("Key generation")
        stateful("SHRINCS, stateful and stateless parts", "keygen_u255")
        row("SHRINCS, stateless part alone [3]", lambda d: self.shrincs[d, "keygen"])
        row("P-521", lambda d: ecc(d, "p521_keygen"))
        row("secp256k1, for comparison", lambda d: ecc(d, "k1_keygen"))
        return "\n".join(out)

    def table23(self):
        devs = list(DEVICES)
        out = ["| Operation | " + " | ".join(DEVICES[d][0] for d in devs) + " |",
               "|---" * (len(devs) + 1) + "|"]

        def row(label, key, lib=False):
            cells = []
            for d in devs:
                c = self.need(d, 3, key)
                cells.append(c.text() + (f" ({LIBS[c.lib][0]})" if lib else ""))
            out.append(f"| {label} | " + " | ".join(cells) + " |")

        out.append("| **secp256k1 (libsecp256k1)** |" + "  |" * len(devs))
        row("Key generation", "k1_keygen")
        row("ECDSA signing", "k1_ecdsa_sign")
        row("Schnorr signing (BIP340)", "k1_schnorr_sign")
        row("ECDSA verification", "k1_ecdsa_verify")
        row("Schnorr verification (BIP340)", "k1_schnorr_verify")
        out.append("| **P-521 (fastest library)** |" + "  |" * len(devs))
        row("Key generation", "p521_keygen", lib=True)
        row("ECDSA signing", "p521_sign", lib=True)
        row("ECDSA verification", "p521_verify", lib=True)
        return "\n".join(out)

    def table24(self):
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

    def table25(self):
        out = ["| Board | secp256k1, mbedTLS, level 1 | P-521, mbedTLS, level 1 | Ratio "
               "| secp256k1, fastest | P-521, fastest | Ratio |", "|---" * 7 + "|"]
        for d, (name, _) in DEVICES.items():
            a, b = self.need(d, 1, "mbed_k1_sign"), self.need(d, 1, "p521_sign")
            c, e = self.need(d, 3, "k1_ecdsa_sign"), self.need(d, 3, "p521_sign")
            out.append(f"| {name} | {a.text()} | {b.text()} | {numfmt.ratio(b.mean / a.mean)} "
                       f"| {c.text()} | {e.text()} | {numfmt.ratio(e.mean / c.mean)} |")
        return "\n".join(out)

    def table26a(self):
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

    def table26b(self):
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
            if name == "ms":
                return self.ms(*args)
            if name == "ms3":
                return f"{self.ms(args[0], 3, args[1])} ms"
            if name == "range":
                return self.range(*args)
            if name == "lib":
                return LIBS[self.need(args[0], 3, args[1]).lib][0]
            if name == "rpram":
                return f"{sum(rp_ram().values()) / 1024:.0f}"
            if name == "share":
                return self.share(*args)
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
