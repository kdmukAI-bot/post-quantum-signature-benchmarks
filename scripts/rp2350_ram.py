#!/usr/bin/env python3
"""
The RAM that the RP2350's fastest builds spend on code and tables, beyond the builds that
run from flash. Reads the finished builds in harness/pico/build/ and writes
results/derived/rp2350_ram.csv, which scripts/report/round5.py reads for Table 26b.

    rp2350_ram.py

Hash-based code: the static RAM of build-r6-L3, less that of build-r6-L2, both without
the FreeRTOS heap. Elliptic curves: build-r5-ecc-l3-sram-code-wolf-o3-wtab is
build-r5-ecc-l3-sram-code-wolf-o3 with wolfSSL's table of precomputed points in SRAM as
well (PQB_ECC_WOLF_TABLE_SRAM=1; scripts/r5_build_all.sh makes both).
All of each library's code is in RAM, so its share is the size of its objects' code, plus
libsecp256k1's signing table and wolfSSL's table. The shares must add up to what the
linked object puts in RAM.
"""
import csv
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PICO = ROOT / "harness" / "pico"
ECC = PICO / "build" / "r5-ecc-l3-sram-code-wolf-o3-wtab"
OUT = ROOT / "results" / "derived" / "rp2350_ram.csv"
SRAM = range(0x20000000, 0x20082000)
LIBS = {"mbedtls": "third_party/mbedtls/", "wolfssl": "third_party/wolfssl/",
        "libsecp": "third_party/secp256k1/", "harness": "harness/common/"}


def sections(path):
    """(name, address, size, allocated) of each section, and {symbol: size}."""
    d = path.read_bytes()
    start, = struct.unpack_from("<I", d, 32)
    size, count, names = struct.unpack_from("<3H", d, 46)
    heads = [struct.unpack_from("<10I", d, start + size * i) for i in range(count)]

    def string(table, offset):
        at = heads[table][4] + offset
        return d[at:d.index(b"\0", at)].decode()

    symbols = {}
    for h in heads:
        if h[1] == 2:  # SHT_SYMTAB
            for at in range(h[4], h[4] + h[5], 16):
                name, _, length = struct.unpack_from("<3I", d, at)
                symbols[string(h[6], name)] = length
    return [(string(names, h[0]), h[3], h[5], bool(h[2] & 2)) for h in heads], symbols


def static_ram(build):
    found, symbols = sections(PICO / "build" / build.removeprefix("build-") / "pqb_rp.elf")
    return sum(s for _, a, s, used in found if used and a in SRAM) - symbols["ucHeap"]


def main():
    share = dict((lib, 0) for lib in LIBS)
    for path in ECC.rglob("*.o"):
        lib = next((k for k, v in LIBS.items() if v in str(path.relative_to(ECC))), None)
        if "pqb_ecc_parts.dir" in str(path) and lib:
            share[lib] += sum(s for n, _, s, _ in sections(path)[0] if n.startswith(".text"))
    linked = dict((n, s) for n, _, s, _ in sections(ECC / "ecc_all.o")[0])
    share["libsecp"] += linked[".data.pqb_secp_gen"]
    share["wolfssl"] += linked[".data.pqb_wolf_p521"]
    total = (linked[".data.pqb_secp_gen"] + linked[".data.pqb_wolf_p521"]
             + linked[".time_critical.pqb_ecc"])
    if sum(share.values()) != total:
        sys.exit(f"the libraries add up to {sum(share.values())} bytes, not {total}: {share}")
    share["hash-based"] = static_ram("build-r6-L3") - static_ram("build-r6-L2")
    with open(OUT, "w", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(["part", "ram_bytes"])
        w.writerows(share.items())
    print(f"wrote {OUT.relative_to(ROOT)}: {share}")


if __name__ == "__main__":
    main()
