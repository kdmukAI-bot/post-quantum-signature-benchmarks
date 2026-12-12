#!/usr/bin/env python3
"""Speed exploration on the RP2350: static RAM of harness/pico builds, without the
FreeRTOS heap (as scripts/rp2350_ram.py counts it, whose functions this imports; that
script's output file is not touched).

    x_rp_ram.py <build name> [<build name> ...]     (names without the build- prefix)

Prints each build's static RAM and its difference from the first build named.
"""
import importlib.util
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("rp2350_ram", HERE / "rp2350_ram.py")
ram = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ram)


def main():
    if len(sys.argv) < 2:
        print(__doc__.strip())
        return 2
    base = None
    for name in sys.argv[1:]:
        size = ram.static_ram("build-" + name)
        heap = ram.sections(ram.PICO / "build" / name / "pqb_rp.elf")[1]["ucHeap"]
        if base is None:
            base = size
        print(f"{name:28s} static RAM {size:7d} bytes ({size - base:+d}), heap {heap} bytes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
