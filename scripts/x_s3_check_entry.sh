#!/usr/bin/env bash
# Speed exploration (ESP32-S3): check that the function symbols of a harness/esp-idf
# build point at their ENTRY instruction.
#
#   x_s3_check_entry.sh <build_dir_name>
#
# With the windowed ABI every C function starts with ENTRY. In one build a function in
# IRAM that followed a GCC clone of itself had its symbol 4 bytes early, on the clone's
# last two instructions: direct CALL8 sites got the right address, but calls through
# address literals (L32R and CALLX8, as code in flash calls IRAM) ran ADDI.N and RETW.N
# and returned from the caller. Prints the symbols whose ENTRY comes a few bytes after the
# symbol (assembly routines without ENTRY are not reported), and exits with status 1 if
# there are any.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
BUILD="$1"
IMAGE="ghcr.io/kdmukai-bot/seedsigner-micropython-builder-base:idf-v5.5.5"
TMP="$ROOT/.tmp/x_s3_check_entry"
mkdir -p "$TMP"
docker run --rm --user "$(id -u):$(id -g)" -v "$ROOT:/work" "$IMAGE" bash -lc \
    "source /opt/toolchains/esp-idf/export.sh >/dev/null 2>&1 && \
     cd /work/harness/esp-idf/build/${BUILD#build-} && \
     xtensa-esp32s3-elf-readelf -sW pq_esp_bench.elf > /work/.tmp/x_s3_check_entry/syms.txt && \
     xtensa-esp32s3-elf-objdump -d --no-show-raw-insn pq_esp_bench.elf \
         > /work/.tmp/x_s3_check_entry/dis.txt"
"$ROOT/.venv/bin/python" -I - "$TMP/syms.txt" "$TMP/dis.txt" <<'EOF'
import re
import sys

syms_path, dis_path = sys.argv[1], sys.argv[2]
insn = {}
for line in open(dis_path, encoding="utf-8", errors="replace"):
    m = re.match(r"^([0-9a-f]{8}):\s+(\S+)", line)
    if m:
        insn[int(m.group(1), 16)] = m.group(2)
bad = []
checked = 0
for line in open(syms_path, encoding="utf-8", errors="replace"):
    f = line.split()
    if len(f) < 8 or f[3] != "FUNC" or f[7].startswith(("_xt", "xt_")):
        continue  # not a function, or one of the Xtensa port's assembly handlers
    addr = int(f[1], 16)
    if addr not in insn:
        continue  # in ROM, or not disassembled
    checked += 1
    # assembly routines (vectors, handlers) have no ENTRY at all; the trap is a symbol
    # whose ENTRY follows a few bytes later
    if insn[addr] != "entry" and any(insn.get(addr + k) == "entry" for k in range(1, 9)):
        bad.append((f[7], hex(addr), insn[addr]))
for name, addr, first in sorted(set(bad)):
    print(f"no ENTRY at {name} ({addr}): {first}")
print(f"{checked} function symbols checked, {len(set(bad))} with ENTRY after the symbol")
sys.exit(1 if bad else 0)
EOF
