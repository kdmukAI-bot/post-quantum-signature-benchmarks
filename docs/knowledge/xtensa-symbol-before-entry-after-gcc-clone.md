# Xtensa: a function's symbol can point 4 bytes before its ENTRY

Seen with ESP-IDF v5.5.5's toolchain (GCC 14.2.0 and GNU ld 2.43.1, crosstool-NG
esp-14.2.0_20260121) on the ESP32-S3, windowed ABI.

## The trap

A wrapper placed in IRAM (`IRAM_ATTR`, `-O3`) was called once with a constant argument,
and GCC made a clone of it (`__wrap_mbedtls_mpi_shift_l$constprop$0$isra$0`). The linker
placed the clone directly before the original, and the clone ended in a zero-overhead
loop. In the linked ELF:

- the original's symbol pointed 4 bytes before its `entry` instruction, at the clone's
  last two instructions (`addi.n a9, a9, 4` and `retw.n`), inside the clone's own symbol
  range;
- every direct `call8` to the original, from other IRAM code, targeted the `entry`
  (`<symbol+0x4>` in the disassembly), so those calls worked;
- every call through an address literal (`l32r` then `callx8`) used the symbol's value.
  Code in flash calls IRAM this way, since IRAM is out of `call8` range, and so does any
  call through a function pointer.

A call that lands on `retw.n` without `entry` having rotated the register window returns
from the caller, not the callee. The caller simply stops partway, with no exception and no
error code. Here, signing was still correct (the library's calls were direct), and only
self-checks in flash lost their output.

The cause was not established. The symbol and the code disagree by exactly 4 bytes right
after a loop's end, which suggests an alignment or relaxation step in the assembler or
linker that moved code without moving the symbol, but that is a guess.

## Rules

1. **Give functions that must be reached from flash, or through pointers, `noipa`**
   (`__attribute__((noipa))`) when they live in IRAM and are also called with constant
   arguments. It stops GCC from making constprop or isra clones of them. No build with
   `noipa` on its IRAM wrappers showed the fault.
2. **Check the linked ELF, not the source.** `scripts/x_s3_check_entry.sh <build dir>`
   (run from the repo root) lists every function symbol whose first instruction is not
   `entry` while an `entry` follows within 8 bytes, and exits with status 1 if there is
   one. Assembly routines without `entry` are not reported.
3. **Matching outputs do not rule it out.** The direct calls that a benchmark exercises
   can be fine while calls through literals fail, so a build can produce correct
   signatures and still have the fault.
