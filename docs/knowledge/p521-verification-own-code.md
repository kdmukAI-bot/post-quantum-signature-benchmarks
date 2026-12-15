# P-521 verification code: what each processor rewards

`harness/common/ecc/p521_verify.c` is this harness's own ECDSA verification over P-521,
one source for all five boards (ops `own_p521_verify` and `own_p521_verify_dual`). It runs
in variable time, so it is for public data only. Its field arithmetic has variants chosen
at compile time, and the right choice differs by processor in ways that the instruction
set alone does not predict. These notes give the measurements behind each board's choice
and the traps met in building and measuring the code.

| Switch | Effect |
|---|---|
| `P521V_NO_UMAAL`, `P521V_NO_UMAAL_MUL`, `P521V_NO_UMAAL_SQR` | keep the portable C product, square, or both on Arm cores with UMAAL |
| `P521V_SQR_ROWS` | the square computed row by row with 64-bit sums |
| `P521V_HW_MUL` | pair independent products: one on a hardware multiplier, one on the processor |
| `P521V_DIAG` | a cycle count of each field and point function (`p521v_diag()`) |

## UMAAL helps the ARM1176 and Cortex-M33, and slows the Cortex-A53

UMAAL computes hi:lo = x y + hi + lo in one instruction. GCC does not use it for the
portable code (the Pi Zero 2 W build's portable square is 153 UMULLs and about 550
additions with carry), so the code writes it as inline assembly. Whole verifications in
the harness, same source apart from the switch:

| Board (core) | Portable | UMAAL |
|---|---|---|
| Pi Zero (ARM1176) | 22.68 ms | 21.74 ms (4% less) |
| RP2350 (Cortex-M33) | 103.2 ms | 87.4 ms (15% less) |
| Pi Zero 2 W (Cortex-A53, 32-bit build) | 13.00 ms | 14.34 ms (10% more) |

On both Pis, in `p521_verify_driver.c` on the board, neither mixed setting (UMAAL in only
the product or only the square) beat the better of the two pure ones. Rule: measure UMAAL
per core, not per architecture version. `harness/linux/Makefile` builds the Pi Zero 2 W
with `-DP521V_NO_UMAAL`.

## The fastest square differs by processor

The default square scans columns and computes each cross product once. The row-by-row
square (`P521V_SQR_ROWS`) adds each row of cross products into the result with 64-bit
sums, doubles the result, and adds the diagonal. Cycles for a square with its reduction:

| Board | Columns (default) | Rows |
|---|---|---|
| ESP32-S3 (Xtensa LX7) | 3,915 | 2,800 |
| ESP32-P4 (RISC-V) | 2,070 | 2,611 |

On the Pi Zero 2 W the row square made a whole verification take 15.6 ms instead of 12.7
(in `p521_verify_driver.c` on the board). Only the ESP32-S3 build uses it
(`scripts/r8_build_all.sh`). The Xtensa core has no carry flag, which is the likely
reason it gains, but that was not measured apart from the rest.

## A hardware multiplier beside the processor pays on the ESP32-S3 only

With `P521V_HW_MUL`, each point doubling and mixed addition computes its products in
pairs that do not depend on each other (`fe_mul2()`): the hardware computes one while the
processor computes the other. On the ESP32 boards the hardware is the RSA unit
(`harness/esp-idf/main/p521v_rsa_esp.c`, option `PQB_P521V_RSA`), driven in its
multiplication mode with 17-word operands.

| Board | A product and a square, one after the other | Paired on the unit |
|---|---|---|
| ESP32-S3 | 6,841 cycles | 4,461 |
| ESP32-P4 | 5,969 cycles | 6,115 |

(Both boards here with the row square.) On the ESP32-P4, writing the operands and reading
the product back cost more than a product on the processor, so its build leaves the unit
off. Rules for the paired path:

- **Aliasing:** neither output of `fe_mul2()` may be an input of the other product. The
  plain path writes the first result before computing the second product, and the paired
  path writes the second result first, so with such aliasing the two would differ. Each
  output may be one of its own product's inputs.
- **One core owns the unit.** `p521v_hw_init()` records the calling core, and
  `p521v_hw_start()` returns 0 on any other core, which then computes both products
  itself. In the two-core version, the second core's half runs without the unit.
- **Keep `fe_mul2()` inlined** (`always_inline`). It tests for NULL to tell a square from
  a product, and inlined, those tests go away at compile time. Out of line, it made the
  Pi Zero 2 W's verification slightly slower, on a board that never pairs.
- **Same layout, other names.** The two chips' RSA units have the same layout under
  different register names (`RSA_MEM_X_BLOCK_BASE` and `RSA_X_MEM`, for
  example), and need different barriers between a register write and the next access:
  `memw` on the Xtensa, `fence` on the RISC-V core.
- **Nothing else may use the unit.** These builds turn off mbedTLS's hardware MPI, and
  `PQB_P521V_RSA` refuses to build with `PQB_P521_HWMUL`, the ESP32-S3 signing code's
  own use of the unit.

## Cycle counts need compiler barriers

`P521V_DIAG` reads a cycle counter around each call. Without barriers GCC moved the calls
across the counter reads, and the diagnostic reported a square of 9 cycles. Each step now
sits between empty `asm volatile` statements that take the operands' addresses and
clobber memory (`DIAG_STEP` in `p521_verify.c`). On the ESP32 boards, call
`p521v_hw_init()` before the diagnostic, or the paired figures time the processor alone.

## Memory placement

- **ESP32 boards:** the code and its 4.3 KB table of G's multiples go to internal RAM
  through their own linker fragment (`pqb_p521v_iram.lf`, option `PQB_P521V_IRAM`). It is
  separate from `pqb_ecc_iram.lf` because on the ESP32-S3 code and data in internal RAM
  share one memory, and the libraries and the verifier together do not fit there.
- **RP2350:** the elliptic-curve objects are linked into one object, `ecc_all.o`, whose
  symbols `objcopy --keep-global-symbol` makes local except those listed
  (`harness/pico/CMakeLists.txt`). `p521v_dual.c` is built outside that object, so the
  four functions it calls (`p521v_begin`, `p521v_g_part`, `p521v_q_part`, and
  `p521v_end`) must stay on the list, or the link fails. The G table moves to SRAM by the
  same section rename as libsecp256k1's table (`-fdata-sections`, then `.rodata.G_TABLE`
  renamed to a `.data` section); `rp2350-ecc-code-placement.md` covers the method.
