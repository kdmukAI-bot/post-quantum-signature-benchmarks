# mbedTLS P-521 signing on the ESP32-S3: inversion, the RSA unit, and k*G on two cores

mbedTLS 3.6.6 (ESP-IDF v5.5.5) with software big-number arithmetic (ESP-IDF's hardware MPI
option off), code in internal RAM, 240 MHz. Cycle counts come from the cycle counter on
the ESP32-S3. The code is `harness/esp-idf/main/x_s3_p521.c` (build options
`PQB_P521_INV`, `PQB_P521_MUL`, `PQB_P521_CSEL`, `PQB_P521_HWMUL`, `PQB_P521_MODP`, and
`PQB_P521_DUAL`, with `PQB_P521_HWWORDS`, `PQB_P521_HWNOZ`, `PQB_P521_HWSHARE`, and
`PQB_P521_SPLIT` through `PQB_COPTS`); none changes any output byte, since inverses,
products, and residues are unique and r and s do not depend on how the nonce point was
computed.

## Inversion is a large share of ECDSA signing

mbedTLS 3.6 computes every modular inverse with `mbedtls_mpi_gcd_modinv_odd()`, a
constant-time binary GCD. For a 521-bit modulus it costs about 5.3 million cycles (22 ms).
P-521 signing needs two: one mod p, when the comb method makes its result affine, and one
mod n, for the nonce. That is about 40% of a 107 ms signature.

| 521-bit inversion | Cycles |
|---|---|
| mbedtls_mpi_gcd_modinv_odd (constant-time GCD) | 5,289,118 |
| Fermat, A^(N-2) mod N with mbedtls_mpi_exp_mod | 7,891,959 |
| safegcd (libsecp256k1's modinv32, generalized to 18 limbs of 30 bits) | 188,559 |

Rules:

1. **Do not replace the GCD with Fermat's little theorem** on this platform: mbedTLS's
   modular exponentiation is slower than its GCD.
2. **Bernstein and Yang's safegcd is about 28 times faster** and constant time.
   libsecp256k1's implementation (`src/modinv32_impl.h`) is written for 9 limbs (256-bit
   moduli). Generalizing it means changing the limb count in the update and normalize
   loops; the per-limb bounds that keep the int64 accumulators from overflowing do not
   depend on the limb count. The number of divsteps must grow with the modulus: Bernstein
   and Yang's bound grows as about 49d/17 (libsecp256k1's documentation cites 741 divsteps
   for 256 bits, which matches floor((49d + 57) / 17); that gives 1,505 for d = 521). The
   code here runs 1,530. Checking convergence afterwards (g = 0 and f = 1 or -1) and
   falling back to mbedTLS's function otherwise makes a wrong result impossible, whatever
   the bound.
3. Verification gains too (it inverts s mod n and normalizes points): 375 to 247 ms.

## Where the rest of the time goes

With the inversions fixed, k*G (mbedTLS's comb, window 6, 87 columns) is almost all of
signing. Each column is a point doubling, a mixed addition, and a constant-time table
lookup:

| Per column (17-limb numbers) | Count | Cycles each |
|---|---|---|
| mbedtls_mpi_mul_mpi, output distinct from the inputs | 13 (7 of them squares) | 4,620 |
| mbedtls_mpi_mul_mpi, output aliasing an input | 6 | 6,380 |
| P-521 reduction after each of those (`grp->modp`) | 19 | 645 |
| mbedtls_mpi_safe_cond_assign (table lookup) | 64 | 414 |

Rules:

1. **An output that aliases an input costs a heap copy** in mbedtls_mpi_mul_mpi(). A
   wrapper that copies the operands to the stack and calls `mbedtls_mpi_core_mul()` avoids
   it.
2. **Plain C does not beat mbedTLS's multiply on this core.** A 17-limb product-scanning
   multiply compiled at -O3 into a tight loop (12 instructions per multiply-accumulate,
   using the zero-overhead loop and SALTU for carries) took 5,136 cycles per product,
   about 17 per multiply-accumulate, against mbedTLS's 4,620. A square that computes each
   cross product once took 4,163 cycles against 4,615. Going faster in software needs
   assembly: the core has the MAC16 option, but its multiply-accumulate instructions are
   signed 16 x 16, so they need 15-bit or signed limbs. The RSA accelerator (below) is
   faster than both.
3. **The table lookup is worth a wrapper.** With window 6 the lookup reads 32 entries, two
   coordinates each, per column. A masked copy with less per-limb work than
   mbedtls_mpi_safe_cond_assign() took 297 cycles per call against 414, which cut signing
   by about 2.6 ms.
4. **The small operations are not worth replacing.** ecp.c also calls
   mbedtls_mpi_add_mpi, sub_mpi, sub_abs, cmp_mpi, cmp_int, and shift_l around every
   multiplication (to reduce mod p after additions and doublings). One-pass versions in C
   were slower than mbedTLS's, except the shift: comparisons 255 cycles against 154,
   subtractions 652 against 583, additions 722 against 615, shifts 366 against 524.
   Signing got 2.4 ms slower.

Where one k*G went once the multiplications used the RSA unit (below) and the reduction
was one pass, measured with pass-through wrappers that time each big-number call from
ecp.c (11.17 million cycles in all, including the timing):

| Calls from ecp.c, one k*G | Calls | Cycles |
|---|---|---|
| mbedtls_mpi_mul_mpi (products and squares) | 1,665 | 5,847,930 |
| mbedtls_mpi_safe_cond_assign (table lookup) | 5,722 | 1,256,352 |
| reduction mod p (`grp->modp`) | 1,665 | 737,595 |
| mbedtls_mpi_sub_mpi | 1,047 | 734,735 |
| mbedtls_mpi_cmp_mpi | 3,091 | 448,965 |
| mbedtls_mpi_add_mpi | 548 | 329,064 |
| mbedtls_mpi_sub_abs | 809 | 231,215 |
| mbedtls_mpi_shift_l | 435 | 226,675 |
| everything else timed (copy, cmp_int, mul_int, and others) | | 392,911 |

## The RSA accelerator pays off when driven directly

ESP-IDF's own hardware big-number option (`CONFIG_MBEDTLS_HARDWARE_MPI`) made P-521
slower in round 5 (113 against 107 ms on the ESP32-S3, see
`esp32-p4-ecc-mpi-accelerator-and-tables.md`). Its driver takes a lock, turns the unit's
clock on, resets it, and waits for its memory to clear on every multiplication. Driven
directly, with the unit left on, the same unit multiplies 17-limb numbers faster than
mbedTLS's software does:

| One 17 x 17-limb product | Cycles |
|---|---|
| mbedtls_mpi_core_mul (software) | 4,392 |
| RSA unit: writing the operands (51 words) | 738 |
| RSA unit: the multiplication | 1,973 |
| RSA unit: reading the product (34 words, 32-bit loads) | 630 |
| RSA unit, all of it, with the product read by vector loads | 3,375 |

The multiplication alone, by operand length in words:

| Words | 10 | 11 | 12 | 13 | 14 | 15 | 16 | 17 |
|---|---|---|---|---|---|---|---|---|
| Cycles | 775 | 958 | 1,079 | 1,216 | 1,384 | 1,573 | 1,761 | 1,972 |

Rules:

1. **Turn the unit on once and leave it on**: `esp_crypto_mpi_enable_periph_clk(true)`
   (declared in esp_security's `esp_crypto_periph_clk.h`), wait for RSA_QUERY_CLEAN_REG
   to read 1, disable its interrupt, and write 2n - 1 to RSA_LENGTH_REG for n-word
   operands. Nothing else may use the unit meanwhile: ESP-IDF's driver would reset it.
2. **The zeros below Y are documented, but the ESP32-S3's unit ignored them.** The TRM's
   layout puts X in the X block (its upper half zero) and Y in the upper half of the Z
   block with zeros below it, and the unit leaves the product in the Z block. ESP-IDF's
   driver gets those zeros from the memory clear after its per-call reset; with the unit
   left on, the previous product is there instead. Writing the zeros is the documented
   way. Skipping them (`PQB_P521_HWNOZ`) gave correct products in every test here: 1,024
   products of varied operands with that half filled with all ones or random words first,
   at 15 words, and every signature. It saves about 230 cycles per product (3,123 to
   2,889 at 15 words), but nothing guarantees it on other revisions or lengths.
3. **Bus traffic is a large share.** A word costs about 14.5 cycles to write and 18.5 to
   read. The 128-bit vector load EE.VLD.128.IP reads four words at once for less (see
   `esp32-s3-sha-unit-pipelining.md`); 9 of them, into a 16-byte aligned buffer, saved
   about 80 cycles per product.
4. **The processor waits while the unit works, so give it work.** Once the start
   register is written, the operands are in the unit's memory, so the output may alias an
   input and can be grown and cleared while the unit multiplies.
5. **Share the unit without waiting.** Both cores of a split k*G can use the unit if a
   lock word guards each multiplication from the first operand write to the last product
   read (taken with the S32C1I compare-and-set, `xt_utils_compare_and_set()`, released
   after a MEMW). A core that finds the lock taken multiplies in software instead of
   waiting, so the products, and the output, are the same either way. That beat keeping
   the unit on one core (31.4 against 31.9 ms, both without the zeros of rule 2) and beat
   a variant in which the first core waits for the lock (32.7 ms, with the second core
   left behind).
6. **Split each product between the unit and the processor.** With the unit multiplying
   the low 15 limbs of each operand, the processor computes the rest (a_hi * b +
   a_lo * b_hi, with mbedtls_mpi_core_mla) during the unit's 1,573 cycles and adds it in
   afterwards: 3,123 cycles per product against 3,375 for the unit alone, and signing
   50.0 to 48.0 ms. At 14 limbs the processor's share outlasts the unit (48.7 ms).

Moving the products to the unit this way took signing (one core) from 58.2 to 48.0 ms.

## A one-pass reduction through grp->modp

ecp.c reduces every product mod p by calling the group's `grp->modp` function, which for
P-521 is ecp_curves.c's ecp_mod_p521(): a copy, a shift, and an addition, about 640
cycles. ecp_modp() accepts inputs of up to 2 * 521 bits and then adds or subtracts p until
the result is in [0, p), so the function only has to return the same value as mbedTLS's
(the low 521 bits plus the rest shifted down), which one pass over the limbs does in
about 440 cycles.

`grp->modp` is set by mbedtls_ecp_group_load() in ecp_curves.c, and its callers are in
other object files, so wrapping it (`-Wl,--wrap=mbedtls_ecp_group_load`) and replacing the
pointer for SECP521R1 reaches every P-521 group, including the copies a split k*G loads.
Like ecp_mod_p521(), the replacement must leave inputs below 17 limbs alone. Signing went
from 48.0 to 46.7 ms.

## Replacing a library function with --wrap

`-Wl,--wrap=sym` redirects only references from other object files. In mbedTLS:

- `mbedtls_mpi_gcd_modinv_odd` (bignum.c) is called from ecp.c and ecdsa.c: every call is
  redirected. So are `mbedtls_mpi_mul_mpi` and `mbedtls_mpi_safe_cond_assign`, also in
  bignum.c.
- `mbedtls_ecp_mul_restartable` (ecp.c) is called from ecdsa.c for the nonce point: that
  call is redirected. `mbedtls_ecp_mul()` in the same file calls it directly: key
  generation and anything else that uses `mbedtls_ecp_mul()` is not.

Check which call sites reach the wrapper in the disassembly of the final ELF; a call that
stays inside its object file shows the original symbol.

The function is declared in `library/bignum_internal.h`, which is not on the include path
of application code, so declare the prototype locally.

## Loaded curves point at shared static constants

`mbedtls_ecp_group_load()` does not copy the built-in curves' constants. A group's P, N,
and G coordinates point at static arrays shared by every group of that curve.
`mbedtls_mpi_copy()` and `mbedtls_ecp_copy()` write into the destination's existing limbs
when they are large enough. So copying a new point into a loaded group's G overwrites the
curve's base point for every group, including groups loaded later:

- With the curve data in flash, the write should fault, since flash data is read-only
  (not tested here).
- With the curve data in internal RAM (ESP-IDF linker fragments that place ecp_curves in
  RAM, as `PQB_ECC_IRAM` does), the write succeeds silently. Every later multiplication
  through that curve's static comb table still uses the original G, but anything that
  reads `grp->G` (a new table, `p_eq_g` checks) uses the new point. The results are wrong
  with no error.

Rule: before giving a loaded group its own base point, call `mbedtls_ecp_point_init()` on
its G, then copy. The same applies to any other constant of a loaded group.

## Splitting k*G between two cores

R = k*G can be split as R = a*G + b*(2^H G), with k = a + 2^H b, and each half computed
on its own core with mbedTLS's comb method. The constraints come from `ecp_mul_comb()`:

1. **The comb method needs an odd scalar of at most w*d bits**, with d = ceil(nbits / w)
   from the group's `nbits` field. For an even scalar it uses N - m, which has the curve's
   full length, so both halves must be made odd beforehand: take k' = n - k when k is even
   (and negate the result), then, if b is even, use b + 1 and 2^H - a (and subtract the
   first half). Both halves are then odd and the result is a signed sum.
2. **Setting `nbits` shortens the comb.** Copies of the P-521 group with nbits 264 and 258
   use 53 and 52 columns against 87 for the full scalar.
3. **The window size follows nbits.** mbedTLS picks w = 5 below 384 bits and 6 above (for
   the base point, with `MBEDTLS_ECP_WINDOW_SIZE` 6), so the halves use a smaller window
   than the full multiplication and gain less than their bit counts suggest.
4. **Drop the static comb table** of a group whose nbits or base point changes: the table
   depends on d. Set `T = NULL` and `T_size = 0` (a static table has `T_size == 0` and is
   not freed). The first multiplication with the group's G then builds and keeps a new
   table.
5. **The halves must be added and made affine again**, which costs one more inversion.
   With mbedTLS's own inversion that extra 5.3 million cycles took almost all of the gain
   (k*G from 19.9 to 19.6 million cycles). With safegcd, k*G fell from 14.8 to 9.1 million
   cycles.
6. Each core needs its own random generator for coordinate randomization (an HMAC-DRBG
   context is not safe to share); reseeding the second core's from the caller's generator
   on every call keeps it unpredictable. The split is not hardened against side channels:
   the signs of the halves depend on bits of the nonce.
7. **Balance the halves by measurement.** With the RSA unit on core 0 only, a split at bit
   264 left core 0 waiting (its half done at 6.26 million cycles, core 1's at 7.74
   million). Splitting at bit 295 (59 columns on core 0, 46 on core 1) evened them out
   (6.95 million each) and cut signing from 36.1 to 32.7 ms. Each change to either core's
   speed moves the balance: bit 300 once core 0's products got faster, and back to bit
   264 once both cores shared the unit.

## Results

P-521 ECDSA signing on the ESP32-S3, mean of 100 signatures, each equal byte for byte to
unmodified mbedTLS's and verified:

| P-521 ECDSA signing, ESP32-S3 | ms |
|---|---|
| mbedTLS as configured for round 5's best build | 106.9 |
| with safegcd inversion | 64.0 |
| and the multiply and table lookup wrappers | 58.2 |
| and products on the RSA unit, split with the processor | 48.0 |
| and the one-pass reduction | 46.7 |
| all of these, and k*G split across both cores (at bit 264) | 36.1 |
| the same, split at bit 295 | 32.7 |
| one core, no zeros below Y (undocumented, the RSA unit's rule 2) | 44.5 |
| two cores, no zeros below Y, split at bit 300 | 31.9 |
| two cores sharing the unit, no zeros below Y, split at bit 264 | 31.4 |

Rebuilt from the final source, the documented builds measured 46.1 and 32.5 ms (one core
and two cores) and the others 44.5 and 31.4 ms. Verification, which uses the same
arithmetic but not the split, went from 375.5 to 180.3 ms (173.4 ms without the zeros).
