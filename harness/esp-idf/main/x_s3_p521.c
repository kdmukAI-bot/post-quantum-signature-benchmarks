/*
 * Speed exploration on the ESP32-S3 (off by default; needs PQB_ECC): faster ECDSA signing
 * over P-521 with mbedTLS. Each option below can be built alone (PQB_P521_HWMUL needs
 * PQB_P521_MUL, and PQB_P521_MODP needs one of the others). None changes any output.
 *
 * PQB_P521_INV: modular inversion by Bernstein and Yang's safegcd, in constant time.
 *   mbedTLS 3.6 inverts with mbedtls_mpi_gcd_modinv_odd(), a constant-time binary GCD. On
 *   the ESP32-S3 at 240 MHz one 521-bit inversion costs about 5.3 million cycles (22 ms),
 *   and P-521 signing needs two: Z mod p, to make the nonce point affine, and the nonce
 *   mod n. The build links with -Wl,--wrap=mbedtls_mpi_gcd_modinv_odd. ecp.c and ecdsa.c
 *   call it from other object files, so their calls reach
 *   __wrap_mbedtls_mpi_gcd_modinv_odd() below. The wrapper runs the constant-time safegcd
 *   code of libsecp256k1 (src/modinv32_impl.h, MIT license, by Peter Dettman and Pieter
 *   Wuille), generalized from 9 to 18 signed 30-bit limbs for odd moduli of up to 521
 *   bits. It runs 51 rounds of 30 divsteps (1,530). Bernstein and Yang's bound for the
 *   original divstep grows as about 49d/17 (741 at 256 bits, about 1,505 at 521), and
 *   libsecp256k1's variant (delta starting at 1/2) needs fewer at 256 bits (590). The
 *   result is used only if the run converged (g = 0 and f = +-1), which makes d the
 *   inverse. Otherwise, and for calls it does not handle (a GCD wanted, an even or longer
 *   modulus, A = 0, or A >= N), mbedTLS's own function runs. The inverse is unique, so
 *   the output is the same either way.
 *
 * PQB_P521_MUL: multiplications without heap copies, and cheaper squares.
 *   ecp.c's field multiplications call mbedtls_mpi_mul_mpi(), which copies an input to
 *   the heap when the output aliases it (6 of the 19 multiplications per comb column) and
 *   computes squares as general products. The wrapper (--wrap=mbedtls_mpi_mul_mpi) copies
 *   operands of up to 17 limbs to the stack, multiplies them with mbedTLS's own
 *   mbedtls_mpi_core_mul(), and squares them with a product-scanning square that computes
 *   each cross product once. Longer operands go to mbedTLS's function.
 *
 * PQB_P521_HWMUL: those multiplications on the RSA accelerator.
 *   With the unit turned on once and left on, a 17-limb product takes about 3,400 cycles
 *   against 4,400 for mbedtls_mpi_core_mul() (ESP-IDF's own driver, which sets the unit
 *   up on every call, is slower than software). The core that ran the setup uses the
 *   unit; the other core keeps the software path, so the split of PQB_P521_DUAL never
 *   shares it, unless PQB_P521_HWSHARE (through PQB_COPTS) lets either core use it when
 *   free, behind a lock that no core waits for. With PQB_P521_HWWORDS=m (through
 *   PQB_COPTS) the unit multiplies the low m limbs and the processor the rest while it
 *   waits (15 was fastest; the default 17 gives the unit everything). PQB_P521_HWNOZ
 *   (through PQB_COPTS) is an experiment that relies on behavior the TRM does not
 *   describe: it skips the zeros written below Y in the Z block, which the unit was found
 *   to ignore on the ESP32-S3 (a self-check fills that half with ones or random words
 *   before 1,024 products).
 *
 * PQB_P521_MODP: the reduction mod p in one pass.
 *   ecp.c reduces every product through the group's grp->modp, mbedTLS's ecp_mod_p521()
 *   (a copy, a shift, and an addition: about 640 cycles). A wrap of
 *   mbedtls_ecp_group_load() gives every P-521 group a one-pass version of the same
 *   computation (about 440).
 *
 * PQB_P521_CSEL: cheaper constant-time conditional assignment.
 *   The comb's table selection reads every table entry through
 *   mbedtls_mpi_safe_cond_assign() (64 calls per column with P-521's window of 6), about
 *   414 cycles per call for 17 limbs. The wrapper (--wrap=mbedtls_mpi_safe_cond_assign)
 *   does the same masked copy, without branching on the condition, with less work per
 *   limb.
 *
 * PQB_P521_DUAL: the nonce point R = k*G computed on both cores.
 *   mbedTLS's ECDSA signing (ecdsa.c) computes R with mbedtls_ecp_mul_restartable(). The
 *   build links with -Wl,--wrap=mbedtls_ecp_mul_restartable, so that call reaches
 *   __wrap_mbedtls_ecp_mul_restartable() below. Calls made inside ecp.c, such as
 *   mbedtls_ecp_mul() in key generation, are not redirected: --wrap changes only
 *   references between object files. For P-521 and its base point G, the wrapper splits
 *   the scalar at bit H (264 by default; PQB_P521_SPLIT through PQB_COPTS moves it: 295
 *   balances the cores when one of them has the RSA unit, 300 with PQB_P521_HWNOZ, and
 *   264 when they share it):
 *     k' = k, or n - k when k is even (then R = -(k'*G)), so k' is odd
 *     k' = a + 2^H b, with a odd and a < 2^H
 *     if b is even: b' = b + 1 and a' = 2^H - a, so k' = -a' + 2^H b';
 *       otherwise a' = a and b' = b
 *     R = +-(+-a'*G + b'*G'), with G' = 2^H G precomputed
 *   a' and b' are odd, a' < 2^H, and b' < 2^(521 - H). mbedTLS's comb method recodes an
 *   odd scalar of up to w*d bits, with d = ceil(nbits / w), so two copies of the P-521
 *   group with nbits set to H and 522 - H (and base points G and G') multiply them with a
 *   window of 5, in 53 and 52 columns at H = 264, against 87 columns with a window of 6
 *   for the full scalar. The other core computes b'*G' while this one computes a'*G;
 *   mbedtls_ecp_muladd() then adds the halves with their signs (one point addition and
 *   one inversion). r is the x coordinate of R, and s does not depend on how R was found.
 *   Each core randomizes its own coordinates (the other core's generator is reseeded from
 *   the caller's on every call). The split is not hardened against side channels: the
 *   signs of the halves depend on bits of the nonce and select different code paths in
 *   mbedtls_ecp_muladd().
 *
 * pqb_p521_prepare(), called by op_ecc.c before the timed section of every P-521
 * signature, sets everything up once and checks it: it compares each wrapper with
 * mbedTLS's own function (the inversion for P-521's and secp256k1's moduli, products and
 * squares, conditional assignments, reductions, and the split for a few scalars) and
 * prints "#x521" lines with the number of mismatches and the cycle counts of both. With
 * PQB_P521_DIAG (passed through PQB_COPTS) it also prints the cycle counts of the pieces
 * of one field multiplication ("#x521,field" lines) and of the RSA unit by operand length
 * ("#x521,hwop"). With PQB_P521_PROF (a CMake option) it times one k*G and prints the
 * cycles and calls of each big-number function that ecp.c calls ("#x521,prof").
 *
 * The wrappers in IRAM carry noipa: in one build GCC made a clone of a wrapper in IRAM,
 * and the wrapper's own symbol then pointed 4 bytes before its ENTRY instruction (on the
 * clone's last two instructions). CALL8 sites got the right address, but calls through
 * address literals, which code in flash uses to reach IRAM, returned from their caller.
 * scripts/x_s3_check_entry.sh checks a build for this.
 */
#define MBEDTLS_ALLOW_PRIVATE_ACCESS

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "esp_attr.h"
#include "esp_cpu.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "mbedtls/bignum.h"
#include "mbedtls/ecp.h"
#include "mbedtls/hmac_drbg.h"
#include "mbedtls/md.h"
#include "mbedtls/sha512.h"

/* ---- Profile (PQB_P521_PROF, diagnostics only) ---------------------------------- */
/* With PQB_P521_PROF (through PQB_COPTS, and the CMake option of the same name for the
 * pass-through wraps), pqb_p521_prepare() times one k*G and prints the cycles and calls
 * of each big-number function that ecp.c calls ("#x521,prof" lines). */
#ifdef PQB_P521_PROF
enum {
    PR_MUL, PR_CSEL, PR_MODP, PR_COPY, PR_CMPI, PR_CMPM, PR_LSET, PR_SUBM, PR_SUBA, PR_ADDM,
    PR_SHL, PR_GETB, PR_MULI, PR_FREE, PR_INIT, PR_N
};
static const char* const s_prof_name[PR_N] = {
    "mul_mpi", "safe_cond_assign", "modp", "copy", "cmp_int", "cmp_mpi", "lset", "sub_mpi",
    "sub_abs", "add_mpi", "shift_l", "get_bit", "mul_int", "free", "init"
};
static int s_prof_on;
static uint32_t s_prof_cyc[PR_N], s_prof_cnt[PR_N];
#define PROF_ACC(i, t0) \
    do { \
        if (s_prof_on) { \
            s_prof_cyc[i] += esp_cpu_get_cycle_count() - (t0); \
            s_prof_cnt[i]++; \
        } \
    } while (0)
#define PROF_PASS(i, ret_t, name, params, args) \
    ret_t __real_##name params; \
    ret_t __wrap_##name params \
    { \
        const uint32_t t0_ = esp_cpu_get_cycle_count(); \
        ret_t r_ = __real_##name args; \
        PROF_ACC(i, t0_); \
        return r_; \
    }
PROF_PASS(PR_COPY, int, mbedtls_mpi_copy, (mbedtls_mpi * X, const mbedtls_mpi* Y), (X, Y))
PROF_PASS(PR_CMPI, int, mbedtls_mpi_cmp_int, (const mbedtls_mpi* X, mbedtls_mpi_sint z), (X, z))
PROF_PASS(PR_CMPM, int, mbedtls_mpi_cmp_mpi, (const mbedtls_mpi* X, const mbedtls_mpi* Y),
          (X, Y))
PROF_PASS(PR_LSET, int, mbedtls_mpi_lset, (mbedtls_mpi * X, mbedtls_mpi_sint z), (X, z))
PROF_PASS(PR_SUBM, int, mbedtls_mpi_sub_mpi,
          (mbedtls_mpi * X, const mbedtls_mpi* A, const mbedtls_mpi* B), (X, A, B))
PROF_PASS(PR_SUBA, int, mbedtls_mpi_sub_abs,
          (mbedtls_mpi * X, const mbedtls_mpi* A, const mbedtls_mpi* B), (X, A, B))
PROF_PASS(PR_ADDM, int, mbedtls_mpi_add_mpi,
          (mbedtls_mpi * X, const mbedtls_mpi* A, const mbedtls_mpi* B), (X, A, B))
PROF_PASS(PR_SHL, int, mbedtls_mpi_shift_l, (mbedtls_mpi * X, size_t count), (X, count))
PROF_PASS(PR_GETB, int, mbedtls_mpi_get_bit, (const mbedtls_mpi* X, size_t pos), (X, pos))
PROF_PASS(PR_MULI, int, mbedtls_mpi_mul_int,
          (mbedtls_mpi * X, const mbedtls_mpi* A, mbedtls_mpi_uint b), (X, A, b))
void __real_mbedtls_mpi_free(mbedtls_mpi* X);
void __wrap_mbedtls_mpi_free(mbedtls_mpi* X)
{
    const uint32_t t0 = esp_cpu_get_cycle_count();
    __real_mbedtls_mpi_free(X);
    PROF_ACC(PR_FREE, t0);
}
void __real_mbedtls_mpi_init(mbedtls_mpi* X);
void __wrap_mbedtls_mpi_init(mbedtls_mpi* X)
{
    const uint32_t t0 = esp_cpu_get_cycle_count();
    __real_mbedtls_mpi_init(X);
    PROF_ACC(PR_INIT, t0);
}
#endif

/* ---- Inversion (PQB_P521_INV) ---------------------------------------------------- */
#ifdef PQB_P521_INV

_Static_assert(sizeof(mbedtls_mpi_uint) == 4, "32-bit limbs expected");

#define INV_LIMBS 18  /* signed 30-bit limbs: 540 bits for moduli of up to 521 */
#define INV_ROUNDS 51 /* rounds of 30 divsteps */
#define INV_MAXBITS 521
#define M30 ((int32_t)(UINT32_MAX >> 2))

typedef struct {
    int32_t v[INV_LIMBS];
} s30_t;

typedef struct {
    int32_t u, v, q, r;
} t2x2_t;

int __real_mbedtls_mpi_gcd_modinv_odd(mbedtls_mpi* G, mbedtls_mpi* I, const mbedtls_mpi* A,
                                      const mbedtls_mpi* N);

/* 30 divsteps on the bottom limbs: the transition matrix and the new zeta (libsecp256k1's
 * secp256k1_modinv32_divsteps_30) */
static int32_t inv_divsteps_30(int32_t zeta, uint32_t f0, uint32_t g0, t2x2_t* t)
{
    uint32_t u = 1, v = 0, q = 0, r = 1;
    volatile uint32_t c1, c2;
    uint32_t mask1, mask2, f = f0, g = g0, x, y, z;
    for (int i = 0; i < 30; ++i) {
        c1 = zeta >> 31;
        mask1 = c1;
        c2 = g & 1;
        mask2 = -c2;
        x = (f ^ mask1) - mask1;
        y = (u ^ mask1) - mask1;
        z = (v ^ mask1) - mask1;
        g += x & mask2;
        q += y & mask2;
        r += z & mask2;
        mask1 &= mask2;
        zeta = (zeta ^ mask1) - 1;
        f += g & mask1;
        u += q & mask1;
        v += r & mask1;
        g >>= 1;
        u <<= 1;
        v <<= 1;
    }
    t->u = (int32_t)u;
    t->v = (int32_t)v;
    t->q = (int32_t)q;
    t->r = (int32_t)r;
    return zeta;
}

/* (t / 2^30) [d, e] mod the modulus (secp256k1_modinv32_update_de_30) */
static void inv_update_de(s30_t* d, s30_t* e, const t2x2_t* t, const s30_t* mod,
                          uint32_t inv30)
{
    const int32_t u = t->u, v = t->v, q = t->q, r = t->r;
    int32_t di, ei, md, me, sd, se;
    int64_t cd, ce;
    sd = d->v[INV_LIMBS - 1] >> 31;
    se = e->v[INV_LIMBS - 1] >> 31;
    md = (u & sd) + (v & se);
    me = (q & sd) + (r & se);
    di = d->v[0];
    ei = e->v[0];
    cd = (int64_t)u * di + (int64_t)v * ei;
    ce = (int64_t)q * di + (int64_t)r * ei;
    md -= (inv30 * (uint32_t)cd + md) & M30;
    me -= (inv30 * (uint32_t)ce + me) & M30;
    cd += (int64_t)mod->v[0] * md;
    ce += (int64_t)mod->v[0] * me;
    cd >>= 30;
    ce >>= 30;
    for (int i = 1; i < INV_LIMBS; ++i) {
        di = d->v[i];
        ei = e->v[i];
        cd += (int64_t)u * di + (int64_t)v * ei;
        ce += (int64_t)q * di + (int64_t)r * ei;
        cd += (int64_t)mod->v[i] * md;
        ce += (int64_t)mod->v[i] * me;
        d->v[i - 1] = (int32_t)cd & M30;
        cd >>= 30;
        e->v[i - 1] = (int32_t)ce & M30;
        ce >>= 30;
    }
    d->v[INV_LIMBS - 1] = (int32_t)cd;
    e->v[INV_LIMBS - 1] = (int32_t)ce;
}

/* (t / 2^30) [f, g] (secp256k1_modinv32_update_fg_30) */
static void inv_update_fg(s30_t* f, s30_t* g, const t2x2_t* t)
{
    const int32_t u = t->u, v = t->v, q = t->q, r = t->r;
    int32_t fi, gi;
    int64_t cf, cg;
    fi = f->v[0];
    gi = g->v[0];
    cf = (int64_t)u * fi + (int64_t)v * gi;
    cg = (int64_t)q * fi + (int64_t)r * gi;
    cf >>= 30;
    cg >>= 30;
    for (int i = 1; i < INV_LIMBS; ++i) {
        fi = f->v[i];
        gi = g->v[i];
        cf += (int64_t)u * fi + (int64_t)v * gi;
        cg += (int64_t)q * fi + (int64_t)r * gi;
        f->v[i - 1] = (int32_t)cf & M30;
        cf >>= 30;
        g->v[i - 1] = (int32_t)cg & M30;
        cg >>= 30;
    }
    f->v[INV_LIMBS - 1] = (int32_t)cf;
    g->v[INV_LIMBS - 1] = (int32_t)cg;
}

/* From (-2 mod, mod) to [0, mod), negated if sign < 0
 * (secp256k1_modinv32_normalize_30) */
static void inv_normalize(s30_t* r, int32_t sign, const s30_t* mod)
{
    volatile int32_t cond_add, cond_negate;
    int i;
    cond_add = r->v[INV_LIMBS - 1] >> 31;
    for (i = 0; i < INV_LIMBS; ++i) {
        r->v[i] += mod->v[i] & cond_add;
    }
    cond_negate = sign >> 31;
    for (i = 0; i < INV_LIMBS; ++i) {
        r->v[i] = (r->v[i] ^ cond_negate) - cond_negate;
    }
    for (i = 0; i < INV_LIMBS - 1; ++i) {
        r->v[i + 1] += r->v[i] >> 30;
        r->v[i] &= M30;
    }
    cond_add = r->v[INV_LIMBS - 1] >> 31;
    for (i = 0; i < INV_LIMBS; ++i) {
        r->v[i] += mod->v[i] & cond_add;
    }
    for (i = 0; i < INV_LIMBS - 1; ++i) {
        r->v[i + 1] += r->v[i] >> 30;
        r->v[i] &= M30;
    }
}

static void inv_to_s30(s30_t* r, const mbedtls_mpi_uint* a, size_t an)
{
    for (int i = 0; i < INV_LIMBS; ++i) {
        const size_t bit = 30 * (size_t)i, w = bit / 32, s = bit % 32;
        const uint64_t lo = w < an ? a[w] : 0, hi = w + 1 < an ? a[w + 1] : 0;
        r->v[i] = (int32_t)(((lo | (hi << 32)) >> s) & (uint32_t)M30);
    }
}

static void inv_from_s30(mbedtls_mpi_uint* out, size_t n, const s30_t* r)
{
    memset(out, 0, n * sizeof(*out));
    for (int i = 0; i < INV_LIMBS; ++i) {
        const size_t bit = 30 * (size_t)i, w = bit / 32, s = bit % 32;
        const uint64_t x = (uint64_t)(uint32_t)r->v[i] << s;
        if (w < n) {
            out[w] |= (uint32_t)x;
        }
        if (w + 1 < n) {
            out[w + 1] |= (uint32_t)(x >> 32);
        }
    }
}

int __wrap_mbedtls_mpi_gcd_modinv_odd(mbedtls_mpi* G, mbedtls_mpi* I, const mbedtls_mpi* A,
                                      const mbedtls_mpi* N)
{
    if (G != NULL || I == NULL || I == N || A == N || N->s < 0 || A->s < 0
        || mbedtls_mpi_get_bit(N, 0) != 1 || mbedtls_mpi_bitlen(N) > INV_MAXBITS
        || mbedtls_mpi_cmp_int(N, 3) < 0 || mbedtls_mpi_cmp_int(A, 0) == 0
        || mbedtls_mpi_cmp_mpi(A, N) >= 0) {
        return __real_mbedtls_mpi_gcd_modinv_odd(G, I, A, N);
    }
    s30_t mod, d, e, f, g;
    inv_to_s30(&mod, N->p, N->n);
    inv_to_s30(&g, A->p, A->n);
    /* the modulus's inverse mod 2^30 by Newton's iteration (x = m is right mod 2^3) */
    const uint32_t m0 = (uint32_t)mod.v[0];
    uint32_t x = m0;
    for (int i = 0; i < 4; ++i) {
        x *= 2 - m0 * x;
    }
    const uint32_t inv30 = x & (uint32_t)M30;
    memset(&d, 0, sizeof(d));
    memset(&e, 0, sizeof(e));
    e.v[0] = 1;
    f = mod;
    int32_t zeta = -1; /* zeta = -(delta + 1/2); delta is initially 1/2 */
    for (int i = 0; i < INV_ROUNDS; ++i) {
        t2x2_t t;
        zeta = inv_divsteps_30(zeta, (uint32_t)f.v[0], (uint32_t)g.v[0], &t);
        inv_update_de(&d, &e, &t, &mod, inv30);
        inv_update_fg(&f, &g, &t);
    }
    /* converged: g = 0 and f = 1 or -1 (limbs below the top one are in [0, 2^30)) */
    int32_t gz = 0, one = f.v[0] ^ 1, minus = f.v[INV_LIMBS - 1] ^ -1;
    for (int i = 0; i < INV_LIMBS; ++i) {
        gz |= g.v[i];
    }
    for (int i = 1; i < INV_LIMBS; ++i) {
        one |= f.v[i];
    }
    for (int i = 0; i < INV_LIMBS - 1; ++i) {
        minus |= f.v[i] ^ M30;
    }
    if (gz != 0 || (one != 0 && minus != 0)) {
        return __real_mbedtls_mpi_gcd_modinv_odd(G, I, A, N);
    }
    inv_normalize(&d, f.v[INV_LIMBS - 1], &mod);
    int ret = mbedtls_mpi_grow(I, N->n);
    if (ret) {
        return ret;
    }
    inv_from_s30(I->p, I->n, &d);
    I->s = 1;
    return 0;
}

/* Compare the wrapper with mbedTLS's inversion for random values and a few edge values
 * below P-521's and secp256k1's p and n; prints one "#x521,inv" line. */
static void inv_selfcheck(void)
{
    static const mbedtls_ecp_group_id IDS[] = { MBEDTLS_ECP_DP_SECP521R1,
                                                MBEDTLS_ECP_DP_SECP256K1 };
    enum { PER = 24 };
    mbedtls_ecp_group grp;
    mbedtls_mpi a, i1, i2;
    mbedtls_mpi_init(&a);
    mbedtls_mpi_init(&i1);
    mbedtls_mpi_init(&i2);
    int count = 0, bad = 0;
    uint32_t c_mine = 0, c_lib = 0, n521 = 0;
    for (size_t gi = 0; gi < sizeof(IDS) / sizeof(IDS[0]); gi++) {
        mbedtls_ecp_group_init(&grp);
        if (mbedtls_ecp_group_load(&grp, IDS[gi])) {
            bad++;
            continue;
        }
        for (int which = 0; which < 2; which++) {
            const mbedtls_mpi* N = which ? &grp.N : &grp.P;
            for (int j = 0; j < PER; j++) {
                if (j == 0) {
                    mbedtls_mpi_lset(&a, 1);
                } else if (j == 1) {
                    mbedtls_mpi_sub_int(&a, N, 1);
                } else if (j == 2) {
                    mbedtls_mpi_lset(&a, 2);
                } else {
                    unsigned char in[8] = { 'i', 'n', 'v', (unsigned char)gi,
                                            (unsigned char)which, 0, 0, (unsigned char)j };
                    unsigned char h[64], h2[64];
                    mbedtls_sha512(in, sizeof(in), h, 0);
                    in[5] = 1;
                    mbedtls_sha512(in, sizeof(in), h2, 0);
                    unsigned char buf[128];
                    memcpy(buf, h, 64);
                    memcpy(buf + 64, h2, 64);
                    mbedtls_mpi_read_binary(&a, buf, sizeof(buf));
                    mbedtls_mpi_mod_mpi(&a, &a, N);
                    if (mbedtls_mpi_cmp_int(&a, 0) == 0) {
                        mbedtls_mpi_lset(&a, 5);
                    }
                }
                uint32_t t0 = esp_cpu_get_cycle_count();
                int e1 = __wrap_mbedtls_mpi_gcd_modinv_odd(NULL, &i1, &a, N);
                uint32_t t1 = esp_cpu_get_cycle_count();
                int e2 = __real_mbedtls_mpi_gcd_modinv_odd(NULL, &i2, &a, N);
                uint32_t t2 = esp_cpu_get_cycle_count();
                if (gi == 0) {
                    c_mine += t1 - t0;
                    c_lib += t2 - t1;
                    n521++;
                }
                count++;
                if (e1 || e2 || mbedtls_mpi_cmp_mpi(&i1, &i2) != 0) {
                    bad++;
                }
            }
        }
        mbedtls_ecp_group_free(&grp);
    }
    printf("#x521,inv,%d,%d,p521_safegcd_cycles=%lu,p521_mbedtls_cycles=%lu\n", count, bad,
           (unsigned long)(c_mine / n521), (unsigned long)(c_lib / n521));
    mbedtls_mpi_free(&i2);
    mbedtls_mpi_free(&i1);
    mbedtls_mpi_free(&a);
}

#endif /* PQB_P521_INV */

/* ---- Multiplication (PQB_P521_MUL) ------------------------------------------------- */
#ifdef PQB_P521_MUL

#define MUL_LIMBS 17 /* 544 bits: P-521's field elements and scalars */

int __real_mbedtls_mpi_mul_mpi(mbedtls_mpi* X, const mbedtls_mpi* A, const mbedtls_mpi* B);

/* (c2, c1, c0) += a * b */
#define MUL_MAC(a, b) \
    do { \
        const uint64_t p_ = (uint64_t)(a) * (b); \
        const uint32_t pl_ = (uint32_t)p_; \
        uint32_t ph_ = (uint32_t)(p_ >> 32); \
        c0 += pl_; \
        ph_ += c0 < pl_; /* ph_ <= 2^32 - 2, so this cannot overflow */ \
        c1 += ph_; \
        c2 += c1 < ph_; \
    } while (0)

/* mbedTLS's schoolbook multiply (library/bignum_core.h): X = A * B, A_limbs + B_limbs
 * limbs; X must not overlap A or B */
void mbedtls_mpi_core_mul(mbedtls_mpi_uint* X, const mbedtls_mpi_uint* A, size_t A_limbs,
                          const mbedtls_mpi_uint* B, size_t B_limbs);

/* r = a^2, 17 limbs, by product scanning with each cross product computed once */
static IRAM_ATTR __attribute__((optimize("O3"))) void sqr_17(uint32_t r[2 * MUL_LIMBS],
                                                             const uint32_t a[MUL_LIMBS])
{
    uint32_t a0 = 0, a1 = 0, a2 = 0; /* running accumulator */
    for (int k = 0; k < 2 * MUL_LIMBS - 1; k++) {
        const int lo = k < MUL_LIMBS ? 0 : k - (MUL_LIMBS - 1);
        uint32_t c0 = 0, c1 = 0, c2 = 0; /* cross products of this column */
        for (int i = lo; i < k - i; i++) {
            MUL_MAC(a[i], a[k - i]);
        }
        /* double them */
        c2 = (c2 << 1) | (c1 >> 31);
        c1 = (c1 << 1) | (c0 >> 31);
        c0 <<= 1;
        if ((k & 1) == 0) {
            MUL_MAC(a[k / 2], a[k / 2]);
        }
        /* add to the running accumulator */
        a0 += c0;
        uint32_t carry = a0 < c0;
        a1 += carry;
        a2 += a1 < carry;
        a1 += c1;
        a2 += a1 < c1;
        a2 += c2;
        r[k] = a0;
        a0 = a1;
        a1 = a2;
        a2 = 0;
    }
    r[2 * MUL_LIMBS - 1] = a0;
}

/* The number of limbs up to the most significant nonzero one */
static IRAM_ATTR size_t mul_used(const mbedtls_mpi* A)
{
    size_t i = A->n;
    while (i > 0 && A->p[i - 1] == 0) {
        i--;
    }
    return i;
}

#ifdef PQB_P521_HWMUL
#include "soc/hwcrypto_reg.h"
#include "soc/soc.h"

/* The RSA accelerator's multiplication (ESP32-S3 TRM, RSA accelerator): Z = X * Y for
 * operands of n words, with X in the X block (words n to 2n - 1 zero), Y in the upper
 * half of the Z block (the lower half zero), and 2n - 1 in RSA_LENGTH_REG. hw_setup()
 * turns the unit on once and leaves it on; nothing else in this firmware uses it
 * (CONFIG_MBEDTLS_HARDWARE_MPI is off).
 *
 * The unit's time grows with the square of n (about 7 n^2 cycles, measured), and the
 * processor waits for it. With PQB_P521_HWWORDS=m (through PQB_COPTS; 17 by default)
 * the unit multiplies the low m limbs of each operand, and the processor computes the
 * rest while it works: with a = a_lo + 2^(32m) a_hi and b likewise,
 *   a * b = a_lo * b_lo + 2^(32m) (a_hi * b + a_lo * b_hi) */
#ifdef PQB_P521_HWWORDS
#define HW_N PQB_P521_HWWORDS
#else
#define HW_N MUL_LIMBS
#endif
#if HW_N < 10 || HW_N > MUL_LIMBS
#error "PQB_P521_HWWORDS must be from 10 to 17"
#endif
#define HW_CL (2 * MUL_LIMBS - HW_N + 1) /* limbs of the processor's part, one spare */

static int s_hw_core = -1; /* the core whose multiplications use the unit */

#ifdef PQB_P521_HWSHARE
#include "xt_utils.h"
/* PQB_P521_HWSHARE (through PQB_COPTS): either core uses the unit when it is free and
 * multiplies in software when the other core holds it, so no core ever waits for the
 * lock. 0: free, 1: held. */
static volatile uint32_t s_hw_lock;

static IRAM_ATTR inline bool hw_try_lock(void)
{
    return xt_utils_compare_and_set(&s_hw_lock, 0, 1);
}

static IRAM_ATTR inline void hw_unlock(void)
{
    __asm__ volatile("memw" ::: "memory"); /* the product read before the release */
    s_hw_lock = 0;
}
#endif

/* esp_security/include/esp_crypto_periph_clk.h (main does not require esp_security):
 * the RSA unit's clock, power, and reset */
void esp_crypto_mpi_enable_periph_clk(bool enable);

/* bignum_core.h: X += A * b over X_limbs limbs (X_limbs >= A_limbs); returns the carry
 * out; X = A + B over limbs limbs, returns the carry out */
mbedtls_mpi_uint mbedtls_mpi_core_mla(mbedtls_mpi_uint* X, size_t X_limbs,
                                      const mbedtls_mpi_uint* A, size_t A_limbs,
                                      mbedtls_mpi_uint b);
mbedtls_mpi_uint mbedtls_mpi_core_add(mbedtls_mpi_uint* X, const mbedtls_mpi_uint* A,
                                      const mbedtls_mpi_uint* B, size_t limbs);

static void hw_setup(void)
{
    esp_crypto_mpi_enable_periph_clk(true);
    while (REG_READ(RSA_QUERY_CLEAN_REG) == 0) {
    }
    REG_WRITE(RSA_INTERRUPT_REG, 0);
    REG_WRITE(RSA_LENGTH_REG, 2 * HW_N - 1);
    volatile uint32_t* x = (volatile uint32_t*)RSA_MEM_X_BLOCK_BASE;
    for (int i = HW_N; i < 2 * HW_N; i++) {
        x[i] = 0;
    }
    s_hw_core = (int)esp_cpu_get_core_id();
}

/* Start a * b (ia and jb limbs, from 1 to 17 each): write the low HW_N limbs of each to
 * the unit and start it, then compute the processor's part c = a_hi * b + a_lo * b_hi
 * (HW_CL limbs) while it works. The operands are in the unit's memory blocks once this
 * returns, so a and b may then change in RAM. */
static IRAM_ATTR void hw_begin(uint32_t c[HW_CL], const uint32_t* a, size_t ia,
                               const uint32_t* b, size_t jb)
{
    uint32_t* x = (uint32_t*)RSA_MEM_X_BLOCK_BASE;
    uint32_t* z = (uint32_t*)RSA_MEM_Z_BLOCK_BASE;
    const size_t la = ia < HW_N ? ia : HW_N, lb = jb < HW_N ? jb : HW_N;
    size_t i = 0;
    for (; i < la; i++) {
        x[i] = a[i];
    }
    for (; i < HW_N; i++) {
        x[i] = 0;
    }
#ifndef PQB_P521_HWNOZ /* experiment: leave the previous product below Y */
    for (i = 0; i < HW_N; i++) {
        z[i] = 0;
    }
#endif
    for (i = 0; i < lb; i++) {
        z[HW_N + i] = b[i];
    }
    for (; i < HW_N; i++) {
        z[HW_N + i] = 0;
    }
    __asm__ volatile("memw" ::: "memory"); /* the operand writes before the start */
    REG_WRITE(RSA_MULT_START_REG, 1);
#if HW_N < MUL_LIMBS
    memset(c, 0, HW_CL * sizeof(uint32_t));
    for (i = 0; i + HW_N < ia; i++) {
        mbedtls_mpi_core_mla(c + i, HW_CL - i, b, jb, a[HW_N + i]);
    }
    for (i = 0; i + HW_N < jb; i++) {
        mbedtls_mpi_core_mla(c + i, HW_CL - i, a, la, b[HW_N + i]);
    }
#else
    (void)c;
#endif
}

/* Finish: wait for the unit, read its product with 128-bit vector loads (EE.VLD.128.IP,
 * which cost less per word than 32-bit loads from the unit) into a 16-byte aligned
 * buffer, add c at limb HW_N, and copy the low n limbs (n <= 34) of a * b to r. */
static IRAM_ATTR void hw_end(uint32_t* r, size_t n, const uint32_t c[HW_CL])
{
    uint32_t buf[36] __attribute__((aligned(16)));
    while (REG_READ(RSA_QUERY_INTERRUPT_REG) == 0) {
    }
    REG_WRITE(RSA_CLEAR_INTERRUPT_REG, 1);
    __asm__ volatile("memw" ::: "memory");
    const uint32_t* zp = (const uint32_t*)RSA_MEM_Z_BLOCK_BASE;
    uint32_t* bp = buf;
    for (size_t k = 0; k < (2 * HW_N + 3) / 4; k++) {
        __asm__ __volatile__("ee.vld.128.ip q0, %0, 16\n\t"
                             "ee.vst.128.ip q0, %1, 16"
                             : "+r"(zp), "+r"(bp)
                             :
                             : "memory");
    }
#if HW_N < MUL_LIMBS
    memset(buf + 2 * HW_N, 0, (2 * MUL_LIMBS - 2 * HW_N) * sizeof(uint32_t));
    /* a * b < 2^(32 * 34), so c < 2^(32 * (34 - HW_N)) and the sum carries no further */
    mbedtls_mpi_core_add(buf + HW_N, buf + HW_N, c, 2 * MUL_LIMBS - HW_N);
#else
    (void)c;
#endif
    memcpy(r, buf, n * sizeof(uint32_t));
}

/* r = a * b, 17 limbs each */
static IRAM_ATTR void hw_mul_17(uint32_t r[2 * MUL_LIMBS], const uint32_t a[MUL_LIMBS],
                                const uint32_t b[MUL_LIMBS])
{
    uint32_t c[HW_CL];
    hw_begin(c, a, MUL_LIMBS, b, MUL_LIMBS);
    hw_end(r, 2 * MUL_LIMBS, c);
}
#endif /* PQB_P521_HWMUL */

#ifdef PQB_P521_PROF
#define MUL_WRAP mul_body
#else
#define MUL_WRAP __wrap_mbedtls_mpi_mul_mpi
#endif
IRAM_ATTR __attribute__((noipa)) int MUL_WRAP(mbedtls_mpi* X, const mbedtls_mpi* A,
                                               const mbedtls_mpi* B)
{
    const size_t ia = mul_used(A), jb = mul_used(B);
    if (ia > MUL_LIMBS || jb > MUL_LIMBS) {
        return __real_mbedtls_mpi_mul_mpi(X, A, B);
    }
#ifdef PQB_P521_HWMUL
#ifdef PQB_P521_HWSHARE
    if (ia != 0 && jb != 0 && s_hw_core >= 0 && hw_try_lock()) {
#else
    if (ia != 0 && jb != 0 && (int)esp_cpu_get_core_id() == s_hw_core) {
#endif
        /* A and B are in the unit's memory before X is touched, so X may alias them; X
         * is grown and cleared while the unit multiplies */
        const int sign_hw = A->s * B->s;
        uint32_t c[HW_CL];
        hw_begin(c, A->p, ia, B->p, jb);
        const int ret = mbedtls_mpi_grow(X, ia + jb);
        if (ret) {
            hw_end(c, 0, c);
#ifdef PQB_P521_HWSHARE
            hw_unlock();
#endif
            return ret;
        }
        memset(X->p + ia + jb, 0, (X->n - ia - jb) * sizeof(uint32_t));
        hw_end(X->p, ia + jb, c);
#ifdef PQB_P521_HWSHARE
        hw_unlock();
#endif
        X->s = sign_hw;
        return 0;
    }
#endif
    /* stack copies, so that an output aliasing an input needs no heap copy */
    uint32_t a[MUL_LIMBS], b[MUL_LIMBS], r[2 * MUL_LIMBS];
    memset(a, 0, sizeof(a));
    memcpy(a, A->p, ia * sizeof(uint32_t));
    const int sign = (ia == 0 || jb == 0) ? 1 : A->s * B->s;
    if (A == B) {
        sqr_17(r, a);
    } else if (ia != 0 && jb != 0) {
        memcpy(b, B->p, jb * sizeof(uint32_t));
        mbedtls_mpi_core_mul(r, a, ia, b, jb);
    }
    /* as mbedtls_mpi_mul_mpi(): X has at least ia + jb limbs (one at least), the product,
     * and the sign */
    const int ret = mbedtls_mpi_grow(X, ia + jb > 0 ? ia + jb : 1);
    if (ret) {
        return ret;
    }
    memset(X->p, 0, X->n * sizeof(uint32_t));
    if (ia != 0 && jb != 0) {
        memcpy(X->p, r, (ia + jb) * sizeof(uint32_t));
    }
    X->s = sign;
    return 0;
}
#ifdef PQB_P521_PROF
int __wrap_mbedtls_mpi_mul_mpi(mbedtls_mpi* X, const mbedtls_mpi* A, const mbedtls_mpi* B)
{
    const uint32_t t0 = esp_cpu_get_cycle_count();
    const int r = mul_body(X, A, B);
    PROF_ACC(PR_MUL, t0);
    return r;
}
#endif

/* Compare the wrapper with mbedTLS's multiplication, including aliased and signed
 * operands and squares; prints one "#x521,mul" line. */
static void mul_selfcheck(void)
{
    enum { COUNT = 64 };
    mbedtls_mpi a, b, x1, x2;
    mbedtls_mpi_init(&a);
    mbedtls_mpi_init(&b);
    mbedtls_mpi_init(&x1);
    mbedtls_mpi_init(&x2);
    int bad = 0;
#ifdef PQB_P521_HWMUL
    hw_setup();
    {
        /* the unit alone against mbedTLS's schoolbook multiply, full 17-limb operands;
         * prints one "#x521,hwmul" line */
        enum { REPS = 200 };
        unsigned char h[64];
        uint32_t ha[MUL_LIMBS], hb[MUL_LIMBS], r1[2 * MUL_LIMBS], r2[2 * MUL_LIMBS];
        mbedtls_sha512((const unsigned char*)"hwmul", 5, h, 0);
        memcpy(ha, h, 64);
        ha[16] = 0x1ff;
        mbedtls_sha512(h, 64, h, 0);
        memcpy(hb, h, 64);
        hb[16] = 0x1ab;
        uint32_t t0 = esp_cpu_get_cycle_count();
        for (int i = 0; i < REPS; i++) {
            hw_mul_17(r1, ha, hb);
        }
        uint32_t t1 = esp_cpu_get_cycle_count();
        for (int i = 0; i < REPS; i++) {
            mbedtls_mpi_core_mul(r2, ha, MUL_LIMBS, hb, MUL_LIMBS);
        }
        uint32_t t2 = esp_cpu_get_cycle_count();
        const int same = memcmp(r1, r2, sizeof(r1)) == 0;
        /* the pieces: writing the operands, the operation, reading the product */
        uint32_t* x = (uint32_t*)RSA_MEM_X_BLOCK_BASE;
        uint32_t* z = (uint32_t*)RSA_MEM_Z_BLOCK_BASE;
        uint32_t c_wr = 0, c_op = 0, c_rd = 0;
        REG_WRITE(RSA_LENGTH_REG, 2 * MUL_LIMBS - 1); /* the unit alone, 17 words */
        for (int i = MUL_LIMBS; i < 2 * MUL_LIMBS; i++) {
            x[i] = 0;
        }
        for (int k = 0; k < REPS; k++) {
            uint32_t s0 = esp_cpu_get_cycle_count();
            for (int i = 0; i < MUL_LIMBS; i++) {
                x[i] = ha[i];
                z[i] = 0;
                z[MUL_LIMBS + i] = hb[i];
            }
            __asm__ volatile("memw" ::: "memory");
            uint32_t s1 = esp_cpu_get_cycle_count();
            REG_WRITE(RSA_MULT_START_REG, 1);
            while (REG_READ(RSA_QUERY_INTERRUPT_REG) == 0) {
            }
            REG_WRITE(RSA_CLEAR_INTERRUPT_REG, 1);
            __asm__ volatile("memw" ::: "memory");
            uint32_t s2 = esp_cpu_get_cycle_count();
            for (int i = 0; i < 2 * MUL_LIMBS; i++) {
                r1[i] = z[i];
            }
            __asm__ volatile("memw" ::: "memory");
            uint32_t s3 = esp_cpu_get_cycle_count();
            c_wr += s1 - s0;
            c_op += s2 - s1;
            c_rd += s3 - s2;
        }
        const int same2 = memcmp(r1, r2, sizeof(r1)) == 0;
#ifdef PQB_P521_DIAG
        /* the operation alone for operands of 10 to 17 words */
        for (int nw = 10; nw <= MUL_LIMBS; nw++) {
            REG_WRITE(RSA_LENGTH_REG, 2 * nw - 1);
            uint32_t c_n = 0;
            for (int k = 0; k < 50; k++) {
                for (int i = 0; i < nw; i++) {
                    x[i] = ha[i];
                    x[nw + i] = 0;
                    z[i] = 0;
                    z[nw + i] = hb[i];
                }
                __asm__ volatile("memw" ::: "memory");
                uint32_t s1 = esp_cpu_get_cycle_count();
                REG_WRITE(RSA_MULT_START_REG, 1);
                while (REG_READ(RSA_QUERY_INTERRUPT_REG) == 0) {
                }
                REG_WRITE(RSA_CLEAR_INTERRUPT_REG, 1);
                __asm__ volatile("memw" ::: "memory");
                c_n += esp_cpu_get_cycle_count() - s1;
            }
            printf("#x521,hwop,words=%d,op=%lu\n", nw, (unsigned long)(c_n / 50));
        }
#endif
        hw_setup(); /* back to HW_N words */
#ifdef PQB_P521_HWNOZ
        {
            /* the experiment's premise: the unit ignores what lies below Y in the Z
             * block. Products of varied 17-limb operands, with that half set to all ones
             * or to random words first, against mbedTLS's; prints one "#x521,hwnoz" */
            enum { NZ = 1024 };
            int nz_bad = 0;
            for (int k = 0; k < NZ; k++) {
                mbedtls_sha512(h, 64, h, 0);
                memcpy(ha, h, 64);
                ha[16] = (k % 3 == 0) ? 0xffffffffu : h[k % 64] * 0x01010101u;
                mbedtls_sha512(h, 64, h, 0);
                memcpy(hb, h, 64);
                hb[16] = (k % 5 == 0) ? 0xffffffffu : h[(k + 7) % 64] * 0x01010101u;
                if (k % 7 == 3) {
                    memset(ha, 0xff, 64);
                }
                mbedtls_sha512(h, 64, h, 0);
                for (int i = 0; i < HW_N; i++) {
                    z[i] = (k & 1) ? 0xffffffffu : ((const uint32_t*)h)[i];
                }
                __asm__ volatile("memw" ::: "memory");
                hw_mul_17(r1, ha, hb);
                mbedtls_mpi_core_mul(r2, ha, MUL_LIMBS, hb, MUL_LIMBS);
                nz_bad += memcmp(r1, r2, sizeof(r1)) != 0;
            }
            printf("#x521,hwnoz,%d,%d\n", NZ, nz_bad);
        }
#endif
        printf("#x521,hwmul,hw_words=%d,same=%d,same2=%d,hw=%lu,core_mul=%lu,write=%lu,"
               "op=%lu,read=%lu\n",
               HW_N, same, same2, (unsigned long)((t1 - t0) / REPS),
               (unsigned long)((t2 - t1) / REPS), (unsigned long)(c_wr / REPS),
               (unsigned long)(c_op / REPS), (unsigned long)(c_rd / REPS));
    }
#endif
    uint32_t c_mine = 0, c_lib = 0, c_sq_mine = 0, c_sq_lib = 0;
    for (int j = 0; j < COUNT; j++) {
        unsigned char in[8] = { 'm', 'u', 'l', 0, 0, 0, 0, (unsigned char)j };
        unsigned char h[2][64];
        mbedtls_sha512(in, sizeof(in), h[0], 0);
        in[3] = 1;
        mbedtls_sha512(in, sizeof(in), h[1], 0);
        /* lengths from 1 to 68 bytes; the last eight cases are full 521-bit values */
        const size_t la = j < 56 ? 1 + (size_t)(h[0][0] % 64) : 64;
        const size_t lb = j < 56 ? 1 + (size_t)(h[1][0] % 64) : 64;
        mbedtls_mpi_read_binary(&a, h[0], la);
        mbedtls_mpi_read_binary(&b, h[1], lb);
        if (j >= 56) {
            mbedtls_mpi_shift_l(&a, 9);
            mbedtls_mpi_shift_l(&b, 9);
        }
        if (j % 5 == 1) {
            a.s = -1;
        }
        if (j % 7 == 2) {
            mbedtls_mpi_lset(&b, 0);
        }
        uint32_t t0 = esp_cpu_get_cycle_count();
        int e1 = __wrap_mbedtls_mpi_mul_mpi(&x1, &a, &b);
        uint32_t t1 = esp_cpu_get_cycle_count();
        int e2 = __real_mbedtls_mpi_mul_mpi(&x2, &a, &b);
        uint32_t t2 = esp_cpu_get_cycle_count();
        c_mine += t1 - t0;
        c_lib += t2 - t1;
        bad += e1 || e2 || mbedtls_mpi_cmp_mpi(&x1, &x2) != 0;
        /* squares, and an output that aliases an input */
        t0 = esp_cpu_get_cycle_count();
        e1 = __wrap_mbedtls_mpi_mul_mpi(&x1, &a, &a);
        t1 = esp_cpu_get_cycle_count();
        e2 = __real_mbedtls_mpi_mul_mpi(&x2, &a, &a);
        t2 = esp_cpu_get_cycle_count();
        c_sq_mine += t1 - t0;
        c_sq_lib += t2 - t1;
        bad += e1 || e2 || mbedtls_mpi_cmp_mpi(&x1, &x2) != 0;
        mbedtls_mpi_copy(&x1, &a);
        mbedtls_mpi_copy(&x2, &a);
        e1 = __wrap_mbedtls_mpi_mul_mpi(&x1, &x1, &b);
        e2 = __real_mbedtls_mpi_mul_mpi(&x2, &x2, &b);
        bad += e1 || e2 || mbedtls_mpi_cmp_mpi(&x1, &x2) != 0 || x1.s != x2.s;
    }
    printf("#x521,mul,%d,%d,mul_cycles=%lu,mbedtls_mul_cycles=%lu,sqr_cycles=%lu,"
           "mbedtls_sqr_cycles=%lu\n",
           3 * COUNT, bad, (unsigned long)(c_mine / COUNT), (unsigned long)(c_lib / COUNT),
           (unsigned long)(c_sq_mine / COUNT), (unsigned long)(c_sq_lib / COUNT));
    mbedtls_mpi_free(&x2);
    mbedtls_mpi_free(&x1);
    mbedtls_mpi_free(&b);
    mbedtls_mpi_free(&a);
}

#endif /* PQB_P521_MUL */

/* ---- Conditional assignment (PQB_P521_CSEL) -------------------------------------- */
#ifdef PQB_P521_CSEL

int __real_mbedtls_mpi_safe_cond_assign(mbedtls_mpi* X, const mbedtls_mpi* Y,
                                        unsigned char assign);

/* X = Y if assign is nonzero, else X unchanged, without branching on assign: as
 * mbedtls_mpi_safe_cond_assign(), which the comb's table selection calls 64 times per
 * column, with less work per limb */
#ifdef PQB_P521_PROF
#define CSEL_WRAP csel_body
#else
#define CSEL_WRAP __wrap_mbedtls_mpi_safe_cond_assign
#endif
IRAM_ATTR __attribute__((optimize("O3"), noipa)) int
CSEL_WRAP(mbedtls_mpi* X, const mbedtls_mpi* Y, unsigned char assign)
{
    if (X->n < Y->n) {
        const int ret = mbedtls_mpi_grow(X, Y->n);
        if (ret) {
            return ret;
        }
    }
    uint32_t m = assign;
    m = (m | (0u - m)) >> 31; /* 1 if assign is nonzero */
    const uint32_t mask = 0u - m;
    const uint32_t xs = (uint32_t)(int32_t)X->s, ys = (uint32_t)(int32_t)Y->s;
    X->s = (int)(int32_t)(xs ^ ((xs ^ ys) & mask));
    mbedtls_mpi_uint* x = X->p;
    const mbedtls_mpi_uint* y = Y->p;
    size_t i = 0;
    if (Y->n == 17) { /* P-521's coordinates, unrolled */
#pragma GCC unroll 17
        for (; i < 17; i++) {
            x[i] ^= (x[i] ^ y[i]) & mask;
        }
    } else {
        for (; i < Y->n; i++) {
            x[i] ^= (x[i] ^ y[i]) & mask;
        }
    }
    for (; i < X->n; i++) {
        x[i] &= ~mask;
    }
    return 0;
}
#ifdef PQB_P521_PROF
int __wrap_mbedtls_mpi_safe_cond_assign(mbedtls_mpi* X, const mbedtls_mpi* Y,
                                        unsigned char assign)
{
    const uint32_t t0 = esp_cpu_get_cycle_count();
    const int r = csel_body(X, Y, assign);
    PROF_ACC(PR_CSEL, t0);
    return r;
}
#endif

/* Compare the wrapper with mbedTLS's for operands of several sizes and signs; prints one
 * "#x521,csel" line. */
static void csel_selfcheck(void)
{
    enum { COUNT = 48 };
    mbedtls_mpi x1, x2, y;
    mbedtls_mpi_init(&x1);
    mbedtls_mpi_init(&x2);
    mbedtls_mpi_init(&y);
    int bad = 0;
    uint32_t c_mine = 0, c_lib = 0;
    for (int j = 0; j < COUNT; j++) {
        unsigned char in[8] = { 'c', 's', 'e', 'l', 0, 0, 0, (unsigned char)j };
        unsigned char h[2][64];
        mbedtls_sha512(in, sizeof(in), h[0], 0);
        in[4] = 1;
        mbedtls_sha512(in, sizeof(in), h[1], 0);
        const size_t lx = 1 + (size_t)(h[0][0] % 64), ly = 1 + (size_t)(h[1][0] % 64);
        mbedtls_mpi_read_binary(&x1, h[0], lx);
        mbedtls_mpi_read_binary(&y, h[1], ly);
        if (j % 3 == 1) {
            y.s = -1;
        }
        if (j % 5 == 2) {
            x1.s = -1;
        }
        mbedtls_mpi_copy(&x2, &x1);
        const unsigned char assign = (unsigned char)(j & 1);
        uint32_t t0 = esp_cpu_get_cycle_count();
        int e1 = __wrap_mbedtls_mpi_safe_cond_assign(&x1, &y, assign);
        uint32_t t1 = esp_cpu_get_cycle_count();
        int e2 = __real_mbedtls_mpi_safe_cond_assign(&x2, &y, assign);
        uint32_t t2 = esp_cpu_get_cycle_count();
        c_mine += t1 - t0;
        c_lib += t2 - t1;
        bad += e1 || e2 || mbedtls_mpi_cmp_mpi(&x1, &x2) != 0 || x1.s != x2.s;
    }
    printf("#x521,csel,%d,%d,csel_cycles=%lu,mbedtls_csel_cycles=%lu\n", COUNT, bad,
           (unsigned long)(c_mine / COUNT), (unsigned long)(c_lib / COUNT));
    mbedtls_mpi_free(&y);
    mbedtls_mpi_free(&x2);
    mbedtls_mpi_free(&x1);
}

#endif /* PQB_P521_CSEL */

/* ---- Reduction mod p (PQB_P521_MODP) --------------------------------------------- */
#ifdef PQB_P521_MODP

int __real_mbedtls_ecp_group_load(mbedtls_ecp_group* grp, mbedtls_ecp_group_id id);

static int (*s_modp_lib)(mbedtls_mpi*); /* mbedTLS's ecp_mod_p521(), for the self-check */

/* N = A0 + A1, where N = A0 + 2^521 A1 and A0 < 2^521: the same value as mbedTLS's
 * ecp_mod_p521() (ecp_curves.c), which ecp_modp() calls through grp->modp and then
 * brings into [0, p), computed in one pass instead of a copy, a shift, and an add. N has
 * at most 1,042 bits (ecp_modp() checks), so A1 is limbs 16 to 33 shifted right by 9
 * bits, and the sum is below 2^522. As there, N is left alone below 17 limbs, and the
 * result is positive. */
static IRAM_ATTR __attribute__((optimize("O3"), noipa)) int x521_mod_p521(mbedtls_mpi* N)
{
    const size_t n = N->n;
    if (n < 17) {
        return 0;
    }
    uint32_t* p = N->p;
    uint32_t t[18];
    for (size_t j = 0; j < 18; j++) {
        t[j] = 16 + j < n ? p[16 + j] : 0;
    }
    uint64_t c = 0;
    for (size_t i = 0; i < 16; i++) {
        c += (uint64_t)p[i] + ((t[i] >> 9) | (t[i + 1] << 23));
        p[i] = (uint32_t)c;
        c >>= 32;
    }
    c += (uint64_t)(t[0] & 0x1ff) + ((t[16] >> 9) | (t[17] << 23));
    p[16] = (uint32_t)c;
    for (size_t i = 17; i < n; i++) {
        p[i] = 0;
    }
    N->s = 1;
    return 0;
}

#ifdef PQB_P521_PROF
static int prof_modp(mbedtls_mpi* N)
{
    const uint32_t t0 = esp_cpu_get_cycle_count();
    const int r = x521_mod_p521(N);
    PROF_ACC(PR_MODP, t0);
    return r;
}
#endif

/* Every P-521 group gets x521_mod_p521() as its fast reduction (grp->modp is a member of
 * the group, not a shared constant). op_ecc.c, ecdsa.c, and this file load groups from
 * other object files, so the build links with --wrap=mbedtls_ecp_group_load. */
int __wrap_mbedtls_ecp_group_load(mbedtls_ecp_group* grp, mbedtls_ecp_group_id id)
{
    const int ret = __real_mbedtls_ecp_group_load(grp, id);
    if (ret == 0 && id == MBEDTLS_ECP_DP_SECP521R1 && grp->modp != NULL) {
        s_modp_lib = grp->modp;
#ifdef PQB_P521_PROF
        grp->modp = prof_modp;
#else
        grp->modp = x521_mod_p521;
#endif
    }
    return ret;
}

/* Compare x521_mod_p521() with mbedTLS's for products of numbers below p, the largest
 * inputs, and short and long N; prints one "#x521,modp" line. */
static void modp_selfcheck(void)
{
    enum { COUNT = 64 };
    mbedtls_ecp_group grp;
    mbedtls_mpi a, b, x1, x2;
    mbedtls_ecp_group_init(&grp);
    mbedtls_mpi_init(&a);
    mbedtls_mpi_init(&b);
    mbedtls_mpi_init(&x1);
    mbedtls_mpi_init(&x2);
    int bad = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP521R1) != 0
              || grp.modp == s_modp_lib || s_modp_lib == NULL;
    uint32_t c_mine = 0, c_lib = 0;
    for (int j = 0; j < COUNT && !bad; j++) {
        unsigned char in[8] = { 'm', 'o', 'd', 'p', 0, 0, 0, (unsigned char)j };
        unsigned char h[2][64];
        mbedtls_sha512(in, sizeof(in), h[0], 0);
        in[4] = 1;
        mbedtls_sha512(in, sizeof(in), h[1], 0);
        mbedtls_mpi_read_binary(&a, h[0], 64);
        mbedtls_mpi_read_binary(&b, h[1], 64);
        mbedtls_mpi_shift_l(&a, 9);
        mbedtls_mpi_shift_l(&b, 9);
        mbedtls_mpi_mod_mpi(&a, &a, &grp.P);
        mbedtls_mpi_mod_mpi(&b, &b, &grp.P);
        if (j == 1 || j == 2) { /* p - 1 */
            mbedtls_mpi_sub_int(&a, &grp.P, 1);
            mbedtls_mpi_copy(&b, &a);
        }
        if (j == 3) { /* 2^1042 - 1, the largest input ecp_modp() accepts */
            mbedtls_mpi_lset(&x1, 1);
            mbedtls_mpi_shift_l(&x1, 1042);
            mbedtls_mpi_sub_int(&x1, &x1, 1);
        } else if (j == 4) { /* 17 limbs, below 2^521 and above */
            mbedtls_mpi_copy(&x1, &a);
            mbedtls_mpi_shrink(&x1, 17);
        } else if (j == 5) {
            mbedtls_mpi_copy(&x1, &grp.P);
            mbedtls_mpi_add_int(&x1, &x1, 12345);
        } else if (j == 6) { /* zero, and a negative zero */
            mbedtls_mpi_lset(&x1, 0);
            mbedtls_mpi_grow(&x1, 34);
        } else if (j == 7) {
            mbedtls_mpi_lset(&x1, 0);
            mbedtls_mpi_grow(&x1, 34);
            x1.s = -1;
        } else {
            mbedtls_mpi_mul_mpi(&x1, &a, &b);
            if (j % 4 == 0) {
                mbedtls_mpi_grow(&x1, 36); /* longer than 34 limbs */
            }
        }
        mbedtls_mpi_copy(&x2, &x1);
        mbedtls_mpi_grow(&x2, x1.n);
        uint32_t t0 = esp_cpu_get_cycle_count();
        int e1 = x521_mod_p521(&x1);
        uint32_t t1 = esp_cpu_get_cycle_count();
        int e2 = s_modp_lib(&x2);
        uint32_t t2 = esp_cpu_get_cycle_count();
        c_mine += t1 - t0;
        c_lib += t2 - t1;
        bad += e1 || e2 || mbedtls_mpi_cmp_mpi(&x1, &x2) != 0 || x1.s != x2.s;
    }
    printf("#x521,modp,%d,%d,modp_cycles=%lu,mbedtls_modp_cycles=%lu\n", COUNT, bad,
           (unsigned long)(c_mine / COUNT), (unsigned long)(c_lib / COUNT));
    mbedtls_mpi_free(&x2);
    mbedtls_mpi_free(&x1);
    mbedtls_mpi_free(&b);
    mbedtls_mpi_free(&a);
    mbedtls_ecp_group_free(&grp);
}

#endif /* PQB_P521_MODP */

/* ---- The nonce point on both cores (PQB_P521_DUAL) ------------------------------- */
#ifdef PQB_P521_DUAL

/* split bit; PQB_P521_SPLIT (through PQB_COPTS) moves it, from 200 to 383 */
#ifdef PQB_P521_SPLIT
#define X521_H PQB_P521_SPLIT
#else
#define X521_H 264
#endif
#if X521_H < 200 || X521_H > 383
#error "PQB_P521_SPLIT must be from 200 to 383 (window 5 needs nbits under 384)"
#endif
#define X521_NBITS_A X521_H           /* a' < 2^H */
#define X521_NBITS_B (522 - X521_H)   /* b' < 2^(521 - H), with a bit to spare */

int __real_mbedtls_ecp_mul_restartable(mbedtls_ecp_group* grp, mbedtls_ecp_point* R,
                                       const mbedtls_mpi* m, const mbedtls_ecp_point* P,
                                       int (*f_rng)(void*, unsigned char*, size_t),
                                       void* p_rng, mbedtls_ecp_restart_ctx* rs_ctx);

static mbedtls_ecp_group s_ga, s_gb; /* base points G and G' = 2^H G */
static mbedtls_mpi s_two_h;
static mbedtls_hmac_drbg_context s_rng1; /* the other core's coordinate randomization */
static TaskHandle_t s_task;
static int s_dual_ready;

static struct {
    mbedtls_mpi b;          /* b', set by the caller */
    mbedtls_ecp_point rb;   /* b'*G', set by the task */
    unsigned char seed[32]; /* fresh input for s_rng1 */
    int ret;
    volatile int done;
} s_job;

static void x521_worker(void* arg)
{
    (void)arg;
    for (;;) {
        ulTaskNotifyTake(pdTRUE, portMAX_DELAY);
        int ret = mbedtls_hmac_drbg_update(&s_rng1, s_job.seed, sizeof(s_job.seed));
        if (ret == 0) {
            ret = __real_mbedtls_ecp_mul_restartable(&s_gb, &s_job.rb, &s_job.b, &s_gb.G,
                                                     mbedtls_hmac_drbg_random, &s_rng1, NULL);
        }
        s_job.ret = ret;
        __atomic_store_n(&s_job.done, 1, __ATOMIC_RELEASE);
    }
}

/* cycles from the start of each split to: posting the job, the end of this core's half,
 * the end of the wait for the other core's, and the end; summed over the self-check's
 * calls */
static uint32_t s_mark_start, s_mark[4], s_mark_calls;
#define X521_MARK(i) \
    do { \
        s_mark[i] += esp_cpu_get_cycle_count() - s_mark_start; \
        s_mark_calls += (i) == 3; \
    } while (0)

/* R = m*G on both cores, for the P-521 group grp; 0 on success. */
static int x521_split_mul(mbedtls_ecp_group* grp, mbedtls_ecp_point* R, const mbedtls_mpi* m,
                          int (*f_rng)(void*, unsigned char*, size_t), void* p_rng)
{
    int ret;
    mbedtls_mpi k, t, a, sa, sb;
    mbedtls_ecp_point ra;
    mbedtls_mpi_init(&k);
    mbedtls_mpi_init(&t);
    mbedtls_mpi_init(&a);
    mbedtls_mpi_init(&sa);
    mbedtls_mpi_init(&sb);
    mbedtls_ecp_point_init(&ra);
    s_mark_start = esp_cpu_get_cycle_count();

    if (mbedtls_mpi_cmp_int(m, 1) < 0 || mbedtls_mpi_cmp_mpi(m, &grp->N) >= 0) {
        ret = MBEDTLS_ERR_ECP_INVALID_KEY;
        goto cleanup;
    }
    const int neg = mbedtls_mpi_get_bit(m, 0) == 0;
    MBEDTLS_MPI_CHK(mbedtls_mpi_copy(&k, m));
    MBEDTLS_MPI_CHK(mbedtls_mpi_sub_mpi(&t, &grp->N, m));
    MBEDTLS_MPI_CHK(mbedtls_mpi_safe_cond_assign(&k, &t, (unsigned char)neg));

    MBEDTLS_MPI_CHK(mbedtls_mpi_copy(&s_job.b, &k));
    MBEDTLS_MPI_CHK(mbedtls_mpi_shift_r(&s_job.b, X521_H));
    MBEDTLS_MPI_CHK(mbedtls_mpi_copy(&t, &s_job.b));
    MBEDTLS_MPI_CHK(mbedtls_mpi_shift_l(&t, X521_H));
    MBEDTLS_MPI_CHK(mbedtls_mpi_sub_mpi(&a, &k, &t));
    const int fix = mbedtls_mpi_get_bit(&s_job.b, 0) == 0;
    MBEDTLS_MPI_CHK(mbedtls_mpi_add_int(&s_job.b, &s_job.b, fix));
    MBEDTLS_MPI_CHK(mbedtls_mpi_sub_mpi(&t, &s_two_h, &a));
    MBEDTLS_MPI_CHK(mbedtls_mpi_safe_cond_assign(&a, &t, (unsigned char)fix));
    MBEDTLS_MPI_CHK(f_rng(p_rng, s_job.seed, sizeof(s_job.seed)));

    X521_MARK(0);
    s_job.done = 0;
    xTaskNotifyGive(s_task);
    ret = __real_mbedtls_ecp_mul_restartable(&s_ga, &ra, &a, &s_ga.G, f_rng, p_rng, NULL);
    X521_MARK(1);
    while (!__atomic_load_n(&s_job.done, __ATOMIC_ACQUIRE)) {
    }
    X521_MARK(2);
    if (ret == 0) {
        ret = s_job.ret;
    }
    if (ret) {
        goto cleanup;
    }
    /* R = s_all (s_a a'G + b'G'), s_all = -1 when neg, s_a = -1 when fix */
    MBEDTLS_MPI_CHK(mbedtls_mpi_lset(&sa, (neg ^ fix) ? -1 : 1));
    MBEDTLS_MPI_CHK(mbedtls_mpi_lset(&sb, neg ? -1 : 1));
    MBEDTLS_MPI_CHK(mbedtls_ecp_muladd(grp, R, &sa, &ra, &sb, &s_job.rb));
    X521_MARK(3);

cleanup:
    mbedtls_ecp_point_free(&ra);
    mbedtls_mpi_free(&sb);
    mbedtls_mpi_free(&sa);
    mbedtls_mpi_free(&a);
    mbedtls_mpi_free(&t);
    mbedtls_mpi_free(&k);
    return ret;
}

int __wrap_mbedtls_ecp_mul_restartable(mbedtls_ecp_group* grp, mbedtls_ecp_point* R,
                                       const mbedtls_mpi* m, const mbedtls_ecp_point* P,
                                       int (*f_rng)(void*, unsigned char*, size_t),
                                       void* p_rng, mbedtls_ecp_restart_ctx* rs_ctx)
{
    if (!s_dual_ready || rs_ctx != NULL || f_rng == NULL
        || grp->id != MBEDTLS_ECP_DP_SECP521R1 || P != &grp->G) {
        return __real_mbedtls_ecp_mul_restartable(grp, R, m, P, f_rng, p_rng, rs_ctx);
    }
    return x521_split_mul(grp, R, m, f_rng, p_rng);
}

/* Compare the split with mbedTLS's multiplication for a few scalars of both parities, and
 * time both; prints "#x521,split" and "#x521,split_marks" lines. */
static void x521_selfcheck(mbedtls_ecp_group* grp)
{
    enum { COUNT = 8 };
    mbedtls_mpi k;
    mbedtls_ecp_point r1, r2;
    mbedtls_mpi_init(&k);
    mbedtls_ecp_point_init(&r1);
    mbedtls_ecp_point_init(&r2);
    int bad = 0;
    uint32_t c_full = 0, c_split = 0;
    memset(s_mark, 0, sizeof(s_mark));
    s_mark_calls = 0;
    for (int i = 0; i < COUNT; i++) {
        unsigned char in[8] = { 'x', '5', '2', '1', 0, 0, 0, (unsigned char)i };
        unsigned char h[64];
        mbedtls_sha512(in, sizeof(in), h, 0);
        h[63] = (unsigned char)((h[63] & 0xfe) | (i & 1)); /* both parities */
        if (mbedtls_mpi_read_binary(&k, h, sizeof(h))) {
            bad++;
            continue;
        }
        uint32_t t0 = esp_cpu_get_cycle_count();
        const int e1 = __real_mbedtls_ecp_mul_restartable(grp, &r1, &k, &grp->G,
                                                          mbedtls_hmac_drbg_random, &s_rng1,
                                                          NULL);
        uint32_t t1 = esp_cpu_get_cycle_count();
        unsigned char seed[32];
        mbedtls_hmac_drbg_random(&s_rng1, seed, sizeof(seed));
        mbedtls_hmac_drbg_context rng0;
        mbedtls_hmac_drbg_init(&rng0);
        mbedtls_hmac_drbg_seed_buf(&rng0, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), seed,
                                   sizeof(seed));
        uint32_t t2 = esp_cpu_get_cycle_count();
        const int e2 = x521_split_mul(grp, &r2, &k, mbedtls_hmac_drbg_random, &rng0);
        uint32_t t3 = esp_cpu_get_cycle_count();
        mbedtls_hmac_drbg_free(&rng0);
        c_full += t1 - t0;
        c_split += t3 - t2;
        if (e1 || e2 || mbedtls_ecp_point_cmp(&r1, &r2)) {
            bad++;
        }
    }
    printf("#x521,split,%d,%d,full_cycles=%lu,split_cycles=%lu\n", COUNT, bad,
           (unsigned long)(c_full / COUNT), (unsigned long)(c_split / COUNT));
    if (s_mark_calls) {
        printf("#x521,split_marks,calls=%lu,post=%lu,half_a=%lu,half_b=%lu,done=%lu\n",
               (unsigned long)s_mark_calls, (unsigned long)(s_mark[0] / s_mark_calls),
               (unsigned long)(s_mark[1] / s_mark_calls),
               (unsigned long)(s_mark[2] / s_mark_calls),
               (unsigned long)(s_mark[3] / s_mark_calls));
    }
    mbedtls_ecp_point_free(&r2);
    mbedtls_ecp_point_free(&r1);
    mbedtls_mpi_free(&k);
}

/* Set up the groups, tables, and task; 0 on success. */
static int x521_dual_setup(void)
{
    static const unsigned char SEED[] = "pqb-x521-setup";
    mbedtls_ecp_group full;
    mbedtls_ecp_point gp, tmp;
    mbedtls_mpi one;
    mbedtls_ecp_group_init(&full);
    mbedtls_ecp_group_init(&s_ga);
    mbedtls_ecp_group_init(&s_gb);
    mbedtls_ecp_point_init(&gp);
    mbedtls_ecp_point_init(&tmp);
    mbedtls_mpi_init(&one);
    mbedtls_mpi_init(&s_two_h);
    mbedtls_mpi_init(&s_job.b);
    mbedtls_ecp_point_init(&s_job.rb);
    mbedtls_hmac_drbg_init(&s_rng1);
    int e = mbedtls_hmac_drbg_seed_buf(&s_rng1, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256),
                                       SEED, sizeof(SEED));
    e = e || mbedtls_ecp_group_load(&full, MBEDTLS_ECP_DP_SECP521R1)
        || mbedtls_ecp_group_load(&s_ga, MBEDTLS_ECP_DP_SECP521R1)
        || mbedtls_ecp_group_load(&s_gb, MBEDTLS_ECP_DP_SECP521R1)
        || mbedtls_mpi_lset(&s_two_h, 1) || mbedtls_mpi_shift_l(&s_two_h, X521_H)
        || mbedtls_mpi_lset(&one, 1)
        || __real_mbedtls_ecp_mul_restartable(&full, &gp, &s_two_h, &full.G,
                                              mbedtls_hmac_drbg_random, &s_rng1, NULL);
    /* A loaded group's G points at mbedTLS's static curve constants, and
     * mbedtls_mpi_copy() writes into the destination's limbs in place. With the curve
     * data in RAM (PQB_ECC_IRAM) a copy into s_gb.G would overwrite P-521's base point
     * for every group; give s_gb.G its own limbs first. */
    mbedtls_ecp_point_init(&s_gb.G);
    e = e || mbedtls_ecp_copy(&s_gb.G, &gp);
    if (!e) {
        /* Drop the static tables (made for the full scalar); the first multiplication
         * builds and keeps each group's own table. */
        s_ga.nbits = X521_NBITS_A;
        s_gb.nbits = X521_NBITS_B;
        s_ga.T = NULL;
        s_ga.T_size = 0;
        s_gb.T = NULL;
        s_gb.T_size = 0;
        e = __real_mbedtls_ecp_mul_restartable(&s_ga, &tmp, &one, &s_ga.G,
                                               mbedtls_hmac_drbg_random, &s_rng1, NULL)
            || __real_mbedtls_ecp_mul_restartable(&s_gb, &tmp, &one, &s_gb.G,
                                                  mbedtls_hmac_drbg_random, &s_rng1, NULL)
            || s_ga.T == NULL || s_gb.T == NULL;
    }
    const BaseType_t other = xPortGetCoreID() ? 0 : 1;
    e = e
        || xTaskCreatePinnedToCore(x521_worker, "x521", 8192, NULL, 5, &s_task, other)
            != pdPASS;
    if (!e) {
        x521_selfcheck(&full);
    }
    mbedtls_mpi_free(&one);
    mbedtls_ecp_point_free(&tmp);
    mbedtls_ecp_point_free(&gp);
    mbedtls_ecp_group_free(&full);
    return e;
}

#endif /* PQB_P521_DUAL */

#ifdef PQB_P521_DIAG
/* 17 x 17 limbs, product scanning with a 96-bit column accumulator */
static void diag_mul17(uint32_t r[34], const uint32_t a[17], const uint32_t b[17])
{
    uint64_t acc = 0;
    uint32_t hi = 0;
    for (int k = 0; k < 33; k++) {
        const int lo_i = k < 17 ? 0 : k - 16, hi_i = k < 17 ? k : 16;
        for (int i = lo_i; i <= hi_i; i++) {
            const uint64_t prod = (uint64_t)a[i] * b[k - i];
            acc += prod;
            hi += acc < prod;
        }
        r[k] = (uint32_t)acc;
        acc = (acc >> 32) | ((uint64_t)hi << 32);
        hi = 0;
    }
    r[33] = (uint32_t)acc;
}

/* Cycles of the pieces of one P-521 field multiplication; prints one "#x521,field"
 * line. */
static void diag_field(void)
{
    enum { REPS = 200 };
    mbedtls_ecp_group grp;
    mbedtls_mpi a, b, x;
    mbedtls_ecp_group_init(&grp);
    mbedtls_mpi_init(&a);
    mbedtls_mpi_init(&b);
    mbedtls_mpi_init(&x);
    mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP521R1);
    mbedtls_mpi_sub_int(&a, &grp.P, 12345);
    mbedtls_mpi_sub_int(&b, &grp.P, 67891);
    mbedtls_mpi_grow(&x, 40);
    uint32_t t0 = esp_cpu_get_cycle_count();
    for (int i = 0; i < REPS; i++) {
        mbedtls_mpi_mul_mpi(&x, &a, &b);
    }
    uint32_t t1 = esp_cpu_get_cycle_count();
    mbedtls_mpi c;
    mbedtls_mpi_init(&c);
    uint32_t c_alias = 0, c_modp = 0, c_add = 0;
    for (int i = 0; i < REPS; i++) {
        mbedtls_mpi_copy(&c, &a);
        uint32_t s0 = esp_cpu_get_cycle_count();
        mbedtls_mpi_mul_mpi(&c, &c, &b);
        uint32_t s1 = esp_cpu_get_cycle_count();
        grp.modp(&c);
        uint32_t s2 = esp_cpu_get_cycle_count();
        mbedtls_mpi_add_mpi(&c, &c, &b);
        uint32_t s3 = esp_cpu_get_cycle_count();
        c_alias += s1 - s0;
        c_modp += s2 - s1;
        c_add += s3 - s2;
    }
    uint32_t r[34];
    uint32_t t2 = esp_cpu_get_cycle_count();
    for (int i = 0; i < REPS; i++) {
        diag_mul17(r, a.p, b.p);
    }
    uint32_t t3 = esp_cpu_get_cycle_count();
    mbedtls_mpi_mul_mpi(&x, &a, &b);
    const int same = memcmp(r, x.p, sizeof(r)) == 0;
    printf("#x521,field,mul=%lu,mul_aliased=%lu,modp=%lu,add=%lu,mul17_c=%lu,same=%d,"
           "a_limbs=%u\n",
           (unsigned long)((t1 - t0) / REPS), (unsigned long)(c_alias / REPS),
           (unsigned long)(c_modp / REPS), (unsigned long)(c_add / REPS),
           (unsigned long)((t3 - t2) / REPS), same, (unsigned)a.n);
    {
        /* conditional assignment of one coordinate, as the comb's table selection does */
        mbedtls_mpi y;
        mbedtls_mpi_init(&y);
        mbedtls_mpi_copy(&y, &b);
        mbedtls_mpi_copy(&c, &a);
        uint32_t u0 = esp_cpu_get_cycle_count();
        for (int i = 0; i < REPS; i++) {
            mbedtls_mpi_safe_cond_assign(&c, &y, (unsigned char)(i & 1));
        }
        uint32_t u1 = esp_cpu_get_cycle_count();
        uint32_t c_wmul = 0, c_wsqr = 0, c_lsqr = 0;
#ifdef PQB_P521_MUL
        for (int i = 0; i < REPS; i++) {
            uint32_t s0 = esp_cpu_get_cycle_count();
            __wrap_mbedtls_mpi_mul_mpi(&x, &a, &b);
            uint32_t s1 = esp_cpu_get_cycle_count();
            __wrap_mbedtls_mpi_mul_mpi(&x, &a, &a);
            uint32_t s2 = esp_cpu_get_cycle_count();
            __real_mbedtls_mpi_mul_mpi(&x, &a, &a);
            uint32_t s3 = esp_cpu_get_cycle_count();
            c_wmul += s1 - s0;
            c_wsqr += s2 - s1;
            c_lsqr += s3 - s2;
        }
#endif
        printf("#x521,field2,cond_assign=%lu,wrap_mul17=%lu,wrap_sqr17=%lu,mbedtls_sqr17=%lu\n",
               (unsigned long)((u1 - u0) / REPS), (unsigned long)(c_wmul / REPS),
               (unsigned long)(c_wsqr / REPS), (unsigned long)(c_lsqr / REPS));
        mbedtls_mpi_free(&y);
    }
    mbedtls_mpi_free(&c);
    mbedtls_mpi_free(&x);
    mbedtls_mpi_free(&b);
    mbedtls_mpi_free(&a);
    mbedtls_ecp_group_free(&grp);
}
#endif

/* Set up and check once; called untimed before each P-521 signature. */
void pqb_p521_prepare(void)
{
    static int done;
    if (done) {
        return;
    }
    done = 1;
#ifdef PQB_P521_DIAG
    diag_field();
#endif
#ifdef PQB_P521_INV
    inv_selfcheck();
#endif
#ifdef PQB_P521_MUL
    mul_selfcheck();
#endif
#ifdef PQB_P521_CSEL
    csel_selfcheck();
#endif
#ifdef PQB_P521_MODP
    modp_selfcheck();
#endif
#ifdef PQB_P521_PROF
    {
        mbedtls_ecp_group grp;
        mbedtls_ecp_point r;
        mbedtls_mpi k;
        mbedtls_hmac_drbg_context rng;
        mbedtls_ecp_group_init(&grp);
        mbedtls_ecp_point_init(&r);
        mbedtls_mpi_init(&k);
        mbedtls_hmac_drbg_init(&rng);
        unsigned char h[64];
        mbedtls_sha512((const unsigned char*)"prof", 4, h, 0);
        mbedtls_hmac_drbg_seed_buf(&rng, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), h, 32);
        mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP521R1);
        mbedtls_mpi_read_binary(&k, h, 64);
        mbedtls_mpi_mod_mpi(&k, &k, &grp.N);
        mbedtls_ecp_mul(&grp, &r, &k, &grp.G, mbedtls_hmac_drbg_random, &rng); /* warm */
        memset(s_prof_cyc, 0, sizeof(s_prof_cyc));
        memset(s_prof_cnt, 0, sizeof(s_prof_cnt));
        s_prof_on = 1;
        const uint32_t t0 = esp_cpu_get_cycle_count();
        mbedtls_ecp_mul(&grp, &r, &k, &grp.G, mbedtls_hmac_drbg_random, &rng);
        const uint32_t total = esp_cpu_get_cycle_count() - t0;
        s_prof_on = 0;
        uint32_t sum = 0;
        for (int i = 0; i < PR_N; i++) {
            printf("#x521,prof,%s,cycles=%lu,calls=%lu\n", s_prof_name[i],
                   (unsigned long)s_prof_cyc[i], (unsigned long)s_prof_cnt[i]);
            sum += s_prof_cyc[i];
        }
        printf("#x521,prof,total=%lu,listed=%lu\n", (unsigned long)total, (unsigned long)sum);
        mbedtls_hmac_drbg_free(&rng);
        mbedtls_mpi_free(&k);
        mbedtls_ecp_point_free(&r);
        mbedtls_ecp_group_free(&grp);
    }
#endif
#ifdef PQB_P521_DUAL
    if (x521_dual_setup()) {
        printf("#x521,dual_setup_failed\n");
    } else {
        s_dual_ready = 1;
    }
#endif
    fflush(stdout);
}
