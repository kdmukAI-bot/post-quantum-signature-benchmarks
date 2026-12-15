/*
 * ECDSA verification over P-521 for public inputs (p521_verify.h). VARIABLE TIME: for
 * public data only.
 *
 * Verification accepts if u1 G + u2 Q has the x coordinate r modulo n, with w = s^-1,
 * u1 = e w, and u2 = r w modulo n. The arithmetic comes from the P2MR prototype
 * (seedsigner-p2mr-prototype, commit 13c21ea, native/p521_field.c, MIT license), which
 * verifies Schnorr signatures over P-521 with it:
 *
 * - Field elements are 17 32-bit limbs in [0, p), p = 2^521 - 1. A product is computed
 *   two rows at a time, a square by product scanning with each cross product once, and
 *   either is reduced in one pass that leaves it fully reduced.
 * - Points are multiplied by Straus's method with width-5 NAF digits and mixed additions:
 *   Q's odd multiples, made affine with one inversion, and a fixed table of the odd
 *   multiples of 2^(131 j) G for j below 4 (p521_verify_tables.inc), so that u1 G needs
 *   only 131 doublings. On one core both multiplications share u2 Q's doublings, about
 *   521 of them, with about 175 additions.
 * - Inversions use Bernstein and Yang's safegcd from libsecp256k1 (src/modinv32_impl.h,
 *   MIT license, by Peter Dettman and Pieter Wuille), generalized from 9 to 18 signed
 *   limbs of 30 bits, for a fixed 1,530 divsteps: their Theorem 11.2 needs 1,505 for 521
 *   bits. It runs in constant time, which verification doesn't need.
 *
 * New here: ECDSA's scalars modulo n (Montgomery products), the curve check of Q, the
 * split into parts for two cores, a full Jacobian addition to join the parts, and the
 * final check without an inversion: x = X / Z^2 is r modulo n if X = r Z^2, or, when
 * r + n < p, if X = (r + n) Z^2.
 */
#include "p521_verify.h"

#include <string.h>

#define FL P521V_LIMBS

typedef p521v_fe_t fe_t;
typedef p521v_aff_t aff_t;
typedef p521v_jac_t jac_t;

/* Field and point functions stay out of line: inlined into the point functions they made
 * code too large for the ESP32-P4's instruction cache (the prototype's notes). A build
 * may define P521V_HOT to place them, too. */
#ifndef P521V_HOT
#define P521V_HOT
#endif
#define FAST P521V_HOT __attribute__((noinline))

#include "p521_verify_tables.inc"

/* ---- Inversion modulo an odd number of up to 521 bits ------------------------------ */

#define INV_BITS 521
#define INV_LIMBS 18  /* signed 30-bit limbs: 540 bits */
#define INV_ROUNDS 51 /* rounds of 30 divsteps: 1,530 */
#define M30 ((int32_t)0x3FFFFFFF)
_Static_assert(30 * INV_ROUNDS >= (49 * INV_BITS + 57) / 17,
               "fewer divsteps than Theorem 11.2 requires");

typedef struct {
    int32_t v[INV_LIMBS];
} s30_t;

typedef struct {
    int32_t u, v, q, r;
} trans_t;

/* 30 divsteps on the bottom 30 bits of f and g: the transition matrix scaled by 2^30, and
 * the new eta = -delta (libsecp256k1's secp256k1_modinv32_divsteps_30() as it was before
 * its half-delta variant; eta starts at -1 for delta = 1) */
static int32_t inv_divsteps_30(int32_t eta, uint32_t f0, uint32_t g0, trans_t* t)
{
    uint32_t u = 1, v = 0, q = 0, r = 1;
    uint32_t c1, c2, mask1, mask2, f = f0, g = g0, x, y, z;
    for (int i = 0; i < 30; ++i) {
        c1 = (uint32_t)(eta >> 31);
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
        eta = (int32_t)(((uint32_t)eta ^ mask1) - (mask1 + 1));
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
    return eta;
}

/* [d, e] = t [d, e] / 2^30 modulo the modulus (secp256k1_modinv32_update_de_30) */
static void inv_update_de(s30_t* d, s30_t* e, const trans_t* t, const s30_t* mod,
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
    md -= (int32_t)((inv30 * (uint32_t)cd + (uint32_t)md) & (uint32_t)M30);
    me -= (int32_t)((inv30 * (uint32_t)ce + (uint32_t)me) & (uint32_t)M30);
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

/* [f, g] = t [f, g] / 2^30 (secp256k1_modinv32_update_fg_30) */
static void inv_update_fg(s30_t* f, s30_t* g, const trans_t* t)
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

/* r from (-2 mod, mod) to [0, mod), negated first if sign < 0
 * (secp256k1_modinv32_normalize_30) */
static void inv_normalize(s30_t* r, int32_t sign, const s30_t* mod)
{
    int32_t cond_add, cond_negate;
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

/* A number below 2^540 from 17 32-bit limbs to 30-bit ones */
static void inv_to_s30(s30_t* r, const uint32_t a[FL])
{
    for (int i = 0; i < INV_LIMBS; ++i) {
        const int bit = 30 * i, w = bit / 32, s = bit % 32;
        const uint64_t lo = w < FL ? a[w] : 0, hi = w + 1 < FL ? a[w + 1] : 0;
        r->v[i] = (int32_t)(((lo | (hi << 32)) >> s) & (uint32_t)M30);
    }
}

/* A number in [0, 2^521) from 30-bit limbs to 17 32-bit ones */
static void inv_from_s30(uint32_t out[FL], const s30_t* r)
{
    memset(out, 0, FL * sizeof(uint32_t));
    for (int i = 0; i < INV_LIMBS; ++i) {
        const int bit = 30 * i, w = bit / 32, s = bit % 32;
        const uint64_t x = (uint64_t)(uint32_t)r->v[i] << s;
        if (w < FL) {
            out[w] |= (uint32_t)x;
        }
        if (w + 1 < FL) {
            out[w + 1] |= (uint32_t)(x >> 32);
        }
    }
}

/* out = a^-1 mod m for an odd m of 3 to 521 bits and a in [1, m); 0 on success, -1 if
 * g didn't reach 0 or the GCD isn't 1 (only a fault, for a prime m) */
static int inv_mod(uint32_t out[FL], const uint32_t a[FL], const uint32_t m[FL])
{
    s30_t mod, d, e, f, g;
    inv_to_s30(&mod, m);
    inv_to_s30(&g, a);
    /* m's inverse modulo 2^30 by Newton's iteration: m is its own inverse modulo 8, and
     * each step doubles the bits that are right */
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
    int32_t eta = -1;
    for (int i = 0; i < INV_ROUNDS; ++i) {
        trans_t t;
        eta = inv_divsteps_30(eta, (uint32_t)f.v[0], (uint32_t)g.v[0], &t);
        inv_update_de(&d, &e, &t, &mod, inv30);
        inv_update_fg(&f, &g, &t);
    }
    /* g is now 0 and f is +-1: limbs below the top one are in [0, 2^30), so -1 is M30 in
     * each of them and -1 in the top one */
    uint32_t g_any = 0, not_one = (uint32_t)(f.v[0] ^ 1),
             not_minus_one = (uint32_t)(f.v[INV_LIMBS - 1] ^ -1);
    for (int i = 0; i < INV_LIMBS; ++i) {
        g_any |= (uint32_t)g.v[i];
    }
    for (int i = 1; i < INV_LIMBS; ++i) {
        not_one |= (uint32_t)f.v[i];
    }
    for (int i = 0; i < INV_LIMBS - 1; ++i) {
        not_minus_one |= (uint32_t)(f.v[i] ^ M30);
    }
    if (g_any != 0 || (not_one != 0 && not_minus_one != 0)) {
        return -1;
    }
    inv_normalize(&d, f.v[INV_LIMBS - 1], &mod);
    inv_from_s30(out, &d);
    return 0;
}

/* ---- Field arithmetic modulo p = 2^521 - 1 ----------------------------------------- */

/* UMAAL (hi:lo = x y + hi + lo in one instruction) on the Arm cores that have it: the
 * ARM1176 (ARMv6, ARM state), the Cortex-A cores, and the Cortex-M33 (with its DSP
 * extension). GCC doesn't emit it for the portable code: in the Pi Zero 2 W's build the
 * portable square is 153 UMULLs and about 550 additions with carry. The product and the
 * square each use it unless P521V_NO_UMAAL_MUL or P521V_NO_UMAAL_SQR (P521V_NO_UMAAL for
 * both) keeps the portable code. On the Pi Zero's ARM1176 UMAAL took 4% off a
 * verification in the harness (7% in p521_verify_driver.c), mostly in the product; on the
 * Pi Zero 2 W's Cortex-A53 it added 10% (9% in the driver), so that build keeps the
 * portable code (harness/linux/Makefile). */
#if !defined(P521V_NO_UMAAL) && defined(__ARM_ARCH) && __ARM_ARCH >= 6                  \
    && (!defined(__thumb__) || defined(__thumb2__))                                       \
    && (!defined(__ARM_ARCH_PROFILE) || __ARM_ARCH_PROFILE != 'M' || defined(__ARM_FEATURE_DSP))
#ifndef P521V_NO_UMAAL_MUL
#define P521V_UMAAL_MUL 1
#endif
#ifndef P521V_NO_UMAAL_SQR
#define P521V_UMAAL_SQR 1
#endif
#endif

#if defined(P521V_UMAAL_MUL) || defined(P521V_UMAAL_SQR)
#define UMAAL(lo, hi, x, y) __asm__("umaal %0, %1, %2, %3" : "+r"(lo), "+r"(hi) : "r"(x), "r"(y))

#endif

/* (c2, c1, c0) += a * b */
#define MAC(a, b)                                                       \
    do {                                                                \
        const uint64_t p_ = (uint64_t)(a) * (b);                        \
        const uint32_t pl_ = (uint32_t)p_;                              \
        uint32_t ph_ = (uint32_t)(p_ >> 32);                            \
        c0 += pl_;                                                      \
        ph_ += c0 < pl_; /* ph_ <= 2^32 - 2, so this cannot overflow */ \
        c1 += ph_;                                                      \
        c2 += c1 < ph_;                                                 \
    } while (0)

/* rp[j] += a[j] * bi + carry, with the new carry in carry */
#define ROW_MAC(j)                                               \
    do {                                                         \
        const uint64_t t_ = (uint64_t)a[j] * bi + rp[j] + carry; \
        rp[j] = (uint32_t)t_;                                    \
        carry = (uint32_t)(t_ >> 32);                            \
    } while (0)

/* Step k of two rows at once: rp[k] += a[k] * b0 + a[k - 1] * b1, with the carries c0
 * and c1 of the two rows. Each 64-bit sum is at most (2^32 - 1)^2 + 2 (2^32 - 1). */
#define PAIR_STEP(k)                                                         \
    do {                                                                     \
        const uint64_t t0_ = (uint64_t)a[k] * b0 + rp[k] + c0;               \
        const uint64_t t1_ = (uint64_t)a[(k) - 1] * b1 + (uint32_t)t0_ + c1; \
        rp[k] = (uint32_t)t1_;                                               \
        c0 = (uint32_t)(t0_ >> 32);                                          \
        c1 = (uint32_t)(t1_ >> 32);                                          \
    } while (0)

#ifdef P521V_UMAAL_MUL

/* r = a * b, 17 limbs each, two rows at a time as in the portable product, each step one
 * UMAAL per row */
static FAST void mul_17(uint32_t* restrict r, const uint32_t* restrict a,
                        const uint32_t* restrict b)
{
    memset(r, 0, FL * sizeof(uint32_t));
    for (int i = 0; i < FL - 1; i += 2) {
        const uint32_t b0 = b[i], b1 = b[i + 1];
        uint32_t* rp = r + i;
        uint32_t lo = rp[0], c0 = 0, c1 = 0;
        UMAAL(lo, c0, a[0], b0);
        rp[0] = lo;
#pragma GCC unroll 16
        for (int k = 1; k < FL; k++) {
            lo = rp[k];
            UMAAL(lo, c0, a[k], b0);
            UMAAL(lo, c1, a[k - 1], b1);
            rp[k] = lo;
        }
        lo = c0;
        UMAAL(lo, c1, a[FL - 1], b1);
        rp[FL] = lo;
        rp[FL + 1] = c1;
    }
    const uint32_t bi = b[FL - 1];
    uint32_t* rp = r + FL - 1;
    uint32_t c = 0;
#pragma GCC unroll 17
    for (int j = 0; j < FL; j++) {
        uint32_t lo = rp[j];
        UMAAL(lo, c, a[j], bi);
        rp[j] = lo;
    }
    rp[FL] = c;
}

#else

/* r = a * b, 17 limbs each, two rows at a time so that each limb of r is read and
 * written once for both */
static FAST void mul_17(uint32_t* restrict r, const uint32_t* restrict a,
                        const uint32_t* restrict b)
{
    memset(r, 0, FL * sizeof(uint32_t));
    for (int i = 0; i < FL - 1; i += 2) {
        const uint32_t b0 = b[i], b1 = b[i + 1];
        uint32_t* rp = r + i;
        uint64_t t = (uint64_t)a[0] * b0 + rp[0];
        rp[0] = (uint32_t)t;
        uint32_t c0 = (uint32_t)(t >> 32), c1 = 0;
        PAIR_STEP(1);
        PAIR_STEP(2);
        PAIR_STEP(3);
        PAIR_STEP(4);
        PAIR_STEP(5);
        PAIR_STEP(6);
        PAIR_STEP(7);
        PAIR_STEP(8);
        PAIR_STEP(9);
        PAIR_STEP(10);
        PAIR_STEP(11);
        PAIR_STEP(12);
        PAIR_STEP(13);
        PAIR_STEP(14);
        PAIR_STEP(15);
        PAIR_STEP(16);
        t = (uint64_t)a[FL - 1] * b1 + c0 + c1;
        rp[FL] = (uint32_t)t;
        rp[FL + 1] = (uint32_t)(t >> 32);
    }
    const uint32_t bi = b[FL - 1];
    uint32_t* rp = r + FL - 1;
    uint32_t carry = 0;
    ROW_MAC(0);
    ROW_MAC(1);
    ROW_MAC(2);
    ROW_MAC(3);
    ROW_MAC(4);
    ROW_MAC(5);
    ROW_MAC(6);
    ROW_MAC(7);
    ROW_MAC(8);
    ROW_MAC(9);
    ROW_MAC(10);
    ROW_MAC(11);
    ROW_MAC(12);
    ROW_MAC(13);
    ROW_MAC(14);
    ROW_MAC(15);
    ROW_MAC(16);
    rp[FL] = carry;
}

#endif /* P521V_UMAAL_MUL */

#ifdef P521V_UMAAL_SQR

/* r = a^2, 17 limbs: the 136 cross products once, row by row, then doubled with the 17
 * squares added */
static FAST void sqr_17(uint32_t r[2 * FL], const uint32_t a[FL])
{
    memset(r, 0, FL * sizeof(uint32_t));
    r[2 * FL - 1] = 0;
    /* row i adds a[i] a[j] for j > i at r[i + j] and writes r[i + 17] */
#pragma GCC unroll 16
    for (int i = 0; i < FL - 1; i++) {
        const uint32_t ai = a[i];
        uint32_t c = 0;
#pragma GCC unroll 16
        for (int j = i + 1; j < FL; j++) {
            uint32_t lo = r[i + j];
            UMAAL(lo, c, ai, a[j]);
            r[i + j] = lo;
        }
        r[i + FL] = c;
    }
    /* r = 2 r + the squares, 64 bits at a time */
    uint32_t top = 0, carry = 0;
    for (int i = 0; i < FL; i++) {
        const uint32_t x0 = r[2 * i], x1 = r[2 * i + 1];
        uint32_t lo = (x0 << 1) | top, hi = carry;
        const uint32_t d1 = (x1 << 1) | (x0 >> 31);
        top = x1 >> 31;
        UMAAL(lo, hi, a[i], a[i]);
        r[2 * i] = lo;
        const uint32_t sum = d1 + hi;
        carry = sum < hi;
        r[2 * i + 1] = sum;
    }
}

#else

#ifdef P521V_SQR_ROWS

/* r = a^2, 17 limbs: the 136 cross products once, row by row with 64-bit sums as in the
 * product, then doubled with the 17 squares added */
static FAST void sqr_17(uint32_t r[2 * FL], const uint32_t a[FL])
{
    memset(r, 0, FL * sizeof(uint32_t));
    r[2 * FL - 1] = 0;
    /* row i adds a[i] a[j] for j > i at r[i + j] and writes r[i + 17] */
    for (int i = 0; i < FL - 1; i++) {
        const uint32_t ai = a[i];
        uint32_t c = 0;
#pragma GCC unroll 16
        for (int j = i + 1; j < FL; j++) {
            const uint64_t t = (uint64_t)ai * a[j] + r[i + j] + c;
            r[i + j] = (uint32_t)t;
            c = (uint32_t)(t >> 32);
        }
        r[i + FL] = c;
    }
    /* r = 2 r + the squares; each sum is below 3 * 2^32, so the carry is at most 2 */
    uint32_t c = 0;
#pragma GCC unroll 17
    for (int i = 0; i < FL; i++) {
        const uint64_t sq = (uint64_t)a[i] * a[i];
        uint64_t t = ((uint64_t)r[2 * i] << 1) + (uint32_t)sq + c;
        r[2 * i] = (uint32_t)t;
        t = ((uint64_t)r[2 * i + 1] << 1) + (uint32_t)(sq >> 32) + (uint32_t)(t >> 32);
        r[2 * i + 1] = (uint32_t)t;
        c = (uint32_t)(t >> 32);
    }
}

#else

/* r = a^2, 17 limbs, by product scanning with each cross product computed once */
static FAST void sqr_17(uint32_t r[2 * FL], const uint32_t a[FL])
{
    uint32_t a0 = 0, a1 = 0, a2 = 0; /* the running sum */
#pragma GCC unroll 40
    for (int k = 0; k < 2 * FL - 1; k++) {
        uint32_t c0 = 0, c1 = 0, c2 = 0; /* this column's cross products */
#pragma GCC unroll 20
        for (int i = (k < FL ? 0 : k - (FL - 1)); i < k - i; i++) {
            MAC(a[i], a[k - i]);
        }
        c2 = (c2 << 1) | (c1 >> 31);
        c1 = (c1 << 1) | (c0 >> 31);
        c0 <<= 1;
        if ((k & 1) == 0) {
            MAC(a[k / 2], a[k / 2]);
        }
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
    r[2 * FL - 1] = a0;
}

#endif /* P521V_SQR_ROWS */

#endif /* P521V_UMAAL_SQR */

/*
 * out = (in mod p) for an input below 2^1042 given as its low 16 limbs (lo) and its limbs
 * 16 to 33 (t), fully reduced: three passes over 17 limbs. out may be lo.
 *   S = A0 + A1 with in = A0 + 2^521 A1 and A0 < 2^521, so S < 2^522
 *   X = L + H + 1 with S = L + 2^521 H and L < 2^521, so X <= 2^521 + 1
 *   with k = X >> 521: in mod p = X - 2^521 if k = 1, X - 1 if k = 0
 */
static inline void fold_p521(uint32_t out[FL], const uint32_t lo[FL - 1],
                             const uint32_t t[FL + 1])
{
    uint64_t c = 0;
    for (int i = 0; i < FL - 1; i++) {
        c += (uint64_t)lo[i] + ((t[i] >> 9) | (t[i + 1] << 23));
        out[i] = (uint32_t)c;
        c >>= 32;
    }
    c += (uint64_t)(t[0] & 0x1ff) + ((t[FL - 1] >> 9) | (t[FL] << 23));
    uint32_t top = (uint32_t)c;
    c = (uint64_t)(top >> 9) + 1;
    top &= 0x1ff;
    for (int i = 0; i < FL - 1; i++) {
        c += out[i];
        out[i] = (uint32_t)c;
        c >>= 32;
    }
    top += (uint32_t)c;
    uint32_t borrow = 1 - (top >> 9);
    top &= 0x1ff;
    for (int i = 0; i < FL - 1; i++) {
        const uint32_t v = out[i];
        out[i] = v - borrow;
        borrow &= v == 0;
    }
    out[FL - 1] = top - borrow;
}

static const fe_t FE_ZERO = { { 0 } };
static const fe_t FE_ONE = { { 1 } };

static FAST void fe_mul(fe_t* r, const fe_t* a, const fe_t* b)
{
    uint32_t w[2 * FL];
    mul_17(w, a->v, b->v);
    fold_p521(r->v, w, w + FL - 1);
}

static FAST void fe_sqr(fe_t* r, const fe_t* a)
{
    uint32_t w[2 * FL];
    sqr_17(w, a->v);
    fold_p521(r->v, w, w + FL - 1);
}

/* r1 = a1 b1 and r2 = a2 b2, each a square when its b is NULL. With a multiplier beside
 * the processor (P521V_HW_MUL), r1 is computed on it while the processor computes r2, so
 * neither output may be an input of the other product (each may be one of its own).
 * Inlined, so that the NULL tests go away at compile time. */
static inline __attribute__((always_inline)) void fe_mul2(fe_t* r1, const fe_t* a1,
                                                          const fe_t* b1, fe_t* r2,
                                                          const fe_t* a2, const fe_t* b2)
{
#ifdef P521V_HW_MUL
    if (p521v_hw_start(a1->v, (b1 ? b1 : a1)->v)) {
        if (b2) {
            fe_mul(r2, a2, b2);
        } else {
            fe_sqr(r2, a2);
        }
        uint32_t w[P521V_HW_LIMBS] __attribute__((aligned(16)));
        p521v_hw_finish(w);
        fold_p521(r1->v, w, w + FL - 1);
        return;
    }
#endif
    if (b1) {
        fe_mul(r1, a1, b1);
    } else {
        fe_sqr(r1, a1);
    }
    if (b2) {
        fe_mul(r2, a2, b2);
    } else {
        fe_sqr(r2, a2);
    }
}

/* r = a + b mod p: a sum below 2p, minus p if it is p or more */
static FAST void fe_add(fe_t* r, const fe_t* a, const fe_t* b)
{
    uint64_t c = 0;
    for (int i = 0; i < FL; i++) {
        c += (uint64_t)a->v[i] + b->v[i];
        r->v[i] = (uint32_t)c;
        c >>= 32;
    }
    int at_least_p = r->v[FL - 1] > 0x1ff;
    if (r->v[FL - 1] == 0x1ff) {
        at_least_p = 1;
        for (int i = 0; i < FL - 1 && at_least_p; i++) {
            at_least_p = r->v[i] == 0xffffffff;
        }
    }
    if (at_least_p) {
        for (int i = 0; i < FL && ++r->v[i] == 0; i++) {
        }
        r->v[FL - 1] -= 0x200;
    }
}

/* r = a - b mod p: a negative difference plus p, as 2^544 + a - b, minus 1, plus 2^521 */
static FAST void fe_sub(fe_t* r, const fe_t* a, const fe_t* b)
{
    uint32_t borrow = 0;
    for (int i = 0; i < FL; i++) {
        const uint64_t d = (uint64_t)a->v[i] - b->v[i] - borrow;
        r->v[i] = (uint32_t)d;
        borrow = (uint32_t)(d >> 32) & 1;
    }
    if (borrow) {
        for (int i = 0; i < FL && r->v[i]-- == 0; i++) {
        }
        r->v[FL - 1] += 0x200;
    }
}

static int fe_is_zero(const fe_t* a)
{
    uint32_t any = 0;
    for (int i = 0; i < FL; i++) {
        any |= a->v[i];
    }
    return any == 0;
}

static int fe_equal(const fe_t* a, const fe_t* b)
{
    return memcmp(a->v, b->v, sizeof(a->v)) == 0;
}

/* r = a^-1 mod p, a nonzero */
static int fe_inv(fe_t* r, const fe_t* a)
{
    static const uint32_t P_LIMBS[FL] = { 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
                                          0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
                                          0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
                                          0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
                                          0x1ff };
    return inv_mod(r->v, a->v, P_LIMBS);
}

/* ---- Big-endian bytes and scalars modulo n ----------------------------------------- */

/* 66 big-endian bytes to 17 limbs (a number below 2^528) */
static void limbs_from_bytes(uint32_t out[FL], const uint8_t in[P521V_LEN])
{
    memset(out, 0, FL * sizeof(uint32_t));
    for (int i = 0; i < P521V_LEN; i++) {
        const int bit = 8 * (P521V_LEN - 1 - i);
        out[bit / 32] |= (uint32_t)in[i] << (bit % 32);
    }
}

/* -1, 0, or 1 as a < b, a = b, or a > b */
static int cmp_limbs(const uint32_t a[FL], const uint32_t b[FL])
{
    for (int i = FL - 1; i >= 0; i--) {
        if (a[i] != b[i]) {
            return a[i] < b[i] ? -1 : 1;
        }
    }
    return 0;
}

static int is_zero_limbs(const uint32_t a[FL])
{
    uint32_t any = 0;
    for (int i = 0; i < FL; i++) {
        any |= a[i];
    }
    return any == 0;
}

/* Whether a number of 17 limbs is below p = 2^521 - 1 */
static int below_p(const uint32_t a[FL])
{
    if (a[FL - 1] != 0x1ff) {
        return a[FL - 1] < 0x1ff;
    }
    for (int i = 0; i < FL - 1; i++) {
        if (a[i] != 0xffffffff) {
            return 1;
        }
    }
    return 0;
}

/* a -= b, for a >= b */
static void sub_limbs(uint32_t a[FL], const uint32_t b[FL])
{
    uint32_t borrow = 0;
    for (int i = 0; i < FL; i++) {
        const uint64_t d = (uint64_t)a[i] - b[i] - borrow;
        a[i] = (uint32_t)d;
        borrow = (uint32_t)(d >> 32) & 1;
    }
}

/*
 * out = a b / 2^544 mod n (Montgomery's product, coarsely integrated operand scanning),
 * for a below 2^521 and b below n. The sum before the last subtraction is below
 * (a b + 2^544 n) / 2^544 < 2n, so one subtraction leaves it below n.
 */
static void mont_mul_n(uint32_t out[FL], const uint32_t a[FL], const uint32_t b[FL])
{
    uint32_t t[FL + 2] = { 0 };
    for (int i = 0; i < FL; i++) {
        uint64_t c = 0;
        for (int j = 0; j < FL; j++) {
            c += (uint64_t)a[j] * b[i] + t[j];
            t[j] = (uint32_t)c;
            c >>= 32;
        }
        c += t[FL];
        t[FL] = (uint32_t)c;
        t[FL + 1] = (uint32_t)(c >> 32);
        const uint32_t m = t[0] * N0INV;
        c = ((uint64_t)m * N_LIMBS[0] + t[0]) >> 32;
        for (int j = 1; j < FL; j++) {
            c += (uint64_t)m * N_LIMBS[j] + t[j];
            t[j - 1] = (uint32_t)c;
            c >>= 32;
        }
        c += t[FL];
        t[FL - 1] = (uint32_t)c;
        t[FL] = t[FL + 1] + (uint32_t)(c >> 32);
    }
    if (t[FL] != 0 || cmp_limbs(t, N_LIMBS) >= 0) {
        sub_limbs(t, N_LIMBS);
    }
    memcpy(out, t, FL * sizeof(uint32_t));
}

/* e: the digest's leftmost 521 bits, as a number (FIPS 186-5, section 6.4.2) */
static void digest_to_e(uint32_t e[FL], const uint8_t* digest, size_t dlen)
{
    uint8_t buf[P521V_LEN] = { 0 };
    const size_t take = dlen < P521V_LEN ? dlen : P521V_LEN;
    memcpy(buf + P521V_LEN - take, digest, take);
    limbs_from_bytes(e, buf);
    const int extra = 8 * (int)take - 521;
    if (extra > 0) { /* only 528 bits can exceed 521: shift right by 7 */
        for (int i = 0; i < FL; i++) {
            e[i] = (e[i] >> extra) | (i + 1 < FL ? e[i + 1] << (32 - extra) : 0);
        }
    }
}

/* ---- Points ------------------------------------------------------------------------ */

/* r = 2p for curves with a = -3 ("dbl-2001-b" in the Explicit-Formulas Database); r may
 * be p. Infinity stays infinity (z = 0). */
static FAST void jac_double(jac_t* r, const jac_t* p)
{
    fe_t delta, gamma, beta, alpha, gg, t1, t2;
    /* three pairs of independent products (fe_mul2) */
    fe_mul2(&gamma, &p->y, NULL, &delta, &p->z, NULL);
    fe_sub(&t1, &p->x, &delta);
    fe_add(&t2, &p->x, &delta);
    fe_mul2(&beta, &p->x, &gamma, &alpha, &t1, &t2);
    fe_add(&t1, &p->y, &p->z);
    fe_mul2(&gg, &gamma, NULL, &t1, &t1, NULL); /* gamma^2 and (y + z)^2 */
    fe_add(&t2, &alpha, &alpha);
    fe_add(&alpha, &t2, &alpha); /* alpha = 3 (x - delta)(x + delta) */
    /* z3 = (y + z)^2 - gamma - delta, after the last use of p */
    fe_sub(&t1, &t1, &gamma);
    fe_sub(&r->z, &t1, &delta);
    /* x3 = alpha^2 - 8 beta */
    fe_add(&t2, &beta, &beta);
    fe_add(&t2, &t2, &t2); /* 4 beta */
    fe_sqr(&t1, &alpha);
    fe_sub(&t1, &t1, &t2);
    fe_sub(&r->x, &t1, &t2);
    /* y3 = alpha (4 beta - x3) - 8 gamma^2 */
    fe_sub(&t2, &t2, &r->x);
    fe_mul(&t2, &alpha, &t2);
    fe_add(&gg, &gg, &gg);
    fe_add(&gg, &gg, &gg);
    fe_add(&gg, &gg, &gg);
    fe_sub(&r->y, &t2, &gg);
}

static void jac_set_infinity(jac_t* r)
{
    r->x = FE_ONE;
    r->y = FE_ONE;
    r->z = FE_ZERO;
}

/* r = p + q with q affine ("madd-2007-bl"); r may be p. Handles p at infinity, p = q (a
 * doubling), and p = -q (infinity). */
static FAST void jac_add_affine(jac_t* r, const jac_t* p, const aff_t* q)
{
    if (fe_is_zero(&p->z)) {
        r->x = q->x;
        r->y = q->y;
        r->z = FE_ONE;
        return;
    }
    fe_t z1z1, u2, s2, h, hh, i, j, rr, v, t, zh, y1j;
    /* five pairs of independent products (fe_mul2) */
    fe_mul2(&s2, &q->y, &p->z, &z1z1, &p->z, NULL);
    fe_mul2(&u2, &q->x, &z1z1, &s2, &s2, &z1z1);
    fe_sub(&h, &u2, &p->x);
    fe_sub(&rr, &s2, &p->y);
    if (fe_is_zero(&h)) {
        if (fe_is_zero(&rr)) {
            jac_double(r, p);
        } else {
            jac_set_infinity(r);
        }
        return;
    }
    fe_add(&rr, &rr, &rr); /* r = 2 (s2 - y1) */
    fe_add(&zh, &p->z, &h);
    fe_mul2(&zh, &zh, NULL, &hh, &h, NULL); /* (z1 + h)^2 and h^2 */
    fe_add(&i, &hh, &hh);
    fe_add(&i, &i, &i); /* i = 4 hh */
    fe_mul2(&j, &h, &i, &v, &p->x, &i);
    fe_mul2(&y1j, &p->y, &j, &t, &rr, NULL); /* y1 j and r^2 */
    fe_add(&y1j, &y1j, &y1j); /* 2 y1 j */
    /* z3 = (z1 + h)^2 - z1z1 - hh, after the last use of p */
    fe_sub(&zh, &zh, &z1z1);
    fe_sub(&r->z, &zh, &hh);
    /* x3 = r^2 - j - 2 v */
    fe_sub(&t, &t, &j);
    fe_sub(&t, &t, &v);
    fe_sub(&r->x, &t, &v);
    /* y3 = r (v - x3) - 2 y1 j */
    fe_sub(&t, &v, &r->x);
    fe_mul(&t, &rr, &t);
    fe_sub(&r->y, &t, &y1j);
}

/* r = p + q, both Jacobian ("add-2007-bl"); r may be p or q. Handles either at infinity,
 * p = q (a doubling), and p = -q (infinity). */
static void jac_add(jac_t* r, const jac_t* p, const jac_t* q)
{
    if (fe_is_zero(&p->z)) {
        *r = *q;
        return;
    }
    if (fe_is_zero(&q->z)) {
        *r = *p;
        return;
    }
    fe_t z1z1, z2z2, u1, u2, s1, s2, h, i, j, rr, v, t;
    fe_sqr(&z1z1, &p->z);
    fe_sqr(&z2z2, &q->z);
    fe_mul(&u1, &p->x, &z2z2);
    fe_mul(&u2, &q->x, &z1z1);
    fe_mul(&s1, &p->y, &q->z);
    fe_mul(&s1, &s1, &z2z2);
    fe_mul(&s2, &q->y, &p->z);
    fe_mul(&s2, &s2, &z1z1);
    fe_sub(&h, &u2, &u1);
    fe_sub(&rr, &s2, &s1);
    if (fe_is_zero(&h)) {
        if (fe_is_zero(&rr)) {
            jac_double(r, p);
        } else {
            jac_set_infinity(r);
        }
        return;
    }
    fe_add(&rr, &rr, &rr); /* r = 2 (s2 - s1) */
    fe_add(&i, &h, &h);
    fe_sqr(&i, &i);     /* i = (2h)^2 */
    fe_mul(&j, &h, &i);
    fe_mul(&v, &u1, &i);
    /* z3 = ((z1 + z2)^2 - z1z1 - z2z2) h, the last use of p and q */
    fe_add(&t, &p->z, &q->z);
    fe_sqr(&t, &t);
    fe_sub(&t, &t, &z1z1);
    fe_sub(&t, &t, &z2z2);
    fe_mul(&r->z, &t, &h);
    /* x3 = r^2 - j - 2 v */
    fe_sqr(&t, &rr);
    fe_sub(&t, &t, &j);
    fe_sub(&t, &t, &v);
    fe_sub(&r->x, &t, &v);
    /* y3 = r (v - x3) - 2 s1 j */
    fe_sub(&t, &v, &r->x);
    fe_mul(&t, &rr, &t);
    fe_mul(&s1, &s1, &j);
    fe_add(&s1, &s1, &s1);
    fe_sub(&r->y, &t, &s1);
}

/* The affine coordinates of points none of which is at infinity, with one inversion
 * (Montgomery's trick); 0 on success */
static int jac_to_affine_many(aff_t* out, const jac_t* in, int count)
{
    fe_t c[8], inv, zi, zi2;
    if (count < 1 || count > 8) {
        return -1;
    }
    c[0] = in[0].z;
    for (int k = 1; k < count; k++) {
        fe_mul(&c[k], &c[k - 1], &in[k].z);
    }
    if (fe_inv(&inv, &c[count - 1]) != 0) {
        return -1;
    }
    for (int k = count - 1; k >= 0; k--) {
        if (k > 0) {
            fe_mul(&zi, &inv, &c[k - 1]);  /* 1 / z_k */
            fe_mul(&inv, &inv, &in[k].z); /* 1 / (z_0 ... z_(k-1)) */
        } else {
            zi = inv;
        }
        fe_sqr(&zi2, &zi);
        fe_mul(&out[k].x, &in[k].x, &zi2);
        fe_mul(&zi2, &zi2, &zi);
        fe_mul(&out[k].y, &in[k].y, &zi2);
    }
    return 0;
}

/* table[k] = (2k + 1) p for k < 8, affine, for an affine point p of order above 15; 0 on
 * success */
static int odd_multiples(aff_t table[8], const aff_t* p)
{
    jac_t odd[8], p2;
    aff_t p2_aff;
    table[0] = *p;
    odd[0].x = p->x;
    odd[0].y = p->y;
    odd[0].z = FE_ONE;
    jac_double(&p2, &odd[0]);
    if (jac_to_affine_many(&p2_aff, &p2, 1) != 0) {
        return -1;
    }
    for (int k = 1; k < 8; k++) {
        jac_add_affine(&odd[k], &odd[k - 1], &p2_aff);
    }
    return jac_to_affine_many(table + 1, odd + 1, 7);
}

/* Bits start to start + count - 1 of m, as a number */
static void bit_range(uint32_t out[FL], const uint32_t m[FL], int start, int count)
{
    memset(out, 0, FL * sizeof(uint32_t));
    for (int i = 0; i < count && start + i < 32 * FL; i++) {
        const int b = start + i;
        out[i / 32] |= ((m[b / 32] >> (b % 32)) & 1) << (i % 32);
    }
}

/* The width-5 NAF of m: digits 0 or odd in [-15, 15], lowest first. Returns the number of
 * digits, at most one more than m's bit length, or -1 if more than max. */
static int wnaf_5(int8_t* digits, int max, const uint32_t m[FL])
{
    uint32_t k[FL + 1] = { 0 };
    memcpy(k, m, FL * sizeof(uint32_t));
    int len = 0;
    for (;;) {
        uint32_t any = 0;
        for (int i = 0; i < FL + 1; i++) {
            any |= k[i];
        }
        if (any == 0) {
            return len;
        }
        if (len == max) {
            return -1;
        }
        int d = 0;
        if (k[0] & 1) {
            d = (int)(k[0] & 31);
            if (d >= 16) {
                d -= 32;
            }
            if (d > 0) { /* k -= d */
                uint32_t borrow = (uint32_t)d;
                for (int i = 0; i < FL + 1 && borrow; i++) {
                    const uint32_t v = k[i];
                    k[i] = v - borrow;
                    borrow = v < borrow;
                }
            } else {
                uint32_t carry = (uint32_t)-d;
                for (int i = 0; i < FL + 1 && carry; i++) {
                    k[i] += carry;
                    carry = k[i] < carry;
                }
            }
        }
        digits[len++] = (int8_t)d;
        for (int i = 0; i < FL; i++) {
            k[i] = (k[i] >> 1) | (k[i + 1] << 31);
        }
        k[FL] >>= 1;
    }
}

/* acc = the sum of m_j B_j for j below count (Straus's method, with shared doublings),
 * from the width-5 NAF digits of each m_j (lens[j] of them) and the tables
 * tables[j][k] = (2k + 1) B_j */
static void straus(jac_t* acc, int count, const aff_t* const tables[],
                   const int8_t* const digits[], const int lens[])
{
    int top = 0;
    for (int j = 0; j < count; j++) {
        top = lens[j] > top ? lens[j] : top;
    }
    jac_set_infinity(acc);
    for (int i = top - 1; i >= 0; i--) {
        if (!fe_is_zero(&acc->z)) {
            jac_double(acc, acc);
        }
        for (int j = 0; j < count; j++) {
            const int d = i < lens[j] ? digits[j][i] : 0;
            if (d > 0) {
                jac_add_affine(acc, acc, &tables[j][d >> 1]);
            } else if (d < 0) {
                aff_t neg = tables[j][(-d) >> 1];
                fe_sub(&neg.y, &FE_ZERO, &neg.y);
                jac_add_affine(acc, acc, &neg);
            }
        }
    }
}

/* ---- Verification ------------------------------------------------------------------ */

#define G_SPLIT 131

int p521v_x_is(const jac_t* pt, const uint32_t r[FL])
{
    if (fe_is_zero(&pt->z)) {
        return 0;
    }
    /* r < n < p, so r is a field element as it is */
    fe_t zz, t, rf;
    memcpy(rf.v, r, sizeof(rf.v));
    fe_sqr(&zz, &pt->z);
    fe_mul(&t, &rf, &zz);
    if (fe_equal(&t, &pt->x)) {
        return 1;
    }
    /* x may also be r + n, if that is below p (below 2^522, so it fits in 17 limbs) */
    uint64_t c = 0;
    for (int i = 0; i < FL; i++) {
        c += (uint64_t)r[i] + N_LIMBS[i];
        rf.v[i] = (uint32_t)c;
        c >>= 32;
    }
    if (!below_p(rf.v)) {
        return 0;
    }
    fe_mul(&t, &rf, &zz);
    return fe_equal(&t, &pt->x);
}

int p521v_begin(p521v_t* v, const uint8_t q[2 * P521V_LEN], const uint8_t* digest,
                size_t dlen, const uint8_t rs[2 * P521V_LEN])
{
    uint32_t s[FL], e[FL], w[FL], u1[FL], u2[FL], part[FL];
    /* r and s in [1, n - 1] */
    limbs_from_bytes(v->r, rs);
    limbs_from_bytes(s, rs + P521V_LEN);
    if (is_zero_limbs(v->r) || cmp_limbs(v->r, N_LIMBS) >= 0 || is_zero_limbs(s)
        || cmp_limbs(s, N_LIMBS) >= 0) {
        return 0;
    }
    /* Q on the curve: x and y below p, and y^2 = x^3 - 3x + b */
    limbs_from_bytes(v->q.x.v, q);
    limbs_from_bytes(v->q.y.v, q + P521V_LEN);
    if (!below_p(v->q.x.v) || !below_p(v->q.y.v)) {
        return 0;
    }
    {
        static const fe_t three = { { 3 } };
        fe_t lhs, rhs;
        fe_sqr(&lhs, &v->q.y);
        fe_sqr(&rhs, &v->q.x);
        fe_sub(&rhs, &rhs, &three);
        fe_mul(&rhs, &rhs, &v->q.x);
        fe_add(&rhs, &rhs, &FE_B);
        if (!fe_equal(&lhs, &rhs)) {
            return 0;
        }
    }
    /* w = s^-1, then u1 = e w and u2 = r w, all mod n: w R by one Montgomery product
     * with R^2, then each u by one with w R */
    if (inv_mod(w, s, N_LIMBS) != 0) {
        return 0;
    }
    mont_mul_n(w, w, N_R2);
    digest_to_e(e, digest, dlen);
    mont_mul_n(u1, e, w);
    mont_mul_n(u2, v->r, w);
    /* the digits: u2's whole, and u1's in four parts of 131 bits */
    v->q_len = wnaf_5(v->q_digits, (int)sizeof(v->q_digits), u2);
    if (v->q_len < 0) {
        return 0;
    }
    for (int j = 0; j < 4; j++) {
        bit_range(part, u1, j * G_SPLIT, G_SPLIT);
        v->g_lens[j] = wnaf_5(v->g_digits[j], (int)sizeof(v->g_digits[j]), part);
        if (v->g_lens[j] < 0) {
            return 0;
        }
    }
    v->q_ok = 0;
    return 1;
}

void p521v_g_part(p521v_t* v)
{
    const aff_t* tables[4];
    const int8_t* rows[4];
    for (int j = 0; j < 4; j++) {
        tables[j] = G_TABLE[j];
        rows[j] = v->g_digits[j];
    }
    straus(&v->rg, 4, tables, rows, v->g_lens);
}

void p521v_q_part(p521v_t* v)
{
    aff_t table[8];
    v->q_ok = 0;
    if (odd_multiples(table, &v->q) != 0) {
        jac_set_infinity(&v->rq);
        return;
    }
    const aff_t* tables[1] = { table };
    const int8_t* rows[1] = { v->q_digits };
    straus(&v->rq, 1, tables, rows, &v->q_len);
    v->q_ok = 1;
}

int p521v_end(p521v_t* v)
{
    if (!v->q_ok) {
        return 0;
    }
    jac_t sum;
    jac_add(&sum, &v->rg, &v->rq);
    return p521v_x_is(&sum, v->r);
}

int p521v_verify(const uint8_t q[2 * P521V_LEN], const uint8_t* digest, size_t dlen,
                 const uint8_t rs[2 * P521V_LEN])
{
    p521v_t v;
    aff_t table[8];
    if (!p521v_begin(&v, q, digest, dlen, rs) || odd_multiples(table, &v.q) != 0) {
        return 0;
    }
    /* one pass over Q's table and G's four, sharing u2 Q's doublings */
    const aff_t* tables[5] = { table, G_TABLE[0], G_TABLE[1], G_TABLE[2], G_TABLE[3] };
    const int8_t* rows[5] = { v.q_digits, v.g_digits[0], v.g_digits[1], v.g_digits[2],
                              v.g_digits[3] };
    const int lens[5] = { v.q_len, v.g_lens[0], v.g_lens[1], v.g_lens[2], v.g_lens[3] };
    jac_t acc;
    straus(&acc, 5, tables, rows, lens);
    return p521v_x_is(&acc, v.r);
}

#ifdef P521V_DIAG
/* For speed work: the cycles of the inner steps by the caller's counter, each the least
 * of 16 runs: [0] a product with its reduction, [1] a square with its reduction, [2] a
 * doubling, [3] a mixed addition, [4] an addition modulo p, [5] the reduction alone, and
 * [6] a pair (fe_mul2()) of a product and a square */
void p521v_diag(uint32_t (*now)(void), uint32_t out[P521V_DIAG_N])
{
    jac_t p = { G_TABLE[0][0].x, G_TABLE[0][0].y, FE_ONE };
    jac_double(&p, &p);
    fe_t f = p.x, g = p.y;
    uint32_t w[2 * FL];
    mul_17(w, p.x.v, p.y.v);
    for (int k = 0; k < P521V_DIAG_N; k++) {
        out[k] = UINT32_MAX;
    }
/* keeps each step between its two counter reads */
#define DIAG_STEP(k, step)                                              \
    do {                                                                \
        __asm__ volatile("" : : "r"(&f), "r"(&p), "r"(w) : "memory"); \
        t[k] = now();                                                   \
        __asm__ volatile("" : : "r"(&f), "r"(&p), "r"(w) : "memory"); \
        step;                                                           \
    } while (0)
    for (int i = 0; i < 16; i++) {
        uint32_t t[P521V_DIAG_N + 1];
        DIAG_STEP(0, fe_mul(&f, &f, &p.y));
        DIAG_STEP(1, fe_sqr(&f, &f));
        DIAG_STEP(2, jac_double(&p, &p));
        DIAG_STEP(3, jac_add_affine(&p, &p, &G_TABLE[1][i % 8]));
        DIAG_STEP(4, fe_add(&f, &f, &p.z));
        DIAG_STEP(5, fold_p521(f.v, w, w + FL - 1));
        DIAG_STEP(6, fe_mul2(&f, &f, &p.y, &g, &g, NULL));
        DIAG_STEP(7, (void)0);
        for (int k = 0; k < P521V_DIAG_N; k++) {
            if (t[k + 1] - t[k] < out[k]) {
                out[k] = t[k + 1] - t[k];
            }
        }
    }
#undef DIAG_STEP
}
#endif
