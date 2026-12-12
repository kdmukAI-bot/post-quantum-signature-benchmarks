/*
 * Speed exploration: two-lane SHA-256 compression in NEON D registers (32-bit ARM,
 * AArch32; derived from sha256x4_neon.h), for two independent hashes at once. State and
 * message words are lane-interleaved: s[i] holds state word i of the two lanes, w[t]
 * message word t. Values are SHA-256's big-endian words as native integers, as elsewhere
 * in x_slh/.
 *
 * Header-only (static inline), so a caller that keeps a chain's inputs in NEON registers
 * can build the next block's words without going through memory.
 */
#ifndef X_SHA256X2_NEON_H
#define X_SHA256X2_NEON_H

#include <arm_neon.h>
#include <stdint.h>


static inline uint32x2_t x2_ror(uint32x2_t x, const int n)
{
    return vsri_n_u32(vshl_n_u32(x, 32 - n), x, n);
}

#define X2_ROR(x, n) vsri_n_u32(vshl_n_u32((x), 32 - (n)), (x), (n))

#define X2_ROUND(a, b, c, d, e, f, g, h, kw)                                           \
    do {                                                                               \
        uint32x2_t s1_ = veor_u32(veor_u32(X2_ROR(e, 6), X2_ROR(e, 11)), X2_ROR(e, 25)); \
        uint32x2_t t1_ = vadd_u32(vadd_u32(h, kw), vadd_u32(s1_, vbsl_u32(e, f, g))); \
        uint32x2_t s0_ = veor_u32(veor_u32(X2_ROR(a, 2), X2_ROR(a, 13)), X2_ROR(a, 22)); \
        uint32x2_t mj_ = vbsl_u32(veor_u32(a, b), c, b);                             \
        d = vadd_u32(d, t1_);                                                         \
        h = vadd_u32(t1_, vadd_u32(s0_, mj_));                                       \
    } while (0)

#define X2_SCHED(w, t)                                                                    \
    do {                                                                                  \
        uint32x2_t x15_ = w[((t) - 15) & 15];                                             \
        uint32x2_t x2_ = w[((t) - 2) & 15];                                               \
        uint32x2_t s0_ = veor_u32(veor_u32(X2_ROR(x15_, 7), X2_ROR(x15_, 18)),           \
                                   vshr_n_u32(x15_, 3));                                  \
        uint32x2_t s1_ = veor_u32(veor_u32(X2_ROR(x2_, 17), X2_ROR(x2_, 19)),            \
                                   vshr_n_u32(x2_, 10));                                  \
        w[(t) & 15] = vadd_u32(vadd_u32(w[(t) & 15], w[((t) - 7) & 15]),                \
                                vadd_u32(s0_, s1_));                                      \
    } while (0)

/* One compression of four lanes: s[8] updated in place, w[16] consumed (overwritten). */
static inline void xs_sha256x2(uint32x2_t s[8], uint32x2_t w[16])
{
    uint32x2_t a = s[0], b = s[1], c = s[2], d = s[3];
    uint32x2_t e = s[4], f = s[5], g = s[6], h = s[7];
    for (int r = 0; r < 64; r += 8) {
        if (r >= 16) {
#pragma GCC unroll 8
            for (int t = r; t < r + 8; t++) {
                X2_SCHED(w, t);
            }
        }
        X2_ROUND(a, b, c, d, e, f, g, h, vadd_u32(w[(r + 0) & 15], vdup_n_u32(xs_k256[r + 0])));
        X2_ROUND(h, a, b, c, d, e, f, g, vadd_u32(w[(r + 1) & 15], vdup_n_u32(xs_k256[r + 1])));
        X2_ROUND(g, h, a, b, c, d, e, f, vadd_u32(w[(r + 2) & 15], vdup_n_u32(xs_k256[r + 2])));
        X2_ROUND(f, g, h, a, b, c, d, e, vadd_u32(w[(r + 3) & 15], vdup_n_u32(xs_k256[r + 3])));
        X2_ROUND(e, f, g, h, a, b, c, d, vadd_u32(w[(r + 4) & 15], vdup_n_u32(xs_k256[r + 4])));
        X2_ROUND(d, e, f, g, h, a, b, c, vadd_u32(w[(r + 5) & 15], vdup_n_u32(xs_k256[r + 5])));
        X2_ROUND(c, d, e, f, g, h, a, b, vadd_u32(w[(r + 6) & 15], vdup_n_u32(xs_k256[r + 6])));
        X2_ROUND(b, c, d, e, f, g, h, a, vadd_u32(w[(r + 7) & 15], vdup_n_u32(xs_k256[r + 7])));
    }
    s[0] = vadd_u32(s[0], a);
    s[1] = vadd_u32(s[1], b);
    s[2] = vadd_u32(s[2], c);
    s[3] = vadd_u32(s[3], d);
    s[4] = vadd_u32(s[4], e);
    s[5] = vadd_u32(s[5], f);
    s[6] = vadd_u32(s[6], g);
    s[7] = vadd_u32(s[7], h);
}

#endif
