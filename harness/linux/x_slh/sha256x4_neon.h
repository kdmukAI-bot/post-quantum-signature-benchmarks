/*
 * Speed exploration: four-lane SHA-256 compression in NEON (32-bit ARM, AArch32), for
 * four independent hashes at once. State and message words are lane-interleaved: s[i]
 * holds state word i of the four lanes, w[t] message word t. Values are SHA-256's
 * big-endian words as native integers, as elsewhere in x_slh/.
 *
 * Header-only (static inline), so a caller that keeps a chain's inputs in NEON registers
 * can build the next block's words without going through memory.
 */
#ifndef X_SHA256X4_NEON_H
#define X_SHA256X4_NEON_H

#include <arm_neon.h>
#include <stdint.h>

extern const uint32_t xs_k256[64];

static inline uint32x4_t x4_ror(uint32x4_t x, const int n)
{
    return vsriq_n_u32(vshlq_n_u32(x, 32 - n), x, n);
}

#define X4_ROR(x, n) vsriq_n_u32(vshlq_n_u32((x), 32 - (n)), (x), (n))

#define X4_ROUND(a, b, c, d, e, f, g, h, kw)                                           \
    do {                                                                               \
        uint32x4_t s1_ = veorq_u32(veorq_u32(X4_ROR(e, 6), X4_ROR(e, 11)), X4_ROR(e, 25)); \
        uint32x4_t t1_ = vaddq_u32(vaddq_u32(h, kw), vaddq_u32(s1_, vbslq_u32(e, f, g))); \
        uint32x4_t s0_ = veorq_u32(veorq_u32(X4_ROR(a, 2), X4_ROR(a, 13)), X4_ROR(a, 22)); \
        uint32x4_t mj_ = vbslq_u32(veorq_u32(a, b), c, b);                             \
        d = vaddq_u32(d, t1_);                                                         \
        h = vaddq_u32(t1_, vaddq_u32(s0_, mj_));                                       \
    } while (0)

#define X4_SCHED(w, t)                                                                    \
    do {                                                                                  \
        uint32x4_t x15_ = w[((t) - 15) & 15];                                             \
        uint32x4_t x2_ = w[((t) - 2) & 15];                                               \
        uint32x4_t s0_ = veorq_u32(veorq_u32(X4_ROR(x15_, 7), X4_ROR(x15_, 18)),           \
                                   vshrq_n_u32(x15_, 3));                                  \
        uint32x4_t s1_ = veorq_u32(veorq_u32(X4_ROR(x2_, 17), X4_ROR(x2_, 19)),            \
                                   vshrq_n_u32(x2_, 10));                                  \
        w[(t) & 15] = vaddq_u32(vaddq_u32(w[(t) & 15], w[((t) - 7) & 15]),                \
                                vaddq_u32(s0_, s1_));                                      \
    } while (0)

/* One compression of four lanes: s[8] updated in place, w[16] consumed (overwritten). */
static inline void xs_sha256x4(uint32x4_t s[8], uint32x4_t w[16])
{
    uint32x4_t a = s[0], b = s[1], c = s[2], d = s[3];
    uint32x4_t e = s[4], f = s[5], g = s[6], h = s[7];
    for (int r = 0; r < 64; r += 8) {
        if (r >= 16) {
#pragma GCC unroll 8
            for (int t = r; t < r + 8; t++) {
                X4_SCHED(w, t);
            }
        }
        X4_ROUND(a, b, c, d, e, f, g, h, vaddq_u32(w[(r + 0) & 15], vdupq_n_u32(xs_k256[r + 0])));
        X4_ROUND(h, a, b, c, d, e, f, g, vaddq_u32(w[(r + 1) & 15], vdupq_n_u32(xs_k256[r + 1])));
        X4_ROUND(g, h, a, b, c, d, e, f, vaddq_u32(w[(r + 2) & 15], vdupq_n_u32(xs_k256[r + 2])));
        X4_ROUND(f, g, h, a, b, c, d, e, vaddq_u32(w[(r + 3) & 15], vdupq_n_u32(xs_k256[r + 3])));
        X4_ROUND(e, f, g, h, a, b, c, d, vaddq_u32(w[(r + 4) & 15], vdupq_n_u32(xs_k256[r + 4])));
        X4_ROUND(d, e, f, g, h, a, b, c, vaddq_u32(w[(r + 5) & 15], vdupq_n_u32(xs_k256[r + 5])));
        X4_ROUND(c, d, e, f, g, h, a, b, vaddq_u32(w[(r + 6) & 15], vdupq_n_u32(xs_k256[r + 6])));
        X4_ROUND(b, c, d, e, f, g, h, a, vaddq_u32(w[(r + 7) & 15], vdupq_n_u32(xs_k256[r + 7])));
    }
    s[0] = vaddq_u32(s[0], a);
    s[1] = vaddq_u32(s[1], b);
    s[2] = vaddq_u32(s[2], c);
    s[3] = vaddq_u32(s[3], d);
    s[4] = vaddq_u32(s[4], e);
    s[5] = vaddq_u32(s[5], f);
    s[6] = vaddq_u32(s[6], g);
    s[7] = vaddq_u32(s[7], h);
}

#endif
