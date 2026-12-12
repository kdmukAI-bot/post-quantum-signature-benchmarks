/*
 * Speed exploration: can one Cortex-A53 core run an integer SHA-256 compression and a
 * two-lane NEON compression (sha256x2_neon.h) in the time of the slower, by issuing
 * them side by side? Times, in C compiled by GCC for the A53: the integer compression
 * alone, the two-lane NEON compression alone, and both in one function, round by round,
 * left to the compiler's scheduler. Prints nanoseconds per call (best of five passes).
 *
 * Built in the sdk-pi02w image:
 *   arm-Buildroot-linux-gnueabihf-gcc -O3 -Ix_slh x_slh/x_mix_probe.c
 */
#include <arm_neon.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>

const uint32_t xs_k256[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
    0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
    0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
    0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
    0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
    0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
    0xc67178f2,
};

#include "sha256x2_neon.h"

#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
#define SG0(x) (ROR(x, 7) ^ ROR(x, 18) ^ ((x) >> 3))
#define SG1(x) (ROR(x, 17) ^ ROR(x, 19) ^ ((x) >> 10))
#define S_ROUND(a, b, c, d, e, f, g, h, kw)                                               \
    do {                                                                                 \
        const uint32_t t1_ = h + (ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25)) + (g ^ (e & (f ^ g))) + \
                             (kw);                                                        \
        d += t1_;                                                                        \
        h = t1_ + (ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22)) + ((a & b) | (c & (a | b)));      \
    } while (0)
#define S_SCHED(w, t)                                                                     \
    (w[(t) & 15] += SG1(w[((t) - 2) & 15]) + w[((t) - 7) & 15] + SG0(w[((t) - 15) & 15]))

#define S_EIGHT(r)                                                                        \
    S_ROUND(a, b, c, d, e, f, g, h, xs_k256[(r) + 0] + w[((r) + 0) & 15]);                \
    S_ROUND(h, a, b, c, d, e, f, g, xs_k256[(r) + 1] + w[((r) + 1) & 15]);                \
    S_ROUND(g, h, a, b, c, d, e, f, xs_k256[(r) + 2] + w[((r) + 2) & 15]);                \
    S_ROUND(f, g, h, a, b, c, d, e, xs_k256[(r) + 3] + w[((r) + 3) & 15]);                \
    S_ROUND(e, f, g, h, a, b, c, d, xs_k256[(r) + 4] + w[((r) + 4) & 15]);                \
    S_ROUND(d, e, f, g, h, a, b, c, xs_k256[(r) + 5] + w[((r) + 5) & 15]);                \
    S_ROUND(c, d, e, f, g, h, a, b, xs_k256[(r) + 6] + w[((r) + 6) & 15]);                \
    S_ROUND(b, c, d, e, f, g, h, a, xs_k256[(r) + 7] + w[((r) + 7) & 15])

#define V_EIGHT(r)                                                                        \
    X2_ROUND(va, vb, vc, vd, ve, vf, vg, vh, vadd_u32(v[((r) + 0) & 15], vdup_n_u32(xs_k256[(r) + 0]))); \
    X2_ROUND(vh, va, vb, vc, vd, ve, vf, vg, vadd_u32(v[((r) + 1) & 15], vdup_n_u32(xs_k256[(r) + 1]))); \
    X2_ROUND(vg, vh, va, vb, vc, vd, ve, vf, vadd_u32(v[((r) + 2) & 15], vdup_n_u32(xs_k256[(r) + 2]))); \
    X2_ROUND(vf, vg, vh, va, vb, vc, vd, ve, vadd_u32(v[((r) + 3) & 15], vdup_n_u32(xs_k256[(r) + 3]))); \
    X2_ROUND(ve, vf, vg, vh, va, vb, vc, vd, vadd_u32(v[((r) + 4) & 15], vdup_n_u32(xs_k256[(r) + 4]))); \
    X2_ROUND(vd, ve, vf, vg, vh, va, vb, vc, vadd_u32(v[((r) + 5) & 15], vdup_n_u32(xs_k256[(r) + 5]))); \
    X2_ROUND(vc, vd, ve, vf, vg, vh, va, vb, vadd_u32(v[((r) + 6) & 15], vdup_n_u32(xs_k256[(r) + 6]))); \
    X2_ROUND(vb, vc, vd, ve, vf, vg, vh, va, vadd_u32(v[((r) + 7) & 15], vdup_n_u32(xs_k256[(r) + 7])))

__attribute__((noinline)) static void int_only(uint32_t s[8], uint32_t w[16])
{
    uint32_t a = s[0], b = s[1], c = s[2], d = s[3], e = s[4], f = s[5], g = s[6], h = s[7];
#pragma GCC unroll 8
    for (int r = 0; r < 64; r += 8) {
        if (r >= 16) {
#pragma GCC unroll 8
            for (int t = r; t < r + 8; t++) {
                S_SCHED(w, t);
            }
        }
        S_EIGHT(r);
    }
    s[0] += a, s[1] += b, s[2] += c, s[3] += d, s[4] += e, s[5] += f, s[6] += g, s[7] += h;
}

__attribute__((noinline)) static void neon_only(uint32x2_t s[8], uint32x2_t w[16])
{
    xs_sha256x2(s, w);
}

__attribute__((noinline)) static void both(uint32_t s[8], uint32_t w[16], uint32x2_t vs[8],
                                           uint32x2_t v[16])
{
    uint32_t a = s[0], b = s[1], c = s[2], d = s[3], e = s[4], f = s[5], g = s[6], h = s[7];
    uint32x2_t va = vs[0], vb = vs[1], vc = vs[2], vd = vs[3];
    uint32x2_t ve = vs[4], vf = vs[5], vg = vs[6], vh = vs[7];
#pragma GCC unroll 8
    for (int r = 0; r < 64; r += 8) {
        if (r >= 16) {
#pragma GCC unroll 8
            for (int t = r; t < r + 8; t++) {
                S_SCHED(w, t);
                X2_SCHED(v, t);
            }
        }
        S_EIGHT(r);
        V_EIGHT(r);
    }
    s[0] += a, s[1] += b, s[2] += c, s[3] += d, s[4] += e, s[5] += f, s[6] += g, s[7] += h;
    vs[0] = vadd_u32(vs[0], va), vs[1] = vadd_u32(vs[1], vb), vs[2] = vadd_u32(vs[2], vc);
    vs[3] = vadd_u32(vs[3], vd), vs[4] = vadd_u32(vs[4], ve), vs[5] = vadd_u32(vs[5], vf);
    vs[6] = vadd_u32(vs[6], vg), vs[7] = vadd_u32(vs[7], vh);
}

static double now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec * 1e-9;
}

#define REPS 200000

int main(void)
{
    uint32_t s[8], w[16];
    uint32x2_t vs[8], v[16];
    for (int i = 0; i < 8; i++) {
        s[i] = 0x01010101u * (i + 1);
        vs[i] = vdup_n_u32(s[i]);
    }
    for (int i = 0; i < 16; i++) {
        w[i] = 0x9e3779b9u * (i + 1);
        v[i] = vdup_n_u32(w[i]);
    }
    double best[3] = { 1e9, 1e9, 1e9 };
    for (int pass = 0; pass < 5; pass++) {
        double t0 = now();
        for (int i = 0; i < REPS; i++) {
            int_only(s, w);
        }
        double t1 = now();
        for (int i = 0; i < REPS; i++) {
            neon_only(vs, v);
        }
        double t2 = now();
        for (int i = 0; i < REPS; i++) {
            both(s, w, vs, v);
        }
        double t3 = now();
        const double d[3] = { t1 - t0, t2 - t1, t3 - t2 };
        for (int k = 0; k < 3; k++) {
            best[k] = d[k] < best[k] ? d[k] : best[k];
        }
    }
    printf("integer compression alone            %7.1f ns\n", best[0] * 1e9 / REPS);
    printf("two-lane NEON compression alone      %7.1f ns\n", best[1] * 1e9 / REPS);
    printf("both in one function, round by round %7.1f ns\n", best[2] * 1e9 / REPS);
    printf("(check %08x %08x)\n", s[0], vget_lane_u32(vs[0], 0));
    return 0;
}
