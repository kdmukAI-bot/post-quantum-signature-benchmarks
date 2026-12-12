/*
 * Speed exploration: microbenchmark of the four-lane NEON SHA-256 (sha256x4_neon.h)
 * against OpenSSL's NEON block function (pqb_sha256_blocks), on the Pi Zero 2 W. Checks
 * that the four lanes give the same states as four single-block calls, then times chained
 * compressions. Build: scripts/x_pi_neon_bench.sh.
 *
 *   x_neon_bench [reps]
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "sha256_block.h"
#include "sha256x4_neon.h"
#include "sha256x2_neon.h"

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
    0xc67178f2
};

static double now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec * 1e-9;
}

static uint32_t rnd(void)
{
    static uint32_t x = 0x12345678;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    return x;
}

__attribute__((noinline)) static void x4_call(uint32x4_t s[8], uint32x4_t w[16])
{
    xs_sha256x4(s, w);
}

__attribute__((noinline)) static void x2_call(uint32x2_t s[8], uint32x2_t w[16])
{
    xs_sha256x2(s, w);
}

int main(int argc, char** argv)
{
    const int reps = argc > 1 ? atoi(argv[1]) : 200000;
    uint32_t st[4][8];
    uint32_t blk[4][16];
    for (int l = 0; l < 4; l++) {
        for (int i = 0; i < 8; i++) {
            st[l][i] = rnd();
        }
        for (int i = 0; i < 16; i++) {
            blk[l][i] = rnd();
        }
    }
    /* reference: four single-block calls (block given as big-endian bytes) */
    uint32_t ref[4][8];
    memcpy(ref, st, sizeof(ref));
    for (int l = 0; l < 4; l++) {
        uint32_t b[16];
        for (int i = 0; i < 16; i++) {
            b[i] = __builtin_bswap32(blk[l][i]);
        }
        pqb_sha256_blocks(ref[l], b, 1);
    }
    uint32x4_t s[8];
    uint32x4_t w[16];
    for (int i = 0; i < 8; i++) {
        const uint32_t v[4] = { st[0][i], st[1][i], st[2][i], st[3][i] };
        s[i] = vld1q_u32(v);
    }
    for (int i = 0; i < 16; i++) {
        const uint32_t v[4] = { blk[0][i], blk[1][i], blk[2][i], blk[3][i] };
        w[i] = vld1q_u32(v);
    }
    x4_call(s, w);
    int ok = 1;
    for (int i = 0; i < 8; i++) {
        uint32_t v[4];
        vst1q_u32(v, s[i]);
        for (int l = 0; l < 4; l++) {
            ok &= v[l] == ref[l][i];
        }
    }
    printf("x4 check: %s\n", ok ? "ok" : "MISMATCH");
    uint32x2_t s2[8];
    uint32x2_t w2[16];
    for (int i = 0; i < 8; i++) {
        const uint32_t v[2] = { st[0][i], st[1][i] };
        s2[i] = vld1_u32(v);
    }
    for (int i = 0; i < 16; i++) {
        const uint32_t v[2] = { blk[0][i], blk[1][i] };
        w2[i] = vld1_u32(v);
    }
    x2_call(s2, w2);
    int ok2 = 1;
    for (int i = 0; i < 8; i++) {
        uint32_t v[2];
        vst1_u32(v, s2[i]);
        ok2 &= v[0] == ref[0][i] && v[1] == ref[1][i];
    }
    printf("x2 check: %s\n", ok2 ? "ok" : "MISMATCH");
    ok &= ok2;

    /* timing: chained, each output feeds the next block */
    double best_scalar = 1e9, best_x4 = 1e9, best_x2 = 1e9;
    for (int pass = 0; pass < 5; pass++) {
        uint32_t state[8];
        uint32_t b[16];
        memcpy(state, st[0], sizeof(state));
        memcpy(b, blk[0], sizeof(b));
        double t0 = now();
        for (int i = 0; i < reps; i++) {
            pqb_sha256_blocks(state, b, 1);
            b[3] = state[0];
        }
        double t1 = now();
        if ((t1 - t0) / reps < best_scalar) {
            best_scalar = (t1 - t0) / reps;
        }
        uint32x4_t ss[8];
        memcpy(ss, s, sizeof(ss));
        t0 = now();
        for (int i = 0; i < reps / 4; i++) {
            uint32x4_t ww[16];
            for (int k = 0; k < 16; k++) {
                ww[k] = w[k];
            }
            ww[3] = ss[0];
            x4_call(ss, ww);
        }
        t1 = now();
        if ((t1 - t0) / (reps / 4) < best_x4) {
            best_x4 = (t1 - t0) / (reps / 4);
        }
        uint32x2_t s2b[8];
        memcpy(s2b, s2, sizeof(s2b));
        t0 = now();
        for (int i = 0; i < reps / 2; i++) {
            uint32x2_t ww[16];
            for (int k = 0; k < 16; k++) {
                ww[k] = w2[k];
            }
            ww[3] = s2b[0];
            x2_call(s2b, ww);
        }
        t1 = now();
        if ((t1 - t0) / (reps / 2) < best_x2) {
            best_x2 = (t1 - t0) / (reps / 2);
        }
        if (state[0] == 0 && vgetq_lane_u32(ss[0], 0) == 0 && vget_lane_u32(s2b[0], 0) == 0) {
            printf("unlikely\n");
        }
    }
    printf("scalar OpenSSL NEON block: %.1f ns per block\n", best_scalar * 1e9);
    printf("four-lane NEON: %.1f ns per call, %.1f ns per block\n", best_x4 * 1e9,
           best_x4 * 1e9 / 4);
    printf("two-lane NEON (D registers): %.1f ns per call, %.1f ns per block\n", best_x2 * 1e9,
           best_x2 * 1e9 / 2);
    return ok ? 0 : 1;
}
