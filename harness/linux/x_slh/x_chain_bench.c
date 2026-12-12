/*
 * Speed exploration: time one WOTS+ chain step (n = 16, SHA-256) in the variants a build
 * links: the generic step of slh_fast.c (one block through xs_compress_words), the step
 * specialized for its fixed words (XCHAIN=arm or c), the four-lane NEON step (XCHAIN=neon
 * or neonasm), and the five-chain NEON and integer step (XCHAIN=mix); with XBLOCK=mix,
 * also the five-block compression against xs_compress_words. Checks each variant's output
 * against the generic one. Built by "make ... xbench" against the same objects as
 * pq_bench.
 *
 *   x_chain_bench [chains]      (each chain is 15 steps, as in a WOTS+ public key)
 *
 * Times are the best of five passes, in nanoseconds per step (per lane for NEON); at
 * 1 GHz a nanosecond is a cycle.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "x_slh_impl.h"

static double now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec * 1e-9;
}

int main(int argc, char** argv)
{
    const int chains = argc > 1 ? atoi(argv[1]) : 4000;
    uint8_t sk[64];
    for (int i = 0; i < 64; i++) {
        sk[i] = (uint8_t)(i * 37 + 11);
    }
    xs_ctx c;
    xs_ctx_init(&c, sk);
    uint32_t a[5];
    xs_adrs_words(a, 2, 0x123456789aULL, 0, 77, 5, 0);
    const uint32_t x0[4] = { 0x01234567, 0x89abcdef, 0xdeadbeef, 0x0badf00d };
    uint32_t ref[4];
    memcpy(ref, x0, 16);
    xs_chain_generic(&c, a, ref, 0, 15);
    int ok = 1;
    double best;

    best = 1e9;
    for (int pass = 0; pass < 5; pass++) {
        uint32_t x[4];
        memcpy(x, x0, 16);
        const double t0 = now();
        for (int k = 0; k < chains; k++) {
            xs_chain_generic(&c, a, x, 0, 15);
        }
        const double dt = (now() - t0) / (chains * 15.0);
        best = dt < best ? dt : best;
    }
    printf("generic step: %.1f ns\n", best * 1e9);

#if defined(XCHAIN_ARM) || defined(XCHAIN_C)
    {
        uint32_t x[4];
        memcpy(x, x0, 16);
        xs_chain_spec(&c, a, x, 0, 15);
        ok &= !memcmp(x, ref, 16);
        printf("specialized check: %s\n", memcmp(x, ref, 16) ? "MISMATCH" : "ok");
        best = 1e9;
        for (int pass = 0; pass < 5; pass++) {
            memcpy(x, x0, 16);
            const double t0 = now();
            for (int k = 0; k < chains; k++) {
                xs_chain_spec(&c, a, x, 0, 15);
            }
            const double dt = (now() - t0) / (chains * 15.0);
            best = dt < best ? dt : best;
        }
        printf("specialized step, table included: %.1f ns\n", best * 1e9);
        xs_chainpre p;
        xs_chainpre_init(&p, &c, a);
        best = 1e9;
        for (int pass = 0; pass < 5; pass++) {
            memcpy(x, x0, 16);
            const double t0 = now();
            for (int k = 0; k < chains; k++) {
#ifdef XCHAIN_ARM
                xs_chain_arm(&p, x, 0, 15);
#else
                xs_chain_spec(&c, a, x, 0, 15);
#endif
            }
            const double dt = (now() - t0) / (chains * 15.0);
            best = dt < best ? dt : best;
        }
        printf("specialized step alone: %.1f ns\n", best * 1e9);
    }
#endif

#ifdef XCHAIN_NEON
    {
        static xs_chainpre4 p4;
        xs_chainpre p;
        xs_chainpre_init(&p, &c, a);
        for (int l = 0; l < 4; l++) {
            for (int k = 0; k < 8; k++) {
                p4.st5[k][l] = p.st5[(k + 3) % 8];
            }
            for (int k = 0; k < 4; k++) {
                p4.s0[k][l] = p.s0[k];
            }
            for (int t = 5; t < 64; t++) {
                p4.P[t][l] = p.P[t];
                p4.C[t][l] = p.C[t];
            }
        }
        uint32x4_t x[4];
        for (int i = 0; i < 4; i++) {
            x[i] = vdupq_n_u32(x0[i]);
        }
        xs_chain4_neon(&p4, x, 0, 15);
        int nok = 1;
        for (int i = 0; i < 4; i++) {
            uint32_t v[4];
            vst1q_u32(v, x[i]);
            for (int l = 0; l < 4; l++) {
                nok &= v[l] == ref[i];
            }
        }
        ok &= nok;
        printf("four-lane NEON check: %s\n", nok ? "ok" : "MISMATCH");
        best = 1e9;
        for (int pass = 0; pass < 5; pass++) {
            const double t0 = now();
            for (int k = 0; k < chains / 4; k++) {
                xs_chain4_neon(&p4, x, 0, 15);
            }
            const double dt = (now() - t0) / ((chains / 4) * 15.0 * 4);
            best = dt < best ? dt : best;
        }
        printf("four-lane NEON step, per lane: %.1f ns\n", best * 1e9);
    }
#endif

#ifdef XCHAIN_MIX
    {
        /* five different chains (addresses and values), each checked against the generic
         * step */
        static xs_mixbuf m;
        xs_chainpre p[5];
        uint32_t xl[5][4], refs[5][4];
        for (int l = 0; l < 5; l++) {
            uint32_t al[5];
            xs_adrs_words(al, 2, 0x123456789aULL, 0, 77 + l, 5 + l, 0);
            xs_chainpre_init(&p[l], &c, al);
            for (int i = 0; i < 4; i++) {
                xl[l][i] = x0[i] ^ (0x01010101u * (uint32_t)(l + 1));
            }
            memcpy(refs[l], xl[l], 16);
            xs_chain_generic(&c, al, refs[l], 0, 15);
            if (l < 4) {
                xs_mix_lane(&m, l, &p[l], xl[l]);
            }
        }
        uint32_t xi[4];
        memcpy(xi, xl[4], 16);
        xs_chain_mix(&m, &p[4], xi, 0, 15);
        int mok = !memcmp(xi, refs[4], 16);
        for (int l = 0; l < 4; l++) {
            for (int i = 0; i < 4; i++) {
                mok &= m.x[i][l] == refs[l][i];
            }
        }
        ok &= mok;
        printf("five-chain NEON and integer check: %s\n", mok ? "ok" : "MISMATCH");
        /* one table in all five, lane l from hash address 1000 + l (as FORS leaves) */
        {
            uint32_t a0[5];
            xs_adrs_words(a0, 2, 0x123456789aULL, 0, 77, 5, 0);
            static xs_mixbuf mj;
            for (int l = 0; l < 5; l++) {
                memcpy(refs[l], xl[l], 16);
                xs_chain_generic(&c, a0, refs[l], 1000 + (uint32_t)l, 3);
                if (l < 4) {
                    xs_mix_lane(&mj, l, &p[0], xl[l]);
                    mj.jd[l] = (uint32_t)l - 4;
                }
            }
            memcpy(xi, xl[4], 16);
            xs_chain_mix(&mj, &p[0], xi, 1004, 3);
            int jok = !memcmp(xi, refs[4], 16);
            for (int l = 0; l < 4; l++) {
                for (int i = 0; i < 4; i++) {
                    jok &= mj.x[i][l] == refs[l][i];
                }
            }
            ok &= jok;
            printf("five-chain per-lane hash address check: %s\n", jok ? "ok" : "MISMATCH");
        }
        best = 1e9;
        for (int pass = 0; pass < 5; pass++) {
            const double t0 = now();
            for (int k = 0; k < chains / 5; k++) {
                xs_chain_mix(&m, &p[4], xi, 0, 15);
            }
            const double dt = (now() - t0) / ((chains / 5) * 15.0 * 5);
            best = dt < best ? dt : best;
        }
        printf("five-chain step, per chain: %.1f ns\n", best * 1e9);
    }
#endif
#ifdef XBLOCK_MIX
    {
        /* five compressions of different blocks and chaining values, each checked against
         * xs_compress_words(), three blocks in a row */
        static xs_blkbuf mb;
        uint32_t st[5][8], w[5][16];
        uint32_t v = 0x9e3779b9u;
        for (int l = 0; l < 5; l++) {
            for (int k = 0; k < 8; k++) {
                v = v * 1664525u + 1013904223u;
                st[l][k] = v;
                if (l < 4) {
                    mb.st[k][l] = v;
                }
            }
        }
        int bok = 1;
        for (int b = 0; b < 3; b++) {
            for (int l = 0; l < 5; l++) {
                for (int t = 0; t < 16; t++) {
                    v = v * 1664525u + 1013904223u;
                    w[l][t] = v;
                    if (l < 4) {
                        mb.w[t][l] = v;
                    }
                }
            }
            uint32_t si[8];
            memcpy(si, st[4], sizeof(si));
            xs_block_mix(&mb, si, w[4]);
            for (int l = 0; l < 5; l++) {
                xs_compress_words(st[l], w[l]);
            }
            bok &= !memcmp(si, st[4], sizeof(si));
            for (int l = 0; l < 4; l++) {
                for (int k = 0; k < 8; k++) {
                    bok &= mb.st[k][l] == st[l][k];
                }
            }
        }
        ok &= bok;
        printf("five-block compression check: %s\n", bok ? "ok" : "MISMATCH");
        uint32_t si[8];
        memcpy(si, st[4], sizeof(si));
        best = 1e9;
        double best1 = 1e9;
        for (int pass = 0; pass < 5; pass++) {
            double t0 = now();
            for (int k = 0; k < chains; k++) {
                xs_block_mix(&mb, si, w[4]);
            }
            double dt = (now() - t0) / (chains * 5.0);
            best = dt < best ? dt : best;
            t0 = now();
            for (int k = 0; k < chains; k++) {
                xs_compress_words(st[0], w[0]);
            }
            dt = (now() - t0) / chains;
            best1 = dt < best1 ? dt : best1;
        }
        printf("one compression (xs_compress_words): %.1f ns\n", best1 * 1e9);
        printf("five-block compression, per block: %.1f ns\n", best * 1e9);
    }
#endif
    return ok ? 0 : 1;
}
