/*
 * Speed exploration: a restructured SLH-DSA signer for the SHA2 parameter sets with
 * n = 16 and lg_w = 4 (SLH-DSA-SHA2-128s and -128f, and SPHINCS+ 2^40, the parameters of
 * the SHRINCS draft's stateless path). It gives the same bytes as slhdsa-c's slh_sign()
 * and stands in for it in builds made with XSLH=1 (harness/linux/Makefile): the build
 * copy of slh_dsa.c is compiled with -Dslh_sign=slh_sign_jade, and this file's
 * slh_sign() calls slh_sign_jade() for any other parameter set. Verification stays
 * slhdsa-c's own.
 *
 * Same outputs as FIPS 205 Algorithms 16 to 22 in slhdsa-c; what differs is the order of
 * the work:
 * - Each XMSS tree and each FORS tree is built whole, from its leaves, in units of 2^u
 *   leaves. Each unit is reduced to its root while the authentication-path nodes that
 *   fall inside it are kept, and the unit roots are then combined. slhdsa-c computes each
 *   authentication node's subtree on its own: the same work, less one leaf per tree.
 * - Each layer's XMSS root comes from that tree, not from the WOTS+ signature
 *   (xmss_PKFromSig), and the FORS roots likewise (fors_pkFromSig).
 * - The units can run on several threads: PQB_X_THREADS in the environment, or
 *   XSLH_THREADS at build time (default 1, all work on the calling thread).
 * - The top layer's leaves come from the cache that slh_sign()'s top_leaves argument
 *   passes, as in slhdsa-c.
 * - Hash inputs are built as 32-bit message words over the PK.seed midstate, and the
 *   chain step and the other one-block hashes can be swapped for faster code, some of it
 *   running four or five hashes at once (x_slh_impl.h, the XCHAIN and XBLOCK options).
 *
 * R and the message digest come from the parameter set's own prf_msg and h_msg.
 */
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#ifdef PQB_X_GPU
#include <stdio.h>
#endif

#include "slh_dsa/slh_dsa.h"
#include "slh_dsa/slh_param.h"
#include "slh_dsa/slh_var.h"

#include "x_slh_impl.h"

#ifndef XSLH_THREADS
#define XSLH_THREADS 1
#endif
#define XS_MAX_THREADS 8
#define XS_LEN 35 /* WOTS+ chains for n = 16, lg_w = 4 */
#define XS_W1 15  /* steps per chain in a WOTS+ public key */

size_t slh_sign_jade(uint8_t* sig, const uint8_t* m, size_t m_sz, const uint8_t* ctx,
                     size_t ctx_sz, const uint8_t* sk, const uint8_t* addrnd,
                     const slh_param_t* prm, slh_progress_cb cb, void* ud,
                     const uint8_t* top_leaves);

/* ADRS types (FIPS 205 section 4.2) */
enum { T_WOTS_HASH = 0, T_WOTS_PK = 1, T_TREE = 2, T_FORS_TREE = 3, T_FORS_ROOTS = 4,
       T_WOTS_PRF = 5, T_FORS_PRF = 6 };

static inline uint32_t be32(const uint8_t* p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static inline void put_be32(uint8_t* p, uint32_t x)
{
    p[0] = (uint8_t)(x >> 24);
    p[1] = (uint8_t)(x >> 16);
    p[2] = (uint8_t)(x >> 8);
    p[3] = (uint8_t)x;
}

static void put_node(uint8_t* p, const uint32_t v[4])
{
    for (int i = 0; i < 4; i++) {
        put_be32(p + 4 * i, v[i]);
    }
}

static void get_node(uint32_t v[4], const uint8_t* p)
{
    for (int i = 0; i < 4; i++) {
        v[i] = be32(p + 4 * i);
    }
}

/* The first five message words of the second block: ADRSc's first 20 bytes. Word 5 holds
 * ADRSc's last two bytes (the low half of the hash address or tree index) in its upper
 * half. */
void xs_adrs_words(uint32_t w[5], uint32_t layer, uint64_t tree, uint32_t type, uint32_t kp,
                   uint32_t w6, uint32_t w7)
{
    w[0] = ((layer & 0xff) << 24) | (uint32_t)((tree >> 40) & 0xffffff);
    w[1] = (uint32_t)(tree >> 8);
    w[2] = ((uint32_t)(tree & 0xff) << 24) | ((type & 0xff) << 16) | (kp >> 16);
    w[3] = (kp << 16) | (w6 >> 16);
    w[4] = (w6 << 16) | (w7 >> 16);
}

/* The block of a 16-byte input (F and PRF) after the midstate */
static void blk16(uint32_t w[16], const uint32_t a[5], uint32_t w7, const uint32_t in[4])
{
    memcpy(w, a, 5 * sizeof(uint32_t));
    w[5] = (w7 << 16) | (in[0] >> 16);
    w[6] = (in[0] << 16) | (in[1] >> 16);
    w[7] = (in[1] << 16) | (in[2] >> 16);
    w[8] = (in[2] << 16) | (in[3] >> 16);
    w[9] = (in[3] << 16) | 0x8000;
    w[10] = w[11] = w[12] = w[13] = w[14] = 0;
    w[15] = (64 + 22 + 16) * 8;
}

/* The block of two 16-byte inputs (H) after the midstate */
static void blk32(uint32_t w[16], const uint32_t a[5], uint32_t w7, const uint32_t l[4],
                  const uint32_t r[4])
{
    const uint32_t p[8] = { l[0], l[1], l[2], l[3], r[0], r[1], r[2], r[3] };
    memcpy(w, a, 5 * sizeof(uint32_t));
    w[5] = (w7 << 16) | (p[0] >> 16);
    for (int i = 0; i < 7; i++) {
        w[6 + i] = (p[i] << 16) | (p[i + 1] >> 16);
    }
    w[13] = (p[7] << 16) | 0x8000;
    w[14] = 0;
    w[15] = (64 + 22 + 32) * 8;
}

/* One block over the midstate; the output is the first four state words */
static void hash_blk(const xs_ctx* c, const uint32_t w[16], uint32_t out[4])
{
    uint32_t st[8];
    memcpy(st, c->s0, sizeof(st));
    xs_compress_words(st, w);
    memcpy(out, st, 4 * sizeof(uint32_t));
}

/* Hash of a 16-byte input (F and PRF): one block over the midstate. */
void xs_hash16(const xs_ctx* c, const uint32_t a[5], uint32_t w7, const uint32_t in[4],
               uint32_t out[4])
{
    uint32_t w[16];
    blk16(w, a, w7, in);
    hash_blk(c, w, out);
}

#ifdef XBLOCK_MIX
/* Words 0 to 15 of block b of each of four byte buffers, as xs_block_mix() takes them */
static void blk_lanes(xs_blkbuf* m, const uint8_t (*buf)[640], size_t b)
{
    for (int t = 0; t < 16; t++) {
        for (int l = 0; l < 4; l++) {
            m->w[t][l] = be32(buf[l] + 64 * b + 4 * t);
        }
    }
}

static void blk_start(xs_blkbuf* m, uint32_t si[8], const xs_ctx* c)
{
    for (int k = 0; k < 8; k++) {
        for (int l = 0; l < 4; l++) {
            m->st[k][l] = c->s0[k];
        }
    }
    memcpy(si, c->s0, 8 * sizeof(uint32_t));
}

static void blk_out(const xs_blkbuf* m, const uint32_t si[8], uint32_t (*out)[4])
{
    for (int l = 0; l < 4; l++) {
        for (int i = 0; i < 4; i++) {
            out[l][i] = m->st[i][l];
        }
    }
    memcpy(out[4], si, 4 * sizeof(uint32_t));
}

/* Five one-block hashes over the midstate (blocks w[l], outputs out[l]) at once. out may
 * overlap the inputs that the blocks were built from. */
static void xs_hash5(const xs_ctx* c, const uint32_t (*w)[16], uint32_t (*out)[4])
{
    xs_blkbuf m;
    uint32_t si[8];
    for (int t = 0; t < 16; t++) {
        for (int l = 0; l < 4; l++) {
            m.w[t][l] = w[l][t];
        }
    }
    blk_start(&m, si, c);
    xs_block_mix(&m, si, w[4]);
    blk_out(&m, si, out);
}
#endif


/* The padded blocks of T_l's input after the midstate: ADRSc and m (mlen bytes, at most
 * XS_LEN * 16). Returns the block count. */
static size_t thash_buf(uint8_t buf[640], uint32_t layer, uint64_t tree, uint32_t type,
                        uint32_t kp, const uint8_t* m, size_t mlen)
{
    uint32_t a[5];
    xs_adrs_words(a, layer, tree, type, kp, 0, 0);
    for (int i = 0; i < 5; i++) {
        put_be32(buf + 4 * i, a[i]);
    }
    buf[20] = buf[21] = 0;
    memcpy(buf + 22, m, mlen);
    size_t len = 22 + mlen;
    const size_t nb = (len + 9 + 63) / 64;
    buf[len] = 0x80;
    memset(buf + len + 1, 0, nb * 64 - len - 1);
    const uint64_t bits = (uint64_t)(64 + len) * 8;
    put_be32(buf + nb * 64 - 8, (uint32_t)(bits >> 32));
    put_be32(buf + nb * 64 - 4, (uint32_t)bits);
    return nb;
}

/* T_l over m (mlen bytes, at most XS_LEN * 16), several blocks over the midstate. */
static void xs_thash(const xs_ctx* c, uint32_t layer, uint64_t tree, uint32_t type,
                     uint32_t kp, const uint8_t* m, size_t mlen, uint32_t out[4])
{
    uint8_t buf[640] __attribute__((aligned(4)));
    uint32_t st[8];
    const size_t nb = thash_buf(buf, layer, tree, type, kp, m, mlen);
    memcpy(st, c->s0, sizeof(st));
    xs_compress_blocks(st, buf, nb);
    memcpy(out, st, 4 * sizeof(uint32_t));
}

#ifdef XBLOCK_MIX
/* T_l of five messages of the same length at key pairs kp0 to kp0 + 4, at once */
static void xs_thash5(const xs_ctx* c, uint32_t layer, uint64_t tree, uint32_t type,
                      uint32_t kp0, const uint8_t (*m)[XS_LEN * 16], size_t mlen,
                      uint32_t (*out)[4])
{
    uint8_t buf[5][640];
    size_t nb = 0;
    for (int l = 0; l < 5; l++) {
        nb = thash_buf(buf[l], layer, tree, type, kp0 + l, m[l], mlen);
    }
    xs_blkbuf mb;
    uint32_t si[8];
    blk_start(&mb, si, c);
    for (size_t b = 0; b < nb; b++) {
        uint32_t wi[16];
        blk_lanes(&mb, buf, b);
        for (int t = 0; t < 16; t++) {
            wi[t] = be32(buf[4] + 64 * b + 4 * t);
        }
        xs_block_mix(&mb, si, wi);
    }
    blk_out(&mb, si, out);
}
#endif

/* PRF(PK.seed, SK.seed, ADRS) */
static void xs_prf(const xs_ctx* c, const uint32_t a[5], uint32_t w7, uint32_t out[4])
{
    xs_hash16(c, a, w7, c->sk_seed, out);
}

/* chain(X, i, s, PK.seed, ADRS): a[] already holds the chain's address (hash address
 * zero in its upper half, which stays zero for indices below 65,536). */
void xs_chain_generic(const xs_ctx* c, const uint32_t a[5], uint32_t x[4], uint32_t i,
                      uint32_t s)
{
    for (uint32_t j = i; j < i + s; j++) {
        xs_hash16(c, a, j, x, x);
    }
}

/* WOTS+ public key (compressed) of key pair kp: a tree leaf */
static void wots_leaf(const xs_ctx* c, uint32_t layer, uint64_t tree, uint32_t kp,
                      uint32_t out[4])
{
    uint8_t pk[XS_LEN * 16];
#if XS_HAVE_LEAF_IMPL
    if (xs_wots_pk_impl(c, layer, tree, kp, pk)) {
        xs_thash(c, layer, tree, T_WOTS_PK, kp, pk, sizeof(pk), out);
        return;
    }
#endif
    for (uint32_t ch = 0; ch < XS_LEN; ch++) {
        uint32_t a[5];
        uint32_t x[4];
        xs_adrs_words(a, layer, tree, T_WOTS_PRF, kp, ch, 0);
        xs_prf(c, a, 0, x);
        xs_adrs_words(a, layer, tree, T_WOTS_HASH, kp, ch, 0);
        xs_chain(c, a, x, 0, XS_W1);
        put_node(pk + 16 * ch, x);
    }
    xs_thash(c, layer, tree, T_WOTS_PK, kp, pk, sizeof(pk), out);
}

#ifdef XCHAIN_NEON
/* Four WOTS+ public keys (key pairs kp0 to kp0 + 3) at once: the four chains of each
 * chain index run as the four lanes of xs_chain4_neon() */
static void wots_leaf4(const xs_ctx* c, uint32_t layer, uint64_t tree, uint32_t kp0,
                       uint32_t (*out)[4])
{
    uint8_t pk[4][XS_LEN * 16];
    xs_chainpre4 p4;
    for (uint32_t ch = 0; ch < XS_LEN; ch++) {
        uint32_t xl[4][4];
        for (int l = 0; l < 4; l++) {
            uint32_t a[5];
            xs_chainpre p;
            xs_adrs_words(a, layer, tree, T_WOTS_PRF, kp0 + l, ch, 0);
            xs_prf(c, a, 0, xl[l]);
            xs_adrs_words(a, layer, tree, T_WOTS_HASH, kp0 + l, ch, 0);
            xs_chainpre_init(&p, c, a);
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
            const uint32_t v[4] = { xl[0][i], xl[1][i], xl[2][i], xl[3][i] };
            x[i] = vld1q_u32(v);
        }
        xs_chain4_neon(&p4, x, 0, XS_W1);
        for (int i = 0; i < 4; i++) {
            uint32_t v[4];
            vst1q_u32(v, x[i]);
            for (int l = 0; l < 4; l++) {
                put_be32(pk[l] + 16 * ch + 4 * i, v[l]);
            }
        }
    }
    for (int l = 0; l < 4; l++) {
        xs_thash(c, layer, tree, T_WOTS_PK, kp0 + l, pk[l], sizeof(pk[l]), out[l]);
    }
}
#endif

#ifdef XCHAIN_MIX
/* Five WOTS+ public keys (key pairs kp0 to kp0 + 4) at once: per chain index, the chains
 * of the first four run as the NEON lanes of xs_chain_mix() and the fifth's as its
 * integer chain */
static void wots_leaf5(const xs_ctx* c, uint32_t layer, uint64_t tree, uint32_t kp0,
                       uint32_t (*out)[4])
{
    uint8_t pk[5][XS_LEN * 16];
    xs_mixbuf m;
    xs_chainpre pi;
#ifdef XBLOCK_MIX
    /* all PRFs first: alternating the two kernels per chain index made the whole
     * signature 5% slower on the Pi Zero 2 W, most likely from instruction-cache misses
     * (the kernels are 17.6 and 20.0 KB of straight-line code) */
    uint32_t prf[XS_LEN][5][4];
    for (uint32_t ch = 0; ch < XS_LEN; ch++) {
        uint32_t w[5][16];
        for (int l = 0; l < 5; l++) {
            uint32_t a[5];
            xs_adrs_words(a, layer, tree, T_WOTS_PRF, kp0 + l, ch, 0);
            blk16(w[l], a, 0, c->sk_seed);
        }
        xs_hash5(c, w, prf[ch]);
    }
#endif
    for (uint32_t ch = 0; ch < XS_LEN; ch++) {
#ifdef XBLOCK_MIX
        uint32_t(*const x)[4] = prf[ch];
#else
        uint32_t x[5][4];
        for (int l = 0; l < 5; l++) {
            uint32_t a[5];
            xs_adrs_words(a, layer, tree, T_WOTS_PRF, kp0 + l, ch, 0);
            xs_prf(c, a, 0, x[l]);
        }
#endif
        uint32_t* const xi = x[4];
        for (int l = 0; l < 5; l++) {
            uint32_t a[5];
            xs_adrs_words(a, layer, tree, T_WOTS_HASH, kp0 + l, ch, 0);
            if (l < 4) {
                xs_mix_lane_init(&m, l, c, a, x[l]);
            } else {
                xs_chainpre_init(&pi, c, a);
            }
        }
        xs_chain_mix(&m, &pi, xi, 0, XS_W1);
        for (int l = 0; l < 4; l++) {
            for (int i = 0; i < 4; i++) {
                put_be32(pk[l] + 16 * ch + 4 * i, m.x[i][l]);
            }
        }
        put_node(pk[4] + 16 * ch, xi);
    }
#ifdef XBLOCK_MIX
    xs_thash5(c, layer, tree, T_WOTS_PK, kp0, pk, sizeof(pk[0]), out);
#else
    for (int l = 0; l < 5; l++) {
        xs_thash(c, layer, tree, T_WOTS_PK, kp0 + l, pk[l], sizeof(pk[l]), out[l]);
    }
#endif
}
#endif

/* FORS leaf at global index g: F(PRF(g)) */
static void fors_leaf(const xs_ctx* c, uint64_t tree, uint32_t kp, uint32_t g, uint32_t out[4])
{
    uint32_t a[5];
    uint32_t sk[4];
    xs_adrs_words(a, 0, tree, T_FORS_PRF, kp, 0, g);
    xs_prf(c, a, g, sk);
    xs_adrs_words(a, 0, tree, T_FORS_TREE, kp, 0, g);
    xs_hash16(c, a, g, sk, out);
}

#if defined(XCHAIN_ARM) || defined(XCHAIN_C)
/* FORS leaves g0 to g0 + count - 1 (count at most 2^16 and g0 a multiple of it, so the
 * upper half of the tree index is the same for all). Both hashes of a leaf, PRF of
 * SK.seed and F of the result, have the block layout of a chain step, with the low half
 * of the tree index in the place of the hash address: they run as one-step chains over
 * two tables set up once. */
static void fors_leaves(const xs_ctx* c, uint64_t tree, uint32_t kp, uint32_t g0,
                        uint32_t count, uint32_t (*out)[4])
{
    uint32_t a[5];
    xs_chainpre pp, pf;
    xs_adrs_words(a, 0, tree, T_FORS_PRF, kp, 0, g0);
    xs_chainpre_init(&pp, c, a);
    xs_adrs_words(a, 0, tree, T_FORS_TREE, kp, 0, g0);
    xs_chainpre_init(&pf, c, a);
    uint32_t i = 0;
#ifdef XCHAIN_MIX
    /* five leaves at a time through xs_chain_mix(), one table in all five chains: leaves
     * i to i + 3 as the NEON lanes, whose hash addresses are the integer chain's (leaf
     * i + 4) plus jd[l] = l - 4 (no carry out of the low half, as g0 is a multiple of
     * count) */
    xs_mixbuf mp, mf;
    for (int l = 0; l < 4; l++) {
        xs_mix_lane(&mp, l, &pp, c->sk_seed);
        xs_mix_lane(&mf, l, &pf, c->sk_seed);
        mp.jd[l] = mf.jd[l] = (uint32_t)l - 4;
    }
    for (; i + 5 <= count; i += 5) {
        const uint32_t g = (g0 + i + 4) & 0xffff;
        uint32_t xi[4];
        memcpy(xi, c->sk_seed, 16);
        for (int k = 0; k < 4; k++) {
            for (int l = 0; l < 4; l++) {
                mp.x[k][l] = c->sk_seed[k];
            }
        }
        xs_chain_mix(&mp, &pp, xi, g, 1);
        memcpy(mf.x, mp.x, sizeof(mf.x));
        xs_chain_mix(&mf, &pf, xi, g, 1);
        for (int l = 0; l < 4; l++) {
            for (int k = 0; k < 4; k++) {
                out[i + l][k] = mf.x[k][l];
            }
        }
        memcpy(out[i + 4], xi, 16);
    }
#endif
    for (; i < count; i++) {
        const uint32_t g = (g0 + i) & 0xffff;
        memcpy(out[i], c->sk_seed, 16);
        xs_chain_pre(&pp, out[i], g, 1);
        xs_chain_pre(&pf, out[i], g, 1);
    }
}
#endif

/* ---- tree building in units ---- */

enum { K_XMSS, K_XMSS_CACHED, K_FORS };

typedef struct {
    const xs_ctx* c;
    int kind;
    uint32_t layer;
    uint64_t tree;
    uint32_t kp;          /* FORS: the key pair address (i_leaf) */
    unsigned height;      /* tree height: hp or a */
    unsigned u;           /* unit height */
    unsigned ntrees;      /* 1, or k for FORS */
    const uint32_t* target; /* per tree: index of the leaf being signed */
    uint32_t (*auth)[16][4];    /* per tree, per height */
    uint32_t (*unit_roots)[4];  /* per tree, per unit */
    const uint8_t* cache; /* K_XMSS_CACHED: the top layer's leaves */
} tree_job;

static void node_block(const tree_job* j, unsigned h, uint32_t index, const uint32_t l[4],
                       const uint32_t r[4], uint32_t w[16])
{
    uint32_t a[5];
    if (j->kind == K_FORS) {
        xs_adrs_words(a, 0, j->tree, T_FORS_TREE, j->kp, h, index);
    } else {
        xs_adrs_words(a, j->layer, j->tree, T_TREE, 0, h, index);
    }
    blk32(w, a, index, l, r);
}

/* Reduce nodes[0 .. 2^levels) at height h0 (first node index first) to one node, keeping
 * the authentication-path node of each height that falls in range. */
static void reduce(const tree_job* j, unsigned t, uint32_t (*nodes)[4], unsigned h0,
                   uint32_t first, unsigned levels)
{
    const uint32_t target = j->target[t];
    const uint32_t tree_off = (j->kind == K_FORS) ? (t << j->height) : 0;
    for (unsigned lv = 0; lv < levels; lv++) {
        const unsigned h = h0 + lv;
        const uint32_t count = 1u << (levels - lv);
        const uint32_t base = first >> lv;
        const uint32_t sib = (target >> h) ^ 1;
        if (sib >= base && sib < base + count) {
            memcpy(j->auth[t][h], nodes[sib - base], 16);
        }
        uint32_t m = 0;
#ifdef XBLOCK_MIX
        /* five at a time: the outputs go to nodes[m .. m + 4] once all five blocks are
         * built, and later groups read only from nodes[2 (m + 5)] on */
        for (; m + 5 <= count / 2; m += 5) {
            uint32_t w[5][16];
            for (uint32_t l = 0; l < 5; l++) {
                const uint32_t idx = ((tree_off >> (h + 1)) + ((base >> 1) + m + l));
                node_block(j, h + 1, idx, nodes[2 * (m + l)], nodes[2 * (m + l) + 1], w[l]);
            }
            xs_hash5(j->c, w, nodes + m);
        }
#endif
        for (; m < count / 2; m++) {
            const uint32_t idx = ((tree_off >> (h + 1)) + ((base >> 1) + m));
            uint32_t w[16];
            node_block(j, h + 1, idx, nodes[2 * m], nodes[2 * m + 1], w);
            hash_blk(j->c, w, nodes[m]);
        }
    }
}

static void tree_unit(void* arg, unsigned unit)
{
    const tree_job* j = (const tree_job*)arg;
    const unsigned per_tree = 1u << (j->height - j->u);
    const unsigned t = unit / per_tree;
    const unsigned q = unit % per_tree;
    const uint32_t first = (uint32_t)q << j->u;
    const uint32_t count = 1u << j->u;
    uint32_t(*nodes)[4] = malloc(count * 16);
    uint32_t i0 = 0;
#if defined(XCHAIN_ARM) || defined(XCHAIN_C)
    if (j->kind == K_FORS) {
#ifdef PQB_X_GPU
        /* the QPUs' leaves, if they have them (PQB_X_GPU_CHECK=1: compared with the
         * ARM's) */
        if (xs_fors_leaves_impl(j->tree, j->kp, (t << j->height) + first, count, nodes)) {
            if (xs_gpu_check()) {
                uint32_t(*ref)[4] = malloc(count * 16);
                fors_leaves(j->c, j->tree, j->kp, (t << j->height) + first, count, ref);
                uint32_t bad = 0;
                for (uint32_t i = 0; i < count; i++) {
                    bad += memcmp(ref[i], nodes[i], 16) != 0;
                }
                fprintf(stderr, "x_gpu check: FORS leaves %u to %u: %u of %u differ\n",
                        (t << j->height) + first, (t << j->height) + first + count - 1, bad,
                        count);
                free(ref);
            }
        } else
#endif
            fors_leaves(j->c, j->tree, j->kp, (t << j->height) + first, count, nodes);
        i0 = count;
    }
#endif
#ifdef XCHAIN_MIX
    if (j->kind == K_XMSS) {
        for (; i0 + 5 <= XS_GPU_ARM_LEAVES(j->layer, j->tree, first, count); i0 += 5) {
            wots_leaf5(j->c, j->layer, j->tree, first + i0, nodes + i0);
        }
    }
#endif
#ifdef XCHAIN_NEON
    if (j->kind == K_XMSS) {
        for (; i0 + 4 <= XS_GPU_ARM_LEAVES(j->layer, j->tree, first, count); i0 += 4) {
            wots_leaf4(j->c, j->layer, j->tree, first + i0, nodes + i0);
        }
    }
#endif
    for (uint32_t i = i0; i < count; i++) {
        const uint32_t leaf = first + i;
        if (j->kind == K_FORS) {
            fors_leaf(j->c, j->tree, j->kp, (t << j->height) + leaf, nodes[i]);
        } else if (j->kind == K_XMSS_CACHED) {
            get_node(nodes[i], j->cache + 16 * leaf);
        } else {
            wots_leaf(j->c, j->layer, j->tree, leaf, nodes[i]);
        }
    }
    reduce(j, t, nodes, 0, first, j->u);
    memcpy(j->unit_roots[unit], nodes[0], 16);
    free(nodes);
}

/* ---- thread pool ---- */

typedef struct {
    void (*fn)(void*, unsigned);
    void* arg;
    unsigned units;
    unsigned next;
} xs_work;

static struct {
    pthread_mutex_t mu;
    pthread_cond_t start;
    pthread_cond_t done;
    unsigned workers;
    unsigned generation;
    unsigned active;
    xs_work* work;
    int ready;
} pool = { PTHREAD_MUTEX_INITIALIZER, PTHREAD_COND_INITIALIZER, PTHREAD_COND_INITIALIZER,
           0, 0, 0, NULL, 0 };

static void run_units(xs_work* w)
{
    unsigned u;
    while ((u = __atomic_fetch_add(&w->next, 1, __ATOMIC_RELAXED)) < w->units) {
        w->fn(w->arg, u);
    }
}

static void* pool_worker(void* arg)
{
    (void)arg;
    unsigned seen = 0;
    for (;;) {
        pthread_mutex_lock(&pool.mu);
        while (pool.generation == seen) {
            pthread_cond_wait(&pool.start, &pool.mu);
        }
        seen = pool.generation;
        xs_work* w = pool.work;
        pthread_mutex_unlock(&pool.mu);
        run_units(w);
        pthread_mutex_lock(&pool.mu);
        if (--pool.active == 0) {
            pthread_cond_signal(&pool.done);
        }
        pthread_mutex_unlock(&pool.mu);
    }
    return NULL;
}

unsigned xs_threads(void)
{
    static unsigned n;
    if (!n) {
        const char* e = getenv("PQB_X_THREADS");
        n = e ? (unsigned)atoi(e) : XSLH_THREADS;
        if (n < 1) {
            n = 1;
        }
        if (n > XS_MAX_THREADS) {
            n = XS_MAX_THREADS;
        }
    }
    return n;
}

static void pool_init(void)
{
    if (pool.ready) {
        return;
    }
    pool.ready = 1;
    const unsigned want = xs_threads() - 1;
    for (unsigned i = 0; i < want; i++) {
        pthread_t th;
        if (pthread_create(&th, NULL, pool_worker, NULL) != 0) {
            break;
        }
        pthread_detach(th);
        pool.workers++;
    }
}

static void run_parallel(void (*fn)(void*, unsigned), void* arg, unsigned units)
{
    xs_work w = { fn, arg, units, 0 };
    pool_init();
    if (pool.workers == 0 || units == 1) {
        run_units(&w);
        return;
    }
    pthread_mutex_lock(&pool.mu);
    pool.work = &w;
    pool.active = pool.workers;
    pool.generation++;
    pthread_cond_broadcast(&pool.start);
    pthread_mutex_unlock(&pool.mu);
    run_units(&w);
    pthread_mutex_lock(&pool.mu);
    while (pool.active) {
        pthread_cond_wait(&pool.done, &pool.mu);
    }
    pthread_mutex_unlock(&pool.mu);
}

/* Build ntrees trees in units, then combine each tree's unit roots. roots: per tree. */
static void build_trees(tree_job* j, uint32_t (*roots)[4], int threaded)
{
    const unsigned per_tree = 1u << (j->height - j->u);
    const unsigned units = per_tree * j->ntrees;
    uint32_t(*unit_roots)[4] = malloc(units * 16);
    j->unit_roots = unit_roots;
    if (threaded) {
        run_parallel(tree_unit, j, units);
    } else {
        for (unsigned u = 0; u < units; u++) {
            tree_unit(j, u);
        }
    }
    for (unsigned t = 0; t < j->ntrees; t++) {
        uint32_t(*nodes)[4] = unit_roots + t * per_tree;
        reduce(j, t, nodes, j->u, 0, j->height - j->u);
        memcpy(roots[t], nodes[0], 16);
    }
    free(unit_roots);
}

static unsigned unit_height(unsigned height, unsigned threads)
{
    if (threads <= 1) {
        return height;
    }
    return height > 4 ? height - 4 : 0;
}

/* XMSS trees: with the five-leaf code, a unit's last 2^u mod 5 leaves take the slower
 * one-leaf path, so with a power-of-two thread count each thread gets one large unit */
static unsigned xmss_unit_height(unsigned height, unsigned threads)
{
#ifdef XCHAIN_MIX
    if (threads > 1 && !(threads & (threads - 1))) {
        unsigned lg = 0;
        while ((1u << lg) < threads) {
            lg++;
        }
        return height > lg ? height - lg : 0;
    }
#endif
    return unit_height(height, threads);
}

/* ---- signing ---- */

static void base_2b(uint32_t* v, const uint8_t* x, uint32_t b, size_t v_len)
{
    size_t j = 0;
    uint32_t l = 0;
    uint32_t t = 0;
    const uint32_t m = (1u << b) - 1;
    for (size_t i = 0; i < v_len; i++) {
        while (l < b) {
            t = (t << 8) + (uint32_t)x[j++];
            l += 8;
        }
        l -= b;
        v[i] = (t >> l) & m;
    }
}

/* WOTS+ signature of the 16-byte message m at key pair kp */
static void wots_sign(const xs_ctx* c, uint32_t layer, uint64_t tree, uint32_t kp,
                      const uint8_t* m, uint8_t* sig)
{
    uint32_t vm[XS_LEN];
    uint8_t cs[2];
    base_2b(vm, m, 4, 32);
    uint32_t csum = 0;
    for (int i = 0; i < 32; i++) {
        csum += 15 - vm[i];
    }
    csum <<= 4;
    cs[0] = (uint8_t)(csum >> 8);
    cs[1] = (uint8_t)csum;
    base_2b(vm + 32, cs, 4, 3);
    for (uint32_t ch = 0; ch < XS_LEN; ch++) {
        uint32_t a[5];
        uint32_t x[4];
        xs_adrs_words(a, layer, tree, T_WOTS_PRF, kp, ch, 0);
        xs_prf(c, a, 0, x);
        xs_adrs_words(a, layer, tree, T_WOTS_HASH, kp, ch, 0);
        xs_chain(c, a, x, 0, vm[ch]);
        put_node(sig + 16 * ch, x);
    }
}

static int fast_params(const slh_param_t* prm)
{
    return prm->n == 16 && prm->lg_w == 4 && prm->mk_var == slh_dsa_sha2_128s.mk_var &&
           prm->h_msg == slh_dsa_sha2_128s.h_msg && prm->prf_msg == slh_dsa_sha2_128s.prf_msg &&
           prm->hp >= 1 && prm->hp <= 16 && prm->a >= 1 && prm->a <= 16 && prm->k <= 35 &&
           prm->d >= 1 && prm->h == prm->d * prm->hp && prm->h - prm->hp <= 64;
}

void xs_ctx_init(xs_ctx* c, const uint8_t* sk)
{
    static const uint32_t iv[8] = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };
    uint32_t w[16] = { 0 };
    get_node(c->sk_seed, sk);
    get_node(c->pk_seed, sk + 32);
    for (int i = 0; i < 4; i++) {
        w[i] = c->pk_seed[i];
    }
    memcpy(c->s0, iv, sizeof(iv));
    xs_compress_words(c->s0, w);
    xs_ctx_prepare(c);
}

size_t slh_sign(uint8_t* sig, const uint8_t* m, size_t m_sz, const uint8_t* ctx, size_t ctx_sz,
                const uint8_t* sk, const uint8_t* addrnd, const slh_param_t* prm,
                slh_progress_cb cb, void* ud, const uint8_t* top_leaves)
{
    if (!fast_params(prm) || ctx_sz > 255) {
        return slh_sign_jade(sig, m, m_sz, ctx, ctx_sz, sk, addrnd, prm, cb, ud, top_leaves);
    }
    const size_t n = 16;
    slh_var_t var;
    uint8_t digest[SLH_MAX_M] = { 0 };
    prm->mk_var(&var, NULL, sk, prm);
    const uint8_t* opt_rand = addrnd ? addrnd : var.pk_seed;
    prm->prf_msg(&var, sig, opt_rand, m, m_sz, ctx, ctx_sz);
    prm->h_msg(&var, digest, sig, m, m_sz, ctx, ctx_sz);

    xs_ctx c;
    xs_ctx_init(&c, sk);
    const unsigned threads = xs_threads();

    /* split the digest (slhi_split_digest) */
    const size_t md_sz = (prm->k * prm->a + 7) / 8;
    const size_t i_tree_sz = (prm->h - prm->hp + 7) / 8;
    const size_t i_leaf_sz = (prm->hp + 7) / 8;
    uint64_t i_tree = 0;
    uint32_t i_leaf = 0;
    for (size_t i = 0; i < i_tree_sz; i++) {
        i_tree = (i_tree << 8) | digest[md_sz + i];
    }
    for (size_t i = 0; i < i_leaf_sz; i++) {
        i_leaf = (i_leaf << 8) | digest[md_sz + i_tree_sz + i];
    }
    if (prm->h - prm->hp != 64) {
        i_tree &= (UINT64_C(1) << (prm->h - prm->hp)) - 1;
    }
    i_leaf &= (1u << prm->hp) - 1;
#ifdef PQB_X_GPU
    xs_gpu_begin(&c, prm->d, prm->hp, i_tree, top_leaves != NULL, i_leaf, prm->k, prm->a);
#endif

    /* FORS: k trees of height a, at layer 0, tree i_tree, key pair i_leaf */
    uint8_t* p = sig + n;
    uint32_t vi[35];
    uint32_t(*fors_auth)[16][4] = malloc(prm->k * sizeof(*fors_auth));
    uint32_t(*fors_roots)[4] = malloc(prm->k * 16);
    base_2b(vi, digest, prm->a, prm->k);
    tree_job fj = { &c, K_FORS, 0, i_tree, i_leaf, prm->a, unit_height(prm->a, threads),
                    prm->k, vi, fors_auth, NULL, NULL };
    build_trees(&fj, fors_roots, threads > 1);
    for (uint32_t i = 0; i < prm->k; i++) {
        uint32_t a[5];
        uint32_t skv[4];
        const uint32_t g = (i << prm->a) + vi[i];
        xs_adrs_words(a, 0, i_tree, T_FORS_PRF, i_leaf, 0, g);
        xs_prf(&c, a, g, skv);
        put_node(p, skv);
        p += n;
        for (uint32_t h = 0; h < prm->a; h++) {
            put_node(p, fors_auth[i][h]);
            p += n;
        }
    }
    uint8_t roots_bytes[35 * 16];
    for (uint32_t i = 0; i < prm->k; i++) {
        put_node(roots_bytes + 16 * i, fors_roots[i]);
    }
    uint32_t node[4];
    xs_thash(&c, 0, i_tree, T_FORS_ROOTS, i_leaf, roots_bytes, prm->k * n, node);
    free(fors_auth);
    free(fors_roots);

    /* hypertree */
    uint32_t layer_auth[1][16][4];
    for (uint32_t layer = 0; layer < prm->d; layer++) {
        uint8_t msg[16];
        put_node(msg, node);
        const int top = layer == prm->d - 1;
        tree_job xj = { &c, (top && top_leaves) ? K_XMSS_CACHED : K_XMSS, layer, i_tree, 0,
                        prm->hp, 0, 1, &i_leaf, layer_auth, NULL, top_leaves };
        xj.u = xj.kind == K_XMSS_CACHED ? prm->hp : xmss_unit_height(prm->hp, threads);
        build_trees(&xj, &node, xj.kind == K_XMSS && threads > 1);
        wots_sign(&c, layer, i_tree, i_leaf, msg, p);
        p += XS_LEN * n;
        for (uint32_t h = 0; h < prm->hp; h++) {
            put_node(p, layer_auth[0][h]);
            p += n;
        }
        if (cb) {
            cb((uint16_t)((uint64_t)(layer + 1) * 1000 / prm->d), ud);
        }
        i_leaf = (uint32_t)(i_tree & ((1u << prm->hp) - 1));
        i_tree >>= prm->hp;
    }
#ifdef PQB_X_GPU
    xs_gpu_end();
#endif
    return (size_t)(p - sig);
}
