/*
 * Speed exploration: the hash back end of x_slh/slh_fast.c (XSLH=1 builds).
 *
 * Message words and chaining words are native 32-bit values of SHA-256's big-endian
 * words. xs_compress_words() compresses one block given as 16 such words;
 * xs_compress_blocks() compresses nb blocks given as bytes. Both are in xs_sha256.c:
 * portable C, or with XSLH_BLOCKS_ASM, the OpenSSL ARM block function that the build's
 * COMPRESS option links (pqb_sha256_blocks, shim/sha256_block.h).
 *
 * xs_chain() is the WOTS+ chain: XCHAIN selects its code (see the Makefile header).
 */
#ifndef X_SLH_IMPL_H
#define X_SLH_IMPL_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint32_t s0[8];      /* SHA-256 state after the block PK.seed || 0^48 */
    uint32_t sk_seed[4];
    uint32_t pk_seed[4];
} xs_ctx;

void xs_compress_words(uint32_t st[8], const uint32_t w[16]);
void xs_compress_blocks(uint32_t st[8], const uint8_t* p, size_t nb);

void xs_adrs_words(uint32_t w[5], uint32_t layer, uint64_t tree, uint32_t type, uint32_t kp,
                   uint32_t w6, uint32_t w7);
void xs_hash16(const xs_ctx* c, const uint32_t a[5], uint32_t w7, const uint32_t in[4],
               uint32_t out[4]);
void xs_chain_generic(const xs_ctx* c, const uint32_t a[5], uint32_t x[4], uint32_t i,
                      uint32_t s);
void xs_ctx_init(xs_ctx* c, const uint8_t* sk);
unsigned xs_threads(void);

/* Per-key precomputation for a specialized chain step (none for the generic one) */
#define xs_ctx_prepare(c) ((void)(c))
#ifdef PQB_X_GPU
/* XGPU=1 builds (off by default): some of the hypertree's leaves get their WOTS+ chains
 * from the Pi's VideoCore IV QPUs (x_gpu/xs_gpu.c). XS_GPU_ARM_LEAVES() is how many of
 * a unit's leaves, from its first, the ARM computes; wots_leaf() computes a leaf itself
 * when xs_wots_pk_impl() returns 0. The FORS leaves may come from the QPUs too
 * (xs_fors_leaves_impl(), returning 0 when the ARM must compute them). */
#define XS_HAVE_LEAF_IMPL 1
int xs_wots_pk_impl(const xs_ctx* c, uint32_t layer, uint64_t tree, uint32_t kp, uint8_t* pk);
int xs_fors_leaves_impl(uint64_t tree, uint32_t kp, uint32_t g0, uint32_t count,
                        uint32_t (*out)[4]);
int xs_gpu_check(void);
void xs_gpu_begin(const xs_ctx* c, uint32_t d, uint32_t hp, uint64_t i_tree, int top_cached,
                  uint32_t i_leaf, uint32_t k, uint32_t a);
/* Key generation: the WOTS+ chains of the top layer's 2^hp leaves (ADRS layer `layer`,
 * tree 0) */
void xs_gpu_begin_top(const xs_ctx* c, uint32_t layer, uint32_t hp);
uint32_t xs_gpu_arm_leaves(uint32_t layer, uint64_t tree, uint32_t first, uint32_t count);
/* The SHRINCS draft's stateful leaves (slh_fast.c, xs_ssf_leaves()): the chains of count
 * WOTS+C keys at the positions pos (shrincs_sf.h). Returns 1 if the QPUs took the job;
 * xs_gpu_wc_ends() then gives leaf i's 32 chain ends, waiting for them, or 0 if the ARM
 * must compute them. */
struct ssf_pos;
int xs_gpu_begin_wc(const xs_ctx* c, uint32_t count, const struct ssf_pos* pos, uint32_t prf_kp);
int xs_gpu_wc_ends(uint32_t i, uint8_t* ends);
void xs_gpu_end(void);
#define XS_GPU_ARM_LEAVES(layer, tree, first, count) xs_gpu_arm_leaves(layer, tree, first, count)
#else
#define XS_HAVE_LEAF_IMPL 0
#define XS_GPU_ARM_LEAVES(layer, tree, first, count) (count)
#endif

#if defined(XCHAIN_ARM) || defined(XCHAIN_C) || defined(XCHAIN_NEON)
/* The chain specialized for its fixed message words (xs_chain_spec.c); the layout is
 * fixed by gen_chain_arm.py (offsets 0, 32, 48, 304, and 560). */
typedef struct {
    uint32_t st5[8]; /* state after round 4, in the register order of round 5 */
    uint32_t s0[4];  /* the midstate's first four words, for the final addition */
    uint32_t P[64];  /* round constant plus message word, when that word is fixed */
    uint32_t C[64];  /* fixed part of a changing message word's schedule sum */
    /* For rounds 5 to 8 with their fixed parts folded in (xs_chain_arm, xs_chain_c):
     * R[0..7] is st5 with role h replaced by everything of round 5's new a except
     * message word 5 (Maj included) and role d by the same for the new e; R[8] is a ^ b
     * of round 5; R[9..11] is K[t] plus role h of rounds 6, 7, and 8, which are still
     * fixed values. */
    uint32_t R[12];
} xs_chainpre;
void xs_chainpre_init(xs_chainpre* p, const xs_ctx* c, const uint32_t a[5]);
#endif

#if defined(XCHAIN_ARM) || defined(XCHAIN_C)
void xs_chain_arm(const xs_chainpre* pre, uint32_t x[4], uint32_t j, uint32_t steps);
void xs_chain_spec(const xs_ctx* c, const uint32_t a[5], uint32_t x[4], uint32_t i, uint32_t s);
/* Steps over a table that the caller set up with xs_chainpre_init(): FORS leaves, whose
 * PRF and F have the chain step's block layout (slh_fast.c, fors_leaves()) */
void xs_chain_pre(const xs_chainpre* p, uint32_t x[4], uint32_t j, uint32_t steps);
#define xs_chain xs_chain_spec
#else
#define xs_chain xs_chain_generic
#endif

#ifdef XCHAIN_MIX
/* Five chains at once (xs_chain_mix.S, generated by gen_chain_mix.py): four as NEON
 * lanes, with their tables and values here (offsets fixed by gen_chain_mix.py, which
 * addresses this struct from m + 1024), and a fifth through the integer step's table.
 * FORS leaves use it with one table in all five and a hash address per lane (jd). */
typedef struct {
    uint32_t w[64][4];  /* the lanes' message words (scratch) */
    uint32_t x[4][4];   /* 1024: chain values, word i of the four lanes */
    uint32_t st5[8][4]; /* 1088: R[0..7] of xs_chainpre (round 5 folded), roles a to h */
    uint32_t s0[4][4];  /* 1216 */
    uint32_t P17[4];    /* 1280 */
    uint32_t P19[4];    /* 1296 */
    uint32_t K5[4][4];  /* 1312: K[5] to K[8] in all lanes */
    uint32_t C[36][4];  /* 1376 */
    uint32_t jd[4];     /* 1952: lane l's hash address is j + jd[l] (zero for chains) */
} __attribute__((aligned(16))) xs_mixbuf;
/* Fills lane l of m from a chain's table and value */
void xs_mix_lane(xs_mixbuf* m, int l, const xs_chainpre* p, const uint32_t x[4]);
/* The same from the chain's address (a as for xs_chainpre_init), without the table */
void xs_mix_lane_init(xs_mixbuf* m, int l, const xs_ctx* c, const uint32_t a[5],
                      const uint32_t x[4]);
void xs_chain_mix(xs_mixbuf* m, const xs_chainpre* pi, uint32_t xi[4], uint32_t j,
                  uint32_t steps);
#endif

#ifdef XBLOCK_MIX
/* Five compressions of any blocks at once (xs_block_mix.S, generated by
 * gen_block_mix.py): four as NEON lanes, whose message words (w[0..15]; the rest is
 * scratch) and chaining values are here, word t of the four lanes side by side, and a
 * fifth (si, wi) in integer code. Updates the chaining values in place. */
typedef struct {
    uint32_t w[64][4];
    uint32_t st[8][4]; /* 1024 */
} __attribute__((aligned(16))) xs_blkbuf;
void xs_block_mix(xs_blkbuf* m, uint32_t si[8], const uint32_t wi[16]);
#endif

#ifdef XCHAIN_NEON
/* Four chains at once in NEON (xs_chain_neon.c, generated by gen_chain_neon.py): the
 * tables of four xs_chainpre side by side, lane last, with st5 in role order a to h. */
#include <arm_neon.h>
typedef struct {
    uint32_t st5[8][4] __attribute__((aligned(16)));
    uint32_t s0[4][4];
    uint32_t P[64][4];
    uint32_t C[64][4];
} xs_chainpre4;
void xs_chain4_neon(const xs_chainpre4* p, uint32x4_t x[4], uint32_t j, uint32_t steps);
#endif

#endif
