/*
 * Speed exploration, PQB_SLH_COMPRESS=xrp: level 3's register backend (as
 * sha256_compress_reg.c, through sha256_rphw.h), plus slhdsa-c's SHA-256 hash functions
 * for n = 16 written for the RP2350's SHA-256 accelerator (x_rp_eng.h).
 *
 * xrp_slh_install() replaces six function pointers in a copy of the parameter set:
 * wots_chain (PRF and the WOTS+ chain), chain, fors_hash (PRF and F), h_f (F), h_h (H),
 * and h_t (T_l). Each hash is PK.seed || toByte(0, 48) || ADRSc || data, so F, H, and PRF
 * are two blocks from the initial value: START, the PK.seed block (its four words and
 * twelve zeros, all in registers), then the second block built from the ADRS and the data
 * with shifts, with byte swapping off. Against level 3's general path (slhdsa-c builds
 * the block in memory, and sha256_rphw.h compares the state with known states, then
 * copies the remembered PK.seed block to the accelerator) this leaves the 32 writes, the
 * two waits, and four reads. T_l writes its longer message the same way. H_msg and
 * PRF_msg keep the general path (PQB_XRP_DC wraps them to start core 1's work in
 * signing).
 *
 * The functions leave the ADRS as slhdsa-c's do, so the signature is the same bytes.
 * They run only on the core that holds the accelerator (pqb_core_begin()); elsewhere they
 * call slhdsa-c's own functions. After using the accelerator they mark its last result
 * unknown to sha256_rphw.h, whose continuation path would otherwise continue from it.
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "pico.h"

#include "sha256_rpreg.h"

#define RPH_START() reg_start()
#define RPH_FEED(w) reg_feed(w)
#define RPH_RESULT(s) reg_result(s)
#define RPH_SETUP() reg_setup()
#define RPH_NAME(x) xrp_##x
#include "sha256_rphw.h"

#include "slh_dsa/slh_adrs.h"
#include "slh_dsa/slh_param.h"
#include "slh_dsa/slh_var.h"
#include "x_rp_eng.h"

#ifdef PQB_XRP_DC
static void xrp_dc_end(void);
#endif

#ifdef PQB_XRP_PROF
/* PQB_XRP_PROF (diagnosis only): cycle counts of a signature's phases, from
 * pqb_core_begin() to the FORS roots' T_l (PRF_msg, H_msg, and the FORS trees) and from
 * there to pqb_core_end() (the hypertree) */
#include <stdio.h>

#include "hardware/regs/m33.h"
#include "hardware/structs/m33.h"

static uint32_t s_prof_begin, s_prof_roots, s_prof_end;
#define XRP_PROF_STAMP(x) ((x) = m33_hw->dwt_cyccnt)

void x_rp_prof_report(void)
{
    printf("#xrpprof,rp2350,fors_cycles=%u,ht_cycles=%u\n",
           (unsigned)(s_prof_roots - s_prof_begin), (unsigned)(s_prof_end - s_prof_roots));
}
#endif

void pqb_core_begin(void)
{
#ifdef PQB_XRP_PROF
    m33_hw->demcr |= M33_DEMCR_TRCENA_BITS;
    m33_hw->dwt_ctrl |= M33_DWT_CTRL_CYCCNTENA_BITS;
    s_prof_roots = 0;
    XRP_PROF_STAMP(s_prof_begin);
#endif
    xrp_hold();
}
void pqb_core_end(void)
{
#ifdef PQB_XRP_DC
    xrp_dc_end(); /* core 1's helper never outlives the signature or key */
#endif
    xrp_release();
#ifdef PQB_XRP_PROF
    XRP_PROF_STAMP(s_prof_end);
#endif
}
void pqb_mbedtls_core_begin(void) { xrp_hold(); }
void pqb_mbedtls_core_end(void) { xrp_release(); }

void sha2_256_compress(void* v) { xrp_compress(v); }

/* slhdsa-c's own functions, for the core that does not hold the accelerator */
static struct {
    void (*chain)(slh_var_t*, uint8_t*, const uint8_t*, uint32_t, uint32_t);
    void (*wots_chain)(slh_var_t*, uint8_t*, uint32_t);
    void (*fors_hash)(slh_var_t*, uint8_t*, uint32_t);
    void (*h_f)(slh_var_t*, uint8_t*, const uint8_t*);
    void (*h_h)(slh_var_t*, uint8_t*, const uint8_t*, const uint8_t*);
    void (*h_t)(slh_var_t*, uint8_t*, const uint8_t*, size_t);
    void (*h_msg)(slh_var_t*, uint8_t*, const uint8_t*, const uint8_t*, size_t,
                  const uint8_t*, size_t);
    void (*prf_msg)(slh_var_t*, uint8_t*, const uint8_t*, const uint8_t*, size_t,
                    const uint8_t*, size_t);
} s_orig;

#ifdef PQB_XRP_DC
static int xrp_dc_take(slh_var_t* var, uint32_t s);
#endif

static inline int xrp_mine(void) { return xrp_owner == (int)get_core_num(); }

static inline void xrp_done(void) { xrp_st.last_valid = 0; }

typedef struct {
    uint32_t p[4]; /* PK.seed as four words */
    xe_adrs_t a;
} xrp_in_t;

static inline void xrp_load(const slh_var_t* var, xrp_in_t* in)
{
    in->p[0] = xe_be32(var->pk_seed);
    in->p[1] = xe_be32(var->pk_seed + 4);
    in->p[2] = xe_be32(var->pk_seed + 8);
    in->p[3] = xe_be32(var->pk_seed + 12);
    xe_adrs_words(var->adrs->u8, &in->a);
}

static inline void xrp_store16(uint8_t* out, const uint32_t* s)
{
    xe_put_be32(out, s[0]);
    xe_put_be32(out + 4, s[1]);
    xe_put_be32(out + 8, s[2]);
    xe_put_be32(out + 12, s[3]);
}

/* s steps of the chain from the value v (numbers), hash addresses i to i + s - 1. The
 * ADRS words W0 to W3 stay as loaded; W4 and W5 carry the hash address. */
static void __not_in_flash_func(xrp_chain_steps)(const xrp_in_t* in, uint32_t* v, uint32_t i,
                                                 uint32_t s)
{
    uint32_t s0 = v[0], s1 = v[1], s2 = v[2], s3 = v[3];
    const uint32_t w4 = in->a.w[4] & 0xffff0000u;
    for (uint32_t j = 0; j < s; j++) {
        const uint32_t h = i + j;
        xe_pk_block(in->p[0], in->p[1], in->p[2], in->p[3]);
        io_wo_32* const d = XE_WDATA;
        const uint32_t w5 = h << 16 | s0 >> 16, w6 = s0 << 16 | s1 >> 16;
        const uint32_t w7 = s1 << 16 | s2 >> 16, w8 = s2 << 16 | s3 >> 16;
        const uint32_t w9 = s3 << 16 | 0x8000u;
        xe_wait_rdy();
        *d = in->a.w[0]; *d = in->a.w[1]; *d = in->a.w[2]; *d = in->a.w[3];
        *d = w4 | h >> 16;
        *d = w5; *d = w6; *d = w7; *d = w8; *d = w9;
        *d = 0; *d = 0; *d = 0; *d = 0; *d = 0;
        *d = XE_LEN_16;
        xe_wait_vld();
        const io_ro_32* const m = sha256_hw->sum;
        s0 = m[0];
        s1 = m[1];
        s2 = m[2];
        s3 = m[3];
    }
    v[0] = s0, v[1] = s1, v[2] = s2, v[3] = s3;
}

/* slhdsa-c's sha2_256_chain(): leaves the ADRS hash address at i (if s > 0) */
static void __not_in_flash_func(xrp_chain)(slh_var_t* var, uint8_t* tmp, const uint8_t* x,
                                           uint32_t i, uint32_t s)
{
    if (!xrp_mine()) {
        s_orig.chain(var, tmp, x, i, s);
        return;
    }
    if (s == 0) {
        memcpy(tmp, x, 16);
        return;
    }
    adrs_set_hash_address(var, i);
    xrp_in_t in;
    xrp_load(var, &in);
    uint32_t v[4] = { xe_be32(x), xe_be32(x + 4), xe_be32(x + 8), xe_be32(x + 12) };
    xrp_chain_steps(&in, v, i, s);
    xrp_done();
    xrp_store16(tmp, v);
}

/* START and the PK.seed block. The barrier keeps the caller's later loads (ADRS and data)
 * after it, so they overlap the accelerator's 63 cycles on the PK.seed block instead of
 * delaying the START. */
static inline void xrp_start_pk(const slh_var_t* var)
{
    xe_pk_block(xe_be32(var->pk_seed), xe_be32(var->pk_seed + 4), xe_be32(var->pk_seed + 8),
                xe_be32(var->pk_seed + 12));
    __compiler_memory_barrier();
}

/* slhdsa-c's sha2_256_wots_chain(): PRF for the chain's secret value, then s steps */
static void __not_in_flash_func(xrp_wots_chain)(slh_var_t* var, uint8_t* tmp, uint32_t s)
{
    if (!xrp_mine()) {
        s_orig.wots_chain(var, tmp, s);
        return;
    }
#ifdef PQB_XRP_DC
    if (xrp_dc_take(var, s)) {
        /* a leaf that core 1 has finished: only the ADRS changes, as below */
        adrs_set_type(var, ADRS_WOTS_HASH);
        adrs_set_tree_index(var, 0);
        return;
    }
#endif
    xrp_start_pk(var);
    xrp_in_t in;
    adrs_set_type(var, ADRS_WOTS_PRF);
    adrs_set_tree_index(var, 0);
    xe_adrs_words(var->adrs->u8, &in.a);
    xe_block16(in.a.w, in.a.w5hi, xe_be32(var->sk_seed), xe_be32(var->sk_seed + 4),
               xe_be32(var->sk_seed + 8), xe_be32(var->sk_seed + 12));
    /* the chain's ADRS while the accelerator finishes the PRF */
    adrs_set_type(var, ADRS_WOTS_HASH);
    adrs_set_tree_index(var, 0);
    if (s > 0) {
        xrp_load(var, &in);
    }
    uint32_t v[4];
    xe_read4(v);
    if (s > 0) {
        xrp_chain_steps(&in, v, 0, s);
    }
    xrp_done();
    xrp_store16(tmp, v);
}

/* slhdsa-c's sha2_256_fors_hash(): PRF, then F if s == 1 */
static void __not_in_flash_func(xrp_fors_hash)(slh_var_t* var, uint8_t* tmp, uint32_t s)
{
    if (!xrp_mine()) {
        s_orig.fors_hash(var, tmp, s);
        return;
    }
    xrp_start_pk(var);
    xe_adrs_t a;
    adrs_set_type(var, ADRS_FORS_PRF);
    adrs_set_tree_height(var, 0);
    xe_adrs_words(var->adrs->u8, &a);
    xe_block16(a.w, a.w5hi, xe_be32(var->sk_seed), xe_be32(var->sk_seed + 4),
               xe_be32(var->sk_seed + 8), xe_be32(var->sk_seed + 12));
    uint32_t v[4];
    if (s == 1) {
        /* F's ADRS while the accelerator finishes the PRF */
        adrs_set_type(var, ADRS_FORS_TREE);
        xe_adrs_words(var->adrs->u8, &a);
        xe_read4(v);
        xrp_start_pk(var);
        xe_block16(a.w, a.w5hi, v[0], v[1], v[2], v[3]);
    }
    xe_read4(v);
    xrp_done();
    xrp_store16(tmp, v);
}

/* slhdsa-c's sha2_256_f() */
static void __not_in_flash_func(xrp_h_f)(slh_var_t* var, uint8_t* h, const uint8_t* m1)
{
    if (!xrp_mine()) {
        s_orig.h_f(var, h, m1);
        return;
    }
    xrp_start_pk(var);
    xe_adrs_t a;
    xe_adrs_words(var->adrs->u8, &a);
    xe_block16(a.w, a.w5hi, xe_be32(m1), xe_be32(m1 + 4), xe_be32(m1 + 8), xe_be32(m1 + 12));
    uint32_t v[4];
    xe_read4(v);
    xrp_done();
    xrp_store16(h, v);
}

/* slhdsa-c's sha2_256_h(): 32 data bytes; h may equal m1 or m2 */
static void __not_in_flash_func(xrp_h_h)(slh_var_t* var, uint8_t* h, const uint8_t* m1,
                                         const uint8_t* m2)
{
    if (!xrp_mine()) {
        s_orig.h_h(var, h, m1, m2);
        return;
    }
    xrp_start_pk(var);
    xe_adrs_t a;
    xe_adrs_words(var->adrs->u8, &a);
    const uint32_t d0 = xe_be32(m1), d1 = xe_be32(m1 + 4), d2 = xe_be32(m1 + 8);
    const uint32_t d3 = xe_be32(m1 + 12), d4 = xe_be32(m2), d5 = xe_be32(m2 + 4);
    const uint32_t d6 = xe_be32(m2 + 8), d7 = xe_be32(m2 + 12);
    io_wo_32* const d = XE_WDATA;
    xe_wait_rdy();
    *d = a.w[0]; *d = a.w[1]; *d = a.w[2]; *d = a.w[3]; *d = a.w[4];
    *d = a.w5hi | d0 >> 16;
    *d = d0 << 16 | d1 >> 16;
    *d = d1 << 16 | d2 >> 16;
    *d = d2 << 16 | d3 >> 16;
    *d = d3 << 16 | d4 >> 16;
    *d = d4 << 16 | d5 >> 16;
    *d = d5 << 16 | d6 >> 16;
    *d = d6 << 16 | d7 >> 16;
    *d = d7 << 16 | 0x8000u;
    *d = 0;
    *d = XE_LEN_32;
    uint32_t v[4];
    xe_read4(v);
    xrp_done();
    xrp_store16(h, v);
}

/* slhdsa-c's sha2_256_tl(): T_l (a WOTS+ public key, 560 data bytes) and the FORS roots
 * (160), as many blocks after the PK.seed block as the data needs. Each data word is
 * split across two message words by the 22-byte ADRSc; the loop waits for WDATA_RDY
 * before every 16th word. */
static void __not_in_flash_func(xrp_tl)(slh_var_t* var, uint8_t* h, const uint8_t* m,
                                        size_t m_sz)
{
    if (!xrp_mine() || (m_sz & 3) || m_sz > 4096) {
        s_orig.h_t(var, h, m, m_sz);
        return;
    }
#ifdef PQB_XRP_PROF
    if (var->adrs->u8[19] == ADRS_FORS_ROOTS && !s_prof_roots) {
        XRP_PROF_STAMP(s_prof_roots);
    }
#endif
    xrp_in_t in;
    xrp_load(var, &in);
    const uint32_t nw = (uint32_t)m_sz / 4;
    /* ADRSc words, data words, the word with the padding byte, then the length */
    const uint32_t total = (5 + nw + 1 + 2 + 15) & ~15u;
    io_wo_32* const d = XE_WDATA;
    uint32_t k = 0;
#define XRP_PUT(x)               \
    do {                         \
        if (!(k++ & 15)) {       \
            xe_wait_rdy();       \
        }                        \
        *d = (x);                \
    } while (0)
    xe_pk_block(in.p[0], in.p[1], in.p[2], in.p[3]);
    for (int i = 0; i < 5; i++) {
        XRP_PUT(in.a.w[i]);
    }
    uint32_t hi = in.a.w5hi;
    for (uint32_t i = 0; i < nw; i++) {
        const uint32_t c = xe_be32(m + 4 * i);
        XRP_PUT(hi | c >> 16);
        hi = c << 16;
    }
    XRP_PUT(hi | 0x8000u);
    while (k < total - 1) {
        XRP_PUT(0);
    }
    XRP_PUT((64 + 22 + (uint32_t)m_sz) * 8);
#undef XRP_PUT
    uint32_t v[4];
    xe_read4(v);
    xrp_done();
    xrp_store16(h, v);
}

#ifdef PQB_XRP_DC
/*
 * PQB_XRP_DC: core 1 computes whole hypertree leaves in software while core 0 signs.
 *
 * Once the message digest is known (the H_msg call of a signature, after PRF_msg), so is
 * every leaf the signature's XMSS trees need: for each layer, all 2^hp leaves but the
 * signing leaf, in the order slhdsa-c computes them (authentication path heights 0 to
 * hp - 1, each subtree from left to right). With the top layer's leaves given
 * (PQB_TOP_LEAVES), that layer needs none. These are the "slots", numbered in core 0's
 * order. A task on core 1 takes slots from the end (at most PQB_XRP_DC_MAX of them) and
 * computes each leaf in software: its chains by calling the software compression
 * (PQB_RPH_SOFT_FN) directly on a block it keeps, its T_l with slhdsa-c's function, which
 * runs in software on the core that does not hold the accelerator (PQB_XRP_DC_SLH: the
 * chains with slhdsa-c's functions too). Core 0 meanwhile signs from the start (the FORS
 * trees first). At the first chain call of each leaf, core 0 moves its frontier past the
 * slot and, if core 1 holds it and has finished it, skips the leaf's 35 chains and takes
 * the leaf value at its T_l call. Core 0 never waits for a leaf: at the first slot that
 * core 1 holds, core 0 stops core 1 (which checks between chains) and computes that slot
 * itself if it is unfinished. The leaf values are public, and a leaf skipped by core 0 is
 * one that core 1 computed with the same inputs, so the signature is the same bytes.
 *
 * Key generation (slh_keygen_internal()) never calls H_msg, but its work is known at its
 * first chain: the top layer's one tree (layer d - 1, tree 0), all 2^hp leaves, which
 * slhdsa-c computes from the first to the last. The first chain call of leaf 0 at that
 * layer and tree, with 15 steps and no signature in progress (from PRF_msg to
 * pqb_core_end()), plans those leaves as the slots, in that order, and starts core 1 the
 * same way.
 */
#include <stdio.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "hardware/regs/m33.h"
#include "hardware/structs/m33.h"

#ifndef PQB_XRP_DC_MAX
#define PQB_XRP_DC_MAX 384
#endif
#define XRP_DC_LAYERS 8
#define XRP_DC_STACK 4096

typedef struct {
    volatile int active;   /* slots planned for the current signature or key */
    int signing;           /* PRF_msg seen: the next H_msg is a signature's */
    int in_sign;           /* PRF_msg seen, pqb_core_end() not yet */
    int keygen;            /* the slots are key generation's: slot p is leaf p */
    uint32_t L0;           /* the ADRS layer of the plan's first layer */
    slh_var_t var;         /* core 1's copy of the context */
    uint32_t layers, per_layer, slots, len, w1;
    uint64_t tree[XRP_DC_LAYERS];
    uint32_t idx[XRP_DC_LAYERS];
    volatile uint32_t lo, hi; /* core 0 takes slots below lo, core 1 from hi upward */
    volatile int abort, exited, joined;
    volatile uint8_t done[PQB_XRP_DC_MAX];
    uint8_t out[PQB_XRP_DC_MAX][16];
    uint8_t tmp[SLH_MAX_LEN * 16];
    uint32_t mid[8]; /* the PK.seed state in slhdsa-c's layout, for core 1 */
    int skip; /* index into out of the leaf core 0 is skipping, or -1 */
    uint32_t skip_layer, skip_leaf, last_layer, last_leaf;
    /* for x_rp_dc_report() */
    uint32_t c1_leaves, used, join_cycles;
} xrp_dc_t;

static xrp_dc_t s_dc = { .exited = 1, .joined = 1 }; /* no helper running yet */

static inline uint32_t xrp_adrs_word(const slh_var_t* var, int k)
{
    return __builtin_bswap32(var->adrs->u32[k]);
}

static inline uint64_t xrp_adrs_tree(const slh_var_t* var)
{
    return (uint64_t)xrp_adrs_word(var, 2) << 32 | xrp_adrs_word(var, 3);
}

/* the leaf of slot p in its layer (counted from the plan's first), and the slot of a
 * leaf */
static inline uint32_t xrp_dc_leaf_of(const xrp_dc_t* dc, uint32_t p, uint32_t* layer)
{
    if (dc->keygen) {
        *layer = 0;
        return p;
    }
    const uint32_t L = p / dc->per_layer, q = p % dc->per_layer;
    const uint32_t j = 31 - __builtin_clz(q + 1), off = q + 1 - (1u << j);
    *layer = L;
    return (((dc->idx[L] >> j) ^ 1u) << j) + off;
}

static inline uint32_t xrp_dc_slot_of(const xrp_dc_t* dc, uint32_t L, uint32_t leaf)
{
    if (dc->keygen) {
        return leaf;
    }
    const uint32_t j = 31 - __builtin_clz(leaf ^ dc->idx[L]);
    return L * dc->per_layer + (1u << j) - 1 + (leaf & ((1u << j) - 1));
}

#ifndef PQB_XRP_DC_SLH
/* Core 1, one hash of 16 data bytes (numbers v, in and out) with the software
 * compression (PQB_RPH_SOFT_FN: portable C, or OpenSSL's Thumb-2 assembly with
 * PQB_FALLBACK=asm), called directly on a block whose ADRS and padding words a chain
 * keeps: b holds the PK.seed state (slhdsa-c's layout) and the block, and mid the state
 * to restore before each call. */
static inline void xrp_c1_hash16(uint32_t* b, const uint32_t* mid, uint32_t w5hi, uint32_t* v)
{
    memcpy(b, mid, 32);
    b[13] = __builtin_bswap32(w5hi | v[0] >> 16);
    b[14] = __builtin_bswap32(v[0] << 16 | v[1] >> 16);
    b[15] = __builtin_bswap32(v[1] << 16 | v[2] >> 16);
    b[16] = __builtin_bswap32(v[2] << 16 | v[3] >> 16);
    b[17] = __builtin_bswap32(v[3] << 16 | 0x8000u);
    PQB_RPH_SOFT_FN(b);
    v[0] = __builtin_bswap32(b[0]);
    v[1] = __builtin_bswap32(b[1]);
    v[2] = __builtin_bswap32(b[2]);
    v[3] = __builtin_bswap32(b[3]);
}

static inline void xrp_c1_block(uint32_t* b, const slh_var_t* v)
{
    xe_adrs_t a;
    xe_adrs_words(v->adrs->u8, &a);
    for (int i = 0; i < 5; i++) {
        b[8 + i] = __builtin_bswap32(a.w[i]);
    }
    memset(b + 18, 0, 20);
    b[23] = __builtin_bswap32(XE_LEN_16);
}

/* Core 1: one leaf, as slhi_xmss_node() computes it (the chains as sha2_256_wots_chain()
 * computes them); 0 if stopped. T_l is slhdsa-c's. */
static int xrp_dc_compute(xrp_dc_t* dc, uint32_t p, uint8_t* out)
{
    uint32_t L;
    const uint32_t leaf = xrp_dc_leaf_of(dc, p, &L);
    slh_var_t* const v = &dc->var;
    uint32_t b[24];
    const uint32_t sk[4] = { xe_be32(v->sk_seed), xe_be32(v->sk_seed + 4),
                             xe_be32(v->sk_seed + 8), xe_be32(v->sk_seed + 12) };
    adrs_zero(v);
    adrs_set_layer_address(v, dc->L0 + L);
    adrs_set_tree_address(v, dc->tree[L]);
    adrs_set_key_pair_address(v, leaf);
    for (uint32_t k = 0; k < dc->len; k++) {
        if (dc->abort) {
            return 0;
        }
        adrs_set_chain_address(v, k);
        adrs_set_type(v, ADRS_WOTS_PRF);
        adrs_set_tree_index(v, 0);
        uint32_t val[4] = { sk[0], sk[1], sk[2], sk[3] };
        xrp_c1_block(b, v);
        xrp_c1_hash16(b, dc->mid, 0, val);
        adrs_set_type(v, ADRS_WOTS_HASH);
        xrp_c1_block(b, v);
        for (uint32_t j = 0; j < dc->w1; j++) {
            xrp_c1_hash16(b, dc->mid, j << 16, val);
        }
        xrp_store16(dc->tmp + 16 * k, val);
    }
    adrs_set_type_and_clear_not_kp(v, ADRS_WOTS_PK);
    s_orig.h_t(v, out, dc->tmp, dc->len * 16);
    return 1;
}
#else
/* Core 1: one leaf, as slhi_xmss_node() computes it; 0 if stopped */
static int xrp_dc_compute(xrp_dc_t* dc, uint32_t p, uint8_t* out)
{
    uint32_t L;
    const uint32_t leaf = xrp_dc_leaf_of(dc, p, &L);
    slh_var_t* const v = &dc->var;
    adrs_zero(v);
    adrs_set_layer_address(v, dc->L0 + L);
    adrs_set_tree_address(v, dc->tree[L]);
    adrs_set_key_pair_address(v, leaf);
    for (uint32_t k = 0; k < dc->len; k++) {
        if (dc->abort) {
            return 0;
        }
        adrs_set_chain_address(v, k);
        s_orig.wots_chain(v, dc->tmp + 16 * k, dc->w1);
    }
    adrs_set_type_and_clear_not_kp(v, ADRS_WOTS_PK);
    s_orig.h_t(v, out, dc->tmp, dc->len * 16);
    return 1;
}
#endif

static void xrp_dc_worker(void* arg)
{
    xrp_dc_t* const dc = (xrp_dc_t*)arg;
    const uint32_t floor = dc->slots > PQB_XRP_DC_MAX ? dc->slots - PQB_XRP_DC_MAX : 0;
    for (;;) {
        uint32_t h = __atomic_load_n(&dc->hi, __ATOMIC_SEQ_CST);
        if (h == 0 || dc->abort) {
            break;
        }
        const uint32_t c = h - 1;
        if (c < floor || c < __atomic_load_n(&dc->lo, __ATOMIC_SEQ_CST)) {
            break;
        }
        if (!__atomic_compare_exchange_n(&dc->hi, &h, c, false, __ATOMIC_SEQ_CST,
                                         __ATOMIC_SEQ_CST)) {
            continue;
        }
        const uint32_t r = dc->slots - 1 - c;
        if (!xrp_dc_compute(dc, c, dc->out[r])) {
            break;
        }
        __atomic_store_n(&dc->done[r], 1, __ATOMIC_RELEASE);
        dc->c1_leaves++;
    }
    __atomic_store_n(&dc->exited, 1, __ATOMIC_RELEASE);
    vTaskDelete(NULL);
}

/* Core 0: stops core 1 and waits for it to leave its current chain */
static void xrp_dc_join(void)
{
    xrp_dc_t* const dc = &s_dc;
    if (dc->joined) {
        return;
    }
    const uint32_t c0 = m33_hw->dwt_cyccnt;
    dc->abort = 1;
    while (!__atomic_load_n(&dc->exited, __ATOMIC_ACQUIRE)) {
        tight_loop_contents();
    }
    dc->join_cycles = m33_hw->dwt_cyccnt - c0;
    dc->joined = 1;
}

/* Core 0, at the end of a signature's or key's operation: stops core 1 */
static void xrp_dc_end(void)
{
    xrp_dc_join();
    s_dc.active = 0;
    s_dc.in_sign = 0;
}

static void xrp_dc_launch(slh_var_t* var);

/* Core 0, H_msg of a signature: plans the slots and starts core 1 */
static void xrp_dc_start(slh_var_t* var, const uint8_t* digest)
{
    xrp_dc_t* const dc = &s_dc;
    const slh_param_t* const prm = var->prm;
    xrp_dc_join(); /* any helper of an earlier signature */
    dc->active = 0;
    if (prm->d > XRP_DC_LAYERS || prm->lg_w != 4) {
        return;
    }
    dc->keygen = 0;
    dc->L0 = 0;
    const size_t md_sz = (prm->k * prm->a + 7) / 8;
    const size_t i_tree_sz = (prm->h - prm->hp + 7) / 8, i_leaf_sz = (prm->hp + 7) / 8;
    uint64_t i_tree = slh_toint(digest + md_sz, i_tree_sz);
    uint32_t i_leaf = (uint32_t)slh_toint(digest + md_sz + i_tree_sz, i_leaf_sz);
    if (prm->h - prm->hp != 64) {
        i_tree &= (UINT64_C(1) << (prm->h - prm->hp)) - 1;
    }
    i_leaf &= (1u << prm->hp) - 1;
    for (uint32_t L = 0; L < prm->d; L++) {
        dc->tree[L] = i_tree;
        dc->idx[L] = i_leaf;
        i_leaf = (uint32_t)(i_tree & ((1u << prm->hp) - 1));
        i_tree >>= prm->hp;
    }
    dc->layers = var->top_leaves ? prm->d - 1 : prm->d;
    dc->per_layer = (1u << prm->hp) - 1;
    dc->slots = dc->layers * dc->per_layer;
    xrp_dc_launch(var);
}

/* Core 0, at every chain call: plans key generation's slots and starts core 1 at the
 * first chain of the top layer's leaf 0, unless a plan or a signature is under way */
static void xrp_dc_keygen_check(slh_var_t* var, uint32_t s)
{
    xrp_dc_t* const dc = &s_dc;
    if (dc->active || dc->in_sign || s != 15) {
        return;
    }
    const slh_param_t* const prm = var->prm;
    if (xrp_adrs_word(var, 0) != prm->d - 1 || xrp_adrs_tree(var) != 0 ||
        xrp_adrs_word(var, 1) != 0 || xrp_adrs_word(var, 5) != 0 ||
        xrp_adrs_word(var, 6) != 0 || prm->lg_w != 4 || prm->hp > 16) {
        return;
    }
    xrp_dc_join(); /* any helper of an earlier signature */
    dc->keygen = 1;
    dc->L0 = prm->d - 1;
    dc->tree[0] = 0;
    dc->layers = 1;
    dc->per_layer = 1u << prm->hp;
    dc->slots = dc->per_layer;
    xrp_dc_launch(var);
}

/* Core 0: starts core 1 on the planned slots */
static void xrp_dc_launch(slh_var_t* var)
{
    xrp_dc_t* const dc = &s_dc;
    const slh_param_t* const prm = var->prm;
    dc->len = (8 * prm->n + 3) / 4 + 3;
    dc->w1 = 15;
    if (dc->slots == 0) {
        return;
    }
    memcpy(&dc->var, var, sizeof(slh_var_t));
    dc->var.adrs = &dc->var.t_adrs;
    dc->var.prog_cb = NULL;
    {
        /* the PK.seed state, computed here rather than read from slhdsa-c's context */
        uint32_t b[24];
        memcpy(b, RPH_IV, 32);
        memset(b + 8, 0, 64);
        memcpy(b + 8, var->pk_seed, 16);
        sha2_256_compress_soft(b);
        memcpy(dc->mid, b, 32);
    }
    memset((void*)dc->done, 0, sizeof(dc->done));
    dc->lo = 0;
    dc->hi = dc->slots;
    dc->abort = 0;
    dc->exited = 0;
    dc->joined = 0;
    dc->skip = -1;
    dc->last_layer = dc->last_leaf = UINT32_MAX;
    dc->c1_leaves = dc->used = dc->join_cycles = 0;
    m33_hw->demcr |= M33_DEMCR_TRCENA_BITS;
    m33_hw->dwt_ctrl |= M33_DWT_CTRL_CYCCNTENA_BITS;
    __dmb();
    dc->active = 1;
    if (xTaskCreatePinnedToCore(xrp_dc_worker, "xrp_c1", XRP_DC_STACK, dc, 5, NULL, 1)
        != pdPASS) {
        dc->exited = 1;
        dc->joined = 1; /* core 0 computes every leaf */
    }
}

/* Core 0, first chain of a leaf and the chains after it (s steps): 1 if core 1 has the
 * leaf. Without a plan, it may plan key generation's. */
static int xrp_dc_take(slh_var_t* var, uint32_t s)
{
    xrp_dc_t* const dc = &s_dc;
    if (!dc->active) {
        xrp_dc_keygen_check(var, s);
        if (!dc->active) {
            return 0;
        }
    }
    const uint32_t La = xrp_adrs_word(var, 0), leaf = xrp_adrs_word(var, 5);
    if (xrp_adrs_word(var, 6) != 0) {
        return dc->skip >= 0 && La == dc->skip_layer && leaf == dc->skip_leaf;
    }
    dc->skip = -1;
    const uint32_t L = La - dc->L0;
    if (La < dc->L0 || L >= dc->layers || (!dc->keygen && leaf == dc->idx[L]) ||
        xrp_adrs_tree(var) != dc->tree[L]) {
        return 0;
    }
    const uint32_t p = xrp_dc_slot_of(dc, L, leaf);
    if (p == dc->slots - 1) {
        dc->last_layer = La; /* the plan ends with this leaf's T_l */
        dc->last_leaf = leaf;
    }
    __atomic_store_n(&dc->lo, p + 1, __ATOMIC_SEQ_CST);
    if (p < __atomic_load_n(&dc->hi, __ATOMIC_SEQ_CST)) {
        if (p == dc->slots - 1) {
            xrp_dc_join();
        }
        return 0;
    }
    xrp_dc_join();
    const uint32_t r = dc->slots - 1 - p;
    if (!__atomic_load_n(&dc->done[r], __ATOMIC_ACQUIRE)) {
        return 0;
    }
    dc->skip = (int)r;
    dc->skip_layer = La;
    dc->skip_leaf = leaf;
    return 1;
}

/* T_l: the value core 1 computed for a skipped leaf, else xrp_tl() */
static void xrp_h_t(slh_var_t* var, uint8_t* h, const uint8_t* m, size_t m_sz)
{
    xrp_dc_t* const dc = &s_dc;
    if (dc->active && xrp_adrs_word(var, 4) == ADRS_WOTS_PK && xrp_mine()) {
        const uint32_t L = xrp_adrs_word(var, 0), leaf = xrp_adrs_word(var, 5);
        const int last = L == dc->last_layer && leaf == dc->last_leaf
            && dc->slots - 1 < __atomic_load_n(&dc->lo, __ATOMIC_SEQ_CST);
        if (dc->skip >= 0 && L == dc->skip_layer && leaf == dc->skip_leaf) {
            memcpy(h, dc->out[dc->skip], 16);
            dc->skip = -1;
            dc->used++;
        } else {
            xrp_tl(var, h, m, m_sz);
        }
        if (last) {
            dc->active = 0;
        }
        return;
    }
    xrp_tl(var, h, m, m_sz);
}

static void xrp_prf_msg(slh_var_t* var, uint8_t* h, const uint8_t* opt_rand,
                        const uint8_t* m, size_t m_sz, const uint8_t* ctx, size_t ctx_sz)
{
    s_orig.prf_msg(var, h, opt_rand, m, m_sz, ctx, ctx_sz);
    s_dc.signing = 1;
    s_dc.in_sign = 1;
}

static void xrp_h_msg(slh_var_t* var, uint8_t* h, const uint8_t* r, const uint8_t* m,
                      size_t m_sz, const uint8_t* ctx, size_t ctx_sz)
{
    s_orig.h_msg(var, h, r, m, m_sz, ctx, ctx_sz);
    if (s_dc.signing && xrp_mine()) {
        xrp_dc_start(var, h);
    }
    s_dc.signing = 0;
}

/* One line per run for bench_rp.c: what core 1 contributed to the last signature */
void x_rp_dc_report(void)
{
    printf("#xrpdc,rp2350,slots=%u,c1_leaves=%u,used=%u,join_cycles=%u\n",
           (unsigned)s_dc.slots, (unsigned)s_dc.c1_leaves, (unsigned)s_dc.used,
           (unsigned)s_dc.join_cycles);
}
#endif /* PQB_XRP_DC */

#if defined(PQB_SBIP) && defined(PQB_SSF_LEAVES)
/*
 * xrp_ssf_leaves(): PQB_SSF_LEAVES (CMake PQB_SSF_FAST=1) for the SHRINCS draft's stateful
 * path (harness/common/shrincs_bip/shrincs_sf.c), which computes an unbalanced tree's
 * leaves in one call. A leaf is a WOTS+C key: 32 chains of a PRF and 15 steps, then T over
 * the 32 ends. Its hashes have the SLH-DSA chain's block layout with other address values
 * (the node's height and index where SLH-DSA has the layer and tree; type 21 for the PRF
 * with the tree's shape and depth in bytes 10 and 11, 16 for a chain step, 17 for T), so
 * core 0 drives the accelerator with xrp_chain_steps() as signing does, and writes T's
 * nine blocks the way xrp_tl() writes T_l's.
 *
 * With PQB_XRP_DC, core 1 takes leaves from the end of the list as signing's helper takes
 * slots, computing them in software (xrp_c1_hash16(), T with shrincs_sf.c's code, which
 * runs in software on the core that does not hold the accelerator), while core 0 takes
 * them from the start. At the first leaf that core 1 holds, core 0 stops it (core 1
 * checks between chains) and computes every leaf from there that core 1 has not
 * finished. Each leaf is computed from the same inputs either way, so the outputs do not
 * change.
 */
#include "shrincs_bip/shrincs_sf.h"

#define XRP_WC_LEN 32
#define XRP_WC_MAX (SSF_HEIGHT + 1)

/* The address words W0 to W4 (as numbers, W5's top half zero) of a WOTS+C hash */
static inline void xrp_wc_adrs(uint32_t* w, const ssf_pos_t* q, uint32_t type, uint32_t kp,
                               uint32_t chain)
{
    w[0] = (uint32_t)q->height << 24;
    w[1] = q->index >> 8;
    w[2] = (q->index & 0xffu) << 24 | type << 16 | kp >> 16;
    w[3] = kp << 16;
    w[4] = chain << 16;
}

typedef struct {
    const ssf_tree_t* t;
    const ssf_pos_t* pos;
    uint32_t (*out)[4];
    uint32_t count;
    uint32_t pk[4], sk[4]; /* PK.seed and SK.seed as numbers */
    uint32_t prf_kp;       /* the PRF address's key pair field: shape and depth */
#if defined(PQB_XRP_DC) && !defined(PQB_XRP_DC_SLH)
    volatile uint32_t lo, hi; /* core 0 takes leaves below lo, core 1 from hi down */
    volatile int abort, exited;
    volatile uint8_t done[XRP_WC_MAX];
    uint32_t c1_leaves;
#endif
} xrp_wc_t;

static xrp_wc_t s_wc;

/* Core 0: leaf i on the accelerator */
static void __not_in_flash_func(xrp_wc_leaf)(const xrp_wc_t* w, uint32_t i)
{
    const ssf_pos_t* const q = &w->pos[i];
    uint32_t ends[4 * XRP_WC_LEN];
    xrp_in_t in;
    memcpy(in.p, w->pk, sizeof(in.p));
    in.a.w5hi = 0;
    for (uint32_t ch = 0; ch < XRP_WC_LEN; ch++) {
        uint32_t a[5];
        uint32_t v[4];
        xe_pk_block(in.p[0], in.p[1], in.p[2], in.p[3]);
        xrp_wc_adrs(a, q, 21, w->prf_kp, ch);
        xe_block16(a, 0, w->sk[0], w->sk[1], w->sk[2], w->sk[3]);
        /* the chain's address while the accelerator finishes the PRF */
        xrp_wc_adrs(in.a.w, q, 16, 0, ch);
        xe_read4(v);
        xrp_chain_steps(&in, v, 0, 15);
        xrp_store16((uint8_t*)&ends[4 * ch], v);
    }
    /* T: the address, the 512 bytes of ends, the padding, and the length: nine blocks
     * after the PK.seed block */
    io_wo_32* const d = XE_WDATA;
    uint32_t k = 0;
#define XRP_PUT(x)               \
    do {                         \
        if (!(k++ & 15)) {       \
            xe_wait_rdy();       \
        }                        \
        *d = (x);                \
    } while (0)
    uint32_t a[5];
    xrp_wc_adrs(a, q, 17, 0, 0);
    xe_pk_block(in.p[0], in.p[1], in.p[2], in.p[3]);
    for (int j = 0; j < 5; j++) {
        XRP_PUT(a[j]);
    }
    uint32_t hi = 0;
    const uint8_t* const m = (const uint8_t*)ends;
    for (uint32_t j = 0; j < 4 * XRP_WC_LEN; j++) {
        const uint32_t c = xe_be32(m + 4 * j);
        XRP_PUT(hi | c >> 16);
        hi = c << 16;
    }
    XRP_PUT(hi | 0x8000u);
    while (k < 9 * 16 - 1) {
        XRP_PUT(0);
    }
    XRP_PUT((64 + 22 + 16 * XRP_WC_LEN) * 8);
#undef XRP_PUT
    uint32_t v[4];
    xe_read4(v);
    xrp_done();
    xrp_store16((uint8_t*)w->out[i], v);
}

#if defined(PQB_XRP_DC) && !defined(PQB_XRP_DC_SLH)
/* Core 1: leaf i in software; 0 if stopped */
static int xrp_wc_c1_leaf(xrp_wc_t* w, uint32_t i)
{
    const ssf_pos_t* const q = &w->pos[i];
    const uint32_t* const mid = w->t->pk_state; /* slhdsa-c's layout, as xrp_c1_hash16()
                                                 * takes it */
    uint32_t ends[4 * XRP_WC_LEN];
    uint32_t b[24];
    memset(b + 18, 0, 20);
    b[23] = __builtin_bswap32(XE_LEN_16);
    for (uint32_t ch = 0; ch < XRP_WC_LEN; ch++) {
        if (w->abort) {
            return 0;
        }
        uint32_t a[5];
        uint32_t v[4] = { w->sk[0], w->sk[1], w->sk[2], w->sk[3] };
        xrp_wc_adrs(a, q, 21, w->prf_kp, ch);
        for (int j = 0; j < 5; j++) {
            b[8 + j] = __builtin_bswap32(a[j]);
        }
        xrp_c1_hash16(b, mid, 0, v);
        xrp_wc_adrs(a, q, 16, 0, ch);
        for (int j = 0; j < 5; j++) {
            b[8 + j] = __builtin_bswap32(a[j]);
        }
        for (uint32_t j = 0; j < 15; j++) {
            xrp_c1_hash16(b, mid, j << 16, v);
        }
        xrp_store16((uint8_t*)&ends[4 * ch], v);
    }
    ssf_leaf_from_ends(w->t, q->height, q->index, ends, w->out[i]);
    return 1;
}

static void xrp_wc_worker(void* arg)
{
    xrp_wc_t* const w = (xrp_wc_t*)arg;
    for (;;) {
        uint32_t h = __atomic_load_n(&w->hi, __ATOMIC_SEQ_CST);
        if (h == 0 || w->abort) {
            break;
        }
        const uint32_t c = h - 1;
        if (c < __atomic_load_n(&w->lo, __ATOMIC_SEQ_CST)) {
            break;
        }
        if (!__atomic_compare_exchange_n(&w->hi, &h, c, false, __ATOMIC_SEQ_CST,
                                         __ATOMIC_SEQ_CST)) {
            continue;
        }
        if (!xrp_wc_c1_leaf(w, c)) {
            break;
        }
        __atomic_store_n(&w->done[c], 1, __ATOMIC_RELEASE);
        w->c1_leaves++;
    }
    __atomic_store_n(&w->exited, 1, __ATOMIC_RELEASE);
    vTaskDelete(NULL);
}

static void xrp_wc_join(xrp_wc_t* w)
{
    w->abort = 1;
    while (!__atomic_load_n(&w->exited, __ATOMIC_ACQUIRE)) {
        tight_loop_contents();
    }
}

/* One line per run for bench_rp.c: the leaves core 1 computed in the last call */
void x_rp_wc_report(void)
{
    printf("#xrpwc,rp2350,leaves=%u,c1_leaves=%u\n", (unsigned)s_wc.count,
           (unsigned)s_wc.c1_leaves);
}
#endif

void xrp_ssf_leaves(const ssf_tree_t* t, uint32_t count, const ssf_pos_t* pos,
                    uint32_t (*out)[4])
{
    if (!xrp_mine()) {
        ssf_leaves_serial(t, count, pos, out);
        return;
    }
    xrp_wc_t* const w = &s_wc;
    w->t = t;
    w->pos = pos;
    w->out = out;
    w->count = count;
    for (int j = 0; j < 4; j++) {
        w->pk[j] = xe_be32(t->pk_seed + 4 * j);
        w->sk[j] = xe_be32((const uint8_t*)t->sk_seed + 4 * j);
    }
    w->prf_kp = (uint32_t)t->shape << 24 | (uint32_t)t->depth << 16;
#if defined(PQB_XRP_DC) && !defined(PQB_XRP_DC_SLH)
    w->c1_leaves = 0;
    int helper = count > 1 && count <= XRP_WC_MAX;
    if (helper) {
        memset((void*)w->done, 0, count);
        w->lo = 0;
        w->hi = count;
        w->abort = 0;
        w->exited = 0;
        __dmb();
        if (xTaskCreatePinnedToCore(xrp_wc_worker, "xrp_wc", XRP_DC_STACK, w, 5, NULL, 1)
            != pdPASS) {
            helper = 0;
        }
    }
    if (helper) {
        uint32_t p = 0;
        for (; p < count; p++) {
            __atomic_store_n(&w->lo, p + 1, __ATOMIC_SEQ_CST);
            if (p >= __atomic_load_n(&w->hi, __ATOMIC_SEQ_CST)) {
                break; /* core 1 holds p and every leaf after it */
            }
            xrp_wc_leaf(w, p);
        }
        xrp_wc_join(w);
        for (; p < count; p++) {
            if (!__atomic_load_n(&w->done[p], __ATOMIC_ACQUIRE)) {
                xrp_wc_leaf(w, p);
            }
        }
        return;
    }
#endif
    for (uint32_t i = 0; i < count; i++) {
        xrp_wc_leaf(w, i);
    }
}
#endif

/* Replaces the hash functions of a copy of an n = 16 SHA-2 parameter set; returns 0 and
 * changes nothing for any other set. */
int xrp_slh_install(slh_param_t* prm)
{
    if (prm->n != 16 || prm->h_f == xrp_h_f) {
        return prm->h_f == xrp_h_f;
    }
    s_orig.chain = prm->chain;
    s_orig.wots_chain = prm->wots_chain;
    s_orig.fors_hash = prm->fors_hash;
    s_orig.h_f = prm->h_f;
    s_orig.h_h = prm->h_h;
    s_orig.h_t = prm->h_t;
    s_orig.h_msg = prm->h_msg;
    s_orig.prf_msg = prm->prf_msg;
    prm->chain = xrp_chain;
    prm->wots_chain = xrp_wots_chain;
    prm->fors_hash = xrp_fors_hash;
    prm->h_f = xrp_h_f;
    prm->h_h = xrp_h_h;
    prm->h_t = xrp_tl;
#ifdef PQB_XRP_DC
    prm->h_t = xrp_h_t;
    prm->h_msg = xrp_h_msg;
    prm->prf_msg = xrp_prf_msg;
#endif
    return 1;
}

/* The PQB_SLH_HOOK of harness/common/op_slh.c (defined by harness/pico/CMakeLists.txt
 * with PQB_SLH_COMPRESS=xrp unless PQB_XRP_HOOK=0) */
void pqb_slh_hook(slh_param_t* prm) { (void)xrp_slh_install(prm); }
