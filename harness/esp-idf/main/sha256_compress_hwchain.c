/*
 * PQB_SLH_COMPRESS=hwchain: the hwshadow backend (sha256_compress_hwreg.c with
 * PQB_HWREG_SHADOW), plus WOTS+ chain functions for slhdsa-c's SHA-2 parameter sets with
 * n = 16 that drive the SHA unit directly. harness/common/op_slh.c installs them through
 * its PQB_SLH_HOOK: pqb_slh_hook() below replaces prm->chain and prm->wots_chain. The
 * results are the same bytes as slhdsa-c's sha2_256_chain() and sha2_256_wots_chain().
 *
 * A chain step is SHA-256 over PK.seed and 48 zero bytes (one block, precomputed by
 * slhdsa-c as the midstate var->sha2_256_pk_seed), then one more block:
 *
 *   ADRSc (22 bytes) || x (16 bytes) || 0x80 || zeros || bit length 816 (8 bytes)
 *
 * From one step of a chain to the next only the hash address (ADRSc bytes 18 to 21, of
 * which only byte 21 changes while the address is below 256) and x change, so only block
 * words 5 to 9 change. The step loop writes the 8 midstate words to H_MEM and those 5
 * words to M_MEM, starts the unit, and reads back only the 4 state words that are the
 * next x. It builds the 5 words from the 4 it read by shifting them two bytes, without a
 * block buffer. The first block of each call (the PRF block, or the first step) goes
 * through the shadow comparison of all 16 words, as the hwshadow path does for every
 * block.
 *
 * Register words: the unit takes block and state words as 32-bit loads of the bytes in
 * memory order, as ESP-IDF's low-level layer writes them, so word i of a block is the
 * little-endian load of its bytes 4i to 4i + 3.
 *
 * With PQB_HWCHAIN >= 2 the FORS secret values and leaves (prm->fors_hash), F and H
 * (prm->h_f, prm->h_h), and T_l (prm->h_t) drive the unit directly too. They build each
 * block in a local buffer and write it through the shadow comparison; T_l's blocks after
 * the first continue from the previous output, so it writes H_MEM once and reads it once.
 *
 * Level 3 hashes two whole chains in turn, writing one's block while the other's hashes
 * (the unit takes its block when it starts); level 4 does the same for FORS leaves and
 * builds blocks as words. Options on top (CMakeLists.txt): PQB_HWC_VREAD (one vector load
 * per result), PQB_HWC_FB (FORS leaves in batches of 8 or 4), PQB_HWC_TP (T_l blocks
 * written while the previous one hashes), and for two cores PQB_HWC_DUAL and
 * PQB_HWC_DUAL_FORS (a task on the other core computes some chains and FORS leaves in
 * plain C). Values computed ahead of the call that asks for them are returned only if
 * every input they depend on matches (hwc_key_t).
 *
 * The functions fall back to slhdsa-c's own on a core that does not hold the unit, for n
 * other than 16, and for hash addresses that would reach 256.
 *
 * hwc_ssf_leaves() (PQB_SSF_FAST, with PQB_HWCHAIN >= 3) is PQB_SSF_LEAVES for the SHRINCS
 * draft's stateful path (harness/common/shrincs_bip/shrincs_sf.c): the leaves of an
 * unbalanced tree, WOTS+C keys of 32 chains each, whose blocks have the chain step's
 * layout with other address values. Core 0 runs each key's chains two at a time as
 * hwc_wots_pair() does; with PQB_HWC_DUAL the task on the other core takes whole keys
 * from the end of the list in plain C (see there).
 */
#ifndef PQB_HWCHAIN
#define PQB_HWCHAIN 1
#endif
#define PQB_HWREG_SHADOW 1
#include "sha256_compress_hwreg.c"

#include <string.h>

#include "esp_cpu.h"

#include "slh_dsa/slh_adrs.h"
#include "slh_dsa/slh_param.h"
#include "slh_dsa/slh_var.h"

/* The parameter set's own functions, for the fallbacks */
static void (*s_orig_chain)(slh_var_t* var, uint8_t* tmp, const uint8_t* x, uint32_t i,
                            uint32_t s);
static void (*s_orig_wots_chain)(slh_var_t* var, uint8_t* tmp, uint32_t s);
static void (*s_orig_fors_hash)(slh_var_t* var, uint8_t* tmp, uint32_t s);
static void (*s_orig_h_f)(slh_var_t* var, uint8_t* h, const uint8_t* m1);
static void (*s_orig_h_h)(slh_var_t* var, uint8_t* h, const uint8_t* m1, const uint8_t* m2);
static void (*s_orig_h_t)(slh_var_t* var, uint8_t* h, const uint8_t* m, size_t m_sz);

/* Block word 15 for a two-block message of 102 bytes: bit length 816 = 0x330, big-endian
 * in bytes 60 to 63 (00 00 03 30), loaded little-endian. */
#define HWC_LEN816_W15 0x30030000u
/* The same for 118 bytes (ADRSc and two 16-byte values): 944 = 0x3b0 */
#define HWC_LEN944_W15 0xb0030000u

static inline __attribute__((always_inline)) void hwc_write_h(const uint32_t* mid)
{
    uint32_t* const h = (uint32_t*)(PQB_SHA_H_ADDR);
    h[0] = mid[0];
    h[1] = mid[1];
    h[2] = mid[2];
    h[3] = mid[3];
    h[4] = mid[4];
    h[5] = mid[5];
    h[6] = mid[6];
    h[7] = mid[7];
}

/* Write the block words that differ from the shadow copy of M_MEM. */
static inline __attribute__((always_inline)) void hwc_write_m_shadow(const uint32_t* w)
{
    uint32_t* const m = (uint32_t*)(PQB_SHA_M_ADDR);
    for (int i = 0; i < 16; i++) {
        if (w[i] != s_shadow[i]) {
            m[i] = w[i];
            s_shadow[i] = w[i];
        }
    }
}

/* Start the block from H_MEM and wait for the unit. */
static inline __attribute__((always_inline)) void hwc_run(void)
{
    PQB_IO_BARRIER(); /* every H_MEM and M_MEM write lands before the start write */
    sha_ll_continue_block(SHA2_256);
    PQB_IO_BARRIER();
    while (sha_ll_busy()) {
    }
    PQB_IO_BARRIER();
}

/* The second block of a hash whose data after PK.seed's block is ADRSc || 16 bytes:
 * ADRSc from var, then the 16 bytes v, then the padding. */
static inline __attribute__((always_inline)) void hwc_block_adrs16(
    uint32_t* w, slh_var_t* var, const uint8_t* v)
{
    uint8_t* const b = (uint8_t*)w;
    adrsc_22(var, b);
    memcpy(b + 22, v, 16);
    b[38] = 0x80;
    memset(b + 39, 0, 60 - 39);
    w[15] = HWC_LEN816_W15;
}

/*
 * Block words 0 to 4 of a block that starts with ADRSc, and the low half of word 5 (ADRSc
 * bytes 20 and 21) as the return value. ADRSc is the address's byte 3, bytes 8 to 15, and
 * bytes 19 to 31 (adrsc_22()); with the address's words a[k] loaded little-endian, each
 * block word is two of them shifted together.
 */
static inline __attribute__((always_inline)) uint32_t hwc_adrsc_words(const slh_var_t* var,
                                                                     uint32_t* w)
{
    const uint32_t* const a = var->adrs->u32;
    w[0] = (a[0] >> 24) | (a[2] << 8);
    w[1] = (a[2] >> 24) | (a[3] << 8);
    w[2] = (a[3] >> 24) | ((a[4] >> 24) << 8) | (a[5] << 16);
    w[3] = (a[5] >> 16) | (a[6] << 16);
    w[4] = (a[6] >> 16) | (a[7] << 16);
    return a[7] >> 16;
}

static inline __attribute__((always_inline)) void hwc_load16(uint32_t* x, const uint8_t* p)
{
    if (((uintptr_t)p & 3) == 0) {
        const uint32_t* const q = (const uint32_t*)p;
        x[0] = q[0];
        x[1] = q[1];
        x[2] = q[2];
        x[3] = q[3];
    } else {
        memcpy(x, p, 16);
    }
}

static inline __attribute__((always_inline)) void hwc_store16(uint8_t* p, const uint32_t* x)
{
    if (((uintptr_t)p & 3) == 0) {
        uint32_t* const q = (uint32_t*)p;
        q[0] = x[0];
        q[1] = x[1];
        q[2] = x[2];
        q[3] = x[3];
    } else {
        memcpy(p, x, 16);
    }
}

/*
 * The inputs a cached value depends on, apart from the address words that tell the values
 * of one batch apart: the context, the layer and tree words, the key pair word, and both
 * seeds (kept as words and compared word by word).
 */
typedef struct {
    const slh_var_t* var;
    uint32_t adrs[4]; /* layer and tree words */
    uint32_t keypair; /* adrs u32[5] */
    uint32_t sk[4];
    uint32_t pk[4];
} hwc_key_t;

static inline __attribute__((always_inline)) void hwc_key_set(hwc_key_t* k,
                                                              const slh_var_t* var)
{
    const uint32_t* const a = var->adrs->u32;
    k->var = var;
    k->adrs[0] = a[0];
    k->adrs[1] = a[1];
    k->adrs[2] = a[2];
    k->adrs[3] = a[3];
    k->keypair = a[5];
    hwc_load16(k->sk, var->sk_seed);
    hwc_load16(k->pk, var->pk_seed);
}

static inline __attribute__((always_inline)) int hwc_key_eq(const hwc_key_t* k,
                                                            const slh_var_t* var)
{
    const uint32_t* const a = var->adrs->u32;
    uint32_t sk[4], pk[4];
    hwc_load16(sk, var->sk_seed);
    hwc_load16(pk, var->pk_seed);
    uint32_t d = (k->adrs[0] ^ a[0]) | (k->adrs[1] ^ a[1]) | (k->adrs[2] ^ a[2])
                 | (k->adrs[3] ^ a[3]) | (k->keypair ^ a[5]);
    for (int i = 0; i < 4; i++) {
        d |= (k->sk[i] ^ sk[i]) | (k->pk[i] ^ pk[i]);
    }
    return k->var == var && d == 0;
}

/*
 * Chain steps i to i + s - 1 from x (4 words), with var's ADRS already set for the first
 * step (hash address i). s >= 1. Leaves the 16-byte result in x.
 */
static void IRAM_ATTR hwc_chain_core(slh_var_t* var, uint32_t* x, uint32_t i, uint32_t s)
{
    const uint32_t* const mid = var->sha2_256_pk_seed.s;
    uint32_t* const h = (uint32_t*)(PQB_SHA_H_ADDR);
    uint32_t* const m = (uint32_t*)(PQB_SHA_M_ADDR);
    uint32_t w[16] __attribute__((aligned(4)));

    /* first step: the whole block through the shadow */
    hwc_block_adrs16(w, var, (const uint8_t*)x);
    PQB_IO_BARRIER();
    hwc_write_h(mid);
    hwc_write_m_shadow(w);
    hwc_run();
    uint32_t x0 = h[0], x1 = h[1], x2 = h[2], x3 = h[3];

    /* the low half of word 5 is ADRSc bytes 20 and 21, the hash address's low 16 bits as
     * big-endian bytes; byte 20 stays w[5]'s */
    const uint32_t w5lo = w[5] & 0xffu;
    uint32_t m5 = 0, m6 = 0, m7 = 0, m8 = 0, m9 = 0;
    for (uint32_t j = 1; j < s; j++) {
        const uint32_t a = i + j; /* below 256: checked by the callers */
        m5 = w5lo | (a << 8) | (x0 << 16);
        m6 = (x0 >> 16) | (x1 << 16);
        m7 = (x1 >> 16) | (x2 << 16);
        m8 = (x2 >> 16) | (x3 << 16);
        m9 = (x3 >> 16) | 0x00800000u;
        PQB_IO_BARRIER();
        hwc_write_h(mid);
        m[5] = m5;
        m[6] = m6;
        m[7] = m7;
        m[8] = m8;
        m[9] = m9;
        hwc_run();
        x0 = h[0];
        x1 = h[1];
        x2 = h[2];
        x3 = h[3];
    }
    if (s > 1) {
        s_shadow[5] = m5;
        s_shadow[6] = m6;
        s_shadow[7] = m7;
        s_shadow[8] = m8;
        s_shadow[9] = m9;
    }
    x[0] = x0;
    x[1] = x1;
    x[2] = x2;
    x[3] = x3;
}

static inline int hwc_usable(const slh_var_t* var, uint32_t last_address)
{
    return s_owner_core == (int)xPortGetCoreID() && var->prm->n == 16 && last_address < 256;
}

/* prm->chain: Algorithm 5, chain(X, i, s, PK.seed, ADRS) */
static void IRAM_ATTR hwc_chain(slh_var_t* var, uint8_t* tmp, const uint8_t* x, uint32_t i,
                                uint32_t s)
{
    if (s == 0 || !hwc_usable(var, i + s)) {
        s_orig_chain(var, tmp, x, i, s);
        return;
    }
    uint32_t v[4];
    memcpy(v, x, 16);
    adrs_set_hash_address(var, i);
    hwc_chain_core(var, v, i, s);
    memcpy(tmp, v, 16);
}

#if PQB_HWCHAIN >= 3
/*
 * Two chains in turn (PQB_HWCHAIN >= 3). The unit takes its block from M_MEM when it
 * starts, so the next block can be written while it hashes (x_s3_probe.c checks this).
 * While one chain's block hashes, this writes the other chain's next block words (word 4,
 * the chain address, and words 5 to 9), so those writes cost no time of their own. The
 * H_MEM writes and the reads cannot overlap: H_MEM holds the input until the unit is done
 * and then the result.
 *
 * hwc_wots_chain() pairs chain k (even) with chain k + 1 when it is asked for a whole
 * chain (s = 15, a WOTS+ public key), returns chain k, and keeps chain k + 1 in s_pair. A
 * later call returns the kept value only if every input it depends on matches: the
 * context, both seeds, the layer, tree, and key pair addresses, the chain address, and s.
 * Any other call drops it.
 */
#define HWC_W1 15u  /* w - 1 for lg_w = 4 */
#define HWC_LEN 35u /* WOTS+ chains for n = 16, lg_w = 4 */

static struct {
    int valid;
    hwc_key_t key;
    uint32_t chain; /* adrs u32[6] */
    uint32_t out[4];
} s_pair;

static inline __attribute__((always_inline)) void hwc_read4(uint32_t* x)
{
    const uint32_t* const h = (const uint32_t*)(PQB_SHA_H_ADDR);
    x[0] = h[0];
    x[1] = h[1];
    x[2] = h[2];
    x[3] = h[3];
}

/* Block words 5 to 9 of a chain step at hash address a (below 256) from the value x */
#define HWC_STEP_WORDS(m, x, a)                                                          \
    do {                                                                                 \
        (m)[5] = ((a) << 8) | ((x)[0] << 16);                                           \
        (m)[6] = ((x)[0] >> 16) | ((x)[1] << 16);                                       \
        (m)[7] = ((x)[1] >> 16) | ((x)[2] << 16);                                       \
        (m)[8] = ((x)[2] >> 16) | ((x)[3] << 16);                                       \
        (m)[9] = ((x)[3] >> 16) | 0x00800000u;                                          \
    } while (0)

/* Start the block in M_MEM from H_MEM without waiting */
static inline __attribute__((always_inline)) void hwc_start(void)
{
    PQB_IO_BARRIER(); /* every H_MEM and M_MEM write lands before the start write */
    sha_ll_continue_block(SHA2_256);
    PQB_IO_BARRIER();
}

static inline __attribute__((always_inline)) void hwc_wait(void)
{
    while (sha_ll_busy()) {
    }
    PQB_IO_BARRIER();
}

/*
 * After a block: read the 4 result words into x (16-byte aligned) and write the midstate
 * for the next block to H_MEM. Variants, for timing:
 *   PQB_HWC_HSPLIT=1  write H_MEM words 4 to 7 first (they are not part of the result we
 *                     need), then read words 0 to 3, then write them
 *   PQB_HWC_VREAD=1   read the 4 words with one 128-bit vector load (EE.VLD.128.IP),
 *                     which the probe timed at 63 cycles against 78 for four loads
 */
static inline __attribute__((always_inline)) void hwc_next(uint32_t* x, const uint32_t* mid)
{
    uint32_t* const h = (uint32_t*)(PQB_SHA_H_ADDR);
#if PQB_HWC_HSPLIT
    h[4] = mid[4];
    h[5] = mid[5];
    h[6] = mid[6];
    h[7] = mid[7];
#endif
#if PQB_HWC_VREAD
    {
        const uint32_t* hp = h;
        uint32_t* xp = x;
        __asm__ __volatile__("ee.vld.128.ip q0, %0, 0\n\t"
                             "ee.vst.128.ip q0, %1, 0"
                             : "+r"(hp), "+r"(xp)
                             :
                             : "memory");
    }
#else
    x[0] = h[0];
    x[1] = h[1];
    x[2] = h[2];
    x[3] = h[3];
#endif
#if PQB_HWC_HSPLIT
    h[0] = mid[0];
    h[1] = mid[1];
    h[2] = mid[2];
    h[3] = mid[3];
#else
    hwc_write_h(mid);
#endif
}

/* Chains k (var's chain address, even) and k + 1, whole (15 steps each) */
static void IRAM_ATTR hwc_wots_pair(slh_var_t* var, uint32_t* xa_out, uint32_t* xb_out)
{
    const uint32_t* const mid = var->sha2_256_pk_seed.s;
    uint32_t* const m = (uint32_t*)(PQB_SHA_M_ADDR);
    uint32_t w[16] __attribute__((aligned(4)));
    uint32_t mb[10]; /* chain k + 1's last block words, for the shadow */
    uint32_t xa[4] __attribute__((aligned(16)));
    uint32_t xb[4] __attribute__((aligned(16)));

    /* PRF blocks: chain k's through the shadow, chain k + 1's differs in word 4 only */
    adrs_set_type(var, ADRS_WOTS_PRF);
    adrs_set_tree_index(var, 0);
    hwc_block_adrs16(w, var, var->sk_seed);
    const uint32_t k = __builtin_bswap32(var->adrs->u32[6]);
    /* word 4 is ADRSc bytes 16 to 19: the chain address's low two bytes, then the hash
     * address's high two (zero) */
    const uint32_t w4a = w[4];
    const uint32_t w4b = (w4a & ~0xff00u) | (((k + 1) & 0xffu) << 8);
    /* word 2 holds the type in its second byte (ADRSc byte 9) */
    const uint32_t w2h = (w[2] & ~0xff00u) | ((uint32_t)ADRS_WOTS_HASH << 8);

    PQB_IO_BARRIER();
    hwc_write_h(mid);
    hwc_write_m_shadow(w);
    hwc_start(); /* A0: chain k's PRF */
    m[4] = w4b;  /* B0's block */
    hwc_wait();
    hwc_next(xa, mid);
    hwc_start(); /* B0 */
    m[2] = w2h;  /* A1's block */
    m[4] = w4a;
    HWC_STEP_WORDS(m, xa, 0u);
    hwc_wait();
    hwc_next(xb, mid);
    for (uint32_t t = 1; t <= HWC_W1; t++) {
        hwc_start(); /* A_t */
        m[4] = w4b;  /* B_t's block */
        HWC_STEP_WORDS(mb, xb, t - 1);
        m[5] = mb[5];
        m[6] = mb[6];
        m[7] = mb[7];
        m[8] = mb[8];
        m[9] = mb[9];
        hwc_wait();
        hwc_next(xa, mid);
        hwc_start(); /* B_t */
        if (t < HWC_W1) {
            m[4] = w4a; /* A_(t+1)'s block */
            HWC_STEP_WORDS(m, xa, t);
            hwc_wait();
            hwc_next(xb, mid);
        } else {
            hwc_wait();
            hwc_read4(xb);
        }
    }
    memcpy(xa_out, xa, 16);
    memcpy(xb_out, xb, 16);
    s_shadow[2] = w2h;
    s_shadow[4] = w4b;
    s_shadow[5] = mb[5];
    s_shadow[6] = mb[6];
    s_shadow[7] = mb[7];
    s_shadow[8] = mb[8];
    s_shadow[9] = mb[9];
    adrs_set_type(var, ADRS_WOTS_HASH);
    adrs_set_tree_index(var, 0);
}

#if PQB_HWC_DUAL
/*
 * Two cores (PQB_HWC_DUAL=N). When the core holding the unit is asked for chain 0 of a
 * WOTS+ public key, it hands that key's last N chains to a task on the other core and
 * computes the others itself. The task computes them in plain C (hwc_soft_wots_chain())
 * on a copy of the context; the unit stays with the first core. When the first
 * core is asked for one of those chains, it waits for the task and returns its value if
 * every input the value depends on matches (the context, both seeds, the layer, tree, and
 * key pair addresses), as for s_pair; otherwise it computes the chain itself.
 *
 * The task spins while it waits for work and sleeps on a task notification after
 * HWC_DUAL_SPIN cycles without any.
 */
#define HWC_DUAL_N ((uint32_t)PQB_HWC_DUAL)
#define HWC_DUAL_FIRST (HWC_LEN - HWC_DUAL_N)
#define HWC_DUAL_SPIN 12000000u /* 50 ms at 240 MHz */
_Static_assert(PQB_HWC_DUAL >= 1 && PQB_HWC_DUAL <= 8, "PQB_HWC_DUAL: 1 to 8 chains");

static struct {
    volatile uint32_t req;  /* jobs posted, written by the first core */
    volatile uint32_t done; /* jobs finished, written by the task */
    volatile int sleeping;  /* the task waits for a notification */
    int posted;             /* a job's values have not all been asked for */
    int fors;               /* the job is FORS leaves (PQB_HWC_DUAL_FORS), not chains */
    hwc_key_t key;          /* the inputs the job was posted for */
    slh_var_t v;            /* the task's copy of the context */
    uint8_t out[PQB_HWC_DUAL][16];
#if PQB_HWC_DUAL_FORS
    uint32_t fbase;          /* the first FORS leaf of the job */
    volatile uint32_t fprog; /* FORS leaves done, written by the task */
#endif
} s_dual;
#if PQB_HWC_DUAL_FORS
_Static_assert(PQB_HWC_DUAL_FORS % 8 == 0, "PQB_HWC_DUAL_FORS: a multiple of 8");
/* the task's FORS leaves, as words loaded from their bytes */
static uint32_t s_dual_fout[PQB_HWC_DUAL_FORS][4];
#endif
static TaskHandle_t s_dual_task;

/*
 * The task's WOTS+ chain in plain C. Every block of a chain (the PRF and the 15 steps) is
 * ADRSc || 16 bytes || padding: words 0 to 4 stay the same for the whole chain (the PRF's
 * differ in the type) and words 10 to 15 are constant. So the first 5 rounds are computed
 * once per chain (hwc_soft_head()) and each block runs rounds 5 to 63 (hwc_soft_tail()).
 * Values stay big-endian words from step to step, so nothing is byte-swapped in between.
 */
static const uint32_t DRAM_ATTR s_k256[64] = {
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1, 0x923F82A4,
    0xAB1C5ED5, 0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3, 0x72BE5D74, 0x80DEB1FE,
    0x9BDC06A7, 0xC19BF174, 0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F,
    0x4A7484AA, 0x5CB0A9DC, 0x76F988DA, 0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7,
    0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967, 0x27B70A85, 0x2E1B2138, 0x4D2C6DFC,
    0x53380D13, 0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85, 0xA2BFE8A1, 0xA81A664B,
    0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070, 0x19A4C116,
    0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208, 0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7,
    0xC67178F2};

#define HWC_ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
/* one round; sets d and h, as slhdsa-c's STEP_SHA256_R */
#define HWC_RND(a, b, c, d, e, f, g, h, wk)                                              \
    do {                                                                                 \
        h += ((g) ^ ((e) & ((f) ^ (g)))) + (wk)                                         \
             + (HWC_ROR(e, 6) ^ HWC_ROR(e, 11) ^ HWC_ROR(e, 25));                        \
        d += h;                                                                          \
        h += ((((a) | (c)) & (b)) | ((c) & (a)))                                        \
             + (HWC_ROR(a, 2) ^ HWC_ROR(a, 13) ^ HWC_ROR(a, 22));                        \
    } while (0)
/* one message schedule word, as slhdsa-c's STEP_SHA256_K */
#define HWC_SCH(x0, x1, x9, xe)                                                          \
    do {                                                                                 \
        x0 += (x9) + (HWC_ROR(x1, 7) ^ HWC_ROR(x1, 18) ^ ((x1) >> 3))                    \
              + (HWC_ROR(xe, 17) ^ HWC_ROR(xe, 19) ^ ((xe) >> 10));                     \
    } while (0)

/* Rounds 0 to 4 from the midstate mid with block words W[0..4]; st gets a to h */
static inline __attribute__((always_inline)) void hwc_soft_head(const uint32_t* mid,
                                                                const uint32_t* W,
                                                                uint32_t* st)
{
    uint32_t a = mid[0], b = mid[1], c = mid[2], d = mid[3];
    uint32_t e = mid[4], f = mid[5], g = mid[6], h = mid[7];
    const uint32_t* kp = s_k256;
    HWC_RND(a, b, c, d, e, f, g, h, W[0] + kp[0]);
    HWC_RND(h, a, b, c, d, e, f, g, W[1] + kp[1]);
    HWC_RND(g, h, a, b, c, d, e, f, W[2] + kp[2]);
    HWC_RND(f, g, h, a, b, c, d, e, W[3] + kp[3]);
    HWC_RND(e, f, g, h, a, b, c, d, W[4] + kp[4]);
    st[0] = a;
    st[1] = b;
    st[2] = c;
    st[3] = d;
    st[4] = e;
    st[5] = f;
    st[6] = g;
    st[7] = h;
}

/* Rounds 5 to 63 from st with block words W[0..4], m5 to m9, zeros, and the length 816;
 * x gets the first 4 output words */
static void IRAM_ATTR hwc_soft_tail(const uint32_t* st, const uint32_t* mid,
                                    const uint32_t* W, uint32_t m5, uint32_t m6, uint32_t m7,
                                    uint32_t m8, uint32_t m9, uint32_t* x)
{
    uint32_t a = st[0], b = st[1], c = st[2], d = st[3];
    uint32_t e = st[4], f = st[5], g = st[6], h = st[7];
    uint32_t m0 = W[0], m1 = W[1], m2 = W[2], m3 = W[3], m4 = W[4];
    uint32_t ma = 0, mb = 0, mc = 0, md = 0, me = 0, mf = 0x330;
    const uint32_t* kp = s_k256;

    HWC_RND(d, e, f, g, h, a, b, c, m5 + kp[5]);
    HWC_RND(c, d, e, f, g, h, a, b, m6 + kp[6]);
    HWC_RND(b, c, d, e, f, g, h, a, m7 + kp[7]);
    HWC_RND(a, b, c, d, e, f, g, h, m8 + kp[8]);
    HWC_RND(h, a, b, c, d, e, f, g, m9 + kp[9]);
    HWC_RND(g, h, a, b, c, d, e, f, ma + kp[10]);
    HWC_RND(f, g, h, a, b, c, d, e, mb + kp[11]);
    HWC_RND(e, f, g, h, a, b, c, d, mc + kp[12]);
    HWC_RND(d, e, f, g, h, a, b, c, md + kp[13]);
    HWC_RND(c, d, e, f, g, h, a, b, me + kp[14]);
    HWC_RND(b, c, d, e, f, g, h, a, mf + kp[15]);
    for (int r = 16; r < 64; r += 16) {
        kp += 16;
        HWC_SCH(m0, m1, m9, me);
        HWC_SCH(m1, m2, ma, mf);
        HWC_SCH(m2, m3, mb, m0);
        HWC_SCH(m3, m4, mc, m1);
        HWC_SCH(m4, m5, md, m2);
        HWC_SCH(m5, m6, me, m3);
        HWC_SCH(m6, m7, mf, m4);
        HWC_SCH(m7, m8, m0, m5);
        HWC_SCH(m8, m9, m1, m6);
        HWC_SCH(m9, ma, m2, m7);
        HWC_SCH(ma, mb, m3, m8);
        HWC_SCH(mb, mc, m4, m9);
        HWC_SCH(mc, md, m5, ma);
        HWC_SCH(md, me, m6, mb);
        HWC_SCH(me, mf, m7, mc);
        HWC_SCH(mf, m0, m8, md);
        HWC_RND(a, b, c, d, e, f, g, h, m0 + kp[0]);
        HWC_RND(h, a, b, c, d, e, f, g, m1 + kp[1]);
        HWC_RND(g, h, a, b, c, d, e, f, m2 + kp[2]);
        HWC_RND(f, g, h, a, b, c, d, e, m3 + kp[3]);
        HWC_RND(e, f, g, h, a, b, c, d, m4 + kp[4]);
        HWC_RND(d, e, f, g, h, a, b, c, m5 + kp[5]);
        HWC_RND(c, d, e, f, g, h, a, b, m6 + kp[6]);
        HWC_RND(b, c, d, e, f, g, h, a, m7 + kp[7]);
        HWC_RND(a, b, c, d, e, f, g, h, m8 + kp[8]);
        HWC_RND(h, a, b, c, d, e, f, g, m9 + kp[9]);
        HWC_RND(g, h, a, b, c, d, e, f, ma + kp[10]);
        HWC_RND(f, g, h, a, b, c, d, e, mb + kp[11]);
        HWC_RND(e, f, g, h, a, b, c, d, mc + kp[12]);
        HWC_RND(d, e, f, g, h, a, b, c, md + kp[13]);
        HWC_RND(c, d, e, f, g, h, a, b, me + kp[14]);
        HWC_RND(b, c, d, e, f, g, h, a, mf + kp[15]);
    }
    x[0] = mid[0] + a;
    x[1] = mid[1] + b;
    x[2] = mid[2] + c;
    x[3] = mid[3] + d;
}

/* slhdsa-c's sha2_256_wots_chain() with s = 15, for the task: var's chain address set */
static void IRAM_ATTR hwc_soft_wots_chain(slh_var_t* var, uint8_t* out)
{
    uint32_t mid[8], w[5], W[5], st[8], x[4], sk[4];
    for (int i = 0; i < 8; i++) {
        mid[i] = __builtin_bswap32(var->sha2_256_pk_seed.s[i]);
    }

    /* PRF: ADRSc (type WOTS_PRF) || SK.seed */
    adrs_set_type(var, ADRS_WOTS_PRF);
    adrs_set_tree_index(var, 0);
    const uint32_t lo = __builtin_bswap32(hwc_adrsc_words(var, w));
    for (int i = 0; i < 5; i++) {
        W[i] = __builtin_bswap32(w[i]);
    }
    memcpy(sk, var->sk_seed, 16);
    for (int i = 0; i < 4; i++) {
        sk[i] = __builtin_bswap32(sk[i]);
    }
    hwc_soft_head(mid, W, st);
    hwc_soft_tail(st, mid, W, lo | (sk[0] >> 16), (sk[0] << 16) | (sk[1] >> 16),
                  (sk[1] << 16) | (sk[2] >> 16), (sk[2] << 16) | (sk[3] >> 16),
                  (sk[3] << 16) | 0x8000u, x);

    /* 15 steps at hash addresses 0 to 14 */
    adrs_set_type(var, ADRS_WOTS_HASH);
    adrs_set_tree_index(var, 0);
    hwc_adrsc_words(var, w);
    for (int i = 0; i < 5; i++) {
        W[i] = __builtin_bswap32(w[i]);
    }
    hwc_soft_head(mid, W, st);
    for (uint32_t j = 0; j < HWC_W1; j++) {
        hwc_soft_tail(st, mid, W, (j << 16) | (x[0] >> 16), (x[0] << 16) | (x[1] >> 16),
                      (x[1] << 16) | (x[2] >> 16), (x[2] << 16) | (x[3] >> 16),
                      (x[3] << 16) | 0x8000u, x);
    }
    for (int i = 0; i < 4; i++) {
        x[i] = __builtin_bswap32(x[i]);
    }
    memcpy(out, x, 16);
}

#if PQB_X_PROBE
/* For x_s3_probe.c: the task's chain, on the calling core */
void pqb_x_soft_wots_chain(slh_var_t* var, uint8_t* out)
{
    hwc_soft_wots_chain(var, out);
}
#endif

#if PQB_HWC_DUAL_FORS
/*
 * FORS leaves first to first + count - 1 in plain C, for the task: each is the secret
 * value PRF(ADRSc (FORS_PRF, height 0, index x) || SK.seed), then F over ADRSc
 * (FORS_TREE) and that value. Block words 0 to 4 change only with the index's top 16
 * bits, so the first 5 rounds of both kinds of block are computed again only then.
 */
static void IRAM_ATTR hwc_soft_fors_range(slh_var_t* var, uint32_t first, uint32_t count)
{
    uint32_t mid[8], w[5], wp[5], wf[5], sp[8], sf[8], sk[4], v[4];
    uint32_t hi = 0;
    for (int i = 0; i < 8; i++) {
        mid[i] = __builtin_bswap32(var->sha2_256_pk_seed.s[i]);
    }
    hwc_load16(sk, var->sk_seed);
    for (int i = 0; i < 4; i++) {
        sk[i] = __builtin_bswap32(sk[i]);
    }
    for (uint32_t c = 0; c < count; c++) {
        const uint32_t x = first + c;
        if (c == 0 || (x >> 16) != hi) {
            hi = x >> 16;
            adrs_set_tree_height(var, 0);
            adrs_set_tree_index(var, x);
            adrs_set_type(var, ADRS_FORS_PRF);
            hwc_adrsc_words(var, w);
            for (int i = 0; i < 5; i++) {
                wp[i] = __builtin_bswap32(w[i]);
            }
            hwc_soft_head(mid, wp, sp);
            adrs_set_type(var, ADRS_FORS_TREE);
            hwc_adrsc_words(var, w);
            for (int i = 0; i < 5; i++) {
                wf[i] = __builtin_bswap32(w[i]);
            }
            hwc_soft_head(mid, wf, sf);
        }
        const uint32_t lo = x << 16; /* ADRSc bytes 20 and 21: the index's low 16 bits */
        hwc_soft_tail(sp, mid, wp, lo | (sk[0] >> 16), (sk[0] << 16) | (sk[1] >> 16),
                      (sk[1] << 16) | (sk[2] >> 16), (sk[2] << 16) | (sk[3] >> 16),
                      (sk[3] << 16) | 0x8000u, v);
        hwc_soft_tail(sf, mid, wf, lo | (v[0] >> 16), (v[0] << 16) | (v[1] >> 16),
                      (v[1] << 16) | (v[2] >> 16), (v[2] << 16) | (v[3] >> 16),
                      (v[3] << 16) | 0x8000u, v);
        for (int i = 0; i < 4; i++) {
            s_dual_fout[c][i] = __builtin_bswap32(v[i]);
        }
        __atomic_store_n(&s_dual.fprog, c + 1, __ATOMIC_RELEASE);
    }
}
#endif

#if defined(PQB_SBIP) && defined(PQB_SSF_LEAVES)
#define HWC_WC_JOB 2 /* s_dual.fors for a job of stateful leaves */
static void hwc_wc_task_run(void);
#endif

static void IRAM_ATTR hwc_dual_worker(void* arg)
{
    (void)arg;
    uint32_t seen = 0;
    for (;;) {
        uint32_t t0 = esp_cpu_get_cycle_count();
        while (__atomic_load_n(&s_dual.req, __ATOMIC_ACQUIRE) == seen) {
            for (int i = 0; i < 16; i++) {
                __asm__ __volatile__("nop");
            }
            if (esp_cpu_get_cycle_count() - t0 > HWC_DUAL_SPIN) {
                __atomic_store_n(&s_dual.sleeping, 1, __ATOMIC_SEQ_CST);
                if (__atomic_load_n(&s_dual.req, __ATOMIC_SEQ_CST) == seen) {
                    ulTaskNotifyTake(pdTRUE, portMAX_DELAY);
                }
                __atomic_store_n(&s_dual.sleeping, 0, __ATOMIC_SEQ_CST);
                t0 = esp_cpu_get_cycle_count();
            }
        }
        seen = __atomic_load_n(&s_dual.req, __ATOMIC_ACQUIRE);
#if defined(PQB_SBIP) && defined(PQB_SSF_LEAVES)
        if (s_dual.fors == HWC_WC_JOB) {
            hwc_wc_task_run();
            __atomic_store_n(&s_dual.done, seen, __ATOMIC_RELEASE);
            continue;
        }
#endif
#if PQB_HWC_DUAL_FORS
        if (s_dual.fors) {
            hwc_soft_fors_range(&s_dual.v, s_dual.fbase, PQB_HWC_DUAL_FORS);
            __atomic_store_n(&s_dual.done, seen, __ATOMIC_RELEASE);
            continue;
        }
#endif
        for (uint32_t c = 0; c < HWC_DUAL_N; c++) {
            adrs_set_chain_address(&s_dual.v, HWC_DUAL_FIRST + c);
            hwc_soft_wots_chain(&s_dual.v, s_dual.out[c]);
        }
        __atomic_store_n(&s_dual.done, seen, __ATOMIC_RELEASE);
    }
}

static void hwc_dual_start(void)
{
    if (s_dual_task) {
        return;
    }
    const int other = 1 - (int)xPortGetCoreID();
    xTaskCreatePinnedToCore(hwc_dual_worker, "hwc_dual", 4096, NULL, 5, &s_dual_task,
                            other);
}

static inline __attribute__((always_inline)) void hwc_dual_wait(void)
{
    while (__atomic_load_n(&s_dual.done, __ATOMIC_ACQUIRE) != s_dual.req) {
    }
}

/* Hand the task a job for var's key pair: the last N chains of its WOTS+ public key, or
 * with fors set, PQB_HWC_DUAL_FORS FORS leaves from fbase */
static void IRAM_ATTR hwc_dual_post_job(slh_var_t* var, int fors, uint32_t fbase)
{
    if (!s_dual_task) {
        return;
    }
    hwc_dual_wait(); /* a job whose values were not all asked for finishes first */
    memcpy(&s_dual.v, var, sizeof(slh_var_t));
    s_dual.v.t_adrs = *var->adrs;
    s_dual.v.adrs = &s_dual.v.t_adrs;
    s_dual.v.prog_cb = NULL;
    s_dual.v.capture_leaves = NULL;
    hwc_key_set(&s_dual.key, var);
    s_dual.posted = 1;
    s_dual.fors = fors;
#if PQB_HWC_DUAL_FORS
    s_dual.fbase = fbase;
    s_dual.fprog = 0;
#else
    (void)fbase;
#endif
    __atomic_store_n(&s_dual.req, s_dual.req + 1, __ATOMIC_SEQ_CST);
    if (__atomic_load_n(&s_dual.sleeping, __ATOMIC_SEQ_CST)) {
        xTaskNotifyGive(s_dual_task);
    }
}

/* Chain k (HWC_DUAL_FIRST or later) from the task, if its inputs match; 1 if returned */
static int IRAM_ATTR hwc_dual_collect(slh_var_t* var, uint32_t k, uint8_t* tmp)
{
    if (!s_dual.posted || s_dual.fors || !hwc_key_eq(&s_dual.key, var)) {
        return 0;
    }
    hwc_dual_wait();
    if (k == HWC_LEN - 1) {
        s_dual.posted = 0;
    }
    adrs_set_type(var, ADRS_WOTS_HASH);
    adrs_set_tree_index(var, 0);
    memcpy(tmp, s_dual.out[k - HWC_DUAL_FIRST], 16);
    return 1;
}
#define HWC_PAIR_END HWC_DUAL_FIRST
#else
#define HWC_PAIR_END HWC_LEN
#endif /* PQB_HWC_DUAL */
#endif

/* prm->wots_chain: the WOTS+ secret value (PRF), then s steps from hash address 0 */
static void IRAM_ATTR hwc_wots_chain(slh_var_t* var, uint8_t* tmp, uint32_t s)
{
#if PQB_HWCHAIN >= 3
    /* s_pair belongs to the core that holds the unit */
    if (s_pair.valid && s_owner_core == (int)xPortGetCoreID()) {
        s_pair.valid = 0;
        if (s == HWC_W1 && s_pair.chain == var->adrs->u32[6] && hwc_key_eq(&s_pair.key, var)) {
            adrs_set_type(var, ADRS_WOTS_HASH);
            adrs_set_tree_index(var, 0);
            memcpy(tmp, s_pair.out, 16);
            return;
        }
    }
    if (s == HWC_W1 && hwc_usable(var, s) && var->prm->lg_w == 4) {
        const uint32_t k = __builtin_bswap32(var->adrs->u32[6]);
#if PQB_HWC_DUAL
        if (k == 0) {
            hwc_dual_post_job(var, 0, 0);
        } else if (k >= HWC_DUAL_FIRST && k < HWC_LEN && hwc_dual_collect(var, k, tmp)) {
            return;
        }
#endif
        if ((k & 1) == 0 && k + 1 < HWC_PAIR_END) {
            uint32_t xa[4];
            hwc_wots_pair(var, xa, s_pair.out);
            hwc_key_set(&s_pair.key, var);
            s_pair.chain = __builtin_bswap32(k + 1);
            s_pair.valid = 1;
            memcpy(tmp, xa, 16);
            return;
        }
    }
#endif
    if (!hwc_usable(var, s)) {
        s_orig_wots_chain(var, tmp, s);
        return;
    }
    uint32_t* const h = (uint32_t*)(PQB_SHA_H_ADDR);
    uint32_t w[16] __attribute__((aligned(4)));
    uint32_t v[4];

    /* PRF(PK.seed, SK.seed, ADRS) = SHA-256(PK.seed || zeros || ADRSc || SK.seed) */
    adrs_set_type(var, ADRS_WOTS_PRF);
    adrs_set_tree_index(var, 0);
    hwc_block_adrs16(w, var, var->sk_seed);
    PQB_IO_BARRIER();
    hwc_write_h(var->sha2_256_pk_seed.s);
    hwc_write_m_shadow(w);
    hwc_run();
    v[0] = h[0];
    v[1] = h[1];
    v[2] = h[2];
    v[3] = h[3];

    adrs_set_type(var, ADRS_WOTS_HASH);
    adrs_set_tree_index(var, 0); /* hash address 0, as sha2_256_chain() leaves it */
    if (s > 0) {
        hwc_chain_core(var, v, 0, s);
    }
    memcpy(tmp, v, 16);
}

#if PQB_HWCHAIN >= 2
/* One block after PK.seed's: write the midstate and the block, run, read the 16-byte
 * result into out. */
static inline __attribute__((always_inline)) void hwc_hash1(slh_var_t* var,
                                                           const uint32_t* w, uint32_t* out)
{
    uint32_t* const h = (uint32_t*)(PQB_SHA_H_ADDR);
    PQB_IO_BARRIER();
    hwc_write_h(var->sha2_256_pk_seed.s);
    hwc_write_m_shadow(w);
    hwc_run();
    out[0] = h[0];
    out[1] = h[1];
    out[2] = h[2];
    out[3] = h[3];
}

static inline int hwc_held(const slh_var_t* var)
{
    return s_owner_core == (int)xPortGetCoreID() && var->prm->n == 16;
}

#if PQB_HWCHAIN >= 4
/*
 * Level 4: blocks built as words instead of bytes (hwc_adrsc_words()), and FORS leaves in
 * pairs.
 */
/* Block words 5 to 15 of ADRSc || x || padding (102 bytes after PK.seed's block) */
static inline __attribute__((always_inline)) void hwc_words_x(uint32_t* w, uint32_t w5lo,
                                                              const uint32_t* x)
{
    w[5] = w5lo | (x[0] << 16);
    w[6] = (x[0] >> 16) | (x[1] << 16);
    w[7] = (x[1] >> 16) | (x[2] << 16);
    w[8] = (x[2] >> 16) | (x[3] << 16);
    w[9] = (x[3] >> 16) | 0x00800000u;
    w[10] = 0;
    w[11] = 0;
    w[12] = 0;
    w[13] = 0;
    w[14] = 0;
    w[15] = HWC_LEN816_W15;
}

/*
 * FORS leaves i (even) and i + 1, in turn as hwc_wots_pair() does: their secret values
 * (PRF), then their leaves (F), each block written while the previous one hashes. Leaf
 * i + 1 waits in s_fpair for the call that asks for it, under the same rule as s_pair.
 */
static struct {
    int valid;
    hwc_key_t key;
    uint32_t index; /* adrs u32[7] */
    uint32_t out[4];
} s_fpair;

static void IRAM_ATTR hwc_fors_pair(slh_var_t* var, uint32_t* la, uint32_t* lb)
{
    const uint32_t* const mid = var->sha2_256_pk_seed.s;
    uint32_t* const m = (uint32_t*)(PQB_SHA_M_ADDR);
    uint32_t w[16] __attribute__((aligned(4)));
    uint32_t wb[5];
    uint32_t sk[4];
    uint32_t xa[4] __attribute__((aligned(16)));
    uint32_t xb[4] __attribute__((aligned(16)));
    uint32_t xl[4] __attribute__((aligned(16)));

    adrs_set_type(var, ADRS_FORS_PRF);
    adrs_set_tree_height(var, 0);
    const uint32_t ia = var->adrs->u32[7];
    adrs_set_tree_index(var, __builtin_bswap32(ia) + 1);
    const uint32_t b5lo = hwc_adrsc_words(var, wb);
    var->adrs->u32[7] = ia;
    const uint32_t a5lo = hwc_adrsc_words(var, w);
    hwc_load16(sk, var->sk_seed);
    hwc_words_x(w, a5lo, sk);
    const uint32_t f2 = (w[2] & ~0xff00u) | ((uint32_t)ADRS_FORS_TREE << 8);

    PQB_IO_BARRIER();
    hwc_write_h(mid);
    hwc_write_m_shadow(w);
    hwc_start(); /* leaf i's PRF */
    m[4] = wb[4];
    m[5] = b5lo | (sk[0] << 16);
    hwc_wait();
    hwc_next(xa, mid);
    hwc_start(); /* leaf i + 1's PRF */
    m[2] = f2;
    m[4] = w[4];
    m[5] = a5lo | (xa[0] << 16);
    m[6] = (xa[0] >> 16) | (xa[1] << 16);
    m[7] = (xa[1] >> 16) | (xa[2] << 16);
    m[8] = (xa[2] >> 16) | (xa[3] << 16);
    m[9] = (xa[3] >> 16) | 0x00800000u;
    hwc_wait();
    hwc_next(xb, mid);
    hwc_start(); /* leaf i's F */
    const uint32_t f5 = b5lo | (xb[0] << 16);
    const uint32_t f6 = (xb[0] >> 16) | (xb[1] << 16);
    const uint32_t f7 = (xb[1] >> 16) | (xb[2] << 16);
    const uint32_t f8 = (xb[2] >> 16) | (xb[3] << 16);
    const uint32_t f9 = (xb[3] >> 16) | 0x00800000u;
    m[4] = wb[4];
    m[5] = f5;
    m[6] = f6;
    m[7] = f7;
    m[8] = f8;
    m[9] = f9;
    hwc_wait();
    hwc_next(xl, mid);
    memcpy(la, xl, 16);
    hwc_start(); /* leaf i + 1's F */
    hwc_wait();
    hwc_read4(lb);
    s_shadow[2] = f2;
    s_shadow[4] = wb[4];
    s_shadow[5] = f5;
    s_shadow[6] = f6;
    s_shadow[7] = f7;
    s_shadow[8] = f8;
    s_shadow[9] = f9;
    adrs_set_type(var, ADRS_FORS_TREE);
}

#if PQB_HWC_FB > 2
/*
 * PQB_HWC_FB=B (4 or 8): FORS leaves in batches of B instead of pairs. When asked for
 * leaf i with i a multiple of B, this computes leaves i to i + B - 1: the B secret values
 * (PRF), then the B leaves (F), each block's changed words written while the previous
 * block hashes (2 words from one PRF block to the next, 7 into the first F block, 6 from
 * one F block to the next). The other leaves wait in s_fb for the calls that ask for
 * them, under the same input-matching rule as s_pair; any other call drops them.
 */
#define HWC_FB ((uint32_t)PQB_HWC_FB)
_Static_assert(PQB_HWC_FB == 4 || PQB_HWC_FB == 8, "PQB_HWC_FB: 4 or 8");

static struct {
    int valid;
    hwc_key_t key;
    uint32_t base; /* the first leaf's index */
    uint32_t out[PQB_HWC_FB][4] __attribute__((aligned(16)));
} s_fb;

static void IRAM_ATTR hwc_fors_batch(slh_var_t* var, uint32_t base)
{
    const uint32_t* const mid = var->sha2_256_pk_seed.s;
    uint32_t* const m = (uint32_t*)(PQB_SHA_M_ADDR);
    uint32_t w[16] __attribute__((aligned(4)));
    uint32_t w4[PQB_HWC_FB], w5lo[PQB_HWC_FB];
    uint32_t sk[4];
    uint32_t prf[PQB_HWC_FB][4] __attribute__((aligned(16)));
    uint32_t f5 = 0, f6 = 0, f7 = 0, f8 = 0, f9 = 0;

    adrs_set_type(var, ADRS_FORS_PRF);
    adrs_set_tree_height(var, 0);
    for (uint32_t j = HWC_FB; j-- > 0;) {
        adrs_set_tree_index(var, base + j);
        w5lo[j] = hwc_adrsc_words(var, w);
        w4[j] = w[4];
    }
    /* the address is back at leaf base's, and w holds its words 0 to 4 */
    hwc_load16(sk, var->sk_seed);
    hwc_words_x(w, w5lo[0], sk);
    const uint32_t f2 = (w[2] & ~0xff00u) | ((uint32_t)ADRS_FORS_TREE << 8);
    const uint32_t sk5 = sk[0] << 16;

    PQB_IO_BARRIER();
    hwc_write_h(mid);
    hwc_write_m_shadow(w);
    hwc_start(); /* PRF 0 */
    for (uint32_t j = 1; j < HWC_FB; j++) {
        m[4] = w4[j];
        m[5] = w5lo[j] | sk5;
        hwc_wait();
        hwc_next(prf[j - 1], mid);
        hwc_start(); /* PRF j */
    }
    m[2] = f2;
    for (uint32_t j = 0; j < HWC_FB; j++) {
        const uint32_t* const v = prf[j];
        f5 = w5lo[j] | (v[0] << 16);
        f6 = (v[0] >> 16) | (v[1] << 16);
        f7 = (v[1] >> 16) | (v[2] << 16);
        f8 = (v[2] >> 16) | (v[3] << 16);
        f9 = (v[3] >> 16) | 0x00800000u;
        m[4] = w4[j];
        m[5] = f5;
        m[6] = f6;
        m[7] = f7;
        m[8] = f8;
        m[9] = f9;
        hwc_wait();
        /* the block before F 0 is PRF B - 1, whose value F B - 1 needs */
        hwc_next(j == 0 ? prf[HWC_FB - 1] : s_fb.out[j - 1], mid);
        hwc_start(); /* F j */
    }
    hwc_wait();
    hwc_read4(s_fb.out[HWC_FB - 1]);
    s_shadow[2] = f2;
    s_shadow[4] = w4[HWC_FB - 1];
    s_shadow[5] = f5;
    s_shadow[6] = f6;
    s_shadow[7] = f7;
    s_shadow[8] = f8;
    s_shadow[9] = f9;
    adrs_set_type(var, ADRS_FORS_TREE);
}
#endif
#endif

/* prm->fors_hash: the FORS secret value (PRF), and with s == 1 its leaf (F) */
static void IRAM_ATTR hwc_fors_hash(slh_var_t* var, uint8_t* tmp, uint32_t s)
{
    if (!hwc_held(var)) {
        s_orig_fors_hash(var, tmp, s);
        return;
    }
#if PQB_HWC_DUAL && PQB_HWC_DUAL_FORS
    /*
     * Two cores, FORS (PQB_HWC_DUAL_FORS=M): slhdsa-c signs each FORS tree by asking for
     * the signed leaf's secret value (s = 0), then for the leaves of subtrees of height 0
     * to a - 1, the largest last. At the s = 0 call, the task is given the last M leaves
     * of that largest subtree; asked for one of them, this waits for the task to have
     * done it and returns its value if the key matches.
     */
    if (s == 0) {
        const uint32_t a = var->prm->a;
        const uint32_t g = __builtin_bswap32(var->adrs->u32[7]);
        const uint32_t half = 1u << (a - 1);
        if (a >= 4 && a < 31 && half >= 2 * PQB_HWC_DUAL_FORS) {
            const uint32_t v = g & ((1u << a) - 1);
            const uint32_t sub = (g - v) + (((v >> (a - 1)) ^ 1) << (a - 1));
            hwc_dual_post_job(var, 1, sub + half - PQB_HWC_DUAL_FORS);
        }
    } else if (s_dual.posted && s_dual.fors) {
        const uint32_t c = __builtin_bswap32(var->adrs->u32[7]) - s_dual.fbase;
        if (c < PQB_HWC_DUAL_FORS && hwc_key_eq(&s_dual.key, var)) {
            while (__atomic_load_n(&s_dual.fprog, __ATOMIC_ACQUIRE) <= c) {
            }
            adrs_set_type(var, ADRS_FORS_TREE);
            adrs_set_tree_height(var, 0);
            hwc_store16(tmp, s_dual_fout[c]);
            return;
        }
    }
#endif
#if PQB_HWCHAIN >= 4 && PQB_HWC_FB > 2
    if (s == 1) {
        const uint32_t xi = __builtin_bswap32(var->adrs->u32[7]);
        if (s_fb.valid) {
            if (xi - s_fb.base < HWC_FB && hwc_key_eq(&s_fb.key, var)) {
                adrs_set_type(var, ADRS_FORS_TREE);
                adrs_set_tree_height(var, 0);
                hwc_store16(tmp, s_fb.out[xi - s_fb.base]);
                return;
            }
            s_fb.valid = 0;
        }
        if ((xi & (HWC_FB - 1)) == 0 && xi + HWC_FB > xi) {
            hwc_fors_batch(var, xi);
            hwc_key_set(&s_fb.key, var);
            s_fb.base = xi;
            s_fb.valid = 1;
            hwc_store16(tmp, s_fb.out[0]);
            return;
        }
    }
#elif PQB_HWCHAIN >= 4
    if (s == 1) {
        if (s_fpair.valid) {
            s_fpair.valid = 0;
            if (s_fpair.index == var->adrs->u32[7] && hwc_key_eq(&s_fpair.key, var)) {
                adrs_set_type(var, ADRS_FORS_TREE);
                adrs_set_tree_height(var, 0);
                hwc_store16(tmp, s_fpair.out);
                return;
            }
        }
        const uint32_t i = __builtin_bswap32(var->adrs->u32[7]);
        if ((i & 1) == 0 && i + 1 != 0) {
            uint32_t la[4];
            hwc_fors_pair(var, la, s_fpair.out);
            hwc_key_set(&s_fpair.key, var);
            s_fpair.index = __builtin_bswap32(i + 1);
            s_fpair.valid = 1;
            hwc_store16(tmp, la);
            return;
        }
    }
#endif
    uint32_t w[16] __attribute__((aligned(4)));
    uint32_t v[4];
    adrs_set_type(var, ADRS_FORS_PRF);
    adrs_set_tree_height(var, 0);
    hwc_block_adrs16(w, var, var->sk_seed);
    hwc_hash1(var, w, v);
    if (s == 1) {
        adrs_set_type(var, ADRS_FORS_TREE);
        hwc_block_adrs16(w, var, (const uint8_t*)v);
        hwc_hash1(var, w, v);
    }
    memcpy(tmp, v, 16);
}

/* prm->h_f: F(PK.seed, ADRS, M1) */
static void IRAM_ATTR hwc_h_f(slh_var_t* var, uint8_t* h, const uint8_t* m1)
{
    if (!hwc_held(var)) {
        s_orig_h_f(var, h, m1);
        return;
    }
    uint32_t w[16] __attribute__((aligned(4)));
    uint32_t v[4];
    hwc_block_adrs16(w, var, m1);
    hwc_hash1(var, w, v);
    memcpy(h, v, 16);
}

/* prm->h_h: H(PK.seed, ADRS, M1 || M2) */
static void IRAM_ATTR hwc_h_h(slh_var_t* var, uint8_t* h, const uint8_t* m1,
                              const uint8_t* m2)
{
    if (!hwc_held(var)) {
        s_orig_h_h(var, h, m1, m2);
        return;
    }
    uint32_t w[16] __attribute__((aligned(4)));
    uint32_t v[4];
#if PQB_HWCHAIN >= 4
    uint32_t x[4], y[4];
    hwc_load16(x, m1);
    hwc_load16(y, m2);
    const uint32_t w5lo = hwc_adrsc_words(var, w);
    w[5] = w5lo | (x[0] << 16);
    w[6] = (x[0] >> 16) | (x[1] << 16);
    w[7] = (x[1] >> 16) | (x[2] << 16);
    w[8] = (x[2] >> 16) | (x[3] << 16);
    w[9] = (x[3] >> 16) | (y[0] << 16);
    w[10] = (y[0] >> 16) | (y[1] << 16);
    w[11] = (y[1] >> 16) | (y[2] << 16);
    w[12] = (y[2] >> 16) | (y[3] << 16);
    w[13] = (y[3] >> 16) | 0x00800000u;
    w[14] = 0;
    w[15] = HWC_LEN944_W15;
    hwc_hash1(var, w, v);
    hwc_store16(h, v);
#else
    uint8_t* const b = (uint8_t*)w;
    adrsc_22(var, b);
    memcpy(b + 22, m1, 16);
    memcpy(b + 38, m2, 16);
    b[54] = 0x80;
    b[55] = 0;
    w[14] = 0;
    w[15] = HWC_LEN944_W15;
    hwc_hash1(var, w, v);
    memcpy(h, v, 16);
#endif
}

/* prm->h_t: T_l(PK.seed, ADRS, M). Blocks after the first continue from H_MEM, which
 * holds the previous block's output, so H_MEM is written once and read once. With
 * PQB_HWC_TP (level 3 or more), each block's words are written while the previous block
 * hashes. */
#if PQB_HWC_TP
#if PQB_HWCHAIN < 3
#error "PQB_HWC_TP needs PQB_HWCHAIN >= 3"
#endif
/* write the block in w, then start it once the previous one (if any) is done */
#define HWC_T_BLOCK(mr, w, busy)                                                         \
    do {                                                                                 \
        for (int i_ = 0; i_ < 16; i_++) {                                                \
            (mr)[i_] = (w)[i_];                                                          \
        }                                                                                \
        if (busy) {                                                                      \
            hwc_wait();                                                                  \
        }                                                                                \
        hwc_start();                                                                     \
        (busy) = 1;                                                                      \
    } while (0)
#else
#define HWC_T_BLOCK(mr, w, busy)                                                         \
    do {                                                                                 \
        for (int i_ = 0; i_ < 16; i_++) {                                                \
            (mr)[i_] = (w)[i_];                                                          \
        }                                                                                \
        hwc_run();                                                                       \
    } while (0)
#endif
static void IRAM_ATTR hwc_h_t(slh_var_t* var, uint8_t* h, const uint8_t* m, size_t m_sz)
{
    if (!hwc_held(var)) {
        s_orig_h_t(var, h, m, m_sz);
        return;
    }
    uint32_t* const hr = (uint32_t*)(PQB_SHA_H_ADDR);
    uint32_t* const mr = (uint32_t*)(PQB_SHA_M_ADDR);
    uint32_t w[16] __attribute__((aligned(4)));
    uint8_t* const b = (uint8_t*)w;
    const uint64_t bits = (uint64_t)(64 + 22 + m_sz) * 8;
    size_t fill = 22;
    int busy = 0;
    (void)busy;
    adrsc_22(var, b);
    PQB_IO_BARRIER();
    hwc_write_h(var->sha2_256_pk_seed.s);
    for (;;) {
        const size_t take = m_sz < 64 - fill ? m_sz : 64 - fill;
        memcpy(b + fill, m, take);
        fill += take;
        m += take;
        m_sz -= take;
        if (fill < 64) {
            break;
        }
        /* a full data block: every word is new data */
        HWC_T_BLOCK(mr, w, busy);
        fill = 0;
    }
    /* padding: 0x80, zeros, and the 64-bit length, in one or two blocks */
    b[fill++] = 0x80;
    if (fill > 56) {
        memset(b + fill, 0, 64 - fill);
        HWC_T_BLOCK(mr, w, busy);
        fill = 0;
    }
    memset(b + fill, 0, 56 - fill);
    for (int i = 0; i < 8; i++) {
        b[56 + i] = (uint8_t)(bits >> (56 - 8 * i));
    }
    for (int i = 0; i < 16; i++) {
        s_shadow[i] = w[i];
    }
    HWC_T_BLOCK(mr, w, busy);
#if PQB_HWC_TP
    hwc_wait();
#endif
    uint32_t v[4] = { hr[0], hr[1], hr[2], hr[3] };
    memcpy(h, v, 16);
}
#endif

#if defined(PQB_SBIP) && defined(PQB_SSF_LEAVES)
#if PQB_HWCHAIN < 3
#error "PQB_SSF_FAST needs PQB_HWCHAIN >= 3"
#endif
/*
 * The SHRINCS draft's stateful leaves. A WOTS+C key is 32 chains of a PRF and 15 steps,
 * then T over the 32 ends. Its address has the node's height in byte 0 and its index in
 * bytes 1 to 8 (where ADRSc has the layer and the tree), the type in byte 9 (21 for the
 * PRF, with the tree's shape and depth in bytes 10 and 11; 16 for a chain step), the
 * chain in byte 17, and the step in byte 21, so a key's blocks change from one hash to
 * the next exactly where a WOTS+ key's do. Core 0 runs the chains in pairs on the unit
 * (hwc_wc_pair(), hwc_wots_pair() with the blocks given as words), and T through
 * shrincs_sf.c's own code on the unit. With PQB_HWC_DUAL the task on the other core takes
 * whole keys from the end of the list in plain C, while core 0 takes them from the
 * start; at the first key the task holds, core 0 stops it (the task checks between
 * chains) and computes the keys from there that it has not finished. Each key comes from
 * the same inputs either way, so the outputs do not change.
 */
#include "shrincs_bip/shrincs_sf.h"

#define HWC_WC_LEN 32u
#define HWC_WC_MAX (SSF_HEIGHT + 1)

static struct {
    const ssf_tree_t* t;
    const ssf_pos_t* pos;
    uint32_t (*out)[4];
    uint32_t count;
    uint32_t prf_kp; /* the PRF address's bytes 10 and 11: shape and depth */
#if PQB_HWC_DUAL
    volatile uint32_t lo, hi; /* core 0 takes keys below lo, the task from hi down */
    volatile int abort;
    volatile uint8_t done[HWC_WC_MAX];
    uint32_t task_keys;
#endif
} s_wc;

/* The 22 address bytes of a WOTS+C hash of key q, chain k */
static inline __attribute__((always_inline)) void hwc_wc_adrs(uint8_t* b, const ssf_pos_t* q,
                                                              uint32_t type, uint32_t kp,
                                                              uint32_t k)
{
    memset(b, 0, 22);
    b[0] = q->height;
    b[5] = (uint8_t)(q->index >> 24);
    b[6] = (uint8_t)(q->index >> 16);
    b[7] = (uint8_t)(q->index >> 8);
    b[8] = (uint8_t)q->index;
    b[9] = (uint8_t)type;
    b[10] = (uint8_t)(kp >> 24);
    b[11] = (uint8_t)(kp >> 16);
    b[17] = (uint8_t)k;
}

/* Chains k and k + 1 of a key, whole, as hwc_wots_pair() runs them: w is chain k's PRF
 * block, w2h the chain steps' word 2, w4a and w4b the two chains' word 4 */
static void IRAM_ATTR hwc_wc_pair(const uint32_t* mid, const uint32_t* w, uint32_t w2h,
                                  uint32_t w4a, uint32_t w4b, uint32_t* xa_out,
                                  uint32_t* xb_out)
{
    uint32_t* const m = (uint32_t*)(PQB_SHA_M_ADDR);
    uint32_t mb[10];
    uint32_t xa[4] __attribute__((aligned(16)));
    uint32_t xb[4] __attribute__((aligned(16)));
    PQB_IO_BARRIER();
    hwc_write_h(mid);
    hwc_write_m_shadow(w);
    hwc_start(); /* A0: chain k's PRF */
    m[4] = w4b;  /* B0's block */
    hwc_wait();
    hwc_next(xa, mid);
    hwc_start(); /* B0 */
    m[2] = w2h;  /* A1's block */
    m[4] = w4a;
    HWC_STEP_WORDS(m, xa, 0u);
    hwc_wait();
    hwc_next(xb, mid);
    for (uint32_t t = 1; t <= HWC_W1; t++) {
        hwc_start(); /* A_t */
        m[4] = w4b;  /* B_t's block */
        HWC_STEP_WORDS(mb, xb, t - 1);
        m[5] = mb[5];
        m[6] = mb[6];
        m[7] = mb[7];
        m[8] = mb[8];
        m[9] = mb[9];
        hwc_wait();
        hwc_next(xa, mid);
        hwc_start(); /* B_t */
        if (t < HWC_W1) {
            m[4] = w4a; /* A_(t+1)'s block */
            HWC_STEP_WORDS(m, xa, t);
            hwc_wait();
            hwc_next(xb, mid);
        } else {
            hwc_wait();
            hwc_read4(xb);
        }
    }
    memcpy(xa_out, xa, 16);
    memcpy(xb_out, xb, 16);
    s_shadow[2] = w2h;
    s_shadow[4] = w4b;
    s_shadow[5] = mb[5];
    s_shadow[6] = mb[6];
    s_shadow[7] = mb[7];
    s_shadow[8] = mb[8];
    s_shadow[9] = mb[9];
}

/* Core 0: key i on the unit */
static void IRAM_ATTR hwc_wc_leaf(uint32_t i)
{
    const ssf_pos_t* const q = &s_wc.pos[i];
    const uint32_t* const mid = s_wc.t->pk_state;
    uint32_t w[16] __attribute__((aligned(4)));
    uint32_t ends[4 * HWC_WC_LEN] __attribute__((aligned(16)));
    uint8_t* const b = (uint8_t*)w;
    hwc_wc_adrs(b, q, 21, s_wc.prf_kp, 0);
    memcpy(b + 22, s_wc.t->sk_seed, 16);
    b[38] = 0x80;
    memset(b + 39, 0, 60 - 39);
    w[15] = HWC_LEN816_W15;
    /* word 2 holds the index's last byte, the type, the shape, and the depth: the chain
     * steps keep the first and have type 16 and zeros */
    const uint32_t w2h = (w[2] & 0xffu) | (16u << 8);
    for (uint32_t k = 0; k < HWC_WC_LEN; k += 2) {
        /* word 4 is address bytes 16 to 19: the chain in its second byte */
        w[4] = k << 8;
        hwc_wc_pair(mid, w, w2h, k << 8, (k + 1) << 8, &ends[4 * k], &ends[4 * k + 4]);
    }
    ssf_leaf_from_ends(s_wc.t, q->height, q->index, ends, s_wc.out[i]);
}

#if PQB_HWC_DUAL
/* The task: key i in plain C; 0 if stopped */
static int IRAM_ATTR hwc_wc_soft_leaf(uint32_t i)
{
    const ssf_pos_t* const q = &s_wc.pos[i];
    uint32_t mid[8], W[5], st[8], x[4], sk[4];
    uint32_t ends[4 * HWC_WC_LEN] __attribute__((aligned(16)));
    uint8_t b[24] __attribute__((aligned(4)));
    for (int j = 0; j < 8; j++) {
        mid[j] = __builtin_bswap32(s_wc.t->pk_state[j]);
    }
    for (int j = 0; j < 4; j++) {
        sk[j] = __builtin_bswap32(s_wc.t->sk_seed[j]);
    }
    for (uint32_t k = 0; k < HWC_WC_LEN; k++) {
        if (s_wc.abort) {
            return 0;
        }
        /* PRF: the address (type 21) || SK.seed; the address's bytes 20 and 21 are zero */
        hwc_wc_adrs(b, q, 21, s_wc.prf_kp, k);
        for (int j = 0; j < 5; j++) {
            uint32_t v;
            memcpy(&v, b + 4 * j, 4);
            W[j] = __builtin_bswap32(v);
        }
        hwc_soft_head(mid, W, st);
        hwc_soft_tail(st, mid, W, sk[0] >> 16, (sk[0] << 16) | (sk[1] >> 16),
                      (sk[1] << 16) | (sk[2] >> 16), (sk[2] << 16) | (sk[3] >> 16),
                      (sk[3] << 16) | 0x8000u, x);
        /* 15 steps at hash addresses 0 to 14 (type 16) */
        hwc_wc_adrs(b, q, 16, 0, k);
        for (int j = 0; j < 5; j++) {
            uint32_t v;
            memcpy(&v, b + 4 * j, 4);
            W[j] = __builtin_bswap32(v);
        }
        hwc_soft_head(mid, W, st);
        for (uint32_t j = 0; j < HWC_W1; j++) {
            hwc_soft_tail(st, mid, W, (j << 16) | (x[0] >> 16), (x[0] << 16) | (x[1] >> 16),
                          (x[1] << 16) | (x[2] >> 16), (x[2] << 16) | (x[3] >> 16),
                          (x[3] << 16) | 0x8000u, x);
        }
        for (int j = 0; j < 4; j++) {
            ends[4 * k + j] = __builtin_bswap32(x[j]);
        }
    }
    /* T in software: this core does not hold the unit */
    ssf_leaf_from_ends(s_wc.t, q->height, q->index, ends, s_wc.out[i]);
    return 1;
}

static void IRAM_ATTR hwc_wc_task_run(void)
{
    for (;;) {
        uint32_t h = __atomic_load_n(&s_wc.hi, __ATOMIC_SEQ_CST);
        if (h == 0 || s_wc.abort) {
            break;
        }
        const uint32_t c = h - 1;
        if (c < __atomic_load_n(&s_wc.lo, __ATOMIC_SEQ_CST)) {
            break;
        }
        if (!__atomic_compare_exchange_n(&s_wc.hi, &h, c, false, __ATOMIC_SEQ_CST,
                                         __ATOMIC_SEQ_CST)) {
            continue;
        }
        if (!hwc_wc_soft_leaf(c)) {
            break;
        }
        __atomic_store_n(&s_wc.done[c], 1, __ATOMIC_RELEASE);
        s_wc.task_keys++;
    }
}

/* The keys the task computed in the last call, for bench_esp.c's report */
uint32_t pqb_x_wc_task_keys(void)
{
    return s_wc.task_keys;
}
#endif

void hwc_ssf_leaves(const ssf_tree_t* t, uint32_t count, const ssf_pos_t* pos,
                    uint32_t (*out)[4])
{
    if (s_owner_core != (int)xPortGetCoreID()) {
        ssf_leaves_serial(t, count, pos, out);
        return;
    }
    s_wc.t = t;
    s_wc.pos = pos;
    s_wc.out = out;
    s_wc.count = count;
    s_wc.prf_kp = (uint32_t)t->shape << 24 | (uint32_t)t->depth << 16;
#if PQB_HWC_DUAL
    s_wc.task_keys = 0;
    hwc_dual_start();
    if (s_dual_task && count > 1 && count <= HWC_WC_MAX) {
        hwc_dual_wait(); /* any job of the signer's first */
        memset((void*)s_wc.done, 0, count);
        s_wc.lo = 0;
        s_wc.hi = count;
        s_wc.abort = 0;
        s_dual.posted = 0;
        s_dual.fors = HWC_WC_JOB;
        __atomic_store_n(&s_dual.req, s_dual.req + 1, __ATOMIC_SEQ_CST);
        if (__atomic_load_n(&s_dual.sleeping, __ATOMIC_SEQ_CST)) {
            xTaskNotifyGive(s_dual_task);
        }
        uint32_t p = 0;
        for (; p < count; p++) {
            __atomic_store_n(&s_wc.lo, p + 1, __ATOMIC_SEQ_CST);
            if (p >= __atomic_load_n(&s_wc.hi, __ATOMIC_SEQ_CST)) {
                break; /* the task holds p and every key after it */
            }
            hwc_wc_leaf(p);
        }
        s_wc.abort = 1;
        hwc_dual_wait();
        s_dual.fors = 0;
        for (; p < count; p++) {
            if (!__atomic_load_n(&s_wc.done[p], __ATOMIC_ACQUIRE)) {
                hwc_wc_leaf(p);
            }
        }
        return;
    }
#endif
    for (uint32_t i = 0; i < count; i++) {
        hwc_wc_leaf(i);
    }
}
#endif

void pqb_slh_hook(slh_param_t* prm)
{
    if (prm->n != 16 || prm->lg_w != 4) {
        return;
    }
    if (!s_orig_chain) {
        s_orig_chain = prm->chain;
        s_orig_wots_chain = prm->wots_chain;
        s_orig_fors_hash = prm->fors_hash;
        s_orig_h_f = prm->h_f;
        s_orig_h_h = prm->h_h;
        s_orig_h_t = prm->h_t;
    }
    prm->chain = hwc_chain;
    prm->wots_chain = hwc_wots_chain;
#if PQB_HWCHAIN >= 3 && PQB_HWC_DUAL
    hwc_dual_start();
#endif
#if PQB_HWCHAIN >= 2
    prm->fors_hash = hwc_fors_hash;
    prm->h_f = hwc_h_f;
    prm->h_h = hwc_h_h;
    prm->h_t = hwc_h_t;
#endif
}
