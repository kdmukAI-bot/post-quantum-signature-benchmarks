/*
 * SHA unit probe for the ESP32-S3 (PQB_X_PROBE=1, job set "xprobe" in bench_esp.c).
 *
 * Questions:
 *   1. Do the 128-bit vector store and load instructions (EE.VST.128.IP,
 *      EE.VLD.128.IP) reach the SHA unit's H_MEM and M_MEM registers, writing and reading
 *      all four words?
 *   2. Do they cost less than four 32-bit accesses?
 *   3. May M_MEM be written while the unit hashes a block, without changing that block's
 *      result (and does M_MEM then hold the new words)?
 *
 * In builds with PQB_SLH_COMPRESS=hwchain (PQB_SLH_HOOK), it also profiles the SPHINCS+
 * 2^40 parameter set's hash functions with the unit held, before and after
 * pqb_slh_hook() replaces some of them, and checks that both give the same bytes. It
 * also replays slhdsa-c's FORS subtree loop through both sets (fors_tree), and with
 * PQB_HWC_DUAL checks the second core's plain-C chain against slhdsa-c's (soft_chain).
 *
 * Output lines:
 *   #xp,<test>,<count>,<mismatches>[,<detail>]       correctness
 *   #xpt,<name>,<n>,<cycles per iteration>           timing (cycle counter, IRAM code)
 */
#include <stdio.h>
#include <string.h>

#include "esp_attr.h"
#include "esp_cpu.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "sha/sha_core.h"
#include "sha256_hwreg.h"
#include "common.h"
#ifdef PQB_SLH_HOOK
#include "slh_dsa/slh_dsa.h"
#include "slh_dsa/slh_param.h"
#include "slh_dsa/slh_var.h"
void pqb_slh_hook(slh_param_t* prm);
#endif

void sha2_256_compress_soft(void* v);

#define XP_N 20000

static uint32_t s_ram[32] __attribute__((aligned(16)));
static uint32_t s_out[32] __attribute__((aligned(16)));
static uint32_t s_rng = 12345;

static uint32_t rnd(void)
{
    s_rng ^= s_rng << 13;
    s_rng ^= s_rng >> 17;
    s_rng ^= s_rng << 5;
    return s_rng;
}

#define H_ADDR ((uint32_t*)(PQB_SHA_H_ADDR))
#define M_ADDR ((uint32_t*)(PQB_SHA_M_ADDR))

/* q0 <- 16 bytes at src; 16 bytes at dst <- q0 */
static inline __attribute__((always_inline)) void vld_q0(const void* src)
{
    __asm__ __volatile__("ee.vld.128.ip q0, %0, 0" : "+r"(src) : : "memory");
}
static inline __attribute__((always_inline)) void vst_q0(void* dst)
{
    __asm__ __volatile__("ee.vst.128.ip q0, %0, 0" : "+r"(dst) : : "memory");
}
static inline __attribute__((always_inline)) void vld_q1(const void* src)
{
    __asm__ __volatile__("ee.vld.128.ip q1, %0, 0" : "+r"(src) : : "memory");
}
static inline __attribute__((always_inline)) void vst_q1(void* dst)
{
    __asm__ __volatile__("ee.vst.128.ip q1, %0, 0" : "+r"(dst) : : "memory");
}
static inline __attribute__((always_inline)) void vld_q2(const void* src)
{
    __asm__ __volatile__("ee.vld.128.ip q2, %0, 0" : "+r"(src) : : "memory");
}
static inline __attribute__((always_inline)) void vst_q2(void* dst)
{
    __asm__ __volatile__("ee.vst.128.ip q2, %0, 0" : "+r"(dst) : : "memory");
}
static inline __attribute__((always_inline)) void vld_q3(const void* src)
{
    __asm__ __volatile__("ee.vld.128.ip q3, %0, 0" : "+r"(src) : : "memory");
}
static inline __attribute__((always_inline)) void vst_q3(void* dst)
{
    __asm__ __volatile__("ee.vst.128.ip q3, %0, 0" : "+r"(dst) : : "memory");
}

/* 16 bytes RAM -> register group, through q0 */
static inline __attribute__((always_inline)) void vcopy_to(uint32_t* reg, const uint32_t* ram)
{
    vld_q0(ram);
    vst_q0(reg);
}
/* register group -> 16 bytes RAM, through q0 */
static inline __attribute__((always_inline)) void vcopy_from(uint32_t* ram, const uint32_t* reg)
{
    vld_q0(reg);
    vst_q0(ram);
}

static void zero_regs(void)
{
    volatile uint32_t* h = H_ADDR;
    volatile uint32_t* m = M_ADDR;
    for (int i = 0; i < 8; i++) {
        h[i] = 0;
    }
    for (int i = 0; i < 16; i++) {
        m[i] = 0;
    }
}

static void run_wait(void)
{
    PQB_IO_BARRIER();
    sha_ll_continue_block(SHA2_256);
    PQB_IO_BARRIER();
    while (sha_ll_busy()) {
    }
    PQB_IO_BARRIER();
}

/* Test 1: vector stores to each 16-byte group of H_MEM and M_MEM */
static void test_vst(void)
{
    volatile uint32_t* h = H_ADDR;
    volatile uint32_t* m = M_ADDR;
    int bad = 0;
    char detail[160] = "";
    for (int g = 0; g < 6; g++) { /* groups: H 0..1, M 0..3 */
        zero_regs();
        for (int i = 0; i < 4; i++) {
            s_ram[i] = 0x11111111u * (uint32_t)(g + 1) + (uint32_t)i;
        }
        uint32_t* dst = g < 2 ? H_ADDR + 4 * g : M_ADDR + 4 * (g - 2);
        PQB_IO_BARRIER();
        vcopy_to(dst, s_ram);
        PQB_IO_BARRIER();
        /* expect the group to hold the pattern and every other word zero */
        for (int w = 0; w < 24; w++) {
            const uint32_t got = w < 8 ? h[w] : m[w - 8];
            const int in_group = (g < 2) ? (w >= 4 * g && w < 4 * g + 4)
                                         : (w >= 8 + 4 * (g - 2) && w < 8 + 4 * (g - 2) + 4);
            const uint32_t want = in_group ? s_ram[(w < 8 ? w : w - 8) % 4] : 0;
            if (got != want) {
                if (!bad) {
                    snprintf(detail, sizeof(detail), "group %d word %d got %08lx want %08lx", g,
                             w, (unsigned long)got, (unsigned long)want);
                }
                bad++;
            }
        }
    }
    printf("#xp,vst_groups,6,%d,%s\n", bad, detail);
}

/* Test 2: vector loads from each 16-byte group */
static void test_vld(void)
{
    volatile uint32_t* h = H_ADDR;
    volatile uint32_t* m = M_ADDR;
    for (int i = 0; i < 8; i++) {
        h[i] = 0xA0000000u + (uint32_t)i * 0x01010101u;
    }
    for (int i = 0; i < 16; i++) {
        m[i] = 0xB0000000u + (uint32_t)i * 0x01010101u;
    }
    int bad = 0;
    char detail[160] = "";
    for (int g = 0; g < 6; g++) {
        const uint32_t* src = g < 2 ? H_ADDR + 4 * g : M_ADDR + 4 * (g - 2);
        memset(s_out, 0, 16);
        PQB_IO_BARRIER();
        vcopy_from(s_out, src);
        PQB_IO_BARRIER();
        for (int i = 0; i < 4; i++) {
            const uint32_t want = g < 2 ? h[4 * g + i] : m[4 * (g - 2) + i];
            if (s_out[i] != want) {
                if (!bad) {
                    snprintf(detail, sizeof(detail), "group %d word %d got %08lx want %08lx", g,
                             i, (unsigned long)s_out[i], (unsigned long)want);
                }
                bad++;
            }
        }
    }
    printf("#xp,vld_groups,6,%d,%s\n", bad, detail);
}

/* Test 3: whole compressions through vector stores and loads, against plain C */
static void test_compress_vec(void)
{
    int bad = 0;
    for (int t = 0; t < 1000; t++) {
        uint32_t v[24] __attribute__((aligned(16)));
        for (int i = 0; i < 24; i++) {
            v[i] = rnd();
        }
        memcpy(s_ram, v, sizeof(v));
        PQB_IO_BARRIER();
        vcopy_to(H_ADDR, s_ram);
        vcopy_to(H_ADDR + 4, s_ram + 4);
        vcopy_to(M_ADDR, s_ram + 8);
        vcopy_to(M_ADDR + 4, s_ram + 12);
        vcopy_to(M_ADDR + 8, s_ram + 16);
        vcopy_to(M_ADDR + 12, s_ram + 20);
        run_wait();
        vcopy_from(s_out, H_ADDR);
        vcopy_from(s_out + 4, H_ADDR + 4);
        PQB_IO_BARRIER();
        sha2_256_compress_soft(v);
        if (memcmp(v, s_out, 32)) {
            bad++;
        }
    }
    printf("#xp,compress_vec,1000,%d\n", bad);
}

/* Test 4: M_MEM written (all 16 words, or words 5 to 9) while the unit hashes */
static void test_write_while_busy(int words_lo, int words_hi, const char* name)
{
    volatile uint32_t* h = H_ADDR;
    volatile uint32_t* m = M_ADDR;
    int match_a = 0, match_b = 0, m_holds_b = 0, still_busy = 0;
    for (int t = 0; t < 1000; t++) {
        uint32_t a[24], b[24];
        for (int i = 0; i < 24; i++) {
            a[i] = rnd();
        }
        memcpy(b, a, sizeof(b));
        for (int i = words_lo; i <= words_hi; i++) {
            b[8 + i] = rnd();
        }
        for (int i = 0; i < 8; i++) {
            h[i] = a[i];
        }
        for (int i = 0; i < 16; i++) {
            m[i] = a[8 + i];
        }
        PQB_IO_BARRIER();
        sha_ll_continue_block(SHA2_256);
        PQB_IO_BARRIER();
        for (int i = words_lo; i <= words_hi; i++) {
            m[i] = b[8 + i];
        }
        PQB_IO_BARRIER();
        if (sha_ll_busy()) {
            still_busy++;
        }
        while (sha_ll_busy()) {
        }
        PQB_IO_BARRIER();
        uint32_t got[8];
        for (int i = 0; i < 8; i++) {
            got[i] = h[i];
        }
        int mb = 1;
        for (int i = 0; i < 16; i++) {
            mb &= m[i] == b[8 + i];
        }
        m_holds_b += mb;
        sha2_256_compress_soft(a);
        sha2_256_compress_soft(b);
        match_a += !memcmp(got, a, 32);
        match_b += !memcmp(got, b, 32);
    }
    printf("#xp,%s,1000,%d,result=A %d result=B %d M_holds_B %d busy_after_writes %d\n", name,
           1000 - match_a, match_a, match_b, m_holds_b, still_busy);
}

/* Timing loops (IRAM) */
static uint32_t IRAM_ATTR time_h8_s32(const uint32_t* mid)
{
    uint32_t* const h = H_ADDR;
    const uint32_t c0 = esp_cpu_get_cycle_count();
    for (int i = 0; i < XP_N; i++) {
        h[0] = mid[0];
        h[1] = mid[1];
        h[2] = mid[2];
        h[3] = mid[3];
        h[4] = mid[4];
        h[5] = mid[5];
        h[6] = mid[6];
        h[7] = mid[7];
        PQB_IO_BARRIER();
    }
    return esp_cpu_get_cycle_count() - c0;
}

static uint32_t IRAM_ATTR time_h2_vec(const uint32_t* mid)
{
    uint32_t* const h = H_ADDR;
    vld_q0(mid);
    vld_q1(mid + 4);
    const uint32_t c0 = esp_cpu_get_cycle_count();
    for (int i = 0; i < XP_N; i++) {
        vst_q0(h);
        vst_q1(h + 4);
        PQB_IO_BARRIER();
    }
    return esp_cpu_get_cycle_count() - c0;
}

static uint32_t IRAM_ATTR time_r4_l32(void)
{
    uint32_t* const h = H_ADDR;
    uint32_t acc = 0;
    const uint32_t c0 = esp_cpu_get_cycle_count();
    for (int i = 0; i < XP_N; i++) {
        PQB_IO_BARRIER();
        acc += h[0] ^ h[1] ^ h[2] ^ h[3];
    }
    const uint32_t c = esp_cpu_get_cycle_count() - c0;
    s_out[0] = acc;
    return c;
}

static uint32_t IRAM_ATTR time_r1_vec(void)
{
    uint32_t* const h = H_ADDR;
    const uint32_t c0 = esp_cpu_get_cycle_count();
    for (int i = 0; i < XP_N; i++) {
        PQB_IO_BARRIER();
        vld_q0(h);
        vst_q0(s_out);
    }
    return esp_cpu_get_cycle_count() - c0;
}

static uint32_t IRAM_ATTR time_r8_l32(void)
{
    uint32_t* const h = H_ADDR;
    uint32_t acc = 0;
    const uint32_t c0 = esp_cpu_get_cycle_count();
    for (int i = 0; i < XP_N; i++) {
        PQB_IO_BARRIER();
        acc += h[0] ^ h[1] ^ h[2] ^ h[3] ^ h[4] ^ h[5] ^ h[6] ^ h[7];
    }
    const uint32_t c = esp_cpu_get_cycle_count() - c0;
    s_out[0] = acc;
    return c;
}

static uint32_t IRAM_ATTR time_run(void)
{
    const uint32_t c0 = esp_cpu_get_cycle_count();
    for (int i = 0; i < XP_N; i++) {
        run_wait();
    }
    return esp_cpu_get_cycle_count() - c0;
}

/* A chain step with 32-bit accesses: 8 H writes, 5 M writes, run, 4 reads */
static uint32_t IRAM_ATTR time_step_s32(const uint32_t* mid)
{
    uint32_t* const h = H_ADDR;
    uint32_t* const m = M_ADDR;
    uint32_t x0 = 1, x1 = 2, x2 = 3, x3 = 4;
    const uint32_t c0 = esp_cpu_get_cycle_count();
    for (uint32_t j = 0; j < XP_N; j++) {
        const uint32_t m5 = ((j & 0xff) << 8) | (x0 << 16);
        const uint32_t m6 = (x0 >> 16) | (x1 << 16);
        const uint32_t m7 = (x1 >> 16) | (x2 << 16);
        const uint32_t m8 = (x2 >> 16) | (x3 << 16);
        const uint32_t m9 = (x3 >> 16) | 0x00800000u;
        PQB_IO_BARRIER();
        h[0] = mid[0];
        h[1] = mid[1];
        h[2] = mid[2];
        h[3] = mid[3];
        h[4] = mid[4];
        h[5] = mid[5];
        h[6] = mid[6];
        h[7] = mid[7];
        m[5] = m5;
        m[6] = m6;
        m[7] = m7;
        m[8] = m8;
        m[9] = m9;
        run_wait();
        x0 = h[0];
        x1 = h[1];
        x2 = h[2];
        x3 = h[3];
    }
    const uint32_t c = esp_cpu_get_cycle_count() - c0;
    s_out[0] = x0 ^ x1 ^ x2 ^ x3;
    return c;
}

/* The same step with vector accesses: 2 H stores, 2 M stores (words 4 to 11), 1 load.
 * The block words go through RAM (4 stores and one vector load per group). */
static uint32_t IRAM_ATTR time_step_vec(const uint32_t* mid)
{
    uint32_t* const h = H_ADDR;
    uint32_t* const m = M_ADDR;
    uint32_t b[8] __attribute__((aligned(16))) = { 0 };
    uint32_t x[4] __attribute__((aligned(16))) = { 1, 2, 3, 4 };
    vld_q0(mid);
    vld_q1(mid + 4);
    const uint32_t c0 = esp_cpu_get_cycle_count();
    for (uint32_t j = 0; j < XP_N; j++) {
        const uint32_t x0 = x[0], x1 = x[1], x2 = x[2], x3 = x[3];
        b[1] = ((j & 0xff) << 8) | (x0 << 16);
        b[2] = (x0 >> 16) | (x1 << 16);
        b[3] = (x1 >> 16) | (x2 << 16);
        b[4] = (x2 >> 16) | (x3 << 16);
        b[5] = (x3 >> 16) | 0x00800000u;
        vld_q2(b);
        vld_q3(b + 4);
        PQB_IO_BARRIER();
        vst_q0(h);
        vst_q1(h + 4);
        vst_q2(m + 4);
        vst_q3(m + 8);
        run_wait();
        vcopy_from(x, h);
    }
    const uint32_t c = esp_cpu_get_cycle_count() - c0;
    s_out[0] = x[0];
    return c;
}

static void report(const char* name, uint32_t cycles)
{
    printf("#xpt,%s,%d,%.1f\n", name, XP_N, (double)cycles / XP_N);
    fflush(stdout);
}

#ifdef PQB_SLH_HOOK
#define PF_N 2000

/* Cycles per call of each of prm's hash functions, over PF_N calls with changing inputs;
 * the outputs of all calls are hashed into *digest. */
static void profile_set(const slh_param_t* prm, const char* tag, uint32_t* digest)
{
    static const uint8_t SK[64] = { 0xe3, 0x9c, 0x0e, 0x87, 0x0f, 0x7e, 0x02, 0x70, 0xc5, 0xe8,
                                    0xbc, 0x4e, 0xcb, 0x84, 0x47, 0xf5, 0x9a, 0xcf, 0x02, 0xc6,
                                    0x25, 0xe6, 0xda, 0x1e, 0x20, 0x18, 0x14, 0x04, 0x12, 0xe2,
                                    0xc8, 0xd6, 0x9f, 0xc7, 0x0f, 0xec, 0x25, 0x31, 0x10, 0x4d,
                                    0x43, 0x9e, 0x84, 0x09, 0xa1, 0x44, 0x30, 0x8e, 0x99, 0xa2,
                                    0x30, 0xa8, 0x9e, 0x6c, 0xcc, 0x8f, 0xd4, 0x08, 0x55, 0xd7,
                                    0xf5, 0x19, 0x02, 0x9d };
    slh_var_t var;
    uint8_t acc[16] = { 0 };
    uint8_t tmp[16];
    uint8_t buf[35 * 16];
    char name[48];
    prm->mk_var(&var, NULL, SK, prm);
    memset(buf, 0x5a, sizeof(buf));

#define PF_LOOP(label, setup, call)                                                      \
    do {                                                                                 \
        uint32_t cyc = 0;                                                                \
        for (uint32_t i_ = 0; i_ < PF_N; i_++) {                                         \
            setup;                                                                       \
            const uint32_t c0_ = esp_cpu_get_cycle_count();                              \
            call;                                                                        \
            cyc += esp_cpu_get_cycle_count() - c0_;                                      \
            for (int k_ = 0; k_ < 16; k_++) {                                            \
                acc[k_] ^= tmp[k_];                                                      \
            }                                                                            \
            memcpy(buf + (i_ % 35) * 16, tmp, 16);                                       \
        }                                                                                \
        snprintf(name, sizeof(name), "%s_%s", tag, label);                               \
        report(name, cyc * (uint32_t)(XP_N / PF_N));                                     \
    } while (0)

    /* WOTS+ leaf chains in the order of a public key (chain i % 34, so that calls 2j and
     * 2j + 1 are chains k and k + 1 of one key pair, as hwc_wots_pair() expects) */
    PF_LOOP("wots_chain15",
            {
                memset(var.adrs, 0, 32);
                var.adrs->u32[0] = 0x02000000u;
                var.adrs->u32[3] = 0x01000000u + (i_ >> 1);
                var.adrs->u32[5] = __builtin_bswap32(i_ >> 6);
                var.adrs->u32[6] = __builtin_bswap32(i_ % 34);
            },
            prm->wots_chain(&var, tmp, 15));
    PF_LOOP("chain_i3s7",
            {
                var.adrs->u32[4] = 0;
                var.adrs->u32[6] = __builtin_bswap32(i_ % 35);
            },
            prm->chain(&var, tmp, buf + (i_ % 35) * 16, 3, 7));
    PF_LOOP("fors_hash1",
            {
                var.adrs->u32[4] = __builtin_bswap32(3);
                var.adrs->u32[6] = __builtin_bswap32(i_ & 3);
                var.adrs->u32[7] = __builtin_bswap32(i_);
            },
            prm->fors_hash(&var, tmp, 1));
    PF_LOOP("h_h",
            {
                var.adrs->u32[4] = __builtin_bswap32(2);
                var.adrs->u32[6] = __builtin_bswap32(1 + (i_ & 7));
                var.adrs->u32[7] = __builtin_bswap32(i_);
            },
            prm->h_h(&var, tmp, buf + (i_ % 34) * 16, buf + (i_ % 34) * 16 + 16));
    PF_LOOP("h_t560",
            {
                var.adrs->u32[4] = __builtin_bswap32(1);
                var.adrs->u32[5] = __builtin_bswap32(i_);
            },
            prm->h_t(&var, tmp, buf, sizeof(buf)));
#undef PF_LOOP
    memcpy(digest, acc, 16);
}

#if PQB_HWC_DUAL
void pqb_x_soft_wots_chain(slh_var_t* var, uint8_t* out);

/* The second core's plain-C chain (sha256_compress_hwchain.c) against slhdsa-c's own
 * wots_chain, on this core: mismatches and cycles per chain */
static void part_soft_chain(const slh_param_t* prm)
{
    static const uint8_t SK[64] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99 };
    slh_var_t var;
    uint8_t ref[16], out[16];
    uint32_t bad = 0, cyc = 0;
    prm->mk_var(&var, NULL, SK, prm);
    for (uint32_t i = 0; i < 200; i++) {
        memset(var.adrs, 0, 32);
        var.adrs->u32[0] = __builtin_bswap32(i % 5);
        var.adrs->u32[2] = rnd();
        var.adrs->u32[3] = rnd();
        var.adrs->u32[4] = __builtin_bswap32(i & 7);
        var.adrs->u32[5] = __builtin_bswap32(i * 7);
        var.adrs->u32[6] = __builtin_bswap32(i % 35);
        var.adrs->u32[7] = rnd();
        slh_dsa_sha2_128s.wots_chain(&var, ref, 15);
        var.adrs->u32[4] = __builtin_bswap32(i & 7);
        var.adrs->u32[7] = rnd();
        const uint32_t c0 = esp_cpu_get_cycle_count();
        pqb_x_soft_wots_chain(&var, out);
        cyc += esp_cpu_get_cycle_count() - c0;
        bad += memcmp(ref, out, 16) != 0;
    }
    printf("#xp,soft_chain_mismatches,200,%u\n", (unsigned)bad);
    printf("#xpt,soft_chain15,200,%.1f\n", (double)cyc / 200);
    fflush(stdout);
}
#endif

/* slhdsa-c's slhi_fors_node() loop (FORS tree height z from leaf i << z), through prm's
 * fors_hash and h_h: the root in node, the cycles as the return value */
static uint32_t fors_node_like(const slh_param_t* prm, slh_var_t* var, uint8_t* node,
                               uint32_t i, uint32_t z)
{
    uint8_t h[16][16], *h0;
    int p = -1;
    const uint32_t c0 = esp_cpu_get_cycle_count();
    i <<= z;
    for (uint32_t j = 0; j < (1u << z); j++) {
        var->adrs->u32[7] = __builtin_bswap32(i);
        h0 = p >= 0 ? h[p] : node;
        p++;
        prm->fors_hash(var, h0, 1);
        for (uint32_t k = 0; (j >> k) & 1; k++) {
            var->adrs->u32[6] = __builtin_bswap32(k + 1);
            var->adrs->u32[7] = __builtin_bswap32(i >> (k + 1));
            p--;
            h0 = p > 0 ? h[p - 1] : node;
            prm->h_h(var, h0, h0, h[p]);
        }
        i++;
    }
    return esp_cpu_get_cycle_count() - c0;
}

static void part_fors_tree(const slh_param_t* hooked)
{
    static const uint8_t SK[64] = { 0x31, 0x41, 0x59, 0x26, 0x53, 0x58, 0x97, 0x93 };
    slh_var_t var;
    uint8_t r0[16], r1[16];
    uint32_t c0 = 0, c1 = 0, bad = 0;
    const slh_param_t* orig = &slh_dsa_sha2_128s;
    hooked->mk_var(&var, NULL, SK, hooked);
    for (uint32_t t = 0; t < 8; t++) {
        memset(var.adrs, 0, 32);
        var.adrs->u32[0] = 0;
        var.adrs->u32[2] = 0x01020304u;
        var.adrs->u32[3] = 0x05060708u;
        var.adrs->u32[4] = __builtin_bswap32(3); /* ADRS_FORS_TREE */
        var.adrs->u32[5] = __builtin_bswap32(77);
        c0 += fors_node_like(orig, &var, r0, t * 3 + 1, 6);
        c1 += fors_node_like(hooked, &var, r1, t * 3 + 1, 6);
        bad += memcmp(r0, r1, 16) != 0;
    }
    printf("#xp,fors_tree_mismatches,8,%u\n", (unsigned)bad);
    printf("#xpt,fors_tree64_orig_per_leaf,512,%.1f\n", (double)c0 / 512);
    printf("#xpt,fors_tree64_hook_per_leaf,512,%.1f\n", (double)c1 / 512);
    fflush(stdout);
}

static void part_profile(void)
{
    slh_param_t prm;
    memcpy(&prm, &slh_dsa_sha2_128s, sizeof(prm));
    prm.h = 45;
    prm.d = 5;
    prm.hp = 9;
    prm.a = 13;
    prm.k = 10;
    prm.lg_w = 4;
    uint32_t d_orig[4], d_hook[4];
    pqb_core_begin();
    profile_set(&prm, "orig", d_orig);
    pqb_slh_hook(&prm);
    profile_set(&prm, "hook", d_hook);
    pqb_core_end();
    printf("#xp,profile_outputs_equal,%d,%d\n", PF_N * 5, memcmp(d_orig, d_hook, 16) ? 1 : 0);
    fflush(stdout);
    pqb_core_begin();
    part_fors_tree(&prm);
    pqb_core_end();
#if PQB_HWC_DUAL
    part_soft_chain(&prm);
#endif
}
#endif

void pqb_x_probe(void)
{
    esp_sha_acquire_hardware();
    sha_ll_set_mode(SHA2_256);

    test_vst();
    test_vld();
    test_compress_vec();
    test_write_while_busy(0, 15, "m_all_while_busy");
    test_write_while_busy(5, 9, "m_5to9_while_busy");
    fflush(stdout);

    uint32_t mid[8] __attribute__((aligned(16)));
    for (int i = 0; i < 8; i++) {
        mid[i] = rnd();
    }
    report("h8_s32", time_h8_s32(mid));
    report("h2_vec", time_h2_vec(mid));
    report("r4_l32", time_r4_l32());
    report("r8_l32", time_r8_l32());
    report("r1_vec", time_r1_vec());
    report("run", time_run());
    report("step_s32", time_step_s32(mid));
    report("step_vec", time_step_vec(mid));

    esp_sha_release_hardware();
#ifdef PQB_SLH_HOOK
    part_profile();
#endif
}
