/*
 * Speed exploration (PQB_SLH_COMPRESS=xrp): microbenchmark of one WOTS+ chain step on the
 * RP2350's SHA-256 accelerator, driven directly (x_rp_eng.h). Console job set "xmb"
 * (bench_rp.c). Times, in CPU cycles on core 0 with interrupts disabled (DWT cycle
 * counter):
 *   parts          one step split into: START and the PK.seed block, the wait for
 *                  WDATA_RDY, the second block, the wait for SUM_VLD, and reading 4 sums
 *   cpu_step       the chain loop with every word written by the CPU
 *   dma_step       the chain loop with both blocks written by one DMA transfer from a
 *                  buffer in SRAM, the CPU writing only the 5 changed words into it
 *   store16_reg    16 stores of one register to WDATA after START (no loads)
 *   sw_step        one chain step in portable C specialized for the chain (x_rp_sw.h),
 *                  and the same with its once-per-chain setup spread over 15 steps
 *   soft_compress  slhdsa-c's portable C compression (and fallback_compress, the
 *                  PQB_FALLBACK function, if the build has one)
 * and checks each loop's result against slhdsa-c's portable C (sha2_256_compress_soft).
 *
 * Output lines:
 *   #xmb,rp2350,<name>,<n>,<cycles per item>
 *   #xmbcheck,rp2350,<name>,<steps>,<match 0|1>
 */
#include <stdio.h>
#include <string.h>

#include "hardware/dma.h"
#include "hardware/regs/m33.h"
#include "hardware/structs/m33.h"
#include "hardware/sync.h"
#include "pico.h"

#include "x_rp_eng.h"
#include "x_rp_sw.h"

void sha2_256_compress_soft(void* v);
void pqb_core_begin(void);
void pqb_core_end(void);

#define XMB_N 4000

static const uint32_t XMB_IV[8] = { 0x67e6096au, 0x85ae67bbu, 0x72f36e3cu, 0x3af54fa5u,
                                    0x7f520e51u, 0x8c68059bu, 0xabd9831fu, 0x19cde05bu };

static inline uint32_t cyc(void) { return m33_hw->dwt_cyccnt; }

/* A chain of s steps from x (numbers), hash addresses i to i + s - 1, in portable C */
static void ref_chain(const uint8_t pk[16], const uint8_t adrs[32], const uint32_t x[4],
                      uint32_t i, uint32_t s, uint32_t out[4])
{
    uint32_t v[4] = { x[0], x[1], x[2], x[3] };
    uint8_t a[32];
    memcpy(a, adrs, 32);
    for (uint32_t j = 0; j < s; j++) {
        uint32_t t[24];
        uint8_t* b = (uint8_t*)(t + 8);
        xe_put_be32(a + 28, i + j);
        memcpy(t, XMB_IV, 32);
        memset(b, 0, 64);
        memcpy(b, pk, 16);
        sha2_256_compress_soft(t);
        memset(b, 0, 64);
        b[0] = a[3];
        memcpy(b + 1, a + 8, 8);
        memcpy(b + 9, a + 19, 13);
        for (int k = 0; k < 4; k++) {
            xe_put_be32(b + 22 + 4 * k, v[k]);
        }
        b[38] = 0x80;
        xe_put_be32(b + 60, XE_LEN_16);
        sha2_256_compress_soft(t);
        for (int k = 0; k < 4; k++) {
            v[k] = xe_be32((const uint8_t*)t + 4 * k);
        }
    }
    memcpy(out, v, 16);
}

static void report(const char* name, int n, uint32_t cycles)
{
    printf("#xmb,rp2350,%s,%d,%.1f\n", name, n, (double)cycles / n);
    fflush(stdout);
}

static void check(const char* name, uint32_t steps, const uint32_t* got, const uint32_t* want)
{
    printf("#xmbcheck,rp2350,%s,%u,%d\n", name, (unsigned)steps, !memcmp(got, want, 16));
    fflush(stdout);
}

static uint32_t __no_inline_not_in_flash_func(cpu_chain)(const uint32_t pkw[4], const xe_adrs_t* ax,
                                               uint32_t s0, uint32_t s1, uint32_t s2,
                                               uint32_t s3, uint32_t i, uint32_t n,
                                               uint32_t out[4])
{
    const uint32_t c0 = cyc();
    for (uint32_t j = 0; j < n; j++) {
        xe_pk_block(pkw[0], pkw[1], pkw[2], pkw[3]);
        xe_block16(ax->w, ax->w5hi | 0, s0, s1, s2, s3);
        uint32_t s[4];
        xe_read4(s);
        s0 = s[0], s1 = s[1], s2 = s[2], s3 = s[3];
        (void)i;
    }
    const uint32_t c1 = cyc();
    out[0] = s0, out[1] = s1, out[2] = s2, out[3] = s3;
    return c1 - c0;
}

/* The same loop with the hash address in W5 (the real chain): w5hi | (i + j) handled by
 * the caller through ax->w5hi, as each step of a chain has its own address */
static uint32_t __no_inline_not_in_flash_func(cpu_chain_addr)(const uint32_t pkw[4],
                                                    const xe_adrs_t* ax, const uint32_t x[4],
                                                    uint32_t i, uint32_t n, uint32_t out[4])
{
    uint32_t s0 = x[0], s1 = x[1], s2 = x[2], s3 = x[3];
    const uint32_t c0 = cyc();
    for (uint32_t j = 0; j < n; j++) {
        const uint32_t h = i + j;
        xe_pk_block(pkw[0], pkw[1], pkw[2], pkw[3]);
        io_wo_32* const d = XE_WDATA;
        const uint32_t w5 = h << 16 | s0 >> 16, w6 = s0 << 16 | s1 >> 16;
        const uint32_t w7 = s1 << 16 | s2 >> 16, w8 = s2 << 16 | s3 >> 16;
        const uint32_t w9 = s3 << 16 | 0x8000u;
        xe_wait_rdy();
        *d = ax->w[0]; *d = ax->w[1]; *d = ax->w[2]; *d = ax->w[3];
        *d = ax->w[4] | h >> 16;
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
    const uint32_t c1 = cyc();
    out[0] = s0, out[1] = s1, out[2] = s2, out[3] = s3;
    return c1 - c0;
}

static uint32_t s_dbuf[32] __attribute__((aligned(16)));

static uint32_t __no_inline_not_in_flash_func(dma_chain_addr)(int ch, const xe_adrs_t* ax,
                                                    const uint32_t x[4], uint32_t i,
                                                    uint32_t n, uint32_t out[4])
{
    uint32_t s0 = x[0], s1 = x[1], s2 = x[2], s3 = x[3];
    volatile uint32_t* const b = s_dbuf + 16;
    dma_channel_hw_t* const c = &dma_hw->ch[ch];
    const uint32_t c0 = cyc();
    for (uint32_t j = 0; j < n; j++) {
        const uint32_t h = i + j;
        b[4] = ax->w[4] | h >> 16;
        b[5] = h << 16 | s0 >> 16;
        b[6] = s0 << 16 | s1 >> 16;
        b[7] = s1 << 16 | s2 >> 16;
        b[8] = s2 << 16 | s3 >> 16;
        b[9] = s3 << 16 | 0x8000u;
        sha256_hw->csr = XE_CSR | SHA256_CSR_START_BITS;
        (void)sha256_hw->csr; /* the START write lands before the DMA's first word */
        __dmb();
        c->al3_read_addr_trig = (uintptr_t)s_dbuf;
        while (c->al1_ctrl & DMA_CH0_CTRL_TRIG_BUSY_BITS) {
        }
        xe_wait_vld();
        const io_ro_32* const m = sha256_hw->sum;
        s0 = m[0];
        s1 = m[1];
        s2 = m[2];
        s3 = m[3];
    }
    const uint32_t c1 = cyc();
    out[0] = s0, out[1] = s1, out[2] = s2, out[3] = s3;
    return c1 - c0;
}

/* xsw_step() chains (x_rp_sw.h): setup once, then n steps */
static uint32_t __no_inline_not_in_flash_func(sw_chain)(const uint32_t mid[8],
                                                       const xe_adrs_t* ax, const uint32_t x[4],
                                                       uint32_t i, uint32_t n, uint32_t out[4])
{
    xsw_chain_t c;
    uint32_t v[4] = { x[0], x[1], x[2], x[3] };
    const uint32_t c0 = cyc();
    xsw_setup(&c, mid, ax->w);
    for (uint32_t j = 0; j < n; j++) {
        xsw_step(&c, (i + j) << 16, v);
    }
    const uint32_t c1 = cyc();
    memcpy(out, v, 16);
    return c1 - c0;
}

static uint32_t __no_inline_not_in_flash_func(soft_loop)(void (*f)(void*), uint32_t n)
{
    static uint32_t buf[24];
    memset(buf, 0x5a, sizeof(buf));
    const uint32_t c0 = cyc();
    for (uint32_t j = 0; j < n; j++) {
        f(buf);
    }
    return cyc() - c0;
}

static void __no_inline_not_in_flash_func(parts)(const uint32_t pkw[4], const xe_adrs_t* ax,
                                       uint32_t acc[6])
{
    uint32_t s[4] = { 1, 2, 3, 4 };
    for (int j = 0; j < XMB_N; j++) {
        const uint32_t c0 = cyc();
        xe_pk_block(pkw[0], pkw[1], pkw[2], pkw[3]);
        const uint32_t c1 = cyc();
        xe_wait_rdy();
        const uint32_t c2 = cyc();
        xe_block16(ax->w, ax->w5hi, s[0], s[1], s[2], s[3]);
        const uint32_t c3 = cyc();
        xe_wait_vld();
        const uint32_t c4 = cyc();
        xe_read4(s);
        const uint32_t c5 = cyc();
        acc[0] += c1 - c0;
        acc[1] += c2 - c1;
        acc[2] += c3 - c2;
        acc[3] += c4 - c3;
        acc[4] += c5 - c4;
        acc[5] += c5 - c0;
    }
}

static uint32_t __no_inline_not_in_flash_func(store16)(uint32_t v)
{
    io_wo_32* const d = XE_WDATA;
    uint32_t total = 0;
    for (int j = 0; j < XMB_N; j++) {
        sha256_hw->csr = XE_CSR | SHA256_CSR_START_BITS;
        const uint32_t c0 = cyc();
        *d = v; *d = v; *d = v; *d = v; *d = v; *d = v; *d = v; *d = v;
        *d = v; *d = v; *d = v; *d = v; *d = v; *d = v; *d = v; *d = v;
        const uint32_t c1 = cyc();
        total += c1 - c0;
        xe_wait_vld();
    }
    return total;
}

void x_rp_microbench(void)
{
    m33_hw->demcr |= M33_DEMCR_TRCENA_BITS;
    m33_hw->dwt_ctrl |= M33_DWT_CTRL_CYCCNTENA_BITS;

    uint8_t pk[16], adrs[32];
    for (int k = 0; k < 16; k++) {
        pk[k] = (uint8_t)(0x31 * k + 7);
    }
    memset(adrs, 0, 32);
    adrs[3] = 3;                        /* layer */
    xe_put_be32(adrs + 8, 0x00000012);  /* tree, high */
    xe_put_be32(adrs + 12, 0x3456789a); /* tree, low */
    adrs[19] = 0;                       /* type WOTS_HASH */
    xe_put_be32(adrs + 20, 0x1ab);      /* key pair */
    xe_put_be32(adrs + 24, 17);         /* chain */
    const uint32_t pkw[4] = { xe_be32(pk), xe_be32(pk + 4), xe_be32(pk + 8), xe_be32(pk + 12) };
    xe_adrs_t ax;
    xe_adrs_words(adrs, &ax);
    const uint32_t x[4] = { 0x01234567u, 0x89abcdefu, 0xdeadbeefu, 0x0badf00du };
    uint32_t got[4], want[4];

    pqb_core_begin();

    /* correctness first: a 15-step chain from hash address 0, and 200 steps from 100 */
    ref_chain(pk, adrs, x, 0, 15, want);
    cpu_chain_addr(pkw, &ax, x, 0, 15, got);
    check("cpu_chain15", 15, got, want);
    ref_chain(pk, adrs, x, 100, 200, want);
    cpu_chain_addr(pkw, &ax, x, 100, 200, got);
    check("cpu_chain200", 200, got, want);

    const int ch = dma_claim_unused_channel(true);
    dma_channel_config cfg = dma_channel_get_default_config(ch);
    channel_config_set_transfer_data_size(&cfg, DMA_SIZE_32);
    channel_config_set_read_increment(&cfg, true);
    channel_config_set_write_increment(&cfg, false);
    channel_config_set_dreq(&cfg, DREQ_SHA256);
    memset(s_dbuf, 0, sizeof(s_dbuf));
    memcpy(s_dbuf, pkw, 16);
    memcpy(s_dbuf + 16, ax.w, 16); /* W0 to W3; W4 to W9 per step */
    s_dbuf[31] = XE_LEN_16;
    dma_channel_configure(ch, &cfg, &sha256_hw->wdata, s_dbuf, 32, false);
    dma_chain_addr(ch, &ax, x, 0, 15, got);
    ref_chain(pk, adrs, x, 0, 15, want);
    check("dma_chain15", 15, got, want);
    ref_chain(pk, adrs, x, 100, 200, want);
    dma_chain_addr(ch, &ax, x, 100, 200, got);
    check("dma_chain200", 200, got, want);

    /* the software chain: midstate from portable C */
    uint32_t mid[8];
    {
        uint32_t t[24];
        memcpy(t, XMB_IV, 32);
        memset(t + 8, 0, 64);
        memcpy(t + 8, pk, 16);
        sha2_256_compress_soft(t);
        for (int k = 0; k < 8; k++) {
            mid[k] = __builtin_bswap32(t[k]);
        }
    }
    ref_chain(pk, adrs, x, 0, 15, want);
    sw_chain(mid, &ax, x, 0, 15, got);
    check("sw_chain15", 15, got, want);
    ref_chain(pk, adrs, x, 0, 200, want);
    sw_chain(mid, &ax, x, 0, 200, got);
    check("sw_chain200", 200, got, want);

    uint32_t acc[6] = { 0 };
    uint32_t t_cpu, t_cpu_addr, t_dma, t_store, t_sw15, t_sw, t_soft;
#ifdef PQB_RPH_SOFT_FN
    void PQB_RPH_SOFT_FN(void* v);
    uint32_t t_fallback;
#endif
    const uint32_t irq = save_and_disable_interrupts();
    parts(pkw, &ax, acc);
    t_cpu = cpu_chain(pkw, &ax, x[0], x[1], x[2], x[3], 0, XMB_N, got);
    t_cpu_addr = cpu_chain_addr(pkw, &ax, x, 0, XMB_N, got);
    t_dma = dma_chain_addr(ch, &ax, x, 0, XMB_N, got);
    t_store = store16(0x5a5a5a5au);
    t_sw15 = sw_chain(mid, &ax, x, 0, 15, got);
    t_sw = sw_chain(mid, &ax, x, 0, XMB_N, got);
    t_soft = soft_loop(sha2_256_compress_soft, 1000);
#ifdef PQB_RPH_SOFT_FN
    t_fallback = soft_loop(PQB_RPH_SOFT_FN, 1000);
#endif
    restore_interrupts(irq);
    dma_channel_unclaim(ch);
    sha256_hw->csr = XE_CSR | SHA256_CSR_ERR_WDATA_NOT_RDY_BITS;
    pqb_core_end();

    report("part_start_pkblock", XMB_N, acc[0]);
    report("part_wait_rdy", XMB_N, acc[1]);
    report("part_block2", XMB_N, acc[2]);
    report("part_wait_vld", XMB_N, acc[3]);
    report("part_read4", XMB_N, acc[4]);
    report("part_total", XMB_N, acc[5]);
    report("cpu_step_noaddr", XMB_N, t_cpu);
    report("cpu_step", XMB_N, t_cpu_addr);
    report("dma_step", XMB_N, t_dma);
    report("store16_reg", XMB_N, t_store);
    report("sw_chain15_per_step", 15, t_sw15);
    report("sw_step", XMB_N, t_sw);
    report("soft_compress", 1000, t_soft);
#ifdef PQB_RPH_SOFT_FN
    report("fallback_compress", 1000, t_fallback);
#endif
}
