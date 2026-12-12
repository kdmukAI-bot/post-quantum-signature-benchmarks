/*
 * Speed exploration (PQB_SLH_COMPRESS=xrp): direct use of the RP2350's SHA-256
 * accelerator for SLH-DSA hashes with n = 16, from the SHA-256 initial value. The
 * accelerator cannot load a state
 * (docs/knowledge/rp2350-sha256-accelerator-no-resume.md), so every hash from the PK.seed
 * state writes the PK.seed block again first.
 *
 * Byte swapping (CSR.BSWAP) is off here: the words written are the message words
 * themselves, and the SUM registers read back as the state words, so the 16-byte values
 * that SLH-DSA passes from one hash to the next stay in registers as numbers and the
 * block words are built from them with shifts. The level-3 code (sha256_rphw.h) sets
 * BSWAP again with every START it issues.
 *
 * Words of the second block for PK.seed || toByte(0, 48) || ADRSc || data, from the ADRS
 * words A0 to A7 as numbers (slhdsa-c keeps them as big-endian bytes) and the data words
 * D0, D1, ... as numbers (big-endian loads of the data bytes):
 *   W0 = A0 << 24 | A2 >> 8      W3 = A5 << 16 | A6 >> 16
 *   W1 = A2 << 24 | A3 >> 8      W4 = A6 << 16 | A7 >> 16
 *   W2 = A3 << 24 | (A4 & 0xff) << 16 | A5 >> 16
 *   W5 = A7 << 16 | D0 >> 16, then Wk = D(k-6) << 16 | D(k-5) >> 16, and the word that
 *   holds the last two data bytes ends in 0x8000 (the padding byte)
 *   W15 = message length in bits: 816 for 16 data bytes, 944 for 32
 */
#ifndef PQB_X_RP_ENG_H
#define PQB_X_RP_ENG_H

#include <stdint.h>
#include <string.h>

#include "hardware/regs/sha256.h"
#include "hardware/structs/sha256.h"

/* CSR value with byte swapping off and 32-bit DMA size */
#define XE_CSR (SHA256_CSR_DMA_SIZE_VALUE_32BIT << SHA256_CSR_DMA_SIZE_LSB)

#define XE_LEN_16 816u /* (64 + 22 + 16) * 8 */
#define XE_LEN_32 944u /* (64 + 22 + 32) * 8 */

typedef struct {
    uint32_t w[5];   /* W0 to W4 */
    uint32_t w5hi;   /* the top half of W5 (the last two ADRSc bytes) */
} xe_adrs_t;

static inline uint32_t xe_be32(const uint8_t* p)
{
    uint32_t v;
    memcpy(&v, p, 4);
    return __builtin_bswap32(v);
}

static inline void xe_put_be32(uint8_t* p, uint32_t v)
{
    v = __builtin_bswap32(v);
    memcpy(p, &v, 4);
}

/* ADRS (32 bytes, as slhdsa-c stores it) to the block words W0 to W4 and W5's top half */
static inline void xe_adrs_words(const uint8_t* a, xe_adrs_t* x)
{
    const uint32_t a0 = xe_be32(a), a2 = xe_be32(a + 8), a3 = xe_be32(a + 12);
    const uint32_t a4 = xe_be32(a + 16), a5 = xe_be32(a + 20), a6 = xe_be32(a + 24);
    const uint32_t a7 = xe_be32(a + 28);
    x->w[0] = a0 << 24 | a2 >> 8;
    x->w[1] = a2 << 24 | a3 >> 8;
    x->w[2] = a3 << 24 | (a4 & 0xffu) << 16 | a5 >> 16;
    x->w[3] = a5 << 16 | a6 >> 16;
    x->w[4] = a6 << 16 | a7 >> 16;
    x->w5hi = a7 << 16;
}

#define XE_WDATA (&sha256_hw->wdata)

static inline void xe_wait_rdy(void)
{
    while (!(sha256_hw->csr & SHA256_CSR_WDATA_RDY_BITS)) {
    }
}

static inline void xe_wait_vld(void)
{
    while (!(sha256_hw->csr & SHA256_CSR_SUM_VLD_BITS)) {
    }
}

/* START, then the PK.seed block: its four words and twelve zero words */
static inline void xe_pk_block(uint32_t p0, uint32_t p1, uint32_t p2, uint32_t p3)
{
    io_wo_32* const d = XE_WDATA;
    sha256_hw->csr = XE_CSR | SHA256_CSR_START_BITS;
    *d = p0; *d = p1; *d = p2; *d = p3;
    *d = 0; *d = 0; *d = 0; *d = 0;
    *d = 0; *d = 0; *d = 0; *d = 0;
    *d = 0; *d = 0; *d = 0; *d = 0;
}

/* The second block for 16 data bytes d0 to d3 (as numbers); w0 to w4 from the ADRS */
static inline void xe_block16(const uint32_t* w, uint32_t w5hi, uint32_t d0, uint32_t d1,
                              uint32_t d2, uint32_t d3)
{
    io_wo_32* const d = XE_WDATA;
    xe_wait_rdy();
    *d = w[0]; *d = w[1]; *d = w[2]; *d = w[3]; *d = w[4];
    *d = w5hi | d0 >> 16;
    *d = d0 << 16 | d1 >> 16;
    *d = d1 << 16 | d2 >> 16;
    *d = d2 << 16 | d3 >> 16;
    *d = d3 << 16 | 0x8000u;
    *d = 0; *d = 0; *d = 0; *d = 0; *d = 0;
    *d = XE_LEN_16;
}

/* The first four state words (the 16-byte result), once valid */
static inline void xe_read4(uint32_t* s)
{
    xe_wait_vld();
    const io_ro_32* const m = sha256_hw->sum;
    s[0] = m[0];
    s[1] = m[1];
    s[2] = m[2];
    s[3] = m[3];
}

#endif
