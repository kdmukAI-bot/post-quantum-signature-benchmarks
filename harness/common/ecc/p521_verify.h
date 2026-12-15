/*
 * ECDSA verification over P-521 (FIPS 186-5, section 6.4.2) for public inputs, with field
 * arithmetic of its own and Straus's method. VARIABLE TIME: it branches on the scalars'
 * digits and on special cases of point addition, so it is for public data only (a public
 * key, a digest, and a signature), never for a secret key or a nonce.
 *
 * Inputs are big-endian bytes: the public key Q as x || y (66 bytes each, the
 * uncompressed encoding without its 0x04 prefix), the digest (truncated to its leftmost
 * 521 bits if longer), and the signature as r || s (66 bytes each). The verifier checks
 * that r and s are in [1, n - 1] and that Q is on the curve with x and y below p.
 *
 * p521v_verify() runs on one core. For two cores the same work comes in parts:
 * p521v_begin(), then p521v_g_part() on one core while p521v_q_part() runs on the other,
 * then p521v_end() once both are done. The two parts read the state p521v_begin() wrote
 * and each writes only its own result.
 */
#ifndef PQB_P521_VERIFY_H
#define PQB_P521_VERIFY_H

#include <stddef.h>
#include <stdint.h>

#define P521V_LEN 66   /* bytes of a field element or scalar */
#define P521V_LIMBS 17 /* 32-bit limbs of one */

typedef struct {
    uint32_t v[P521V_LIMBS];
} p521v_fe_t;

typedef struct {
    p521v_fe_t x, y;
} p521v_aff_t;

/* Jacobian coordinates: (x / z^2, y / z^3); z = 0 is the point at infinity */
typedef struct {
    p521v_fe_t x, y, z;
} p521v_jac_t;

/* One verification's state between its parts */
typedef struct {
    p521v_aff_t q;               /* the public key */
    uint32_t r[P521V_LIMBS];     /* the signature's r */
    int8_t q_digits[P521V_LIMBS * 32 + 2]; /* u2's width-5 NAF digits, lowest first */
    int q_len;
    int8_t g_digits[4][133];     /* those of u1's four 131-bit parts */
    int g_lens[4];
    p521v_jac_t rg, rq;          /* u1 G and u2 Q, written by the parts */
    int q_ok;                    /* whether p521v_q_part() succeeded */
} p521v_t;

/* 1 if the signature is valid, 0 if not */
int p521v_verify(const uint8_t q[2 * P521V_LEN], const uint8_t* digest, size_t dlen,
                 const uint8_t rs[2 * P521V_LEN]);

/* 1 to go on with the parts, 0 if the inputs fail their checks (the signature is not
 * valid) */
int p521v_begin(p521v_t* v, const uint8_t q[2 * P521V_LEN], const uint8_t* digest,
                size_t dlen, const uint8_t rs[2 * P521V_LEN]);
void p521v_g_part(p521v_t* v);
void p521v_q_part(p521v_t* v);
/* 1 if the signature is valid, 0 if not */
int p521v_end(p521v_t* v);

/* For tests: whether the point's x coordinate is r modulo n (0 at infinity) */
int p521v_x_is(const p521v_jac_t* pt, const uint32_t r[P521V_LIMBS]);

#ifdef P521V_HW_MUL
/* A multiplier beside the processor, from the board's code (the RSA unit of the ESP32-S3
 * or ESP32-P4: harness/esp-idf/main/p521v_rsa_esp.c). p521v_hw_init() gives it to the
 * calling core, untimed; on any other core p521v_hw_start() returns 0 and the products
 * stay on the processor. p521v_hw_start() copies a and b to the multiplier and starts a
 * b; then p521v_hw_finish() waits for it and writes the 34-limb product to r, which must
 * be 16-byte aligned and hold P521V_HW_LIMBS limbs. */
#define P521V_HW_LIMBS 36
void p521v_hw_init(void);
int p521v_hw_start(const uint32_t a[P521V_LIMBS], const uint32_t b[P521V_LIMBS]);
void p521v_hw_finish(uint32_t r[P521V_HW_LIMBS]);
#endif

#ifdef P521V_DIAG
/* For speed work (p521_verify.c): cycles of the inner steps by the caller's counter */
#define P521V_DIAG_N 7
void p521v_diag(uint32_t (*now)(void), uint32_t out[P521V_DIAG_N]);
#endif

#endif
