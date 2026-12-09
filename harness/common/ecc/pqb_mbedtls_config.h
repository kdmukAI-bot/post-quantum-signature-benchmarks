/*
 * mbedTLS v3.6.6 configuration for the round-5 Linux and RP2350 builds (harness/linux
 * ECC=1, harness/pico PQB_ECC=1): only what ECDSA over P-521 and secp256k1 needs, with
 * the elliptic-curve settings ESP-IDF ships by default (fast NIST reduction on,
 * fixed-point tables off, window size 4). The builds add, for level-3 candidates:
 *   PQB_MBEDTLS_ASM     mbedTLS's inline assembly for big-number multiplication
 *                       (MBEDTLS_HAVE_ASM; UMAAL on the Pi Zero and the Cortex-M33)
 *   PQB_MBEDTLS_FIXED   the built-in precomputed tables for multiples of the base point
 *   PQB_MBEDTLS_WINDOW  MBEDTLS_ECP_WINDOW_SIZE (default 4). It only caps the comb width
 *                       mbedTLS picks (ecp_pick_window_size(): 5 for P-521 and 4 for
 *                       secp256k1, one more for the base point without fixed tables), so
 *                       6 removes the cap.
 */
#ifndef PQB_MBEDTLS_CONFIG_H
#define PQB_MBEDTLS_CONFIG_H

#define MBEDTLS_BIGNUM_C
#define MBEDTLS_ECP_C
#define MBEDTLS_ECDSA_C
#define MBEDTLS_ECDSA_DETERMINISTIC
#define MBEDTLS_HMAC_DRBG_C
#define MBEDTLS_MD_C
#define MBEDTLS_SHA256_C
#define MBEDTLS_SHA512_C
#define MBEDTLS_ASN1_PARSE_C
#define MBEDTLS_ASN1_WRITE_C

#define MBEDTLS_ECP_DP_SECP521R1_ENABLED
#define MBEDTLS_ECP_DP_SECP256K1_ENABLED
#define MBEDTLS_ECP_NIST_OPTIM

#ifdef PQB_MBEDTLS_ASM
#define MBEDTLS_HAVE_ASM
#endif

#ifdef PQB_MBEDTLS_WINDOW
#define MBEDTLS_ECP_WINDOW_SIZE PQB_MBEDTLS_WINDOW
#endif

#ifdef PQB_MBEDTLS_FIXED
#define MBEDTLS_ECP_FIXED_POINT_OPTIM 1
#else
#define MBEDTLS_ECP_FIXED_POINT_OPTIM 0
#endif

#endif
