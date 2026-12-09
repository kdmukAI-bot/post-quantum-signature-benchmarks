/*
 * wolfSSL v5.9.4 settings for the round-5 builds that add wolfSSL's ECDSA over P-521
 * (harness/linux ECC_WOLF=<flavor>; the ESP-IDF and Pico SDK builds can use the same
 * file): only what P-521 ECDSA needs, through wolfSSL's single-precision (SP) code for
 * the curve. No TLS, RSA, DH, ASN.1, filesystem, sockets, or threads, so the settings
 * also build on bare metal. wolfSSL reads its settings from a file named user_settings.h
 * when WOLFSSL_USER_SETTINGS is defined, so the builds compile op_ecc.c and the wolfSSL
 * sources with -DWOLFSSL_USER_SETTINGS and the include paths
 * harness/common/ecc/wolfssl_user (whose user_settings.h includes this file) and
 * third_party/wolfssl. op_ecc.c also needs -DPQB_ECC_WOLFSSL.
 *
 * Every build compiles these files of third_party/wolfssl/wolfcrypt/src: ecc.c, sp_int.c,
 * wolfmath.c, hmac.c, sha512.c, and random.c, plus the SP file that PQB_WOLF_SP selects:
 *   c32      sp_c32.c       portable C with 32-bit words (any target, including the
 *                           ESP32's Xtensa and RISC-V cores)
 *   c64      sp_c64.c       portable C with 64-bit words; needs a 128-bit integer type,
 *                           so 64-bit targets only
 *   arm32    sp_arm32.c     ARM (A32) inline assembly, compiled in ARM state;
 *                           WOLFSSL_ARM_ARCH follows the compiler's __ARM_ARCH unless the
 *                           build sets it, and below 7 the file avoids ARMv7 instructions
 *                           such as movw and ubfx, so it also serves the ARM1176 (ARMv6)
 *   cortexm  sp_cortexm.c   Thumb-2 inline assembly for Cortex-M (wolfSSL's settings.h
 *                           picks the UMAAL-free code when the core has no DSP extension)
 *   thumb    sp_armthumb.c  Thumb-1 inline assembly (Cortex-M0 and later)
 * PQB_WOLF_SMALL selects SP's smaller and slower code (WOLFSSL_SP_SMALL); without it the
 * builds use SP's default, faster code. PQB_WOLF_SMALL_STACK (WOLFSSL_SP_SMALL_STACK)
 * moves SP's large local tables to the heap: the fast c32 code otherwise needs about
 * 19 KB of stack in one function of verification, and the assembly flavors about 8 KB.
 *
 * Random bytes come from pqb_wolf_rand_block() in op_ecc.c (CUSTOM_RAND_GENERATE_BLOCK),
 * not from an operating-system source. Signing takes its nonce from RFC 6979
 * (WOLFSSL_ECDSA_DETERMINISTIC_K, with SHA-512 set per key by op_ecc.c), and the SP code
 * reads the generator only when a nonce gives r = 0 or s = 0, which does not happen in
 * practice, so the generator does not change any signature.
 *
 * Safeguards follow wolfSSL's default (./configure --enable-harden): ECC_TIMING_RESISTANT
 * and TFM_TIMING_RESISTANT. On Xtensa, wolfSSL's settings.h always prints a #warning from
 * the block that forces its small Curve25519, Ed25519, Curve448, and Ed448 code (none of
 * which these builds compile); the note there says Xtensa compilers have been seen to
 * turn constant-time C into code that is not constant-time.
 */
#ifndef PQB_WOLFSSL_SETTINGS_H
#define PQB_WOLFSSL_SETTINGS_H

/* ---- SP flavor ------------------------------------------------------------------- */

#ifndef PQB_WOLF_SP
#error "PQB_WOLF_SP must be one of c32, c64, arm32, cortexm, thumb"
#endif

#define PQB_WOLF_SP_ID_c32 1
#define PQB_WOLF_SP_ID_c64 2
#define PQB_WOLF_SP_ID_arm32 3
#define PQB_WOLF_SP_ID_cortexm 4
#define PQB_WOLF_SP_ID_thumb 5
#define PQB_WOLF_CAT_(a, b) a##b
#define PQB_WOLF_CAT(a, b) PQB_WOLF_CAT_(a, b)
#define PQB_WOLF_SP_ID PQB_WOLF_CAT(PQB_WOLF_SP_ID_, PQB_WOLF_SP)

#if PQB_WOLF_SP_ID == 1
#define SP_WORD_SIZE 32
#elif PQB_WOLF_SP_ID == 2
#ifndef __SIZEOF_INT128__
#error "PQB_WOLF_SP=c64 needs a compiler with a 128-bit integer type (64-bit targets)"
#endif
#define SP_WORD_SIZE 64
#define HAVE___UINT128_T 1 /* ./configure finds this; user settings must state it */
#elif PQB_WOLF_SP_ID == 3
#if !defined(__arm__) || defined(__thumb__)
#error "PQB_WOLF_SP=arm32 needs a 32-bit ARM target compiled in ARM (A32) state"
#endif
#define WOLFSSL_SP_ARM32_ASM
#if !defined(WOLFSSL_ARM_ARCH) && defined(__ARM_ARCH)
#define WOLFSSL_ARM_ARCH __ARM_ARCH
#endif
#elif PQB_WOLF_SP_ID == 4
#define WOLFSSL_SP_ARM_CORTEX_M_ASM
#elif PQB_WOLF_SP_ID == 5
#define WOLFSSL_SP_ARM_THUMB_ASM
#else
#error "PQB_WOLF_SP must be one of c32, c64, arm32, cortexm, thumb"
#endif

#ifdef PQB_WOLF_SMALL
#define WOLFSSL_SP_SMALL
#endif
#ifdef PQB_WOLF_SMALL_STACK
#define WOLFSSL_SP_SMALL_STACK
#endif

/* ---- platform: no operating-system services -------------------------------------- */

#define WOLFCRYPT_ONLY
#define SINGLE_THREADED
#define NO_FILESYSTEM
#define NO_WRITEV
#define WOLFSSL_NO_SOCK
#define NO_DEV_RANDOM
#define NO_ERROR_STRINGS
#define NO_WOLFSSL_MEMORY /* XMALLOC and XFREE are malloc() and free() */
#define WOLFSSL_IGNORE_FILE_WARN
/* op_ecc.c also includes OpenSSL's headers on Linux, so keep wolfSSL's old names out */
#define NO_OLD_WC_NAMES
#define NO_OLD_SHA_NAMES
#define NO_OLD_RNG_NAME
#define NO_OLD_SSL_NAMES
/* mp_init() and mp_to_unsigned_bin_len() for the r and s of wc_ecc_sign_hash_ex() */
#define WOLFSSL_PUBLIC_MP

/* ---- math: SP code only, P-521 only ---------------------------------------------- */

#define WOLFSSL_SP_MATH
#define WOLFSSL_HAVE_SP_ECC
#define WOLFSSL_SP_521
#define WOLFSSL_SP_NO_256

/* ---- ECC ------------------------------------------------------------------------- */

#define HAVE_ECC
#define ECC_USER_CURVES
#define HAVE_ECC521
#define NO_ECC256
#define ECC_TIMING_RESISTANT
#define TFM_TIMING_RESISTANT
#define WOLFSSL_ECDSA_DETERMINISTIC_K
#define NO_ECC_DHE
#define NO_ECC_CHECK_KEY

/* ---- hashes: SHA-512 only (RFC 6979's HMAC and the harness's digests) ------------- */

#define WOLFSSL_SHA512
#define WOLFSSL_NOSHA512_224
#define WOLFSSL_NOSHA512_256
#define NO_SHA256
#define NO_SHA
#define NO_MD5
#define NO_MD4

/* ---- random bytes: op_ecc.c ------------------------------------------------------ */

#define CUSTOM_RAND_GENERATE_BLOCK pqb_wolf_rand_block
int pqb_wolf_rand_block(unsigned char* out, unsigned int sz);

/* ---- everything else off --------------------------------------------------------- */

#define NO_ASN
#define NO_CERTS
#define NO_CODING
#define WOLFSSL_NO_PEM
#define NO_RSA
#define NO_DH
#define NO_DSA
#define NO_AES
#define NO_AES_CBC
#define NO_DES3
#define NO_RC4
#define NO_PWDBASED
#define NO_PKCS12
#define NO_PKCS8
#define NO_SIG_WRAPPER
#define NO_PSK
#define NO_SESSION_CACHE

#endif
