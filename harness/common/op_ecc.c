/*
 * Elliptic-curve signatures (round 5): ECDSA over P-521 and over secp256k1 with mbedTLS,
 * and ECDSA and BIP340 Schnorr signatures over secp256k1 with libsecp256k1
 * (third_party/secp256k1, used unmodified). Compiled only when PQB_ECC is defined
 * (ESP-IDF: idf.py -DPQB_ECC=1).
 *
 * Keys and inputs follow the other modules: keygen run x uses the seed run_input(x);
 * signing and verification use the key from the seed run_input(0) and the message
 * run_input(x). The private key d comes from the seed as a big-endian integer:
 *   secp256k1  d = SHA-256(seed), rejected unless 1 <= d < n
 *   P-521      d = SHA-512(seed); always 1 <= d < n, since d < 2^512 < n
 * Every signature is over a digest of the message, computed untimed before the timed
 * section, as a wallet computes a transaction's signature hash before it signs:
 * SHA-512(message) for P-521 (the hash whose security strength matches the curve's), and
 * SHA-256(message) for secp256k1. (Signing the raw message as the digest would make the
 * digest of message 0 zero, which skips half of the work of ECDSA verification.)
 *
 * Ops, with the timed section in brackets:
 *   mbedtls_p521_keygen    [Q = d*G, mbedtls_ecp_mul]; output d (66 bytes) || Q
 *                          compressed (67 bytes)
 *   mbedtls_p521_sign      [mbedtls_ecdsa_sign_det_ext with SHA-512: ECDSA with RFC 6979
 *                          nonces, FIPS 186-5]; output r || s, 66 bytes each, big-endian.
 *                          Verified afterwards, untimed.
 *   mbedtls_p521_verify    [mbedtls_ecdsa_verify] on the signature the sign op makes for
 *                          the same message (made untimed, first); output r || s
 *   mbedtls_k1_keygen, mbedtls_k1_sign, mbedtls_k1_verify
 *                          the same over secp256k1, with RFC 6979 over SHA-256. Sizes: d
 *                          32 bytes, Q 33 bytes, r and s 32 bytes each. mbedTLS does not
 *                          normalize s, so about half the signatures have s > n/2.
 *   libsecp_keygen         [secp256k1_ec_pubkey_create]; output d (32) || Q compressed
 *                          (33), the same bytes as mbedtls_k1_keygen
 *   libsecp_ecdsa_sign     [secp256k1_ecdsa_sign with its default RFC 6979 nonce
 *                          function]; output the compact r || s, always with s <= n/2.
 *                          Verified afterwards, untimed.
 *   libsecp_ecdsa_verify   [secp256k1_ecdsa_verify] on that signature, parsed untimed
 *   libsecp_schnorr_sign   [secp256k1_schnorrsig_sign32, BIP340, aux_rand32 = 32 zero
 *                          bytes], signing the same 32-byte digest; output the 64-byte
 *                          signature. Verified afterwards, untimed.
 *   libsecp_schnorr_verify [secp256k1_schnorrsig_verify] on that signature, with the
 *                          x-only public key derived untimed
 *   openssl_p521_keygen, openssl_p521_sign, openssl_p521_verify,
 *   openssl_k1_keygen, openssl_k1_sign, openssl_k1_verify
 *                          Linux builds only (PQB_ECC_OPENSSL): the same ops through the
 *                          libcrypto the binary links (OpenSSL 3.2 or later): keygen
 *                          times EC_POINT_mul(), sign and verify time EVP_PKEY_sign() and
 *                          EVP_PKEY_verify() on the digest, with deterministic nonces
 *                          (nonce-type 1, RFC 6979). Outputs as for the mbedtls_ ops, so
 *                          the bytes are identical to theirs.
 *   own_p521_verify        [p521v_verify(), this harness's own variable-time ECDSA
 *                          verification for public data (ecc/p521_verify.c)] on the key,
 *                          digest, and signature of mbedtls_p521_verify, made untimed with
 *                          mbedTLS; output r || s. verified also needs the verifier to
 *                          reject the signature with one bit changed (untimed).
 *   own_p521_verify_dual   the same through p521v_verify_dual(), on two cores
 *                          (ecc/p521v_dual.c): u1 G on another core
 *   wolfssl_p521_keygen, wolfssl_p521_sign, wolfssl_p521_verify
 *                          builds with PQB_ECC_WOLFSSL only: the P-521 ops through
 *                          wolfSSL's single-precision code for the curve (configured
 *                          by ecc/pqb_wolfssl_settings.h; PQB_WOLF_SP picks the C or
 *                          assembly flavor). Keygen times wc_ecc_make_pub() (Q = d*G,
 *                          from the key imported untimed), sign times
 *                          wc_ecc_sign_hash_ex() with RFC 6979 nonces over SHA-512
 *                          (wc_ecc_set_deterministic_ex()), and verify times
 *                          wc_ecc_verify_hash_ex() on the signature the sign op makes.
 *                          Keys, digests, and outputs as for the mbedtls_ ops, so the
 *                          bytes are identical to theirs.
 *
 * Every output is deterministic, so scripts/check_ecc.py recomputes each one on the host
 * with OpenSSL (through Python's cryptography package) and the BIP340 algorithm.
 *
 * Safeguards stay at each library's default. mbedTLS randomizes point coordinates in
 * every scalar multiplication and blinds the scalar arithmetic in signing; its random
 * bytes come from an HMAC-DRBG (SHA-256) seeded per run from the run's input, untimed.
 * They do not change any output. libsecp256k1's context is created per run and
 * randomized with a fixed seed (untimed), as its API documentation recommends before
 * signing. wolfSSL is built with its default timing resistance (ECC_TIMING_RESISTANT and
 * TFM_TIMING_RESISTANT, as ./configure sets them); its random bytes would come from the
 * same kind of per-run HMAC-DRBG (pqb_wolf_rand_block()), but its SP code reads them in
 * signing only if an RFC 6979 nonce gives r = 0 or s = 0, and not at all in key
 * generation or verification.
 */
#include "common.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "mbedtls/ecdsa.h"
#include "mbedtls/ecp.h"
#include "mbedtls/hmac_drbg.h"
#include "mbedtls/md.h"
#include "mbedtls/sha256.h"
#include "mbedtls/sha512.h"
#include "mbedtls/version.h"

#include "secp256k1.h"
#include "secp256k1_extrakeys.h"
#include "secp256k1_schnorrsig.h"

#include "ecc/p521_verify.h"
#include "ecc/p521v_dual.h"

#if defined(PQB_P521_DUAL) || defined(PQB_P521_INV) || defined(PQB_P521_MUL) \
    || defined(PQB_P521_CSEL)
void pqb_p521_prepare(void); /* harness/esp-idf/main/x_s3_p521.c */
#endif

/* libsecp256k1 table settings, passed to op_ecc.c as well so they can be reported */
#ifndef PQB_SECP_WINDOW
#define PQB_SECP_WINDOW 15
#endif
#ifndef PQB_SECP_COMB_BLOCKS
#define PQB_SECP_COMB_BLOCKS 11
#endif
#ifndef PQB_SECP_COMB_TEETH
#define PQB_SECP_COMB_TEETH 6
#endif
#ifndef PQB_SECP_VERSION
#define PQB_SECP_VERSION "unknown"
#endif
/* PQB_SECP_ASM, when set, names the assembly libsecp256k1 was built with ("arm32": its
 * experimental field multiplication, USE_EXTERNAL_ASM); pqb_ecc_env() then adds a
 * secp_asm field. Builds without it print the line as before. */

/* ---- mbedTLS ---------------------------------------------------------------------- */

typedef struct {
    const char* name; /* "p521" or "k1" */
    mbedtls_ecp_group_id gid;
    size_t len;              /* bytes of a field element and of a scalar */
    mbedtls_md_type_t md;    /* the message digest, also RFC 6979's hash */
} mb_curve_t;

static const mb_curve_t MB_CURVES[] = {
    { "p521", MBEDTLS_ECP_DP_SECP521R1, 66, MBEDTLS_MD_SHA512 },
    { "k1", MBEDTLS_ECP_DP_SECP256K1, 32, MBEDTLS_MD_SHA256 },
};

/* The private key for a seed; 0 on success. */
static int mb_privkey(const mb_curve_t* c, const mbedtls_ecp_group* grp, const uint8_t seed[32],
                      mbedtls_mpi* d)
{
    uint8_t h[64];
    size_t hlen;
    if (c->gid == MBEDTLS_ECP_DP_SECP521R1) {
        mbedtls_sha512(seed, 32, h, 0);
        hlen = 64;
    } else {
        mbedtls_sha256(seed, 32, h, 0);
        hlen = 32;
    }
    if (mbedtls_mpi_read_binary(d, h, hlen)) {
        return -1;
    }
    if (mbedtls_mpi_cmp_int(d, 1) < 0 || mbedtls_mpi_cmp_mpi(d, &grp->N) >= 0) {
        fprintf(stderr, "op_ecc: seed gives an out-of-range key\n");
        return -1;
    }
    return 0;
}

/* The digest that is signed: SHA-512(message) for P-521, SHA-256(message) for
 * secp256k1. */
static size_t mb_digest(const mb_curve_t* c, const uint8_t msg[32], uint8_t out[64])
{
    if (c->md == MBEDTLS_MD_SHA512) {
        mbedtls_sha512(msg, 32, out, 0);
        return 64;
    }
    mbedtls_sha256(msg, 32, out, 0);
    return 32;
}

/* The blinding randomness: an HMAC-DRBG seeded from the run's input. */
static int mb_rng_seed(mbedtls_hmac_drbg_context* rng, uint32_t x)
{
    uint8_t seed[40];
    memcpy(seed, "pqb-rng:", 8);
    run_input(x, seed + 8);
    mbedtls_hmac_drbg_init(rng);
    return mbedtls_hmac_drbg_seed_buf(rng, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), seed,
                                      sizeof(seed));
}

/* Deterministic signature (untimed helper for the verify op); 0 on success. */
static int mb_sign(const mb_curve_t* c, mbedtls_ecp_group* grp, const mbedtls_mpi* d,
                   uint32_t x, mbedtls_mpi* r, mbedtls_mpi* s, mbedtls_hmac_drbg_context* rng)
{
    uint8_t msg[32], dig[64];
    run_input(x, msg);
    const size_t dlen = mb_digest(c, msg, dig);
    return mbedtls_ecdsa_sign_det_ext(grp, r, s, d, dig, dlen, c->md, mbedtls_hmac_drbg_random,
                                      rng);
}

static int run_mbedtls_op(const mb_curve_t* c, const char* kind, uint32_t x, op_result_t* r)
{
    mbedtls_ecp_group grp;
    mbedtls_mpi d, sr, ss;
    mbedtls_ecp_point Q;
    mbedtls_hmac_drbg_context rng;
    mbedtls_ecp_group_init(&grp);
    mbedtls_mpi_init(&d);
    mbedtls_mpi_init(&sr);
    mbedtls_mpi_init(&ss);
    mbedtls_ecp_point_init(&Q);
    int ret = -1;
    op_timer_t t;
    uint8_t seed[32];

    if (mbedtls_ecp_group_load(&grp, c->gid) || mb_rng_seed(&rng, x)) {
        goto out;
    }

    if (!strcmp(kind, "keygen")) {
        run_input(x, seed);
        if (mb_privkey(c, &grp, seed, &d)) {
            goto out_rng;
        }

        timer_start(&t);
        const int e = mbedtls_ecp_mul(&grp, &Q, &d, &grp.G, mbedtls_hmac_drbg_random, &rng);
        timer_stop(&t, r);

        const size_t out_len = c->len + 1 + c->len;
        uint8_t* out = malloc(out_len);
        size_t olen = 0;
        if (e || mbedtls_mpi_write_binary(&d, out, c->len)
            || mbedtls_ecp_point_write_binary(&grp, &Q, MBEDTLS_ECP_PF_COMPRESSED, &olen,
                                              out + c->len, 1 + c->len)
            || olen != 1 + c->len) {
            free(out);
            goto out_rng;
        }
        r->out = out;
        r->out_len = out_len;
        r->verified = -1; /* checked on the host (scripts/check_ecc.py) */
        ret = 1;
        goto out_rng;
    }

    /* sign and verify: the key from seed 0 */
    run_input(0, seed);
    if (mb_privkey(c, &grp, seed, &d)
        || mbedtls_ecp_mul(&grp, &Q, &d, &grp.G, mbedtls_hmac_drbg_random, &rng)) {
        goto out_rng;
    }
    uint8_t msg[32], dig[64];
    run_input(x, msg);
    const size_t dlen = mb_digest(c, msg, dig);

    if (!strcmp(kind, "sign")) {
#if defined(PQB_P521_DUAL) || defined(PQB_P521_INV) || defined(PQB_P521_MUL) \
    || defined(PQB_P521_CSEL)
        /* speed exploration, off by default: harness/esp-idf/main/x_s3_p521.c */
        if (c->gid == MBEDTLS_ECP_DP_SECP521R1) {
            pqb_p521_prepare();
        }
#endif
        timer_start(&t);
        const int e = mbedtls_ecdsa_sign_det_ext(&grp, &sr, &ss, &d, dig, dlen, c->md,
                                                 mbedtls_hmac_drbg_random, &rng);
        timer_stop(&t, r);
        if (e) {
            goto out_rng;
        }
        r->verified = mbedtls_ecdsa_verify(&grp, dig, dlen, &Q, &sr, &ss) == 0;
    } else {
        if (mb_sign(c, &grp, &d, x, &sr, &ss, &rng)) {
            goto out_rng;
        }

        timer_start(&t);
        const int e = mbedtls_ecdsa_verify(&grp, dig, dlen, &Q, &sr, &ss);
        timer_stop(&t, r);

        r->verified = e == 0;
    }
    uint8_t* out = malloc(2 * c->len);
    if (mbedtls_mpi_write_binary(&sr, out, c->len)
        || mbedtls_mpi_write_binary(&ss, out + c->len, c->len)) {
        free(out);
        goto out_rng;
    }
    r->out = out;
    r->out_len = 2 * c->len;
    ret = 1;

out_rng:
    mbedtls_hmac_drbg_free(&rng);
out:
    mbedtls_ecp_point_free(&Q);
    mbedtls_mpi_free(&ss);
    mbedtls_mpi_free(&sr);
    mbedtls_mpi_free(&d);
    mbedtls_ecp_group_free(&grp);
    return ret;
}

/* ---- This harness's own P-521 verification (ecc/p521_verify.c) -------------------- */

/*
 * own_p521_verify: the key, digest, and signature of mbedtls_p521_verify (made untimed
 * with mbedTLS), verified by p521v_verify() on one core, or by p521v_verify_dual() on two
 * (dual, own_p521_verify_dual). Afterwards, untimed, the same verifier must reject the
 * signature with one bit changed: of s for even x, of the digest for odd x. verified is 1
 * only if both answers are right. Output r || s, as the other verify ops.
 */
#if defined(P521V_DIAG) && defined(ESP_PLATFORM)
#include "esp_cpu.h"
static uint32_t diag_cycles(void)
{
    return (uint32_t)esp_cpu_get_cycle_count();
}
#endif

static int run_own_p521_verify(uint32_t x, op_result_t* r, int dual)
{
#if defined(P521V_DIAG) && defined(ESP_PLATFORM)
    static int diag_done;
    if (!diag_done) {
        uint32_t c[P521V_DIAG_N];
#ifdef P521V_HW_MUL
        p521v_hw_init();
#endif
        p521v_diag(diag_cycles, c);
        printf("#p521v,diag,mul=%lu,sqr=%lu,dbl=%lu,madd=%lu,add=%lu,fold=%lu,pair=%lu\n",
               (unsigned long)c[0], (unsigned long)c[1], (unsigned long)c[2],
               (unsigned long)c[3], (unsigned long)c[4], (unsigned long)c[5],
               (unsigned long)c[6]);
        diag_done = 1;
    }
#endif
    const mb_curve_t* c = &MB_CURVES[0];
    mbedtls_ecp_group grp;
    mbedtls_mpi d, sr, ss;
    mbedtls_ecp_point Q;
    mbedtls_hmac_drbg_context rng;
    mbedtls_ecp_group_init(&grp);
    mbedtls_mpi_init(&d);
    mbedtls_mpi_init(&sr);
    mbedtls_mpi_init(&ss);
    mbedtls_ecp_point_init(&Q);
    int ret = -1;
    op_timer_t t;
    uint8_t seed[32], msg[32], dig[64], qxy[1 + 2 * P521V_LEN], rs[2 * P521V_LEN];
    size_t olen = 0;

    if (mbedtls_ecp_group_load(&grp, c->gid) || mb_rng_seed(&rng, x)) {
        goto out;
    }
    run_input(0, seed);
    run_input(x, msg);
    const size_t dlen = mb_digest(c, msg, dig);
    if (mb_privkey(c, &grp, seed, &d)
        || mbedtls_ecp_mul(&grp, &Q, &d, &grp.G, mbedtls_hmac_drbg_random, &rng)
        || mb_sign(c, &grp, &d, x, &sr, &ss, &rng)
        || mbedtls_ecp_point_write_binary(&grp, &Q, MBEDTLS_ECP_PF_UNCOMPRESSED, &olen, qxy,
                                          sizeof(qxy))
        || olen != sizeof(qxy) || mbedtls_mpi_write_binary(&sr, rs, P521V_LEN)
        || mbedtls_mpi_write_binary(&ss, rs + P521V_LEN, P521V_LEN)) {
        goto out_rng;
    }

#ifdef P521V_HW_MUL
    p521v_hw_init(); /* the multiplier for this core */
#endif
    if (dual && p521v_dual_init() != 0) {
        printf("#error,own_p521_verify_dual: no worker on another core\n");
        goto out_rng;
    }
    int (*const verify)(const uint8_t*, const uint8_t*, size_t, const uint8_t*) =
        dual ? p521v_verify_dual : p521v_verify;
    timer_start(&t);
    const int valid = verify(qxy + 1, dig, dlen, rs);
    timer_stop(&t, r);

    if (x % 2 == 0) {
        rs[2 * P521V_LEN - 1 - (x / 2) % 60] ^= (uint8_t)(1u << (x % 8));
    } else {
        dig[(x / 2) % dlen] ^= (uint8_t)(1u << (x % 8));
    }
    const int rejected = verify(qxy + 1, dig, dlen, rs) == 0;
    r->verified = valid == 1 && rejected;

    uint8_t* out = malloc(2 * P521V_LEN);
    if (!out || mbedtls_mpi_write_binary(&sr, out, P521V_LEN)
        || mbedtls_mpi_write_binary(&ss, out + P521V_LEN, P521V_LEN)) {
        free(out);
        goto out_rng;
    }
    r->out = out;
    r->out_len = 2 * P521V_LEN;
    ret = 1;

out_rng:
    mbedtls_hmac_drbg_free(&rng);
out:
    mbedtls_ecp_point_free(&Q);
    mbedtls_mpi_free(&ss);
    mbedtls_mpi_free(&sr);
    mbedtls_mpi_free(&d);
    mbedtls_ecp_group_free(&grp);
    return ret;
}

/* ---- libsecp256k1 ----------------------------------------------------------------- */

static const uint8_t AUX_ZERO[32] = { 0 };

static secp256k1_context* secp_ctx_new(void)
{
    secp256k1_context* ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    uint8_t rseed[32];
    memset(rseed, 0x5a, sizeof(rseed));
    if (ctx && !secp256k1_context_randomize(ctx, rseed)) {
        secp256k1_context_destroy(ctx);
        return NULL;
    }
    return ctx;
}

static int secp_seckey(const secp256k1_context* ctx, uint32_t seed_x, uint8_t sk[32])
{
    uint8_t seed[32];
    run_input(seed_x, seed);
    mbedtls_sha256(seed, 32, sk, 0);
    if (!secp256k1_ec_seckey_verify(ctx, sk)) {
        fprintf(stderr, "op_ecc: seed gives an out-of-range key\n");
        return -1;
    }
    return 0;
}

static int run_secp_op(const char* kind, uint32_t x, op_result_t* r)
{
    secp256k1_context* ctx = secp_ctx_new();
    if (!ctx) {
        return -1;
    }
    int ret = -1;
    op_timer_t t;
    uint8_t sk[32], msg[32];
    secp256k1_pubkey pk;

    if (!strcmp(kind, "keygen")) {
        if (secp_seckey(ctx, x, sk)) {
            goto out;
        }

        timer_start(&t);
        const int ok = secp256k1_ec_pubkey_create(ctx, &pk, sk);
        timer_stop(&t, r);

        uint8_t* out = malloc(32 + 33);
        size_t olen = 33;
        memcpy(out, sk, 32);
        if (!ok || !secp256k1_ec_pubkey_serialize(ctx, out + 32, &olen, &pk,
                                                  SECP256K1_EC_COMPRESSED)) {
            free(out);
            goto out;
        }
        r->out = out;
        r->out_len = 32 + 33;
        r->verified = -1; /* checked on the host (scripts/check_ecc.py) */
        ret = 1;
        goto out;
    }

    if (secp_seckey(ctx, 0, sk) || !secp256k1_ec_pubkey_create(ctx, &pk, sk)) {
        goto out;
    }
    /* msg: the 32-byte digest SHA-256(run_input(x)), as in the mbedTLS secp256k1 ops */
    uint8_t in[32];
    run_input(x, in);
    mbedtls_sha256(in, 32, msg, 0);
    uint8_t* out = malloc(64);

    if (!strcmp(kind, "ecdsa_sign") || !strcmp(kind, "ecdsa_verify")) {
        secp256k1_ecdsa_signature sig;
        int ok;
        if (!strcmp(kind, "ecdsa_sign")) {
            timer_start(&t);
            ok = secp256k1_ecdsa_sign(ctx, &sig, msg, sk, NULL, NULL);
            timer_stop(&t, r);
            if (ok) {
                r->verified = secp256k1_ecdsa_verify(ctx, &sig, msg, &pk);
            }
        } else {
            ok = secp256k1_ecdsa_sign(ctx, &sig, msg, sk, NULL, NULL);
            if (ok) {
                timer_start(&t);
                const int v = secp256k1_ecdsa_verify(ctx, &sig, msg, &pk);
                timer_stop(&t, r);
                r->verified = v;
            }
        }
        if (!ok || !secp256k1_ecdsa_signature_serialize_compact(ctx, out, &sig)) {
            free(out);
            goto out;
        }
    } else if (!strcmp(kind, "schnorr_sign") || !strcmp(kind, "schnorr_verify")) {
        secp256k1_keypair kp;
        secp256k1_xonly_pubkey xpk;
        if (!secp256k1_keypair_create(ctx, &kp, sk)
            || !secp256k1_keypair_xonly_pub(ctx, &xpk, NULL, &kp)) {
            free(out);
            goto out;
        }
        int ok;
        if (!strcmp(kind, "schnorr_sign")) {
            timer_start(&t);
            ok = secp256k1_schnorrsig_sign32(ctx, out, msg, &kp, AUX_ZERO);
            timer_stop(&t, r);
            if (ok) {
                r->verified = secp256k1_schnorrsig_verify(ctx, out, msg, 32, &xpk);
            }
        } else {
            ok = secp256k1_schnorrsig_sign32(ctx, out, msg, &kp, AUX_ZERO);
            if (ok) {
                timer_start(&t);
                const int v = secp256k1_schnorrsig_verify(ctx, out, msg, 32, &xpk);
                timer_stop(&t, r);
                r->verified = v;
            }
        }
        if (!ok) {
            free(out);
            goto out;
        }
    } else {
        free(out);
        goto out;
    }
    r->out = out;
    r->out_len = 64;
    ret = 1;

out:
    secp256k1_context_destroy(ctx);
    return ret;
}

/* ---- OpenSSL (Linux builds) ------------------------------------------------------- */

#ifdef PQB_ECC_OPENSSL
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/param_build.h>

typedef struct {
    const char* name;  /* "p521" or "k1" */
    int nid;
    const char* group; /* OpenSSL group name */
    const char* md;    /* digest name for the nonce derivation */
    size_t len;
} os_curve_t;

static const os_curve_t OS_CURVES[] = {
    { "p521", NID_secp521r1, "secp521r1", "SHA512", 66 },
    { "k1", NID_secp256k1, "secp256k1", "SHA256", 32 },
};

/* d for a seed, as in mb_privkey() */
static BIGNUM* os_privkey(const os_curve_t* c, uint32_t seed_x)
{
    uint8_t seed[32], h[64];
    run_input(seed_x, seed);
    unsigned int hlen;
    if (!EVP_Digest(seed, 32, h, &hlen, c->len == 66 ? EVP_sha512() : EVP_sha256(), NULL)) {
        return NULL;
    }
    return BN_bin2bn(h, (int)hlen, NULL);
}

/* An EVP_PKEY holding d and Q = d*G (Q computed here, untimed). */
static EVP_PKEY* os_pkey(const os_curve_t* c, const EC_GROUP* g, const BIGNUM* d, BN_CTX* bctx)
{
    EVP_PKEY* pkey = NULL;
    EC_POINT* Q = EC_POINT_new(g);
    uint8_t pub[1 + 2 * 66];
    size_t publen = 0;
    OSSL_PARAM_BLD* bld = OSSL_PARAM_BLD_new();
    OSSL_PARAM* params = NULL;
    EVP_PKEY_CTX* kctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    if (Q && bld && kctx && EC_POINT_mul(g, Q, d, NULL, NULL, bctx)
        && (publen = EC_POINT_point2oct(g, Q, POINT_CONVERSION_UNCOMPRESSED, pub, sizeof(pub),
                                        bctx))
        && OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME, c->group, 0)
        && OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_PRIV_KEY, d)
        && OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY, pub, publen)
        && (params = OSSL_PARAM_BLD_to_param(bld)) && EVP_PKEY_fromdata_init(kctx) == 1) {
        if (EVP_PKEY_fromdata(kctx, &pkey, EVP_PKEY_KEYPAIR, params) != 1) {
            pkey = NULL;
        }
    }
    EVP_PKEY_CTX_free(kctx);
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(bld);
    EC_POINT_free(Q);
    return pkey;
}

/* A signing context (deterministic nonces) or a verification context, both with the
 * curve's digest set. */
static EVP_PKEY_CTX* os_ctx(const os_curve_t* c, EVP_PKEY* pkey, int sign)
{
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
    unsigned int nonce_type = 1;
    OSSL_PARAM p[3];
    p[0] = OSSL_PARAM_construct_utf8_string(OSSL_SIGNATURE_PARAM_DIGEST, (char*)c->md, 0);
    p[1] = sign ? OSSL_PARAM_construct_uint(OSSL_SIGNATURE_PARAM_NONCE_TYPE, &nonce_type)
                : OSSL_PARAM_construct_end();
    p[2] = OSSL_PARAM_construct_end();
    if (!ctx || (sign ? EVP_PKEY_sign_init(ctx) : EVP_PKEY_verify_init(ctx)) != 1
        || EVP_PKEY_CTX_set_params(ctx, p) != 1) {
        EVP_PKEY_CTX_free(ctx);
        return NULL;
    }
    return ctx;
}

/* DER signature to fixed-width r || s; 0 on success. */
static int os_der_to_rs(const os_curve_t* c, const uint8_t* der, size_t der_len, uint8_t* out)
{
    const unsigned char* p = der;
    ECDSA_SIG* es = d2i_ECDSA_SIG(NULL, &p, (long)der_len);
    if (!es) {
        return -1;
    }
    const BIGNUM *r, *s;
    ECDSA_SIG_get0(es, &r, &s);
    const int ok = BN_bn2binpad(r, out, (int)c->len) == (int)c->len
        && BN_bn2binpad(s, out + c->len, (int)c->len) == (int)c->len;
    ECDSA_SIG_free(es);
    return ok ? 0 : -1;
}

static int run_openssl_op(const os_curve_t* c, const char* kind, uint32_t x, op_result_t* r)
{
    int ret = -1;
    op_timer_t t;
    EC_GROUP* g = EC_GROUP_new_by_curve_name(c->nid);
    BN_CTX* bctx = BN_CTX_new();
    BIGNUM* d = NULL;
    EVP_PKEY* pkey = NULL;
    EVP_PKEY_CTX *sctx = NULL, *vctx = NULL;
    if (!g || !bctx) {
        goto out;
    }

    if (!strcmp(kind, "keygen")) {
        EC_POINT* Q = EC_POINT_new(g);
        d = os_privkey(c, x);
        if (!Q || !d) {
            EC_POINT_free(Q);
            goto out;
        }

        timer_start(&t);
        const int ok = EC_POINT_mul(g, Q, d, NULL, NULL, bctx);
        timer_stop(&t, r);

        uint8_t* out = malloc(c->len + 1 + c->len);
        if (!ok || BN_bn2binpad(d, out, (int)c->len) != (int)c->len
            || EC_POINT_point2oct(g, Q, POINT_CONVERSION_COMPRESSED, out + c->len, 1 + c->len,
                                  bctx)
                != 1 + c->len) {
            free(out);
            EC_POINT_free(Q);
            goto out;
        }
        EC_POINT_free(Q);
        r->out = out;
        r->out_len = c->len + 1 + c->len;
        r->verified = -1; /* checked on the host (scripts/check_ecc.py) */
        ret = 1;
        goto out;
    }

    d = os_privkey(c, 0);
    if (!d || !(pkey = os_pkey(c, g, d, bctx)) || !(sctx = os_ctx(c, pkey, 1))
        || !(vctx = os_ctx(c, pkey, 0))) {
        goto out;
    }
    uint8_t msg[32], dig[64], der[160];
    run_input(x, msg);
    unsigned int dlen;
    if (!EVP_Digest(msg, 32, dig, &dlen, c->len == 66 ? EVP_sha512() : EVP_sha256(), NULL)) {
        goto out;
    }
    size_t der_len = sizeof(der);

    if (!strcmp(kind, "sign")) {
        timer_start(&t);
        const int ok = EVP_PKEY_sign(sctx, der, &der_len, dig, dlen) == 1;
        timer_stop(&t, r);
        if (!ok) {
            goto out;
        }
        r->verified = EVP_PKEY_verify(vctx, der, der_len, dig, dlen) == 1;
    } else {
        if (EVP_PKEY_sign(sctx, der, &der_len, dig, dlen) != 1) {
            goto out;
        }

        timer_start(&t);
        const int v = EVP_PKEY_verify(vctx, der, der_len, dig, dlen);
        timer_stop(&t, r);

        r->verified = v == 1;
    }
    uint8_t* out = malloc(2 * c->len);
    if (os_der_to_rs(c, der, der_len, out)) {
        free(out);
        goto out;
    }
    r->out = out;
    r->out_len = 2 * c->len;
    ret = 1;

out:
    EVP_PKEY_CTX_free(vctx);
    EVP_PKEY_CTX_free(sctx);
    EVP_PKEY_free(pkey);
    BN_free(d);
    BN_CTX_free(bctx);
    EC_GROUP_free(g);
    return ret;
}
#endif /* PQB_ECC_OPENSSL */

/* ---- wolfSSL (PQB_ECC_WOLFSSL) ---------------------------------------------------- */

#ifdef PQB_ECC_WOLFSSL
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/version.h>
#include <wolfssl/wolfcrypt/ecc.h>
#include <wolfssl/wolfcrypt/random.h>

#define PQB_WOLF_STR_(x) #x
#define PQB_WOLF_STR(x) PQB_WOLF_STR_(x)

#define WOLF_LEN 66 /* bytes of a P-521 field element and of a scalar */

/* pqb_ecc_env(): the SP options of ecc/pqb_wolfssl_settings.h, after the flavor */
#ifdef WOLFSSL_SP_SMALL
#define WOLF_SMALL_TAG "-small"
#else
#define WOLF_SMALL_TAG ""
#endif
#ifdef WOLFSSL_SP_SMALL_STACK
#define WOLF_SMALL_STACK_TAG "-smallstack"
#else
#define WOLF_SMALL_STACK_TAG ""
#endif

/* The DRBG behind pqb_wolf_rand_block(), set for the length of one op */
static mbedtls_hmac_drbg_context* wolf_drbg;

/* wolfSSL's source of random bytes (CUSTOM_RAND_GENERATE_BLOCK); 0 on success */
int pqb_wolf_rand_block(unsigned char* out, unsigned int sz)
{
    while (wolf_drbg && sz) {
        const size_t n = sz < MBEDTLS_HMAC_DRBG_MAX_REQUEST ? sz : MBEDTLS_HMAC_DRBG_MAX_REQUEST;
        if (mbedtls_hmac_drbg_random(wolf_drbg, out, n)) {
            return -1;
        }
        out += n;
        sz -= (unsigned int)n;
    }
    return wolf_drbg ? 0 : -1;
}

/* key := d for the seed run_input(seed_x), as in mb_privkey(); wolfSSL checks
 * 1 <= d < n. 0 on success. */
static int wolf_import(ecc_key* key, uint32_t seed_x)
{
    uint8_t seed[32], h[64];
    run_input(seed_x, seed);
    mbedtls_sha512(seed, 32, h, 0);
    if (wc_ecc_import_private_key_ex(h, sizeof(h), NULL, 0, key, ECC_SECP521R1)) {
        fprintf(stderr, "op_ecc: wolfSSL rejected the key\n");
        return -1;
    }
    return 0;
}

static int run_wolfssl_op(const char* kind, uint32_t x, op_result_t* r)
{
    ecc_key key;
    WC_RNG rng;
    mp_int sr, ss;
    mbedtls_hmac_drbg_context drbg;
    int have_key = 0, have_rng = 0, have_rs = 0;
    int ret = -1;
    op_timer_t t;

    if (mb_rng_seed(&drbg, x)) {
        goto out;
    }
    wolf_drbg = &drbg;
    if (wc_ecc_init(&key)) {
        goto out;
    }
    have_key = 1;

    if (!strcmp(kind, "keygen")) {
        if (wolf_import(&key, x)) {
            goto out;
        }

        timer_start(&t);
        const int e = wc_ecc_make_pub(&key, NULL); /* Q cached in the key */
        timer_stop(&t, r);

        /* d || Q compressed: 0x02 or 0x03 by the parity of y, then x */
        uint8_t* out = malloc(WOLF_LEN + 1 + WOLF_LEN);
        uint8_t qy[WOLF_LEN];
        word32 dlen = WOLF_LEN, xlen = WOLF_LEN, ylen = WOLF_LEN;
        if (e
            || wc_ecc_export_private_raw(&key, out + WOLF_LEN + 1, &xlen, qy, &ylen, out,
                                         &dlen)
            || dlen != WOLF_LEN || xlen != WOLF_LEN || ylen != WOLF_LEN) {
            free(out);
            goto out;
        }
        out[WOLF_LEN] = 0x02 | (qy[WOLF_LEN - 1] & 1);
        r->out = out;
        r->out_len = WOLF_LEN + 1 + WOLF_LEN;
        r->verified = -1; /* checked on the host (scripts/check_ecc.py) */
        ret = 1;
        goto out;
    }

    /* sign and verify: the key from seed 0, with Q (untimed) for verification */
    if (wolf_import(&key, 0) || wc_ecc_make_pub(&key, NULL)
        || wc_ecc_set_deterministic_ex(&key, 1, WC_HASH_TYPE_SHA512)) {
        goto out;
    }
    if (wc_InitRng(&rng)) {
        goto out;
    }
    have_rng = 1;
    if (mp_init(&sr) || mp_init(&ss)) {
        goto out;
    }
    have_rs = 1;
    uint8_t msg[32], dig[64];
    run_input(x, msg);
    mbedtls_sha512(msg, 32, dig, 0);
    int valid = 0;

    if (!strcmp(kind, "sign")) {
        timer_start(&t);
        const int e = wc_ecc_sign_hash_ex(dig, sizeof(dig), &rng, &key, &sr, &ss);
        timer_stop(&t, r);
        if (e) {
            goto out;
        }
        r->verified = wc_ecc_verify_hash_ex(&sr, &ss, dig, sizeof(dig), &valid, &key) == 0
            && valid == 1;
    } else {
        if (wc_ecc_sign_hash_ex(dig, sizeof(dig), &rng, &key, &sr, &ss)) {
            goto out;
        }

        timer_start(&t);
        const int e = wc_ecc_verify_hash_ex(&sr, &ss, dig, sizeof(dig), &valid, &key);
        timer_stop(&t, r);

        r->verified = e == 0 && valid == 1;
    }
    uint8_t* out = malloc(2 * WOLF_LEN);
    if (mp_to_unsigned_bin_len(&sr, out, WOLF_LEN)
        || mp_to_unsigned_bin_len(&ss, out + WOLF_LEN, WOLF_LEN)) {
        free(out);
        goto out;
    }
    r->out = out;
    r->out_len = 2 * WOLF_LEN;
    ret = 1;

out:
    if (have_rs) {
        mp_clear(&sr);
        mp_clear(&ss);
    }
    if (have_rng) {
        wc_FreeRng(&rng);
    }
    if (have_key) {
        wc_ecc_free(&key);
    }
    wolf_drbg = NULL;
    mbedtls_hmac_drbg_free(&drbg);
    return ret;
}
#endif /* PQB_ECC_WOLFSSL */

/* ---- dispatch --------------------------------------------------------------------- */

int run_ecc_op(const char* op, uint32_t x, op_result_t* r)
{
    if (!strcmp(op, "own_p521_verify")) {
        return run_own_p521_verify(x, r, 0);
    }
    if (!strcmp(op, "own_p521_verify_dual")) {
        return run_own_p521_verify(x, r, 1);
    }
    if (!strncmp(op, "mbedtls_", 8)) {
        for (size_t i = 0; i < sizeof(MB_CURVES) / sizeof(MB_CURVES[0]); i++) {
            const mb_curve_t* c = &MB_CURVES[i];
            const size_t n = strlen(c->name);
            const char* rest = op + 8;
            if (strncmp(rest, c->name, n) || rest[n] != '_') {
                continue;
            }
            const char* kind = rest + n + 1;
            if (strcmp(kind, "keygen") && strcmp(kind, "sign") && strcmp(kind, "verify")) {
                return 0;
            }
            return run_mbedtls_op(c, kind, x, r);
        }
        return 0;
    }
    if (!strncmp(op, "libsecp_", 8)) {
        const char* kind = op + 8;
        if (strcmp(kind, "keygen") && strcmp(kind, "ecdsa_sign") && strcmp(kind, "ecdsa_verify")
            && strcmp(kind, "schnorr_sign") && strcmp(kind, "schnorr_verify")) {
            return 0;
        }
        return run_secp_op(kind, x, r);
    }
#ifdef PQB_ECC_OPENSSL
    if (!strncmp(op, "openssl_", 8)) {
        for (size_t i = 0; i < sizeof(OS_CURVES) / sizeof(OS_CURVES[0]); i++) {
            const os_curve_t* c = &OS_CURVES[i];
            const size_t n = strlen(c->name);
            const char* rest = op + 8;
            if (strncmp(rest, c->name, n) || rest[n] != '_') {
                continue;
            }
            const char* kind = rest + n + 1;
            if (strcmp(kind, "keygen") && strcmp(kind, "sign") && strcmp(kind, "verify")) {
                return 0;
            }
            return run_openssl_op(c, kind, x, r);
        }
    }
#endif
#ifdef PQB_ECC_WOLFSSL
    if (!strncmp(op, "wolfssl_p521_", 13)) {
        const char* kind = op + 13;
        if (strcmp(kind, "keygen") && strcmp(kind, "sign") && strcmp(kind, "verify")) {
            return 0;
        }
        return run_wolfssl_op(kind, x, r);
    }
#endif
    return 0;
}

void pqb_ecc_env(char* buf, size_t len)
{
    const int n = snprintf(
        buf, len,
        "mbedtls=%s,ecp_window=%d,ecp_fixed_point_optim=%d,ecp_nist_optim=%d,mbedtls_asm=%d,"
        "libsecp256k1=%s,ecmult_window=%d,comb_blocks=%d,comb_teeth=%d",
        MBEDTLS_VERSION_STRING, MBEDTLS_ECP_WINDOW_SIZE, MBEDTLS_ECP_FIXED_POINT_OPTIM,
#ifdef MBEDTLS_ECP_NIST_OPTIM
        1,
#else
        0,
#endif
#ifdef MBEDTLS_HAVE_ASM
        1,
#else
        0,
#endif
        PQB_SECP_VERSION, PQB_SECP_WINDOW, PQB_SECP_COMB_BLOCKS, PQB_SECP_COMB_TEETH);
    size_t used = n > 0 ? (size_t)n : len;
#ifdef PQB_ECC_OPENSSL
    if (used < len) {
        const int m = snprintf(buf + used, len - used, ",openssl=%s",
                               OpenSSL_version(OPENSSL_VERSION));
        used = m > 0 ? used + (size_t)m : len;
    }
#endif
#ifdef PQB_ECC_WOLFSSL
    if (used < len) {
        const int m = snprintf(buf + used, len - used, ",wolfssl=%s,wolf_sp=%s%s%s",
                               LIBWOLFSSL_VERSION_STRING, PQB_WOLF_STR(PQB_WOLF_SP),
                               WOLF_SMALL_TAG, WOLF_SMALL_STACK_TAG);
        used = m > 0 ? used + (size_t)m : len;
    }
#endif
#ifdef PQB_SECP_ASM
    if (used < len) {
        const int m = snprintf(buf + used, len - used, ",secp_asm=%s", PQB_SECP_ASM);
        used = m > 0 ? used + (size_t)m : len;
    }
#endif
    (void)used;
}
