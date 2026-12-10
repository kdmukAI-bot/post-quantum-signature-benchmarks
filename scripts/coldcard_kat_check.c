/*
 * Does Coinkite's COLDCARD benchmark (Coldcard/firmware pull request #882) compute the
 * same keys and signatures as Blockstream's Jade code, which this benchmark times?
 *
 * The pull request lists, for each of its five schemes, the public key and the SHA-256 of
 * the signature for one test input (KATS in shared/pq_bench.py at commit 10bb8b96: the
 * seed 00 01 ... 1f, the message "abc", the key's first signature). This makes the same
 * keys and signatures with Jade's code, as the host build copies it, and compares them.
 *
 * The seeds are the first 48 bytes of SHA-512(seed), as in Jade. The pull request's
 * SHRINCS keys hold the stateful tree only, with zeros in place of the stateless root, so
 * the SHRINCS key is put together here instead of by shrincs_restore().
 *
 * Build and run (from the repository root), once for each SHRINCS variant:
 *   make -C harness/linux
 *   G=harness/linux/build/r2-host-shrincsB-openssl/src; H=harness/linux/shim
 *   mkdir -p build/coldcard
 *   for V in B L; do
 *     cc -O2 -std=gnu17 -w -DSHRINCS_$V -I$H -I$G scripts/coldcard_kat_check.c \
 *        $G/shrincs/*.c $G/slh_dsa/*.c $(ls $G/xmss/*.c | grep -v xmss_core_fast) \
 *        $H/sha256_compress_openssl.c $H/mbedtls_shim.c -lcrypto -o build/coldcard/kat$V
 *     build/coldcard/kat$V
 *   done
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <mbedtls/sha512.h>

#include "shrincs/hash.h"
#include "shrincs/shrincs.h"
#include "shrincs/uxmss.h"
#include "slh_dsa/slh_dsa.h"
#include "slh_dsa/slh_param.h"
#include "xmss/params.h"
#include "xmss/xmss_core.h"

/* OpenSSL's one-shot SHA-256. Its header also defines SHA256_CTX, which Jade's
 * shrincs/hash.h defines differently, so the function is declared here instead. */
unsigned char* SHA256(const unsigned char* data, size_t len, unsigned char* digest);

#define XMSS_OID 0x000000ff

static const uint8_t* const MSG = (const uint8_t*)"abc";
static const size_t MSG_LEN = 3;
static int failures = 0;

static void progress16(uint16_t current, void* userdata)
{
    (void)current;
    (void)userdata;
}

static void progress32(uint32_t current, uint32_t total, void* userdata)
{
    (void)current;
    (void)total;
    (void)userdata;
}

static int equals_hex(const uint8_t* bytes, size_t len, const char* hex)
{
    char pair[3];
    if (strlen(hex) != 2 * len) {
        return 0;
    }
    for (size_t i = 0; i < len; i++) {
        snprintf(pair, sizeof(pair), "%02x", bytes[i]);
        if (memcmp(pair, hex + 2 * i, 2)) {
            return 0;
        }
    }
    return 1;
}

static void compare(const char* name, const uint8_t* pk, size_t pk_len, const char* want_pk,
                    const uint8_t* sig, size_t sig_len, size_t want_len, const char* want_sig)
{
    uint8_t digest[32];
    SHA256(sig, sig_len, digest);
    const int ok = equals_hex(pk, pk_len, want_pk) && sig_len == want_len
        && equals_hex(digest, sizeof(digest), want_sig);
    printf("%s  %s (%zu-byte signature)\n", ok ? "match   " : "MISMATCH", name, sig_len);
    failures += !ok;
}

static void check_slh(const uint8_t* seeds, int standard)
{
    slh_param_t prm = slh_dsa_sha2_128s;
    if (!standard) {
        /* Blockstream's SPHINCS+ 2^40, as in harness/common/op_slh.c */
        prm.h = 45;
        prm.d = 5;
        prm.hp = 9;
        prm.a = 13;
        prm.k = 10;
        prm.lg_w = 4;
    }
    uint8_t sk[64], pk[32];
    uint8_t* leaves = malloc(prm.n + (prm.n << prm.hp));
    const size_t sig_len = slh_sig_sz(&prm);
    uint8_t* sig = malloc(sig_len);
    slh_keygen_internal(sk, pk, seeds, seeds + 16, seeds + 32, &prm, leaves + prm.n);
    const size_t written =
        slh_sign(sig, MSG, MSG_LEN, NULL, 0, sk, NULL, &prm, progress16, NULL, NULL);
    if (standard) {
        compare("SLH-DSA-SHA2-128s", pk, sizeof(pk),
                "a9d71862a3e5746b571be3d187b0041057973f774c8375a324f25aedd76cfda4",
                sig, written, 7856,
                "713651365c9654f04bb1f096b6358a47180eeb037f5318ea6ca2c70e41ab3959");
    } else {
        compare("SPHINCS+ 2^40", pk, sizeof(pk),
                "a9d71862a3e5746b571be3d187b004106bed6b8ebbe70ed6efab5be956ea316c",
                sig, written, 5776,
                "b28e0dfeada432a3d99928a4993ff6f29d639fae85afa8eed16d0a37f9527fb2");
    }
    free(sig);
    free(leaves);
}

static void check_xmss(const uint8_t* seeds)
{
    xmss_params xp;
    if (xmss_parse_oid(&xp, XMSS_OID)) {
        printf("MISMATCH  XMSS 2^10: parameter set not found\n");
        failures++;
        return;
    }
    uint8_t seed[64];
    memcpy(seed, seeds, sizeof(seed));
    uint8_t* sk = malloc(xp.sk_bytes);
    uint8_t* pk = calloc(1, 4 + xp.pk_bytes); /* the 4-byte OID, then the key */
    uint8_t* sm = malloc(xp.sig_bytes + MSG_LEN);
    unsigned long long smlen = 0;
    pk[3] = XMSS_OID;
    xmssmt_core_seed_keypair(&xp, pk + 4, sk, seed, progress32, NULL);
    xmss_core_sign(&xp, sk, sm, &smlen, MSG, MSG_LEN, progress32, NULL);
    compare("XMSS 2^10", pk, 4 + xp.pk_bytes,
            "000000ffc6c032f1b6f26395698d8ebc20931bf3a9d71862a3e5746b571be3d187b00410",
            sm, (size_t)smlen - MSG_LEN, 696,
            "2c66bb3718db5b37f66ffbc59cf849155366c223bbcc7878705949651e2320fb");
    free(sm);
    free(pk);
    free(sk);
}

static void check_shrincs(const uint8_t* seeds)
{
    SecretKey sk;
    memcpy(sk.seed, seeds, N);
    memcpy(sk.prf, seeds + N, N);
    memcpy(sk.pk.seed, seeds + 2 * N, N);
    memset(sk.sl, 0, N);

    uint8_t adrs[32] = { 0 };
    SHA256_CTX base, ctx;
    mbedtls_sha256_init(&base);
    sha256_add_to_ctx(&base, sk.pk.seed, N);
    sha256_add_to_ctx(&base, adrs, 32);
    sha256_add_to_ctx(&base, adrs, 16);
    uxmss_root(sk.seed, &base, adrs, sk.sf, NULL);

    setLayerAddress(adrs, 0);
    setTreeAddress(adrs, 0, 0);
    setTypeAndClear(adrs, ROOT);
    mbedtls_sha256_init(&ctx);
    mbedtls_sha256_clone(&ctx, &base);
    sha256_add_to_ctx(&ctx, adrs, 32);
    sha256_add_to_ctx(&ctx, sk.sf, N);
    sha256_add_to_ctx(&ctx, sk.sl, N);
    sha256_finalize(&ctx, sk.pk.root);

    uint8_t pk[2 * N];
    memcpy(pk, sk.pk.seed, N);
    memcpy(pk + N, sk.pk.root, N);

    State state = { 0 };
    state.valid = 1;
    const size_t sig_len = N + WOTS_SIGN_LEN + N;
    uint8_t* sig = malloc(sig_len);
#ifdef SHRINCS_B
    shrincs_sign_stateful(MSG, MSG_LEN, &sk, &state, 2040, sig, progress16, NULL, NULL);
    compare("SHRINCS-B, stateful", pk, sizeof(pk),
            "a9d71862a3e5746b571be3d187b004102c0b1e2605b2aa55b70984ed7884e429",
            sig, sig_len, 324,
            "2e463a1cf7223fc3c82f0286e812cdc9407d44f4fe3d864f7cd21dfc98c193b4");
#else
    shrincs_sign_stateful(MSG, MSG_LEN, &sk, &state, 96, sig, progress16, NULL, NULL);
    compare("SHRINCS-L, stateful, swn=96", pk, sizeof(pk),
            "a9d71862a3e5746b571be3d187b0041021d36305852d53f072a05b4409259c60",
            sig, sig_len, 1092,
            "fb34bb09681cd15986d1fc047f83f7921a6897a8ff2cfdb172de6e72860040ac");
#endif
    free(sig);
}

int main(void)
{
    uint8_t seed[32], seeds[64];
    for (int i = 0; i < 32; i++) {
        seed[i] = (uint8_t)i;
    }
    mbedtls_sha512(seed, sizeof(seed), seeds, 0);
#ifdef SHRINCS_B
    check_slh(seeds, 1);
    check_slh(seeds, 0);
    check_xmss(seeds);
#endif
    check_shrincs(seeds);
    return failures ? 1 : 0;
}
