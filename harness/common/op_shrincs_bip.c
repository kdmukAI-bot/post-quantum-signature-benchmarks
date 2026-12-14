/*
 * Round 6: the SHRINCS draft (https://github.com/SHRINCS/shrincs-bip at e03720b), in
 * builds with PQB_SBIP defined. Not to be confused with op_shrincs.c, which times the
 * earlier design in Blockstream's Jade fork.
 *
 * The stateful path is this benchmark's own code (shrincs_bip/shrincs_sf.c). The
 * stateless path and the stateless root are slhdsa-c with the draft's parameters, as in
 * op_slh.c's sphincs40 ops.
 *
 * Ops, for a stateful tree T of u31, u255 (unbalanced, with its depth), b8, b10, or b12
 * (balanced):
 *   sbip_keygen_T   shrincs_keygen(): both roots, without keeping the tree's nodes.
 *                   Output: the 82-byte secret key
 *   sbip_tree_T     the stateful tree alone, keeping every node below the root in memory.
 *                   Output: the root and the nodes
 *   sbip_sign_T     stateful signing that computes the authentication path again
 *   sbip_signk_T    stateful signing with the tree's nodes kept in memory
 *   sbip_verify_T   verification of the same signatures
 *   sbip_verify_first, sbip_verify_last
 *                   verification for u255's first and last state counters: the smallest
 *                   and the largest stateful signature
 *   sbip_sign_sl, sbip_verify_sl
 *                   the stateless path in the draft's own format: an indicator byte, then
 *                   an SLH-DSA signature over the stateful root (of u255) and the message
 *
 * Inputs: key generation takes run_input(x) through SHA-512, as op_slh.c does. Signing
 * uses one key, with the three seeds of op_slh.c's sphincs40 key, and run x signs the
 * 32-byte message run_input(x) with state counter 101 * x modulo the number of leaves, so
 * the runs are spread over the tree and no counter repeats within min(leaves, n) runs. A
 * real signer never reuses a counter for another message; this key exists only for
 * timing.
 *
 * The signing key's root, and for sbip_signk_T its nodes, are computed untimed on the
 * first run that needs them and kept for the next runs.
 */
#include "common.h"

#include <mbedtls/sha512.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "shrincs_bip/shrincs_sf.h"
#include "slh_dsa/slh_dsa.h"
#include "slh_dsa/slh_param.h"

#define N SSF_N
#define SECKEY_LEN 82 /* sk_seed, sk_prf, pk_seed, sl_root, shape, depth, sf_root */
#define STATELESS_INDICATOR 0xff

static const char* const SL_KEY_HEX =
    "e39c0e870f7e0270c5e8bc4ecb8447f59acf02c625e6da1e2018140412e2c8d6"
    "9fc70fec2531104d439e8409a144308e99a230a89e6ccc8fd40855d7f519029d";

typedef struct {
    const char* name;
    uint8_t shape;
    uint8_t depth;
} tree_type_t;

static const tree_type_t TYPES[] = {
    { "u31", SSF_UNBALANCED, 31 }, { "u255", SSF_UNBALANCED, 255 },
    { "b8", SSF_BALANCED, 8 },     { "b10", SSF_BALANCED, 10 },
    { "b12", SSF_BALANCED, 12 },
};

/* The signing key: its stateful tree, and what has been computed of it so far */
static struct {
    const tree_type_t* type;
    ssf_tree_t tree;
    uint8_t sl_key[4 * N];
    uint8_t sf_root[N];
    uint8_t* nodes;
} s_key;

static const tree_type_t* find_type(const char* name)
{
    for (size_t i = 0; i < sizeof(TYPES) / sizeof(TYPES[0]); i++) {
        if (!strcmp(TYPES[i].name, name)) {
            return &TYPES[i];
        }
    }
    return NULL;
}

static void noop_progress(uint16_t current, void* userdata)
{
    (void)current;
    (void)userdata;
}

#if defined(PQB_SBIP_SL_SPEED) && defined(PQB_SLH_HOOK)
/* PQB_SBIP_SL_SPEED (off by default; harness/pico's speed exploration): the stateless
 * path gets op_slh.c's speed options. With PQB_SLH_HOOK, the board's hash functions
 * replace slhdsa-c's in the parameter set; with PQB_TOP_LEAVES, see sl_top_leaves(). */
void pqb_slh_hook(slh_param_t* prm);
#endif

static void get_params(slh_param_t* prm)
{
    memcpy(prm, &slh_dsa_sha2_128s, sizeof(*prm));
    prm->alg_id = "SHRINCS-stateless";
    prm->h = 45;
    prm->d = 5;
    prm->hp = 9;
    prm->a = 13;
    prm->k = 10;
    prm->lg_w = 4;
    prm->m = 24; /* ceil(130 / 8) + ceil(36 / 8) + ceil(9 / 8) */
#if defined(PQB_SBIP_SL_SPEED) && defined(PQB_SLH_HOOK)
    pqb_slh_hook(prm);
#endif
}

/* Makes s_key the signing key with this tree, with the nodes in memory only if asked. The
 * kept nodes of another op are freed, so the memory columns do not count them. */
static int load_key(const tree_type_t* type, int keep_nodes)
{
    const int same = s_key.type == type;
    if (!same || !keep_nodes) {
        free(s_key.nodes);
        s_key.nodes = NULL;
    }
    if (same && (s_key.nodes || !keep_nodes)) {
        return 1;
    }
    hex_to_bytes(SL_KEY_HEX, s_key.sl_key, sizeof(s_key.sl_key));
    s_key.type = NULL;
    pqb_core_begin();
    ssf_init(&s_key.tree, s_key.sl_key + 2 * N, s_key.sl_key, type->shape, type->depth);
    pqb_core_end();
    if (keep_nodes) {
        s_key.nodes = malloc(ssf_nodes_size(&s_key.tree));
        if (!s_key.nodes) {
            fprintf(stderr, "no memory for the nodes of %s\n", type->name);
            return 0;
        }
    }
    pqb_core_begin();
    ssf_root(&s_key.tree, s_key.nodes, s_key.sf_root);
    pqb_core_end();
    s_key.type = type;
    return 1;
}

static void get_pubkey(uint8_t pubkey[3 * N])
{
    memcpy(pubkey, s_key.sl_key + 2 * N, 2 * N);
    memcpy(pubkey + 2 * N, s_key.sf_root, N);
}

static size_t sign_stateful(uint32_t ctr, const uint8_t msg[32], uint8_t* sig, uint16_t* grind)
{
    const uint8_t* k = s_key.sl_key;
    return ssf_sign(&s_key.tree, k + N, k + 2 * N, k + 3 * N, s_key.sf_root, ctr, s_key.nodes,
                    msg, 32, sig, grind);
}

static int run_keygen(const tree_type_t* type, uint32_t x, op_result_t* r)
{
    uint8_t in[32], seeds[64], pk[2 * N];
    slh_param_t prm;
    ssf_tree_t tree;
    uint8_t* sk = malloc(SECKEY_LEN);
    if (!sk) {
        return -1;
    }
    run_input(x, in);
    mbedtls_sha512(in, 32, seeds, 0);
    get_params(&prm);
    op_timer_t t;

    timer_start(&t);
    pqb_core_begin();
    slh_keygen_internal(sk, pk, seeds, seeds + N, seeds + 2 * N, &prm, NULL);
    ssf_init(&tree, seeds + 2 * N, seeds, type->shape, type->depth);
    ssf_root(&tree, NULL, sk + 4 * N + 2);
    pqb_core_end();
    timer_stop(&t, r);

    sk[4 * N] = type->shape;
    sk[4 * N + 1] = type->depth;
    r->out = sk;
    r->out_len = SECKEY_LEN;
    r->verified = -1;
    return 1;
}

static int run_tree(const tree_type_t* type, uint32_t x, op_result_t* r)
{
    uint8_t in[32], seeds[64];
    ssf_tree_t tree;
    run_input(x, in);
    mbedtls_sha512(in, 32, seeds, 0);
    tree.shape = type->shape;
    tree.depth = type->depth;
    r->out_len = N + ssf_nodes_size(&tree);
    r->out = malloc(r->out_len);
    if (!r->out) {
        fprintf(stderr, "no memory for the nodes of %s\n", type->name);
        return -1;
    }
    op_timer_t t;

    timer_start(&t);
    pqb_core_begin();
    ssf_init(&tree, seeds + 2 * N, seeds, type->shape, type->depth);
    ssf_root(&tree, r->out + N, r->out);
    pqb_core_end();
    timer_stop(&t, r);
    r->verified = -1;
    return 1;
}

static int run_sign(const tree_type_t* type, int keep_nodes, uint32_t x, op_result_t* r)
{
    uint8_t msg[32], pubkey[3 * N];
    uint16_t grind = 0;
    if (!load_key(type, keep_nodes)) {
        return -1;
    }
    r->out = malloc(SSF_SIG_MAX);
    if (!r->out) {
        return -1;
    }
    run_input(x, msg);
    const uint32_t ctr = 101 * x % ssf_leaves(&s_key.tree);
    op_timer_t t;

    timer_start(&t);
    pqb_core_begin();
    r->out_len = sign_stateful(ctr, msg, r->out, &grind);
    pqb_core_end();
    timer_stop(&t, r);

    get_pubkey(pubkey);
    pqb_core_begin();
    r->verified = ssf_verify(pubkey, msg, sizeof(msg), r->out, r->out_len);
    pqb_core_end();
    snprintf(r->grind, sizeof(r->grind), "wots=%u", (unsigned)grind);
    return 1;
}

/* ctr < 0: the counter of run x */
static int run_verify(const tree_type_t* type, long ctr, uint32_t x, op_result_t* r)
{
    uint8_t msg[32], pubkey[3 * N];
    uint16_t grind = 0;
    if (!load_key(type, 1)) {
        return -1;
    }
    r->out = malloc(SSF_SIG_MAX);
    if (!r->out) {
        return -1;
    }
    run_input(x, msg);
    pqb_core_begin();
    r->out_len = sign_stateful(ctr < 0 ? 101 * x % ssf_leaves(&s_key.tree) : (uint32_t)ctr, msg,
                               r->out, &grind);
    pqb_core_end();
    get_pubkey(pubkey);
    op_timer_t t;

    timer_start(&t);
    pqb_core_begin();
    r->verified = ssf_verify(pubkey, msg, sizeof(msg), r->out, r->out_len);
    pqb_core_end();
    timer_stop(&t, r);

    msg[0] ^= 1; /* untimed: another message must fail */
    pqb_core_begin();
    r->verified &= !ssf_verify(pubkey, msg, sizeof(msg), r->out, r->out_len);
    pqb_core_end();
    return 1;
}

#if defined(PQB_SBIP_SL_SPEED) && defined(PQB_TOP_LEAVES)
/* The top layer's leaves of the signing key's stateless part, as op_slh.c's
 * top_leaves_for(): (1 << hp) * n bytes (8 KB), computed once, untimed, with a check that
 * key generation gives the key's PK.root. Signatures are the same bytes as without. */
static const uint8_t* sl_top_leaves(const slh_param_t* prm)
{
    static uint8_t* leaves;
    if (!leaves) {
        uint8_t sk_out[4 * N], pk_out[2 * N];
        const uint8_t* k = s_key.sl_key;
        uint8_t* l = malloc(N << prm->hp);
        if (!l) {
            return NULL;
        }
        pqb_untimed_begin();
        slh_keygen_internal(sk_out, pk_out, k, k + N, k + 2 * N, prm, l);
        pqb_untimed_end();
        if (memcmp(pk_out + N, k + 3 * N, N)) {
            free(l);
            return NULL;
        }
        leaves = l;
    }
    return leaves;
}
#endif

static int run_stateless(int is_sign, uint32_t x, op_result_t* r)
{
    slh_param_t prm;
    uint8_t bound[N + 32]; /* the stateful root, then the message */
    if (!load_key(find_type("u255"), 0)) {
        return -1;
    }
    get_params(&prm);
    const uint8_t* top_leaves = NULL;
#if defined(PQB_SBIP_SL_SPEED) && defined(PQB_TOP_LEAVES)
    top_leaves = sl_top_leaves(&prm);
    if (!top_leaves) {
        return -1;
    }
#endif
    const uint8_t* pk = s_key.sl_key + 2 * N;
    const size_t slh_len = slh_sig_sz(&prm);
    r->out_len = 1 + slh_len;
    r->out = malloc(r->out_len);
    if (!r->out) {
        return -1;
    }
    memcpy(bound, s_key.sf_root, N);
    run_input(x, bound + N);
    op_result_t ignored;
    op_timer_t t;

    timer_start(&t);
    pqb_core_begin();
    r->out[0] = STATELESS_INDICATOR;
    const size_t written = slh_sign(r->out + 1, bound, sizeof(bound), NULL, 0, s_key.sl_key,
                                    NULL, &prm, noop_progress, NULL, top_leaves);
    pqb_core_end();
    timer_stop(&t, is_sign ? r : &ignored);

    timer_start(&t);
    pqb_core_begin();
    const int ok = slh_verify(bound, sizeof(bound), r->out + 1, slh_len, NULL, 0, pk, &prm);
    pqb_core_end();
    timer_stop(&t, is_sign ? &ignored : r);
    r->verified = written == slh_len && ok;
    return 1;
}

int run_sbip_op(const char* op, uint32_t x, op_result_t* r)
{
    if (strncmp(op, "sbip_", 5)) {
        return 0;
    }
    op += 5;
    if (!strcmp(op, "sign_sl") || !strcmp(op, "verify_sl")) {
        return run_stateless(op[0] == 's', x, r);
    }
    if (!strcmp(op, "verify_first")) {
        return run_verify(find_type("u255"), 0, x, r);
    }
    if (!strcmp(op, "verify_last")) {
        return run_verify(find_type("u255"), 255, x, r);
    }
    const char* name = strchr(op, '_');
    const tree_type_t* type = name ? find_type(name + 1) : NULL;
    if (!type) {
        return 0;
    }
    if (!strncmp(op, "keygen_", 7)) {
        return run_keygen(type, x, r);
    }
    if (!strncmp(op, "tree_", 5)) {
        return run_tree(type, x, r);
    }
    if (!strncmp(op, "sign_", 5)) {
        return run_sign(type, 0, x, r);
    }
    if (!strncmp(op, "signk_", 6)) {
        return run_sign(type, 1, x, r);
    }
    if (!strncmp(op, "verify_", 7)) {
        return run_verify(type, -1, x, r);
    }
    return 0;
}
