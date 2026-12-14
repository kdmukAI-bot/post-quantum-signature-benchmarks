/*
 * The stateful path of the SHRINCS draft (https://github.com/SHRINCS/shrincs-bip at
 * e03720b): WOTS+C one-time signatures (32 chains of 16 steps) at the leaves of an FXMSS
 * tree, SHA-256 truncated to 16 bytes, with an empty context string.
 *
 * Written for this benchmark from the draft's text and reference code, for timing only:
 * it keeps no state, erases no secrets, and leaves every other safeguard to the caller.
 * It hashes through slhdsa-c's sha2_256_compress(), so each build's SHA-256 code
 * (portable C, a platform library, or a chip's SHA unit) serves it as it serves the
 * stateless path.
 *
 * Names follow the draft: a tree has a shape (unbalanced or balanced) and a depth, and a
 * node is addressed by its height (255 minus its depth below the root) and its index from
 * the left in its layer.
 */
#ifndef PQB_SHRINCS_SF_H
#define PQB_SHRINCS_SF_H

#include <stddef.h>
#include <stdint.h>

#define SSF_N 16
#define SSF_HEIGHT 255      /* height of the root; the deepest leaf has height 0 */
#define SSF_UNBALANCED 0    /* depth + 1 leaves, one per layer and two in the last */
#define SSF_BALANCED 1      /* 2^depth leaves, all in the last layer */
#define SSF_MAX_BALANCED 24 /* limit of this implementation, not of the draft */
#define SSF_SIG_MAX 4619    /* signature size at depth 255 */

typedef struct {
    uint32_t pk_state[8]; /* SHA-256 state after pk_seed and 48 zero bytes */
    uint32_t sk_seed[4];
    uint8_t shape;
    uint8_t depth;
#ifdef PQB_SSF_LEAVES
    uint8_t pk_seed[SSF_N]; /* for a board whose SHA-256 unit cannot load pk_state */
#endif
} ssf_tree_t;

/* sk_seed may be NULL for verification, which also ignores shape and depth. */
void ssf_init(ssf_tree_t* t, const uint8_t pk_seed[SSF_N], const uint8_t* sk_seed,
              uint8_t shape, uint8_t depth);

uint32_t ssf_leaves(const ssf_tree_t* t);
/* Bytes that hold every node below the root: 16 for each of 2 * leaves - 2 nodes. */
size_t ssf_nodes_size(const ssf_tree_t* t);
size_t ssf_sig_size(unsigned leaf_depth);

/* The root (fxmss_node() at the top). With nodes not NULL, also stores every node below
 * the root there (ssf_nodes_size() bytes, 4-byte aligned), for ssf_sign(). */
void ssf_root(const ssf_tree_t* t, uint8_t* nodes, uint8_t root[SSF_N]);

/* Signs msg with the leaf that state_ctr selects (shrincs_sign() with a usable leaf).
 * nodes is ssf_root()'s storage, or NULL to compute the authentication path's nodes
 * again. Returns the signature's length, or 0 if the counter is out of range. *grind
 * receives the WOTS+C counter found, so the number of attempts was *grind + 1. */
size_t ssf_sign(const ssf_tree_t* t, const uint8_t sk_prf[SSF_N], const uint8_t pk_seed[SSF_N],
                const uint8_t sl_root[SSF_N], const uint8_t sf_root[SSF_N], uint32_t state_ctr,
                const uint8_t* nodes, const uint8_t* msg, size_t msg_len, uint8_t* sig,
                uint16_t* grind);

/* shrincs_verify() for a stateful signature. pubkey is pk_seed || sl_root || sf_root. */
int ssf_verify(const uint8_t pubkey[3 * SSF_N], const uint8_t* msg, size_t msg_len,
               const uint8_t* sig, size_t sig_len);

#ifdef PQB_SSF_LEAVES
/* Optimized builds (off by default): an unbalanced tree's leaves are independent of one
 * another, so ssf_root() and ssf_sign() without kept nodes gather the leaves they need and
 * compute them in one call of the function that PQB_SSF_LEAVES names, which a board
 * defines to spread them over its cores, threads, or GPU. Balanced trees keep the
 * serial path. */
typedef struct ssf_pos {
    uint32_t index;
    uint8_t height;
} ssf_pos_t;

/* wots_c_pubkey_gen() at each of count positions: out[i] gets the 16 bytes of the leaf
 * at pos[i] */
void PQB_SSF_LEAVES(const ssf_tree_t* t, uint32_t count, const ssf_pos_t* pos,
                    uint32_t (*out)[4]);

/* For the boards' functions: one leaf on the calling core, with sha2_256_compress(); the
 * same for count positions; and T_sf() over a leaf's 32 chain ends (their 512 bytes in
 * order), for a board that computes the chains itself. */
void ssf_leaf(const ssf_tree_t* t, uint8_t height, uint64_t index, uint32_t out[4]);
void ssf_leaves_serial(const ssf_tree_t* t, uint32_t count, const ssf_pos_t* pos,
                       uint32_t (*out)[4]);
void ssf_leaf_from_ends(const ssf_tree_t* t, uint8_t height, uint64_t index,
                        const uint32_t ends[4 * 32], uint32_t out[4]);
#endif

#endif
