/*
 * The stateful path of the SHRINCS draft. See shrincs_sf.h.
 *
 * Nearly all the work is one kind of hash: SHA-256 over pk_seed and 48 zero bytes (one
 * block, computed once), a 22-byte address, and a short input. Each such hash is then a
 * single compression from the saved state. The functions below keep its block in place
 * and change only the words that differ from one hash to the next.
 *
 * Buffers are laid out for slhdsa-c's sha2_256_compress(): eight state words followed by
 * the 16 words of the block, all holding big-endian bytes. The words are handled here as
 * a little-endian CPU loads them, so the first byte of a word is its low byte. The
 * address takes 22 bytes, so every input starts in the upper half of a word.
 */
#include "shrincs_sf.h"

#include <string.h>

#include "slh_dsa/sha2_api.h"

#if __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "shrincs_sf.c assumes a little-endian CPU"
#endif

#define CHAINS 32
#define STEPS 15 /* hashes from a chain's secret start to its public end */
#define CONSTANT_SUM 240

/* Address types */
#define WOTS_C_HASH 16
#define WOTS_C_PK 17
#define FXMSS_TREE 18
#define WOTS_C_PRF 21
#define WOTS_C_GRIND 22

#define ADRS_LEN 22

/* The last word of a padded block: the message length in bits, with the 64 bytes already
 * hashed into the saved state */
#define LENGTH_WORD(bytes) __builtin_bswap32((64 + (bytes)) * 8)
/* A 0x80 padding byte in the upper half of a word, after an input's last two bytes */
#define PAD_HIGH 0x00800000u

typedef struct {
    uint32_t s[8];
    uint32_t w[16];
} block_t;

/* The height and index fields, which stay the same for all hashes at one node. Returns
 * the index's last byte, which shares a word with the type. */
static inline uint32_t set_position(block_t* b, uint8_t height, uint64_t index)
{
    const uint32_t hi = __builtin_bswap32((uint32_t)(index >> 32));
    const uint32_t lo = __builtin_bswap32((uint32_t)index);
    b->w[0] = height | hi << 8;
    b->w[1] = hi >> 24 | lo << 8;
    return lo >> 24;
}

static inline void hash_block(const ssf_tree_t* t, block_t* b)
{
    memcpy(b->s, t->pk_state, sizeof(b->s));
    sha2_256_compress(b);
}

/* A 16-byte input after the address, and its padding byte. low holds the address's last
 * two bytes. */
static inline void set_input16(block_t* b, uint32_t low, const uint32_t in[4])
{
    const uint32_t a = in[0], c = in[1], d = in[2], e = in[3];
    b->w[5] = low | a << 16;
    b->w[6] = a >> 16 | c << 16;
    b->w[7] = c >> 16 | d << 16;
    b->w[8] = d >> 16 | e << 16;
    b->w[9] = e >> 16 | PAD_HIGH;
}

/* A block for hashes of 16-byte inputs at one leaf */
static inline uint32_t begin_chains(block_t* b, uint8_t height, uint64_t index)
{
    const uint32_t index_byte = set_position(b, height, index);
    b->w[3] = 0;
    memset(&b->w[10], 0, 5 * sizeof(b->w[0]));
    b->w[15] = LENGTH_WORD(ADRS_LEN + SSF_N);
    return index_byte;
}

/* PRF(): the secret start of a chain, left in b->s */
static inline void chain_secret(const ssf_tree_t* t, block_t* b, uint32_t index_byte,
                                uint32_t chain)
{
    b->w[2] = index_byte | WOTS_C_PRF << 8 | (uint32_t)t->shape << 16 | (uint32_t)t->depth << 24;
    b->w[4] = chain << 8;
    set_input16(b, 0, t->sk_seed);
    hash_block(t, b);
}

/* wots_c_chain_iter(): the node in b->s moves from step start to step stop */
static inline void chain_iter(const ssf_tree_t* t, block_t* b, uint32_t index_byte,
                              uint32_t chain, uint32_t start, uint32_t stop)
{
    b->w[2] = index_byte | WOTS_C_HASH << 8;
    b->w[4] = chain << 8;
    for (uint32_t step = start; step < stop; step++) {
        set_input16(b, step << 8, b->s);
        hash_block(t, b);
    }
}

/* T_sf(): the 32 chain ends into one 16-byte public key. The address, the 512 bytes, and
 * the padding fill nine blocks exactly. */
static void compress_ends(const ssf_tree_t* t, uint8_t height, uint64_t index,
                          const uint32_t ends[4 * CHAINS], uint32_t out[4])
{
    block_t b;
    const uint32_t index_byte = set_position(&b, height, index);
    b.w[2] = index_byte | WOTS_C_PK << 8;
    b.w[3] = 0;
    b.w[4] = 0;
    memcpy(b.s, t->pk_state, sizeof(b.s));
    uint32_t carry = 0;
    unsigned pos = 5;
    for (unsigned i = 0; i < 4 * CHAINS; i++) {
        b.w[pos++] = carry | ends[i] << 16;
        carry = ends[i] >> 16;
        if (pos == 16) {
            sha2_256_compress(&b);
            pos = 0;
        }
    }
    b.w[pos++] = carry | PAD_HIGH;
    while (pos < 15) {
        b.w[pos++] = 0;
    }
    b.w[15] = LENGTH_WORD(ADRS_LEN + SSF_N * CHAINS);
    sha2_256_compress(&b);
    memcpy(out, b.s, SSF_N);
}

/* wots_c_pubkey_gen(): the leaf at a position */
static void leaf_node(const ssf_tree_t* t, uint8_t height, uint64_t index, uint32_t out[4])
{
    uint32_t ends[4 * CHAINS];
    block_t b;
    const uint32_t index_byte = begin_chains(&b, height, index);
    for (uint32_t i = 0; i < CHAINS; i++) {
        chain_secret(t, &b, index_byte, i);
        chain_iter(t, &b, index_byte, i, 0, STEPS);
        memcpy(&ends[4 * i], b.s, SSF_N);
    }
    compress_ends(t, height, index, ends, out);
}

#ifdef PQB_SSF_LEAVES
void ssf_leaf(const ssf_tree_t* t, uint8_t height, uint64_t index, uint32_t out[4])
{
    leaf_node(t, height, index, out);
}

void ssf_leaves_serial(const ssf_tree_t* t, uint32_t count, const ssf_pos_t* pos,
                       uint32_t (*out)[4])
{
    for (uint32_t i = 0; i < count; i++) {
        leaf_node(t, pos[i].height, pos[i].index, out[i]);
    }
}

void ssf_leaf_from_ends(const ssf_tree_t* t, uint8_t height, uint64_t index,
                        const uint32_t ends[4 * CHAINS], uint32_t out[4])
{
    compress_ends(t, height, index, ends, out);
}
#endif

/* H(): the parent at (height, index) of two nodes. out may be left or right. */
static void parent_node(const ssf_tree_t* t, uint8_t height, uint64_t index,
                        const uint32_t left[4], const uint32_t right[4], uint32_t out[4])
{
    block_t b;
    const uint32_t index_byte = set_position(&b, height, index);
    b.w[2] = index_byte | FXMSS_TREE << 8;
    b.w[3] = 0;
    b.w[4] = 0;
    set_input16(&b, 0, left);
    b.w[9] = left[3] >> 16 | right[0] << 16;
    b.w[10] = right[0] >> 16 | right[1] << 16;
    b.w[11] = right[1] >> 16 | right[2] << 16;
    b.w[12] = right[2] >> 16 | right[3] << 16;
    b.w[13] = right[3] >> 16 | PAD_HIGH;
    b.w[14] = 0;
    b.w[15] = LENGTH_WORD(ADRS_LEN + 2 * SSF_N);
    hash_block(t, &b);
    memcpy(out, b.s, SSF_N);
}

void ssf_init(ssf_tree_t* t, const uint8_t pk_seed[SSF_N], const uint8_t* sk_seed,
              uint8_t shape, uint8_t depth)
{
    static const uint8_t zeros[64 - SSF_N];
    sha2_256_t sha;
    sha2_256_init(&sha);
    sha2_256_update(&sha, pk_seed, SSF_N);
    sha2_256_update(&sha, zeros, sizeof(zeros));
    memcpy(t->pk_state, sha.s, sizeof(t->pk_state));
#ifdef PQB_SSF_LEAVES
    memcpy(t->pk_seed, pk_seed, SSF_N);
#endif
    if (sk_seed) {
        memcpy(t->sk_seed, sk_seed, SSF_N);
    } else {
        memset(t->sk_seed, 0, SSF_N);
    }
    t->shape = shape;
    t->depth = depth;
}

uint32_t ssf_leaves(const ssf_tree_t* t)
{
    return t->shape == SSF_BALANCED ? (uint32_t)1 << t->depth : (uint32_t)t->depth + 1;
}

size_t ssf_nodes_size(const ssf_tree_t* t)
{
    return (size_t)SSF_N * (2 * (size_t)ssf_leaves(t) - 2);
}

static unsigned index_size(unsigned leaf_depth)
{
    return ((leaf_depth < 64 ? leaf_depth : 64) + 7) / 8;
}

size_t ssf_sig_size(unsigned leaf_depth)
{
    return 1 + SSF_N + index_size(leaf_depth) + 2 + SSF_N * (CHAINS + (size_t)leaf_depth);
}

/* Where a node at a depth from 1 down is stored: two per layer in an unbalanced tree,
 * whole layers from the top in a balanced one */
static size_t node_slot(const ssf_tree_t* t, unsigned depth, uint32_t index)
{
    return SSF_N
        * (t->shape == SSF_BALANCED ? ((size_t)1 << depth) + index - 2
                                    : 2 * ((size_t)depth - 1) + index);
}

static inline void store(const ssf_tree_t* t, uint8_t* nodes, unsigned depth, uint32_t index,
                         const uint32_t node[4])
{
    if (nodes && depth > 0) {
        memcpy(nodes + node_slot(t, depth, index), node, SSF_N);
    }
}

/* The node at (depth, index) of a balanced tree, from all the leaves below it */
static void balanced_node(const ssf_tree_t* t, unsigned depth, uint32_t index, uint8_t* nodes,
                          uint32_t out[4])
{
    const unsigned levels = t->depth - depth;
    const uint8_t leaf_height = (uint8_t)(SSF_HEIGHT - t->depth);
    uint32_t pending[SSF_MAX_BALANCED + 1][4]; /* left nodes that wait for their sibling */
    const uint32_t first = index << levels;
    for (uint32_t l = 0; l < (uint32_t)1 << levels; l++) {
        uint32_t node[4];
        uint32_t i = first + l;
        unsigned level = 0;
        leaf_node(t, leaf_height, i, node);
        store(t, nodes, t->depth, i, node);
        for (; l >> level & 1; level++) {
            i >>= 1;
            parent_node(t, (uint8_t)(leaf_height + level + 1), i, pending[level], node, node);
            store(t, nodes, t->depth - level - 1, i, node);
        }
        memcpy(pending[level], node, SSF_N);
    }
    memcpy(out, pending[levels], SSF_N);
}

#ifdef PQB_SSF_LEAVES
/* The leaves of an unbalanced tree that the last unbalanced_leaves() call computed: the
 * leaf at (d, 1) in u_leaf[d], for d from 1 to the tree's depth, and the bottom leaf
 * (depth, 0) in u_leaf[0] */
static uint32_t u_leaf[SSF_HEIGHT + 1][4];
static uint32_t u_out[SSF_HEIGHT + 1][4];
static ssf_pos_t u_pos[SSF_HEIGHT + 1];

/* The leaves at (d, 1) for d from first to the tree's depth, but not at depth skip (0:
 * none), and with bottom the bottom leaf, in one call of the board's function */
static void unbalanced_leaves(const ssf_tree_t* t, unsigned first, unsigned skip, int bottom)
{
    uint32_t count = 0;
    for (unsigned d = first; d <= t->depth; d++) {
        if (d != skip) {
            u_pos[count].height = (uint8_t)(SSF_HEIGHT - d);
            u_pos[count++].index = 1;
        }
    }
    if (bottom) {
        u_pos[count].height = (uint8_t)(SSF_HEIGHT - t->depth);
        u_pos[count++].index = 0;
    }
    PQB_SSF_LEAVES(t, count, u_pos, u_out);
    for (uint32_t i = 0; i < count; i++) {
        const unsigned d = u_pos[i].index ? SSF_HEIGHT - u_pos[i].height : 0;
        memcpy(u_leaf[d], u_out[i], SSF_N);
    }
}

/* The node at (depth, 0) from the leaves in u_leaf[] */
static void fold_spine(const ssf_tree_t* t, unsigned depth, uint8_t* nodes, uint32_t out[4])
{
    uint32_t node[4];
    memcpy(node, u_leaf[0], SSF_N);
    store(t, nodes, t->depth, 0, node);
    for (unsigned d = t->depth; d > depth; d--) {
        store(t, nodes, d, 1, u_leaf[d]);
        parent_node(t, (uint8_t)(SSF_HEIGHT - d + 1), 0, node, u_leaf[d], node);
        store(t, nodes, d - 1, 0, node);
    }
    memcpy(out, node, SSF_N);
}
#endif

/* The node at (depth, 0) of an unbalanced tree: the spine, folded up from the last layer
 * */
static void spine_node(const ssf_tree_t* t, unsigned depth, uint8_t* nodes, uint32_t out[4])
{
#ifdef PQB_SSF_LEAVES
    unbalanced_leaves(t, depth + 1, 0, 1);
    fold_spine(t, depth, nodes, out);
#else
    uint32_t node[4], right[4];
    leaf_node(t, (uint8_t)(SSF_HEIGHT - t->depth), 0, node);
    store(t, nodes, t->depth, 0, node);
    for (unsigned d = t->depth; d > depth; d--) {
        leaf_node(t, (uint8_t)(SSF_HEIGHT - d), 1, right);
        store(t, nodes, d, 1, right);
        parent_node(t, (uint8_t)(SSF_HEIGHT - d + 1), 0, node, right, node);
        store(t, nodes, d - 1, 0, node);
    }
    memcpy(out, node, SSF_N);
#endif
}

static void any_node(const ssf_tree_t* t, unsigned depth, uint32_t index, uint8_t* nodes,
                     uint32_t out[4])
{
    if (t->shape == SSF_BALANCED) {
        balanced_node(t, depth, index, nodes, out);
    } else if (index == 0) {
        spine_node(t, depth, nodes, out);
    } else {
        leaf_node(t, (uint8_t)(SSF_HEIGHT - depth), 1, out);
    }
}

void ssf_root(const ssf_tree_t* t, uint8_t* nodes, uint8_t root[SSF_N])
{
    uint32_t node[4];
    any_node(t, 0, 0, nodes, node);
    memcpy(root, node, SSF_N);
}

/* The 9 bytes that name a leaf in the message hashes: its height and its index */
static void leaf_bytes(uint8_t height, uint64_t index, uint8_t out[9])
{
    out[0] = height;
    for (int i = 0; i < 8; i++) {
        out[1 + i] = (uint8_t)(index >> (56 - 8 * i));
    }
}

/* The bound message: a zero byte, the empty context's length, the other root, and msg */
static void add_bound_message(sha2_256_t* sha, const uint8_t sl_root[SSF_N],
                              const uint8_t* msg, size_t msg_len)
{
    static const uint8_t empty_context[2];
    sha2_256_update(sha, empty_context, sizeof(empty_context));
    sha2_256_update(sha, sl_root, SSF_N);
    sha2_256_update(sha, msg, msg_len);
}

/* PRF_msg_sf(): HMAC-SHA256 with sk_prf and 48 bytes of 0xff as its key */
static void message_randomizer(const uint8_t sk_prf[SSF_N], const uint8_t pk_seed[SSF_N],
                               const uint8_t leaf[9], const uint8_t sl_root[SSF_N],
                               const uint8_t* msg, size_t msg_len, uint8_t out[SSF_N])
{
    uint8_t pad[64], digest[32];
    sha2_256_t sha;
    memset(pad, 0xff, sizeof(pad));
    memcpy(pad, sk_prf, SSF_N);
    for (unsigned i = 0; i < sizeof(pad); i++) {
        pad[i] ^= 0x36;
    }
    sha2_256_init(&sha);
    sha2_256_update(&sha, pad, sizeof(pad));
    sha2_256_update(&sha, pk_seed, SSF_N);
    sha2_256_update(&sha, leaf, 9);
    add_bound_message(&sha, sl_root, msg, msg_len);
    sha2_256_final(&sha, digest);
    for (unsigned i = 0; i < sizeof(pad); i++) {
        pad[i] ^= 0x36 ^ 0x5c;
    }
    sha2_256_init(&sha);
    sha2_256_update(&sha, pad, sizeof(pad));
    sha2_256_update(&sha, digest, sizeof(digest));
    sha2_256_final(&sha, digest);
    memcpy(out, digest, SSF_N);
}

/* H_msg_sf() */
static void message_digest(const uint8_t r[SSF_N], const uint8_t pk_seed[SSF_N],
                           const uint8_t sf_root[SSF_N], const uint8_t leaf[9],
                           const uint8_t sl_root[SSF_N], const uint8_t* msg, size_t msg_len,
                           uint8_t out[32])
{
    sha2_256_t sha;
    sha2_256_init(&sha);
    sha2_256_update(&sha, r, SSF_N);
    sha2_256_update(&sha, pk_seed, SSF_N);
    sha2_256_update(&sha, sf_root, SSF_N);
    sha2_256_update(&sha, leaf, 9);
    add_bound_message(&sha, sl_root, msg, msg_len);
    sha2_256_final(&sha, out);
    sha2_256_init(&sha);
    sha2_256_update(&sha, r, SSF_N);
    sha2_256_update(&sha, pk_seed, SSF_N);
    sha2_256_update(&sha, out, 32);
    sha2_256_update(&sha, leaf, 9);
    sha2_256_final(&sha, out);
}

/* H_grind()'s block: 10 address bytes, the digest, 8 zero bytes, and the 2-byte counter
 * */
static void begin_grind(block_t* b, uint8_t height, uint64_t index, const uint8_t digest[32])
{
    uint8_t* bytes = (uint8_t*)b->w;
    const uint32_t index_byte = set_position(b, height, index);
    memset(&b->w[2], 0, 13 * sizeof(b->w[0]));
    b->w[2] = index_byte | WOTS_C_GRIND << 8;
    memcpy(bytes + 10, digest, 32);
    bytes[52] = 0x80;
    b->w[15] = LENGTH_WORD(52);
}

/* One H_grind(), left in b->s. Returns 1 if its 32 digits have the required sum. */
static inline int try_counter(const ssf_tree_t* t, block_t* b, uint32_t counter)
{
    b->w[12] = __builtin_bswap32(counter);
    hash_block(t, b);
    uint32_t sum = 0; /* four byte-wide sums of at most 8 * 15 each */
    for (int i = 0; i < 4; i++) {
        sum += (b->s[i] & 0x0f0f0f0f) + (b->s[i] >> 4 & 0x0f0f0f0f);
    }
    sum = (sum & 0x00ff00ff) + (sum >> 8 & 0x00ff00ff);
    return (sum & 0xffff) + (sum >> 16) == CONSTANT_SUM;
}

/* base_2b(): the digits, high half of each byte first */
static void get_digits(const block_t* b, uint8_t digits[CHAINS])
{
    const uint8_t* bytes = (const uint8_t*)b->s;
    for (int i = 0; i < CHAINS / 2; i++) {
        digits[2 * i] = bytes[i] >> 4;
        digits[2 * i + 1] = bytes[i] & 15;
    }
}

size_t ssf_sign(const ssf_tree_t* t, const uint8_t sk_prf[SSF_N], const uint8_t pk_seed[SSF_N],
                const uint8_t sl_root[SSF_N], const uint8_t sf_root[SSF_N], uint32_t state_ctr,
                const uint8_t* nodes, const uint8_t* msg, size_t msg_len, uint8_t* sig,
                uint16_t* grind)
{
    /* shrincs_sf_leaf_select() */
    if (t->depth == 0 || state_ctr >= ssf_leaves(t)) {
        return 0;
    }
    unsigned leaf_depth = t->depth;
    uint32_t index = state_ctr;
    if (t->shape == SSF_UNBALANCED) {
        index = state_ctr < t->depth;
        leaf_depth = index ? state_ctr + 1 : t->depth;
    }
    const uint8_t height = (uint8_t)(SSF_HEIGHT - leaf_depth);

    uint8_t* p = sig;
    uint8_t leaf[9], digest[32], digits[CHAINS];
    leaf_bytes(height, index, leaf);
    *p++ = height;
    message_randomizer(sk_prf, pk_seed, leaf, sl_root, msg, msg_len, p);
    message_digest(p, pk_seed, sf_root, leaf, sl_root, msg, msg_len, digest);
    p += SSF_N;
    const unsigned index_len = index_size(leaf_depth);
    memcpy(p, leaf + 9 - index_len, index_len);
    p += index_len;

    /* wots_c_sign() */
    block_t b;
    uint32_t counter = 0;
    begin_grind(&b, height, index, digest);
    while (!try_counter(t, &b, counter)) {
        if (++counter == 1 << 16) {
            return 0; /* practically impossible */
        }
    }
    *grind = (uint16_t)counter;
    *p++ = (uint8_t)(counter >> 8);
    *p++ = (uint8_t)counter;
    get_digits(&b, digits);
    const uint32_t index_byte = begin_chains(&b, height, index);
    for (uint32_t i = 0; i < CHAINS; i++) {
        chain_secret(t, &b, index_byte, i);
        chain_iter(t, &b, index_byte, i, 0, digits[i]);
        memcpy(p, b.s, SSF_N);
        p += SSF_N;
    }

    /* The authentication path, from the leaf's sibling up. An unbalanced tree has more
     * layers than index has bits, so index moves up one layer at a time. */
#ifdef PQB_SSF_LEAVES
    if (!nodes && t->shape == SSF_UNBALANCED) {
        /* every leaf but the signing one: the leaves at (d, 1) above it, and below a leaf
         * at index 1 the spine's leaves */
        unbalanced_leaves(t, 1, index ? leaf_depth : 0, (int)index);
        for (unsigned depth = leaf_depth; depth > 0; depth--, index >>= 1) {
            if (index) {
                uint32_t node[4];
                fold_spine(t, depth, NULL, node);
                memcpy(p, node, SSF_N);
            } else {
                memcpy(p, u_leaf[depth], SSF_N);
            }
            p += SSF_N;
        }
        return (size_t)(p - sig);
    }
#endif
    for (unsigned depth = leaf_depth; depth > 0; depth--, index >>= 1) {
        const uint32_t sibling = index ^ 1;
        if (nodes) {
            memcpy(p, nodes + node_slot(t, depth, sibling), SSF_N);
        } else {
            uint32_t node[4];
            any_node(t, depth, sibling, NULL, node);
            memcpy(p, node, SSF_N);
        }
        p += SSF_N;
    }
    return (size_t)(p - sig);
}

int ssf_verify(const uint8_t pubkey[3 * SSF_N], const uint8_t* msg, size_t msg_len,
               const uint8_t* sig, size_t sig_len)
{
    const uint8_t* pk_seed = pubkey;
    const uint8_t* sl_root = pubkey + SSF_N;
    const uint8_t* sf_root = pubkey + 2 * SSF_N;
    if (sig_len == 0 || sig[0] == SSF_HEIGHT) {
        return 0; /* empty, or a stateless signature */
    }
    const uint8_t height = sig[0];
    const unsigned leaf_depth = SSF_HEIGHT - height;
    if (sig_len != ssf_sig_size(leaf_depth)) {
        return 0;
    }
    const uint8_t* r = sig + 1;
    const uint8_t* p = r + SSF_N;
    uint64_t index = 0;
    for (unsigned i = index_size(leaf_depth); i > 0; i--) {
        index = index << 8 | *p++;
    }
    if (leaf_depth < 64 && index >> leaf_depth) {
        return 0;
    }

    ssf_tree_t t;
    uint8_t leaf[9], digest[32], digits[CHAINS];
    ssf_init(&t, pk_seed, NULL, 0, 0);
    leaf_bytes(height, index, leaf);
    message_digest(r, pk_seed, sf_root, leaf, sl_root, msg, msg_len, digest);

    /* wots_c_pubkey_from_sig() */
    block_t b;
    uint32_t ends[4 * CHAINS], node[4], sibling[4];
    begin_grind(&b, height, index, digest);
    if (!try_counter(&t, &b, (uint32_t)p[0] << 8 | p[1])) {
        return 0;
    }
    p += 2;
    get_digits(&b, digits);
    const uint32_t index_byte = begin_chains(&b, height, index);
    for (uint32_t i = 0; i < CHAINS; i++) {
        memcpy(b.s, p, SSF_N);
        chain_iter(&t, &b, index_byte, i, digits[i], STEPS);
        memcpy(&ends[4 * i], b.s, SSF_N);
        p += SSF_N;
    }
    compress_ends(&t, height, index, ends, node);

    /* fxmss_pubkey_from_sig() */
    for (unsigned level = 0; level < leaf_depth; level++) {
        const int is_right = (int)(index & 1);
        index >>= 1;
        memcpy(sibling, p, SSF_N);
        p += SSF_N;
        parent_node(&t, (uint8_t)(height + level + 1), index, is_right ? sibling : node,
                    is_right ? node : sibling, node);
    }
    return !memcmp(node, sf_root, SSF_N);
}
