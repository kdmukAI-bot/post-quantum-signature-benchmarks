/*
 * Speed exploration (Pi Zero 2 W and Pi Zero W): the WOTS+ chains of the hypertree's
 * leaves on the VideoCore IV QPUs, for the restructured signer x_slh/slh_fast.c (XGPU=1
 * builds).
 *
 * At the start of slh_sign(), xs_gpu_begin() learns every layer's tree address (the
 * message digest fixes them all) and starts a helper thread, while the signing thread
 * goes on with FORS. The leaves of the non-cached layers (4 x 512 for SPHINCS+ 2^40 with
 * the top layer's leaves cached) are split block by block, a block being the leaves one
 * thread's unit of tree_unit() covers (a whole tree at one thread, 128 leaves at four):
 * the ARM keeps the first P leaves of every block of a layer and the QPUs compute the
 * WOTS+ chains of the rest, one segment per layer. PQB_X_GPU_ARM_LEAVES in the
 * environment sets P per layer from layer 0, comma-separated, the last value repeating
 * ("16" or "128,96,0"; each rounded down to a multiple of 16); the default is
 * xg_default_arm_leaves(). The helper thread:
 *   1. writes the ADRS words W0..W4 of the GPU's chains and four rows of SK.seed into GPU
 *      memory,
 *   2. runs the 1-step kernel over all of them with W2 XORed to ADRS type WOTS_PRF and
 *      SK.seed as every lane's input: the chains' start values (PRF outputs), left in GPU
 *      memory; then zeroes the SK.seed rows,
 *   3. per launch unit, runs the 15-step kernel from those start values (the chains' ends,
 *      written over the start values) and copies the ends to ARM memory. A launch unit is
 *      a layer's segment when signing, and an eighth of the top layer's GPU leaves in key
 *      generation (below), so that the ARM compresses one unit's leaves while the QPUs
 *      compute the next.
 * slh_fast.c's tree_unit() computes a unit's ARM leaves five at a time as before and
 * leaves the rest to wots_leaf(), which gets each GPU leaf's 35 chain ends from
 * xs_wots_pk_impl(), waiting until the leaf's launch unit is in. The public-key compression,
 * the tree nodes, and the WOTS+ signatures stay on the ARM. If anything on the GPU side
 * fails, xs_wots_pk_impl() returns 0 and wots_leaf() computes the chains itself, and from
 * then on xs_gpu_arm_leaves() hands every leaf back to tree_unit()'s batches, so the
 * output never changes and the signature takes about as long as without the GPU.
 *
 * Secrets: SK.seed (four 64-byte rows, zeroed right after the PRF launch) and the chains'
 * start values (WOTS+ secret keys, overwritten in place by the chains' public ends) pass
 * through GPU memory, the QPUs' TMU and L2 caches, their registers, and the VPM. What the
 * QPUs leave in their registers, the VPM, and the caches stays there until the next GPU
 * program overwrites it. The GPU buffer is zeroed when the process exits. The VideoCore
 * firmware already controls the whole chip, so no new party sees these values.
 *
 * FORS leaves (PQB_X_GPU_FORS=1, the default on the Pi Zero W's ARMv6 build; 0 turns it
 * off): before the WOTS+ work, the helper runs the fors1_c8 kernel twice over all k 2^a
 * leaves of the signature's FORS key pair, chunk by chunk (PQB_X_GPU_FORS_CHUNK groups of
 * 16 leaves; by default one FORS tree): the PRF from SK.seed into a buffer of their own,
 * then F over those values in place. Each lane derives its ADRS words and tree index from
 * the uniforms and its lane number, so the ARM writes nothing per leaf; the chains' ADRS
 * words are written in slices while these launches run. tree_unit() takes each FORS
 * unit's leaves from xs_fors_leaves_impl(), waiting until their chunk is in, and builds
 * the FORS trees from them on the ARM. The FORS secret values (the PRF outputs) sit in
 * GPU memory between a chunk's two launches and are overwritten in place by the leaves;
 * on a failure the rest of the buffer is zeroed and the ARM computes everything.
 *
 * Key generation (xs_gpu_begin_top(), from slh_fast.c's slh_keygen_internal()): steps 2
 * and 3 for the top layer's 2^hp leaves (ADRS layer d - 1, tree 0), without FORS, in
 * XG_KEYGEN_UNITS chain launches. The ARM computes none of the leaves: on the Pi Zero W
 * (2026-12-13, n = 50 each) a key took 58.4 ms with the QPUs computing all 512 leaves,
 * 68.9 ms with the ARM computing the first 16 itself, 65.2 ms with 32, 72.7 ms with 48,
 * and 87.8 ms with 64.
 *
 * The SHRINCS draft's stateful leaves (xs_gpu_begin_wc(), from slh_fast.c's
 * xs_ssf_leaves()): steps 2 and 3 for the chains of a list of WOTS+C keys, 32 chains each,
 * in up to XG_WC_UNITS chain launches. Their chain blocks have the WOTS+ chain's layout
 * with other address values (slh_fast.c), so the same kernels serve: type 16 for a chain
 * step, and the PRF launch's W2 XOR (5 << 16 | shape << 8 | depth) turns it into type 21
 * with the tree's shape and depth in address bytes 10 and 11. The ARM computes each key's
 * T as its launch comes in (xs_gpu_wc_ends()).
 *
 * The GPU memory is opened on first use and kept until the process exits. A job larger
 * than the memory opened so far (a signature after a key) closes it and opens it again at
 * the larger size, once.
 *
 * PQB_X_GPU_PRESLEEP=1 (the default on the Pi Zero W) has the helper sleep through most
 * of each launch's expected time before it polls the done rows, so on one core it wakes
 * the signing thread less often.
 *
 * PQB_X_GPU_STATS=1 in the environment prints each signature's or key's GPU-side timings
 * to stderr. PQB_X_GPU_KERNELS=full selects the earlier kernels (chain1, chain15_loop)
 * instead of the compact ones. PQB_X_GPU_TEST_FAIL=<n> skips a chain launch and reports
 * it failed (when signing, layer n's; in key generation and for stateful leaves, launch
 * unit n's, 0 to 7), or
 * another launch (100: the WOTS+ PRF launch; 200 and 201: the first FORS chunk's PRF and
 * F launches; 202: the middle chunk's F launch), to test the ARM fallback.
 * PQB_X_GPU_CHECK=1 has slh_fast.c compute the FORS leaves on the ARM as well and report
 * any difference (slow; a debugging aid).
 */
#include <pthread.h>
#include <time.h>

#include "x_gpu_mbox.h"
#include "x_gpu_sha_code.h"
#include "x_slh_impl.h"
#if defined(PQB_SBIP) && defined(PQB_SSF_LEAVES)
#include "shrincs_bip/shrincs_sf.h"
#define XG_WC 1
#endif

#define XG_LEN 35   /* chains per WOTS+ key */
#define XG_WC_LEN 32 /* chains per WOTS+C key */
#define XG_MAX_LAYERS 8
#define XG_MAX_UNITS XG_MAX_LAYERS
/* Key generation's chain launches: each launch costs about 1 ms of mailbox call, but
 * smaller ones let the ARM compress leaves sooner. In the prototype application on the Pi
 * Zero W (2026-12-13), one key took 78.7 ms in 1 launch, 70.4 in 2, 67.5 in 4, and 66.7
 * in 8. */
#define XG_KEYGEN_UNITS 8
_Static_assert(XG_KEYGEN_UNITS <= XG_MAX_UNITS, "key generation has too many units");
/* The stateful leaves' chain launches: on the Pi Zero W (2026-12-13, n = 60 each), the
 * 256 leaves of a u255 tree took 33.2 ms in 1 launch, 29.9 in 2, 28.6 in 4, and 31.0 in
 * 8. */
#define XG_WC_UNITS 4
_Static_assert(XG_WC_UNITS <= XG_MAX_UNITS, "stateful leaves have too many units");
#define XG_QPUS 12
#define XG_TIMEOUT_MS 700
#define XG_T_WOTS_HASH 0u
#define XG_T_FORS_TREE 3u
#define XG_T_WOTS_PRF 5u
#define XG_T_FORS_PRF 6u
/* FORS leaves on the QPUs unless PQB_X_GPU_FORS says otherwise: by default on the Pi Zero
 * W (ARMv6, one core), where FORS is most of the ARM's work once the chains are on the
 * GPU */
/* Pre-sleep in xg_wait() by default on the Pi Zero W (one core) */
#ifndef XG_PRESLEEP_DEFAULT
#if defined(__ARM_ARCH) && __ARM_ARCH < 7
#define XG_PRESLEEP_DEFAULT 1
#else
#define XG_PRESLEEP_DEFAULT 0
#endif
#endif
#ifndef XG_FORS_DEFAULT
#if defined(__ARM_ARCH) && __ARM_ARCH < 7
#define XG_FORS_DEFAULT 1
#else
#define XG_FORS_DEFAULT 0
#endif
#endif
/* The ARM's share of the leaves by default (see xg_default_arm_leaves()). On the Pi Zero
 * W (ARMv6, one core) the ARM is still busy long after the QPUs are done, so it keeps
 * none. */
#ifndef XG_ARM_LEAVES_1T
#if defined(__ARM_ARCH) && __ARM_ARCH < 7
#define XG_ARM_LEAVES_1T "0"
#else
#define XG_ARM_LEAVES_1T "16"
#endif
#endif
#ifndef XG_ARM_LEAVES_MT
#define XG_ARM_LEAVES_MT "128,96,0"
#endif

/* GPU memory layout (offsets in bytes) */
#define XG_OFF_CODE1 0x00000
#define XG_OFF_CODE15 0x08000
#define XG_OFF_SB1 0x10000
#define XG_OFF_SB15 0x10400
#define XG_OFF_UNIF1 0x10800
#define XG_OFF_UNIF15 0x11000
#define XG_OFF_CTRL1 0x11800
#define XG_OFF_CTRL15 0x11900
#define XG_OFF_DONE 0x11A00
#define XG_OFF_SK 0x12000
#define XG_OFF_BUF 0x13000
/* With FORS on the QPUs, after the WOTS+ buffers (G.off_fcode, 4 KB aligned): */
#define XG_FOFF_SB 0x1000
#define XG_FOFF_UNIF 0x1400 /* 128 bytes per QPU */
#define XG_FOFF_CTRL 0x1C00
#define XG_FOFF_BUF 0x2000

static struct {
    pthread_mutex_t mu;
    pthread_cond_t cv;
    int init; /* 1: GPU open, 2: unusable */
    int fors_unusable; /* the FORS kernel does not fit its region */
    x_gpu_t g;
    uint32_t cap_groups, cap_fgroups;
    uint32_t off_w, off_prf;
    uint32_t off_fcode, off_fbuf; /* FORS kernel and leaves, if cap_fgroups */
    const struct kernel *k1, *k15, *kf;
    /* the current signature's or key's job */
    pthread_t th;
    int running;
    int job; /* 0: signature, 1: key, 2: stateful leaves */
    uint32_t len; /* chains per leaf */
    uint32_t prf_xor; /* the PRF launch's W2 XOR */
#ifdef XG_WC
    const ssf_pos_t* wc_pos;
#endif
    int failed;     /* a launch failed: wots_leaf() computes the GPU's leaves itself */
    uint32_t ready; /* GPU leaves whose ends are in ARM memory, counted over the layers */
    int stats;
    int test_fail; /* PQB_X_GPU_TEST_FAIL, or -1 */
    xs_ctx c;
    uint32_t nlayers, hp, leaves, groups;
    uint32_t layer0; /* the ADRS layer of the job's first layer */
    /* per chain launch: its first GPU leaf, counted over the layers (multiples of 16),
     * and the number PQB_X_GPU_TEST_FAIL gives it */
    uint32_t nunits;
    uint32_t u0[XG_MAX_UNITS + 1];
    uint32_t uid[XG_MAX_UNITS];
    uint32_t blk;   /* leaves per block */
    uint32_t arm_p[XG_MAX_LAYERS]; /* per layer: leaves the ARM computes at the start of
                                    * every block */
    uint32_t gpb[XG_MAX_LAYERS];   /* per layer: GPU leaves per block (blk - arm_p) */
    uint32_t g0[XG_MAX_LAYERS + 1]; /* per layer: its first GPU leaf, counted over
                                     * the layers */
    uint64_t trees[XG_MAX_LAYERS];
    uint32_t (*ends)[4];
    uint32_t* stage;
    /* FORS leaves on the QPUs for this signature */
    int fors, check;
    uint64_t fors_tree;
    uint32_t fors_kp, fors_n, fors_groups;
    uint32_t fors_chunk; /* groups per pair of FORS launches */
    uint32_t fors_ready; /* FORS leaves in, from the first */
    double t_begin, t_write, t_prf, t_chain, t_read, t_done, t_wait, t_launch, t_fors;
    /* the current launch's group steps and kind (0: one step, 1: 15), and per kind the
     * fewest seconds per group step measured so far */
    double work, rate[2];
    int kind;
    int presleep; /* PQB_X_GPU_PRESLEEP, default XG_PRESLEEP_DEFAULT */
} G = {.mu = PTHREAD_MUTEX_INITIALIZER, .cv = PTHREAD_COND_INITIALIZER};

static double xg_now(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec * 1e-9;
}

static void xg_atexit(void)
{
    if (G.init == 1) {
        x_gpu_close(&G.g);
        G.init = 2;
    }
}

static const struct kernel* xg_kernel(const char* name)
{
    for (int i = 0; i < N_KERNELS; i++) {
        if (!strcmp(kernels[i].name, name)) {
            return &kernels[i];
        }
    }
    return NULL;
}

static int xg_fors_wanted(void)
{
    const char* e = getenv("PQB_X_GPU_FORS");
    return e ? atoi(e) != 0 : XG_FORS_DEFAULT;
}

/* Opens the GPU on first use, sized for `groups` groups of 16 chains and `fgroups` groups
 * of 16 FORS leaves (0: no FORS region). A job larger than the open memory closes it and
 * opens it again, sized for both. */
static int xg_open(uint32_t groups, uint32_t fgroups)
{
    if (G.fors_unusable) {
        fgroups = 0;
    }
    if (G.init == 1) {
        if (groups <= G.cap_groups && fgroups <= G.cap_fgroups) {
            return 1;
        }
        groups = groups > G.cap_groups ? groups : G.cap_groups;
        fgroups = fgroups > G.cap_fgroups ? fgroups : G.cap_fgroups;
        x_gpu_close(&G.g);
        free(G.ends);
        free(G.stage);
        G.ends = NULL;
        G.stage = NULL;
        G.init = 0;
    }
    if (G.init == 2) {
        return 0;
    }
    G.init = 2;
    /* the compact kernels (whole step in the QPU instruction cache) unless
     * PQB_X_GPU_KERNELS=full asks for the earlier ones */
    const char* kv = getenv("PQB_X_GPU_KERNELS");
    const int full = kv && !strcmp(kv, "full");
    G.k1 = xg_kernel(full ? "chain1" : "chain1_c8");
    G.k15 = xg_kernel(full ? "chain15_loop" : "chain15_c8");
    if (!G.k1 || !G.k15 || G.k1->insns * 8 > XG_OFF_CODE15 - XG_OFF_CODE1 ||
        G.k15->insns * 8 > XG_OFF_SB1 - XG_OFF_CODE15 || G.k1->nunif * 4 > 0x400 ||
        G.k15->nunif * 4 > 0x400) {
        return 0;
    }
    G.off_w = XG_OFF_BUF;
    G.off_prf = G.off_w + groups * 5 * 64;
    uint32_t size = (G.off_prf + groups * 4 * 64 + 4095) & ~4095u;
    G.kf = fgroups ? xg_kernel("fors1_c8") : NULL;
    if (G.kf && G.kf->insns * 8 <= XG_FOFF_SB && G.kf->nunif * 4 <= XG_FOFF_UNIF - XG_FOFF_SB) {
        G.off_fcode = size;
        G.off_fbuf = size + XG_FOFF_BUF;
        size = (G.off_fbuf + fgroups * 4 * 64 + 4095) & ~4095u;
    } else {
        G.fors_unusable = fgroups != 0;
        G.kf = NULL;
        fgroups = 0;
    }
    G.ends = malloc((size_t)groups * 16 * 16);
    G.stage = aligned_alloc(64, (size_t)groups * 4 * 64);
    if (!G.ends || !G.stage || x_gpu_open(&G.g, size)) {
        return 0;
    }
    volatile uint32_t* m = G.g.arm;
    for (int i = 0; i < 2 * G.k1->insns; i++) {
        m[XG_OFF_CODE1 / 4 + i] = G.k1->code[i];
    }
    for (int i = 0; i < 2 * G.k15->insns; i++) {
        m[XG_OFF_CODE15 / 4 + i] = G.k15->code[i];
    }
    for (int i = 0; i < G.k1->nunif; i++) {
        m[XG_OFF_SB1 / 4 + i] = G.k1->unif[i];
    }
    for (int i = 0; i < G.k15->nunif; i++) {
        m[XG_OFF_SB15 / 4 + i] = G.k15->unif[i];
    }
    if (G.kf) {
        for (int i = 0; i < 2 * G.kf->insns; i++) {
            m[G.off_fcode / 4 + i] = G.kf->code[i];
        }
        for (int i = 0; i < G.kf->nunif; i++) {
            m[(G.off_fcode + XG_FOFF_SB) / 4 + i] = G.kf->unif[i];
        }
    }
    G.cap_groups = groups;
    G.cap_fgroups = fgroups;
    G.init = 1;
    static int atexit_set;
    if (!atexit_set) {
        atexit(xg_atexit);
        atexit_set = 1;
    }
    return 1;
}

/* Starts one launch over groups g_first .. g_first + count - 1 (count >= 12) on 12 QPUs.
 * The firmware's execute call usually returns before the programs finish; xg_wait()
 * waits for every QPU's done row. */
static int xg_start(uint32_t off_code, uint32_t off_sb, uint32_t off_unif, uint32_t off_ctrl,
                    uint32_t off_m, uint32_t m_stride, uint32_t w2xor, uint32_t g_first,
                    uint32_t count)
{
    volatile uint32_t* m = G.g.arm;
    const uint32_t bus = G.g.bus;
    uint32_t g0 = g_first;
    for (uint32_t q = 0; q < XG_QPUS; q++) {
        const uint32_t ng = count * (q + 1) / XG_QPUS - count * q / XG_QPUS;
        volatile uint32_t* u = m + (off_unif + 64 * q) / 4;
        u[0] = bus + G.off_w + g0 * 5 * 64;
        u[1] = bus + off_m + g0 * m_stride;
        u[2] = m_stride;
        u[3] = bus + G.off_prf + g0 * 4 * 64;
        u[4] = ng;
        u[5] = bus + off_sb;
        u[6] = w2xor;
        for (int k = 0; k < 8; k++) {
            u[7 + k] = G.c.s0[k];
        }
        u[15] = bus + XG_OFF_DONE + 64 * q;
        m[(XG_OFF_DONE + 64 * q) / 4] = 0;
        m[off_ctrl / 4 + 2 * q] = bus + off_unif + 64 * q;
        m[off_ctrl / 4 + 2 * q + 1] = bus + off_code;
        g0 += ng;
    }
    G.kind = off_code == XG_OFF_CODE15 && G.k15->steps > 1;
    G.work = (double)count * (G.kind ? G.k15->steps : G.k1->steps);
    G.t_launch = xg_now();
    return x_gpu_execute(&G.g, XG_QPUS, bus + off_ctrl, 0, XG_TIMEOUT_MS) == 0;
}

/* Starts one FORS launch on 12 QPUs over groups g_first .. g_first + count - 1 of the
 * signature's FORS leaves (count >= 12): start values at off_m (group stride m_stride),
 * leaves (or PRF outputs) to the FORS buffer, ADRS type FORS_TREE XORed with w2xor. */
static int xg_start_fors(uint32_t off_m, uint32_t m_stride, uint32_t w2xor, uint32_t g_first,
                         uint32_t count)
{
    volatile uint32_t* m = G.g.arm;
    const uint32_t bus = G.g.bus;
    const uint32_t off_unif = G.off_fcode + XG_FOFF_UNIF, off_ctrl = G.off_fcode + XG_FOFF_CTRL;
    uint32_t a[5];
    xs_adrs_words(a, 0, G.fors_tree, XG_T_FORS_TREE, G.fors_kp, 0, 0);
    uint32_t g0 = g_first;
    for (uint32_t q = 0; q < XG_QPUS; q++) {
        const uint32_t ng = count * (q + 1) / XG_QPUS - count * q / XG_QPUS;
        volatile uint32_t* u = m + (off_unif + 128 * q) / 4;
        u[0] = g0 * 16; /* the tree index of this QPU's first lane */
        u[1] = bus + off_m + g0 * m_stride;
        u[2] = m_stride;
        u[3] = bus + G.off_fbuf + g0 * 4 * 64;
        u[4] = ng;
        u[5] = bus + G.off_fcode + XG_FOFF_SB;
        u[6] = w2xor;
        for (int k = 0; k < 8; k++) {
            u[7 + k] = 0; /* read and ignored: the compact kernel takes H from the step
                           * uniform block */
        }
        u[15] = bus + XG_OFF_DONE + 64 * q;
        for (int k = 0; k < 4; k++) {
            u[16 + k] = a[k];
        }
        m[(XG_OFF_DONE + 64 * q) / 4] = 0;
        m[off_ctrl / 4 + 2 * q] = bus + off_unif + 128 * q;
        m[off_ctrl / 4 + 2 * q + 1] = bus + G.off_fcode;
        g0 += ng;
    }
    G.kind = 0;
    G.work = count;
    G.t_launch = xg_now();
    return x_gpu_execute(&G.g, XG_QPUS, bus + off_ctrl, 0, XG_TIMEOUT_MS) == 0;
}

/* Waits for every QPU's done row. With G.presleep it first sleeps through most of the
 * launch's expected time (its group steps at the fastest rate seen for its kind of
 * launch), so on one core the helper wakes the signing thread less often. The fastest
 * rate, not the last: a completion seen late (the helper not scheduled, a slow mailbox
 * call) must not lengthen the next sleep, or the delays feed on themselves. */
static int xg_wait(void)
{
    volatile uint32_t* m = G.g.arm;
    const uint32_t bus = G.g.bus;
    const double rate = G.rate[G.kind];
    if (G.presleep && rate > 0) {
        const double left = G.t_launch + 0.85 * rate * G.work - xg_now();
        if (left > 0.0005) {
            const struct timespec ts = {0, (long)(left * 1e9)};
            nanosleep(&ts, NULL);
        }
    }
    for (;;) {
        int pending = 0;
        for (uint32_t q = 0; q < XG_QPUS; q++) {
            if (m[(XG_OFF_DONE + 64 * q) / 4] != bus + XG_OFF_DONE + 64 * q) {
                pending = 1;
            }
        }
        if (!pending) {
            const double r = (xg_now() - G.t_launch) / G.work;
            if (G.rate[G.kind] <= 0 || r < G.rate[G.kind]) {
                G.rate[G.kind] = r;
            }
            return 1;
        }
        if (xg_now() - G.t_launch > 0.9) {
            return 0;
        }
        const struct timespec ts = {0, 200000};
        nanosleep(&ts, NULL);
    }
}

/* Copies the ends of groups g_first .. g_first + count - 1 into G.ends, chain-major. */
static void xg_read(uint32_t g_first, uint32_t count)
{
    x_gpu_copy_in(G.stage + g_first * 64, G.g.arm + G.off_prf / 4 + g_first * 64,
                  (size_t)count * 64);
    for (uint32_t gi = g_first; gi < g_first + count; gi++) {
        for (int w = 0; w < 4; w++) {
            for (int l = 0; l < 16; l++) {
                G.ends[gi * 16 + l][w] = G.stage[gi * 64 + w * 16 + l];
            }
        }
    }
}

/* Writes the ADRS words W0..W4 of the GPU's chains (type WOTS_HASH, hash address 0) for
 * groups up to `to`, in the order of the GPU's leaves (layer, then key pair), resuming
 * where the last call stopped. p->layer counts the job's layers from G.layer0. */
typedef struct {
    uint32_t gi, layer, kp, ch;
} xg_adrs_pos;

static void xg_adrs_init(xg_adrs_pos* p)
{
    p->gi = 0;
    p->layer = 0;
    while (!G.gpb[p->layer]) {
        p->layer++;
    }
    p->kp = G.arm_p[p->layer];
    p->ch = 0;
}

static void xg_write_adrs(xg_adrs_pos* p, uint32_t to)
{
    volatile uint32_t* m = G.g.arm;
#ifdef XG_WC
    if (G.job == 2) {
        /* stateful leaves: kp counts the leaves of the list */
        for (; p->gi < to && p->gi < G.groups; p->gi++) {
            volatile uint32_t* d = m + (G.off_w + p->gi * 5 * 64) / 4;
            for (uint32_t l = 0; l < 16; l++) {
                uint32_t a[5];
                const ssf_pos_t* q = &G.wc_pos[p->kp];
                xs_adrs_words(a, q->height, q->index, 16, 0, p->ch, 0);
                for (int r = 0; r < 5; r++) {
                    d[r * 16 + l] = a[r];
                }
                if (++p->ch == XG_WC_LEN) {
                    p->ch = 0;
                    p->kp++;
                }
            }
        }
        return;
    }
#endif
    for (; p->gi < to && p->gi < G.groups; p->gi++) {
        volatile uint32_t* d = m + (G.off_w + p->gi * 5 * 64) / 4;
        for (uint32_t l = 0; l < 16; l++) {
            uint32_t a[5] = {0, 0, 0, 0, 0};
            if (p->layer < G.nlayers) {
                xs_adrs_words(a, G.layer0 + p->layer, G.trees[p->layer], XG_T_WOTS_HASH, p->kp,
                              p->ch, 0);
            }
            for (int r = 0; r < 5; r++) {
                d[r * 16 + l] = a[r];
            }
            if (++p->ch == XG_LEN) {
                p->ch = 0;
                if (++p->kp % G.blk == 0) {
                    p->kp += G.arm_p[p->layer];
                }
                if (p->kp >= G.leaves) {
                    do {
                        p->layer++;
                    } while (p->layer < G.nlayers && !G.gpb[p->layer]);
                    p->kp = p->layer < G.nlayers ? G.arm_p[p->layer] : 0;
                }
            }
        }
    }
}

static void* xg_job(void* arg)
{
    (void)arg;
    volatile uint32_t* m = G.g.arm;
    const double t0 = xg_now();
    int ok = 1;
    /* SK.seed rows (the PRF launches' start values) and the midstate in the step uniform
     * blocks of the compact kernels */
    for (int r = 0; r < 4; r++) {
        for (int l = 0; l < 16; l++) {
            m[(XG_OFF_SK + r * 64) / 4 + l] = G.c.sk_seed[r];
        }
    }
    const struct kernel* ks[3] = {G.k1, G.k15, G.kf};
    const uint32_t sbs[3] = {XG_OFF_SB1, XG_OFF_SB15, G.off_fcode + XG_FOFF_SB};
    for (int k = 0; k < (G.kf ? 3 : 2); k++) {
        for (int i = 0; i < ks[k]->nunif; i++) {
            const int hk = ks[k]->hmap[i];
            if (hk >= 0) {
                m[sbs[k] / 4 + i] = hk == 8 ? G.c.s0[1] ^ G.c.s0[2] : G.c.s0[hk];
            }
        }
    }
    /* FORS, chunk by chunk (PQB_X_GPU_FORS_CHUNK groups, by default one FORS tree): the
     * PRF launch, then F over its outputs in place (the leaves replace the FORS secret
     * values), each chunk published to tree_unit() as soon as its leaves are in. The
     * chains' ADRS words are written in slices while the launches run. */
    xg_adrs_pos ap;
    xg_adrs_init(&ap);
    if (G.fors) {
        const uint32_t nc = (G.fors_groups + G.fors_chunk - 1) / G.fors_chunk;
        uint32_t slice = (G.groups + 2 * nc - 1) / (2 * nc);
        for (uint32_t ci = 0; ci < nc && ok; ci++) {
            const uint32_t g_first = ci * G.fors_chunk;
            const uint32_t cnt = G.fors_groups - g_first < G.fors_chunk
                                     ? G.fors_groups - g_first
                                     : G.fors_chunk;
            ok = !(G.test_fail == 200 && ci == 0) &&
                 xg_start_fors(XG_OFF_SK, 0, (XG_T_FORS_PRF ^ XG_T_FORS_TREE) << 16, g_first,
                               cnt);
            xg_write_adrs(&ap, ap.gi + slice);
            ok = ok && xg_wait();
            ok = ok && !(G.test_fail == 201 && ci == 0) &&
                 !(G.test_fail == 202 && ci == nc / 2) &&
                 xg_start_fors(G.off_fbuf, 4 * 64, 0, g_first, cnt);
            xg_write_adrs(&ap, ap.gi + slice);
            ok = ok && xg_wait();
            pthread_mutex_lock(&G.mu);
            if (ok) {
                G.fors_ready = (g_first + cnt) * 16;
            } else {
                __atomic_store_n(&G.failed, 1, __ATOMIC_RELAXED);
            }
            pthread_cond_broadcast(&G.cv);
            pthread_mutex_unlock(&G.mu);
        }
        if (!ok) {
            /* FORS secret values may be left past the published leaves */
            for (uint32_t i = G.fors_ready * 4; i < G.fors_groups * 64; i++) {
                m[G.off_fbuf / 4 + i] = 0;
            }
        }
        G.t_fors = xg_now() - G.t_begin;
    }
    xg_write_adrs(&ap, G.groups);
    G.t_write = xg_now() - t0;
    const double t1 = xg_now();
    /* PRF for every chain: W2 ^ (WOTS_PRF << 16) turns type 0 into type 5 (G.prf_xor;
     * for stateful leaves, type 16 into 21 with the shape and depth); SK.seed in every
     * lane (group stride 0) */
    ok = ok && G.test_fail != 100 &&
         xg_start(XG_OFF_CODE1, XG_OFF_SB1, XG_OFF_UNIF1, XG_OFF_CTRL1, XG_OFF_SK, 0,
                  G.prf_xor, 0, G.groups) &&
         xg_wait();
    for (int i = 0; i < 64; i++) {
        m[XG_OFF_SK / 4 + i] = 0;
    }
    const double t2 = xg_now();
    G.t_prf = t2 - t1;
    G.t_chain = G.t_read = 0;
    /* chains, one launch per unit, 15 steps from the PRF outputs: each group reads its
     * four rows before it writes its ends over them. The next unit's launch starts
     * before this unit's ends are copied out. */
    uint32_t s = 0;
    if (ok) {
        ok = (int)G.uid[s] != G.test_fail &&
             xg_start(XG_OFF_CODE15, XG_OFF_SB15, XG_OFF_UNIF15, XG_OFF_CTRL15, G.off_prf,
                      4 * 64, 0, G.u0[s] * G.len / 16, (G.u0[s + 1] - G.u0[s]) * G.len / 16);
    }
    while (ok && s < G.nunits) {
        const double a0 = xg_now();
        ok = xg_wait();
        const double a1 = xg_now();
        const uint32_t nx = s + 1;
        int next_ok = 1;
        if (ok && nx < G.nunits) {
            next_ok = (int)G.uid[nx] != G.test_fail &&
                      xg_start(XG_OFF_CODE15, XG_OFF_SB15, XG_OFF_UNIF15, XG_OFF_CTRL15,
                               G.off_prf, 4 * 64, 0, G.u0[nx] * G.len / 16,
                               (G.u0[nx + 1] - G.u0[nx]) * G.len / 16);
        }
        const double a2 = xg_now();
        if (ok) {
            xg_read(G.u0[s] * G.len / 16, (G.u0[s + 1] - G.u0[s]) * G.len / 16);
        }
        G.t_chain += a1 - a0;
        G.t_read += xg_now() - a2;
        pthread_mutex_lock(&G.mu);
        if (ok) {
            G.ready = G.u0[nx];
        }
        pthread_cond_broadcast(&G.cv);
        pthread_mutex_unlock(&G.mu);
        ok = ok && next_ok;
        s = nx;
    }
    if (!ok) {
        /* WOTS+ secret keys may be left: clear the start values */
        for (uint32_t i = 0; i < G.groups * 64; i++) {
            m[G.off_prf / 4 + i] = 0;
        }
        pthread_mutex_lock(&G.mu);
        __atomic_store_n(&G.failed, 1, __ATOMIC_RELAXED);
        pthread_cond_broadcast(&G.cv);
        pthread_mutex_unlock(&G.mu);
    }
    G.t_done = xg_now() - G.t_begin;
    return NULL;
}

/* The ARM's leaves per block when PQB_X_GPU_ARM_LEAVES is not set, for SPHINCS+ 2^40 on
 * the Pi Zero 2 W and the Pi Zero W (from the sweeps in the GPU notes): the ARM computes
 * leaves until the QPUs are about done with theirs. */
static const char* xg_default_arm_leaves(void)
{
    return xs_threads() > 1 ? XG_ARM_LEAVES_MT : XG_ARM_LEAVES_1T;
}

/* The leaves of one thread's unit in tree_unit() (slh_fast.c's xmss_unit_height()) */
static uint32_t xg_block(uint32_t hp)
{
    const unsigned threads = xs_threads();
    if (threads <= 1) {
        return 1u << hp;
    }
#ifdef XCHAIN_MIX
    if (!(threads & (threads - 1))) {
        unsigned lg = 0;
        while ((1u << lg) < threads) {
            lg++;
        }
        return hp > lg ? 1u << (hp - lg) : 1;
    }
#endif
    return hp > 4 ? 1u << (hp - 4) : 1;
}

/* Settings read at every job, and the helper thread's start. The caller has set the
 * job's layers, units, and FORS fields. Called with G.mu held. */
static void xg_start_job(const xs_ctx* c, uint32_t nl)
{
    G.stats = getenv("PQB_X_GPU_STATS") != NULL;
    G.check = getenv("PQB_X_GPU_CHECK") != NULL;
    const char* ps = getenv("PQB_X_GPU_PRESLEEP");
    G.presleep = ps ? atoi(ps) != 0 : XG_PRESLEEP_DEFAULT;
    G.t_fors = 0;
    const char* tf = getenv("PQB_X_GPU_TEST_FAIL");
    G.test_fail = tf ? atoi(tf) : -1;
    G.c = *c;
    G.groups = G.g0[nl] * G.len / 16;
    G.nlayers = nl;
    G.ready = 0;
    G.failed = 0;
    G.t_wait = 0;
    G.t_begin = xg_now();
    G.running = pthread_create(&G.th, NULL, xg_job, NULL) == 0;
    if (!G.running) {
        G.nlayers = 0;
        G.nunits = 0;
        G.fors = 0;
    }
}

void xs_gpu_begin(const xs_ctx* c, uint32_t d, uint32_t hp, uint64_t i_tree, int top_cached,
                  uint32_t i_leaf, uint32_t k, uint32_t a)
{
    pthread_mutex_lock(&G.mu);
    G.nlayers = 0;
    G.nunits = 0;
    G.fors = 0;
    G.job = 0;
    G.len = XG_LEN;
    G.prf_xor = XG_T_WOTS_PRF << 16;
    const uint32_t nl = top_cached ? d - 1 : d;
    const uint32_t leaves = 1u << hp;
    const uint32_t blk = xg_block(hp);
    /* FORS leaves: k 2^a of them, in groups of 16, at least one group per QPU */
    const uint32_t fn = a >= 4 && a <= 16 && k <= 64 ? k << a : 0;
    const uint32_t fgroups = xg_fors_wanted() && fn / 16 >= XG_QPUS ? fn / 16 : 0;
    if (d < 2 || nl > XG_MAX_LAYERS || hp < 4 || hp > 12 || blk < 16 ||
        !xg_open(nl * leaves * XG_LEN / 16, fgroups)) {
        pthread_mutex_unlock(&G.mu);
        return;
    }
    const char* e = getenv("PQB_X_GPU_ARM_LEAVES");
    e = e ? e : xg_default_arm_leaves();
    uint32_t p = 0;
    G.g0[0] = 0;
    for (uint32_t l = 0; l < nl; l++) {
        if (*e) {
            char* end;
            p = (uint32_t)strtoul(e, &end, 10) & ~15u;
            e = *end == ',' ? end + 1 : end;
        }
        G.arm_p[l] = p < blk ? p : blk;
        G.gpb[l] = blk - G.arm_p[l];
        G.g0[l + 1] = G.g0[l] + (leaves / blk) * G.gpb[l];
    }
    /* any layer with GPU leaves needs at least 16 of them, 35 groups: the kernel's group
     * loop runs at least once on each QPU (blk and arm_p are multiples of 16) */
    if (!G.g0[nl]) {
        pthread_mutex_unlock(&G.mu);
        return;
    }
    /* one chain launch per layer with GPU leaves */
    G.u0[0] = 0;
    for (uint32_t l = 0; l < nl; l++) {
        if (G.gpb[l]) {
            G.uid[G.nunits] = l;
            G.u0[++G.nunits] = G.g0[l + 1];
        }
    }
    G.fors = G.kf && fgroups && fgroups <= G.cap_fgroups;
    G.fors_tree = i_tree;
    G.fors_kp = i_leaf;
    G.fors_n = fn;
    G.fors_groups = fgroups;
    G.fors_ready = 0;
    const char* fc = getenv("PQB_X_GPU_FORS_CHUNK");
    G.fors_chunk = fc ? (uint32_t)atoi(fc) : (a < 32 ? (1u << a) / 16 : 0);
    if (G.fors_chunk < XG_QPUS || G.fors_chunk > fgroups) {
        G.fors_chunk = fgroups;
    }
    G.layer0 = 0;
    G.hp = hp;
    G.leaves = leaves;
    G.blk = blk;
    for (uint32_t l = 0; l < nl; l++) {
        G.trees[l] = hp * l >= 64 ? 0 : i_tree >> (hp * l);
    }
    xg_start_job(c, nl);
    pthread_mutex_unlock(&G.mu);
}

/* Key generation: the WOTS+ chains of the 2^hp leaves of the top layer's one tree (tree
 * address 0) at ADRS layer `layer`, in XG_KEYGEN_UNITS chain launches */
void xs_gpu_begin_top(const xs_ctx* c, uint32_t layer, uint32_t hp)
{
    pthread_mutex_lock(&G.mu);
    G.nlayers = 0;
    G.nunits = 0;
    G.fors = 0;
    G.job = 1;
    G.len = XG_LEN;
    G.prf_xor = XG_T_WOTS_PRF << 16;
    const uint32_t leaves = 1u << hp;
    /* each unit a multiple of 16 leaves, so of 16 chains, and at least one group per
     * QPU */
    if (hp < 4 || hp > 12 || leaves % (16 * XG_KEYGEN_UNITS) != 0 ||
        !xg_open(leaves * XG_LEN / 16, 0)) {
        pthread_mutex_unlock(&G.mu);
        return;
    }
    G.arm_p[0] = 0;
    G.gpb[0] = leaves;
    G.g0[0] = 0;
    G.g0[1] = leaves;
    G.nunits = XG_KEYGEN_UNITS;
    for (uint32_t u = 0; u <= XG_KEYGEN_UNITS; u++) {
        G.u0[u] = u * (leaves / XG_KEYGEN_UNITS);
        if (u < XG_KEYGEN_UNITS) {
            G.uid[u] = u;
        }
    }
    G.layer0 = layer;
    G.hp = hp;
    G.leaves = leaves;
    G.blk = leaves;
    G.trees[0] = 0;
    xg_start_job(c, 1);
    pthread_mutex_unlock(&G.mu);
}

#ifdef XG_WC
int xs_gpu_begin_wc(const xs_ctx* c, uint32_t count, const struct ssf_pos* pos, uint32_t prf_kp)
{
    pthread_mutex_lock(&G.mu);
    G.nlayers = 0;
    G.nunits = 0;
    G.fors = 0;
    G.job = 2;
    G.len = XG_WC_LEN;
    G.prf_xor = (16u ^ 21u) << 16 | prf_kp >> 16;
    /* up to XG_WC_UNITS launches, each with at least one group per QPU (two groups a
     * leaf) */
    uint32_t nu = XG_WC_UNITS;
    while (nu > 1 && count * XG_WC_LEN / 16 / nu < XG_QPUS) {
        nu /= 2;
    }
    if (count * XG_WC_LEN / 16 < XG_QPUS || !xg_open(count * XG_WC_LEN / 16, 0)) {
        pthread_mutex_unlock(&G.mu);
        return 0;
    }
    G.wc_pos = pos;
    G.arm_p[0] = 0;
    G.gpb[0] = count;
    G.g0[0] = 0;
    G.g0[1] = count;
    G.nunits = nu;
    for (uint32_t u = 0; u <= nu; u++) {
        G.u0[u] = count * u / nu;
        if (u < nu) {
            G.uid[u] = u;
        }
    }
    G.layer0 = UINT32_MAX; /* no SLH-DSA layer: xg_has() matches none */
    G.hp = 0;
    G.leaves = count;
    G.blk = count;
    G.trees[0] = 0;
    xg_start_job(c, 1);
    const int ok = G.running;
    pthread_mutex_unlock(&G.mu);
    return ok;
}
#endif

/* Leaf gi of the job (counted over its GPU leaves): its chain ends as bytes, once its
 * launch unit is in; 0 if the GPU failed */
static int xg_leaf_ends(uint32_t gi, uint8_t* pk)
{
    pthread_mutex_lock(&G.mu);
    if (!G.failed && G.ready <= gi) {
        const double w0 = xg_now();
        while (!G.failed && G.ready <= gi) {
            pthread_cond_wait(&G.cv, &G.mu);
        }
        G.t_wait += xg_now() - w0;
    }
    const int ok = !G.failed;
    pthread_mutex_unlock(&G.mu);
    if (!ok) {
        return 0;
    }
    const uint32_t base = gi * G.len;
    for (uint32_t ch = 0; ch < G.len; ch++) {
        for (int w = 0; w < 4; w++) {
            const uint32_t v = G.ends[base + ch][w];
            pk[16 * ch + 4 * w] = (uint8_t)(v >> 24);
            pk[16 * ch + 4 * w + 1] = (uint8_t)(v >> 16);
            pk[16 * ch + 4 * w + 2] = (uint8_t)(v >> 8);
            pk[16 * ch + 4 * w + 3] = (uint8_t)v;
        }
    }
    return 1;
}

#ifdef XG_WC
int xs_gpu_wc_ends(uint32_t i, uint8_t* ends)
{
    if (G.job != 2 || !G.running || i >= G.leaves) {
        return 0;
    }
    return xg_leaf_ends(i, ends);
}
#endif

int xs_gpu_check(void)
{
    return G.check;
}

int xs_fors_leaves_impl(uint64_t tree, uint32_t kp, uint32_t g0, uint32_t count,
                        uint32_t (*out)[4])
{
    if (!G.fors || G.fors_tree != tree || G.fors_kp != kp || g0 % 16 || count % 16 ||
        !count || g0 + count > G.fors_n) {
        return 0;
    }
    pthread_mutex_lock(&G.mu);
    if (G.fors_ready < g0 + count && !G.failed) {
        const double w0 = xg_now();
        while (G.fors_ready < g0 + count && !G.failed) {
            pthread_cond_wait(&G.cv, &G.mu);
        }
        G.t_wait += xg_now() - w0;
    }
    const int ok = G.fors_ready >= g0 + count;
    pthread_mutex_unlock(&G.mu);
    if (!ok) {
        return 0;
    }
    /* the leaves of groups g0 / 16 on: 4 rows of 16 lanes per group */
    uint32_t* st = aligned_alloc(64, (size_t)count * 16);
    if (!st) {
        return 0;
    }
    x_gpu_copy_in(st, G.g.arm + G.off_fbuf / 4 + g0 * 4, (size_t)count * 4);
    for (uint32_t i = 0; i < count; i++) {
        for (int w = 0; w < 4; w++) {
            out[i][w] = st[(i / 16) * 64 + w * 16 + i % 16];
        }
    }
    free(st);
    return 1;
}

/* Whether the job has leaves of this layer and tree; li gets the job's layer index */
static int xg_has(uint32_t layer, uint64_t tree, uint32_t* li)
{
    *li = layer - G.layer0;
    return layer >= G.layer0 && *li < G.nlayers && G.trees[*li] == tree;
}

uint32_t xs_gpu_arm_leaves(uint32_t layer, uint64_t tree, uint32_t first, uint32_t count)
{
    /* After a failure the ARM computes every leaf, so let tree_unit() batch them
     * (wots_leaf5) rather than take the GPU's share one leaf at a time. A stale read only
     * costs speed: either way each leaf is computed once, by the same function of its
     * address. */
    uint32_t li;
    if (!xg_has(layer, tree, &li) || __atomic_load_n(&G.failed, __ATOMIC_RELAXED)) {
        return count;
    }
    const uint32_t off = first % G.blk;
    if (off >= G.arm_p[li]) {
        return 0;
    }
    return G.arm_p[li] - off < count ? G.arm_p[li] - off : count;
}

int xs_wots_pk_impl(const xs_ctx* c, uint32_t layer, uint64_t tree, uint32_t kp, uint8_t* pk)
{
    (void)c;
    uint32_t li;
    if (!xg_has(layer, tree, &li) || kp >= G.leaves || kp % G.blk < G.arm_p[li]) {
        return 0;
    }
    /* the leaf's place among the GPU's leaves */
    return xg_leaf_ends(G.g0[li] + kp / G.blk * G.gpb[li] + kp % G.blk - G.arm_p[li], pk);
}

void xs_gpu_end(void)
{
    if (G.running) {
        pthread_join(G.th, NULL);
        G.running = 0;
        if (G.stats) {
            fprintf(stderr,
                    "x_gpu: ARM leaves of every %u: %u %u %u %u, writes %.2f ms, FORS leaves "
                    "%s %.2f ms, PRF launch %.2f ms, chain launches %.2f ms, reads %.2f ms, "
                    "GPU done %.2f ms and %s %.2f ms after begin, ARM waited %.2f ms, %s\n",
                    G.blk, G.arm_p[0], G.arm_p[1], G.arm_p[2], G.arm_p[3], G.t_write * 1e3,
                    G.fors ? "ready at" : "off", G.t_fors * 1e3, G.t_prf * 1e3,
                    G.t_chain * 1e3, G.t_read * 1e3, G.t_done * 1e3,
                    G.job == 2 ? "leaves" : G.job ? "key" : "signature",
                    (xg_now() - G.t_begin) * 1e3,
                    G.t_wait * 1e3, G.failed ? "FAILED (ARM fallback)" : "ok");
        }
    }
    pthread_mutex_lock(&G.mu);
    G.nlayers = 0;
    G.nunits = 0;
    G.fors = 0;
    memset(&G.c, 0, sizeof(G.c));
    pthread_mutex_unlock(&G.mu);
}
