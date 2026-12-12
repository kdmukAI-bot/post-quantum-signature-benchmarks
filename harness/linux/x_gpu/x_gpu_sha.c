/*
 * SHA-256 WOTS+ chain kernels (gen_sha.py) on the QPUs of the Pi Zero 2 W or the Pi Zero
 * W: correctness against a plain C reference for every chain, and throughput including
 * the ARM's writes of the inputs and reads of the results.
 *
 *   [X_GPU_NOFLUSH=1] [X_GPU_SCALAR_READ=1] [X_GPU_SHARED_START=1]
 *       x_gpu_sha <kernel> <nqpu> <reps> <groups>...
 *
 * X_GPU_SHARED_START: every group starts from the same 4 rows (start-value stride 0), as
 * the WOTS+ PRF launch uses SK.seed.
 *
 * A group is 16 chains (one QPU pass). Each rep draws new random inputs (midstate, fixed
 * words, start values), so stale data in any GPU cache would show as a mismatch. A
 * launch whose predicted run time (from the previous launch's measured rate, or a
 * pessimistic guess for the first) exceeds 400 ms is refused: the kernel's firmware
 * driver waits at most 1 s for any mailbox reply.
 */
#include <pthread.h>
#include <time.h>

#include "x_gpu_mbox.h"
#include "x_gpu_sha_code.h"

#define OFF_CODE 0x0
#define OFF_SBLK 0x8000
#define OFF_UNIF 0x9000
#define OFF_CTRL 0xA000
#define OFF_DONE 0xB000
#define OFF_IN 0x10000
#define MAX_PLANNED_S 0.4
#define EXEC_TIMEOUT_MS 700

static double now(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec * 1e-9;
}

static uint64_t rng_state = 0x9e3779b97f4a7c15ull;
static uint32_t rnd32(void)
{
    rng_state ^= rng_state << 13;
    rng_state ^= rng_state >> 7;
    rng_state ^= rng_state << 17;
    return (uint32_t)(rng_state >> 16);
}

static const uint32_t KK[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
    0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
    0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
    0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
    0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
    0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
    0xc67178f2};

#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

/* Plain C SHA-256 compression, independent of the generator's Python model. */
static void compress(const uint32_t h[8], const uint32_t blk[16], uint32_t out[8])
{
    uint32_t w[64], a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6],
                    hh = h[7];
    for (int t = 0; t < 16; t++)
        w[t] = blk[t];
    for (int t = 16; t < 64; t++) {
        uint32_t s0 = ROR(w[t - 15], 7) ^ ROR(w[t - 15], 18) ^ (w[t - 15] >> 3);
        uint32_t s1 = ROR(w[t - 2], 17) ^ ROR(w[t - 2], 19) ^ (w[t - 2] >> 10);
        w[t] = s1 + w[t - 7] + s0 + w[t - 16];
    }
    for (int t = 0; t < 64; t++) {
        uint32_t t1 = hh + (ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25)) + ((e & f) ^ (~e & g)) +
                      KK[t] + w[t];
        uint32_t t2 = (ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
        hh = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }
    out[0] = h[0] + a;
    out[1] = h[1] + b;
    out[2] = h[2] + c;
    out[3] = h[3] + d;
    out[4] = h[4] + e;
    out[5] = h[5] + f;
    out[6] = h[6] + g;
    out[7] = h[7] + hh;
}

static void chain_ref(const uint32_t h[8], const uint32_t *w04, const uint32_t *m0, int steps,
                      int j0, uint32_t w2xor, uint32_t out[4])
{
    uint32_t m[4], blk[16], st[8];
    memcpy(m, m0, sizeof m);
    for (int s = 0; s < steps; s++) {
        uint32_t j = (uint32_t)(j0 + s);
        memcpy(blk, w04, 5 * 4);
        blk[2] ^= w2xor;
        blk[5] = (j << 16) | (m[0] >> 16);
        blk[6] = (m[0] << 16) | (m[1] >> 16);
        blk[7] = (m[1] << 16) | (m[2] >> 16);
        blk[8] = (m[2] << 16) | (m[3] >> 16);
        blk[9] = (m[3] << 16) | 0x8000;
        blk[10] = blk[11] = blk[12] = blk[13] = blk[14] = 0;
        blk[15] = 816;
        compress(h, blk, st);
        memcpy(m, st, sizeof m);
    }
    memcpy(out, m, 4 * 4);
}

struct refjob {
    const uint32_t *h, *in;
    uint32_t *out;
    int steps, j0, shared;
    uint32_t w2xor;
    long c0, c1;
};

static void *ref_thread(void *p)
{
    struct refjob *j = p;
    for (long c = j->c0; c < j->c1; c++) {
        long cm = j->shared ? c % 16 : c;
        chain_ref(j->h, j->in + 9 * c, j->in + 9 * cm + 5, j->steps, j->j0, j->w2xor,
                  j->out + 4 * c);
    }
    return NULL;
}

/* Reference for all chains, on four threads (untimed). in: 9 words per chain (5 W words,
 * 4 start-value words); shared: every group starts from group 0's start values. */
static void reference(const uint32_t h[8], const uint32_t *in, uint32_t *out, long chains,
                      int steps, int j0, uint32_t w2xor, int shared)
{
    pthread_t th[4];
    struct refjob jobs[4];
    for (int t = 0; t < 4; t++) {
        jobs[t] = (struct refjob){h,      in,    out, steps, j0, shared, w2xor,
                                  chains * t / 4, chains * (t + 1) / 4};
        pthread_create(&th[t], NULL, ref_thread, &jobs[t]);
    }
    for (int t = 0; t < 4; t++)
        pthread_join(th[t], NULL);
}

int main(int argc, char **argv)
{
    if (argc < 5) {
        fprintf(stderr, "usage: %s <kernel> <nqpu> <reps> <groups>...\n", argv[0]);
        return 2;
    }
    const struct kernel *kn = NULL;
    for (int i = 0; i < N_KERNELS; i++)
        if (!strcmp(kernels[i].name, argv[1]))
            kn = &kernels[i];
    if (!kn) {
        fprintf(stderr, "unknown kernel %s\n", argv[1]);
        return 2;
    }
    unsigned nq_req = (unsigned)atoi(argv[2]);
    uint32_t noflush = getenv("X_GPU_NOFLUSH") ? (uint32_t)atoi(getenv("X_GPU_NOFLUSH")) : 0;
    int reps = atoi(argv[3]);
    long gmax = 0;
    for (int i = 4; i < argc; i++)
        if (atol(argv[i]) > gmax)
            gmax = atol(argv[i]);
    if (nq_req < 1 || nq_req > 12 || reps < 1 || gmax < 1)
        return 2;
    uint32_t off_m = OFF_IN + (uint32_t)gmax * 5 * 64;
    uint32_t off_out = off_m + (uint32_t)gmax * 4 * 64;
    int shared = getenv("X_GPU_SHARED_START") ? 1 : 0;
    uint32_t size = (off_out + (uint32_t)gmax * 4 * 64 + 4095) & ~4095u;
    if ((uint32_t)kn->insns * 8 > OFF_SBLK || (uint32_t)kn->nunif * 4 > OFF_UNIF - OFF_SBLK) {
        fprintf(stderr, "kernel too large for the layout\n");
        return 2;
    }
    uint32_t *in = malloc((size_t)gmax * 16 * 9 * 4);
    uint32_t *want = malloc((size_t)gmax * 16 * 4 * 4);
    uint32_t *got = malloc((size_t)gmax * 16 * 4 * 4);
    uint32_t *stage = aligned_alloc(64, (size_t)gmax * 16 * 4 * 4);
    int neon_read = getenv("X_GPU_SCALAR_READ") ? 0 : 1;
    if (!in || !want || !got || !stage)
        return 1;

    x_gpu_t g;
    if (x_gpu_open(&g, size))
        return 1;
    volatile uint32_t *m = g.arm;
    printf("kernel %s: %d steps per chain, %d instructions (%d bytes), %d step uniforms; "
           "gpu mem %u bytes at bus 0x%08x; noflush %u; %s reads; %s start values\n",
           kn->name, kn->steps, kn->insns, kn->insns * 8, kn->nunif, size, g.bus, noflush,
           neon_read ? "wide" : "scalar", shared ? "shared" : "per-group");
    for (int i = 0; i < 2 * kn->insns; i++)
        m[OFF_CODE / 4 + i] = kn->code[i];
    for (int i = 0; i < kn->nunif; i++)
        m[OFF_SBLK / 4 + i] = kn->unif[i];

    /* Pessimistic first guess: 4,000 instructions per step at 4 cycles and 250 MHz. */
    double sec_per_lane_step = 4000.0 * 4 / 250e6 / 16 / 12;
    int rc = 0;
    long total_bad = 0, total_chains = 0;
    printf("%-6s %5s %4s %8s %9s %9s %9s %9s %9s %10s %10s %s\n", "groups", "chains", "qpus",
           "steps", "write_ms", "exec_ms", "read_ms", "total_ms", "exec_min", "Mcomp/s",
           "Mcomp/s_x", "check");
    for (int ai = 4; ai < argc && !rc; ai++) {
        long groups = atol(argv[ai]);
        unsigned nq = (long)nq_req < groups ? nq_req : (unsigned)groups;
        long chains = groups * 16;
        double planned = sec_per_lane_step * chains * kn->steps * 12 / nq;
        if (planned > MAX_PLANNED_S) {
            printf("%ld groups: predicted %.0f ms, over the %.0f ms limit; skipped\n", groups,
                   planned * 1e3, MAX_PLANNED_S * 1e3);
            continue;
        }
        double sw = 0, se = 0, sr = 0, emin = 1e9;
        long bad = 0;
        int n_early = 0;
        for (int r = 0; r < reps; r++) {
            uint32_t h[8];
            for (int k = 0; k < 8; k++)
                h[k] = rnd32();
            uint32_t w2xor = rnd32();
            for (long i = 0; i < chains * 9; i++)
                in[i] = rnd32();
            reference(h, in, want, chains, kn->steps, kn->j0, w2xor, shared);
            /* Per-QPU uniforms and control list. */
            long g0 = 0;
            for (unsigned q = 0; q < nq; q++) {
                long ng = groups * (q + 1) / nq - groups * q / nq;
                volatile uint32_t *u = m + (OFF_UNIF + 64 * q) / 4;
                u[0] = g.bus + OFF_IN + (uint32_t)g0 * 5 * 64;
                u[1] = g.bus + off_m + (shared ? 0 : (uint32_t)g0 * 4 * 64);
                u[2] = shared ? 0 : 4 * 64;
                u[3] = g.bus + off_out + (uint32_t)g0 * 4 * 64;
                u[4] = (uint32_t)ng;
                u[5] = g.bus + OFF_SBLK;
                u[6] = w2xor;
                for (int k = 0; k < 8; k++)
                    u[7 + k] = h[k];
                u[15] = g.bus + OFF_DONE + 64 * q;
                m[(OFF_DONE + 64 * q) / 4] = 0;
                m[OFF_CTRL / 4 + 2 * q] = g.bus + OFF_UNIF + 64 * q;
                m[OFF_CTRL / 4 + 2 * q + 1] = g.bus + OFF_CODE;
                g0 += ng;
            }
            /* Compact kernels read H from the step uniform block (hmap). */
            for (int i = 0; i < kn->nunif; i++)
                if (kn->hmap[i] >= 0)
                    m[OFF_SBLK / 4 + i] = kn->hmap[i] == 8 ? h[1] ^ h[2] : h[kn->hmap[i]];
            for (long i = 0; i < chains * 4; i++)
                m[off_out / 4 + i] = 0xdeadbeef;
            /* Timed: inputs to GPU memory (group-major, word rows of 16 lanes). */
            double t0 = now();
            for (long gi = 0; gi < groups; gi++) {
                volatile uint32_t *d = m + (OFF_IN + gi * 5 * 64) / 4;
                const uint32_t *s = in + gi * 16 * 9;
                for (int w = 0; w < 5; w++)
                    for (int l = 0; l < 16; l++)
                        d[w * 16 + l] = s[l * 9 + w];
                if (shared && gi > 0)
                    continue;
                d = m + (off_m + gi * 4 * 64) / 4;
                for (int w = 0; w < 4; w++)
                    for (int l = 0; l < 16; l++)
                        d[w * 16 + l] = s[l * 9 + 5 + w];
            }
            double t1 = now();
            long er = x_gpu_execute(&g, nq, g.bus + OFF_CTRL, noflush, EXEC_TIMEOUT_MS);
            double t2 = now();
            if (er != 0) {
                printf("execute returned 0x%lx after %.1f ms; stopping\n", er, (t2 - t1) * 1e3);
                rc = 1;
                break;
            }
            /* The firmware's execute call can return before the programs finish: each
             * QPU stores a done row (its own address) after its last group. */
            int pending = 1, early = 0;
            while (pending) {
                pending = 0;
                for (unsigned q = 0; q < nq; q++)
                    if (m[(OFF_DONE + 64 * q) / 4] != g.bus + OFF_DONE + 64 * q)
                        pending = 1;
                if (pending) {
                    early = 1;
                    if (now() - t1 > 0.9) {
                        printf("programs not finished after 0.9 s; stopping\n");
                        rc = 1;
                        break;
                    }
                }
            }
            if (rc)
                break;
            if (early) {
                n_early++;
                t2 = now();
            }
            if (neon_read) {
                /* wide loads from the uncached mapping into a cached buffer */
                x_gpu_copy_in(stage, m + off_out / 4, (size_t)groups * 64);
                for (long gi = 0; gi < groups; gi++) {
                    const uint32_t *s = stage + gi * 64;
                    uint32_t *d = got + gi * 16 * 4;
                    for (int w = 0; w < 4; w++)
                        for (int l = 0; l < 16; l++)
                            d[l * 4 + w] = s[w * 16 + l];
                }
            } else {
                for (long gi = 0; gi < groups; gi++) {
                    volatile const uint32_t *s = m + (off_out + gi * 4 * 64) / 4;
                    uint32_t *d = got + gi * 16 * 4;
                    for (int w = 0; w < 4; w++)
                        for (int l = 0; l < 16; l++)
                            d[l * 4 + w] = s[w * 16 + l];
                }
            }
            double t3 = now();
            for (long c = 0; c < chains; c++)
                if (memcmp(got + 4 * c, want + 4 * c, 16)) {
                    if (bad < 4)
                        printf("  chain %ld: got %08x %08x %08x %08x want %08x %08x %08x %08x\n",
                               c, got[4 * c], got[4 * c + 1], got[4 * c + 2], got[4 * c + 3],
                               want[4 * c], want[4 * c + 1], want[4 * c + 2], want[4 * c + 3]);
                    bad++;
                }
            sw += t1 - t0;
            se += t2 - t1;
            sr += t3 - t2;
            if (t2 - t1 < emin)
                emin = t2 - t1;
            /* Update the rate estimate from this launch (GPU part only). */
            double rate = (t2 - t1) / (chains * (double)kn->steps) * nq / 12;
            sec_per_lane_step = rate;
        }
        if (rc)
            break;
        double comps = (double)chains * kn->steps;
        printf("%-6ld %5ld %4u %8.0f %9.3f %9.3f %9.3f %9.3f %9.3f %10.3f %10.3f %s (%ld bad, "
               "%d of %d returned early)\n",
               groups, chains, nq, comps, sw / reps * 1e3, se / reps * 1e3, sr / reps * 1e3,
               (sw + se + sr) / reps * 1e3, emin * 1e3, comps * reps / (sw + se + sr) / 1e6,
               comps * reps / se / 1e6, bad ? "MISMATCH" : "ok", bad, n_early, reps);
        total_bad += bad;
        total_chains += chains * reps;
        fflush(stdout);
        if (bad)
            rc = 1;
    }
    printf("chains checked: %ld, mismatched: %ld\n", total_chains, total_bad);
    x_gpu_close(&g);
    memset(in, 0, (size_t)gmax * 16 * 9 * 4);
    memset(want, 0, (size_t)gmax * 16 * 4 * 4);
    memset(got, 0, (size_t)gmax * 16 * 4 * 4);
    memset(stage, 0, (size_t)gmax * 16 * 4 * 4);
    printf("closed (GPU buffer zeroed, unlocked, freed, QPUs disabled)\n");
    return rc;
}
