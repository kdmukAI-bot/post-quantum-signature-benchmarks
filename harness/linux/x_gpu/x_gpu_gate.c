/*
 * Gate test for QPU work on the Pi Zero 2 W: enable the QPUs, allocate and lock GPU
 * memory, run the gate kernel (gen_gate.py) on 1 and then N QPUs with the firmware's
 * execute call and its timeout, check every word the QPUs wrote, and time the launch.
 *
 *   [X_GPU_OUT_ALIAS=<0..3>] x_gpu_gate [nqpu] [reps]
 *
 * X_GPU_OUT_ALIAS sets the top two bits of the output address the QPUs write to (3: the
 * 0xC0000000 alias, which bypasses the VideoCore L2), keeping code and uniforms in the
 * block's own alias: on a board whose ARM sees SDRAM through the L2 (the Pi Zero W), it
 * shows whether the ARM reads what the QPUs wrote past the L2.
 */
#include <time.h>

#include "x_gpu_mbox.h"
#include "x_gpu_gate_code.h"

#define MEM_SIZE (64 * 1024)
#define OFF_UNIF 0x1000
#define OFF_CTRL 0x2000
#define OFF_OUT 0x3000

static double now(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec * 1e-9;
}

static uint32_t ror32(uint32_t x, unsigned n)
{
    n &= 31;
    return n ? (x >> n) | (x << (32 - n)) : x;
}

static uint32_t out_alias = 0xffffffffu;

static int run(x_gpu_t *g, unsigned nq, int verbose)
{
    volatile uint32_t *m = g->arm;
    unsigned q, i, bad = 0, seen = 0;
    for (i = 0; i < OFF_UNIF / 4; i++)
        m[i] = 0;
    for (i = 0; i < 2 * GATE_CODE_INSNS; i++)
        m[i] = gate_code[i];
    for (i = OFF_OUT / 4; i < MEM_SIZE / 4; i++)
        m[i] = 0xdeadbeef;
    for (q = 0; q < nq; q++) {
        uint32_t ob = g->bus + OFF_OUT + 256 * q;
        if (out_alias <= 3)
            ob = (ob & ~0xC0000000u) | out_alias << 30;
        m[OFF_UNIF / 4 + 4 * q] = ob;
        m[OFF_CTRL / 4 + 2 * q] = g->bus + OFF_UNIF + 16 * q;
        m[OFF_CTRL / 4 + 2 * q + 1] = g->bus;
    }
    long r = x_gpu_execute(g, nq, g->bus + OFF_CTRL, 0, 200);
    if (r != 0) {
        printf("execute returned 0x%lx\n", r);
        return -1;
    }
    for (q = 0; q < nq; q++) {
        volatile uint32_t *o = m + (OFF_OUT + 256 * q) / 4;
        uint32_t qn = (o[0] >> 8) & 0xff;
        seen |= 1u << qn;
        for (i = 0; i < 16; i++) {
            uint32_t v = 0xA5000000u | (qn << 8) | i;
            if (o[i] != v || o[16 + i] != ror32(v, 25) || o[32 + i] != ror32(v, 6)) {
                if (bad < 8)
                    printf("qpu slot %u lane %u: %08x %08x %08x (want %08x %08x %08x)\n",
                           q, i, o[i], o[16 + i], o[32 + i], v, ror32(v, 25), ror32(v, 6));
                bad++;
            }
        }
        if (o[48] != 0xdeadbeef)
            bad++;
        if (verbose)
            printf("slot %2u: qpu_num %2u lane0 %08x ror(-7) %08x ror(6) %08x\n", q, qn,
                   o[0], o[16], o[32]);
    }
    if (verbose)
        printf("distinct qpu_num values: %d (mask 0x%x)\n", __builtin_popcount(seen), seen);
    return bad ? -1 : 0;
}

int main(int argc, char **argv)
{
    unsigned nq = argc > 1 ? (unsigned)atoi(argv[1]) : 12;
    int reps = argc > 2 ? atoi(argv[2]) : 100;
    x_gpu_t g;
    if (nq < 1 || nq > 12)
        return 2;
    if (getenv("X_GPU_OUT_ALIAS"))
        out_alias = (uint32_t)atoi(getenv("X_GPU_OUT_ALIAS"));
    if (x_gpu_open(&g, MEM_SIZE))
        return 1;
    printf("gpu mem handle %u bus 0x%08x phys 0x%08x size %u\n", g.handle, g.bus,
           X_GPU_BUS_TO_PHYS(g.bus), g.size);
    int rc = run(&g, 1, 1);
    printf("1 QPU: %s\n", rc ? "FAIL" : "ok");
    if (!rc) {
        rc = run(&g, nq, 1);
        printf("%u QPUs: %s\n", nq, rc ? "FAIL" : "ok");
    }
    if (!rc) {
        static const unsigned ks[] = {1, 4, 8, 12};
        for (unsigned ki = 0; ki < 4 && !rc; ki++) {
            unsigned k = ks[ki];
            if (k > nq)
                break;
            double t0 = now(), best = 1e9;
            int fails = 0;
            for (int i = 0; i < reps; i++) {
                double t1 = now();
                if (run(&g, k, 0))
                    fails++;
                double dt = now() - t1;
                if (dt < best)
                    best = dt;
            }
            printf("launch+check %2u QPUs: %d reps, mean %.1f us, best %.1f us, fails %d\n", k,
                   reps, (now() - t0) / reps * 1e6, best * 1e6, fails);
            if (fails)
                rc = -1;
        }
    }
    x_gpu_close(&g);
    printf("closed (buffer zeroed, unlocked, freed, QPUs disabled)\n");
    return rc ? 1 : 0;
}
