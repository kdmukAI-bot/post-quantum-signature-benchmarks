/*
 * Instruction-cache probe on the Pi Zero 2 W's QPUs (gen_probe.py): for each loop-body
 * size, run the same program on 1, 4, and 12 QPUs and report cycles per instruction at
 * the V3D clock given on the command line (MHz).
 *
 *   x_gpu_probe <v3d MHz>
 */
#include <time.h>

#include "x_gpu_mbox.h"
#include "x_gpu_probe_code.h"

static double now(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec * 1e-9;
}

int main(int argc, char **argv)
{
    double mhz = argc > 1 ? atof(argv[1]) : 300;
    x_gpu_t g;
    if (x_gpu_open(&g, 64 * 1024))
        return 1;
    volatile uint32_t *m = g.arm;
    static const unsigned nqs[] = {1, 4, 12};
    printf("%6s %8s %5s %10s %8s\n", "body", "bytes", "qpus", "exec_ms", "cyc/ins");
    for (int p = 0; p < N_PROBES; p++) {
        const struct probe *pr = &probes[p];
        for (int i = 0; i < 2 * pr->insns; i++)
            m[i] = pr->code[i];
        for (unsigned q = 0; q < 12; q++) {
            m[0x9000 / 4 + 2 * q] = g.bus + 0x8000;
            m[0x9000 / 4 + 2 * q + 1] = g.bus;
        }
        for (int k = 0; k < 3; k++) {
            double best = 1e9;
            for (int r = 0; r < 3; r++) {
                double t0 = now();
                long er = x_gpu_execute(&g, nqs[k], g.bus + 0x9000, 0, 700);
                double dt = now() - t0;
                if (er != 0) {
                    printf("execute returned 0x%lx\n", er);
                    x_gpu_close(&g);
                    return 1;
                }
                if (dt < best)
                    best = dt;
            }
            double insns = (double)pr->body * pr->loops;
            printf("%6d %8d %5u %10.3f %8.2f\n", pr->body, pr->body * 8, nqs[k], best * 1e3,
                   best * mhz * 1e6 / insns);
        }
        fflush(stdout);
    }
    x_gpu_close(&g);
    return 0;
}
