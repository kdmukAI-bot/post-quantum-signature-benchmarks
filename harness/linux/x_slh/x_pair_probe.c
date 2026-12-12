/*
 * Speed exploration: does the Cortex-A53 (AArch32) issue a NEON instruction and an
 * integer instruction in the same cycle? Times loops of independent instructions (eight
 * chains of each kind, so the loops are bound by issue rate, not by latency): integer
 * instructions with shifted operands (as in SHA-256 rounds), NEON Q-register and
 * D-register shift-insert, EOR, and ADD, and the integer loop interleaved one to one with
 * each NEON loop. If the two kinds pair, the interleaved loop takes about as long as the
 * slower of its two halves; if not, about the sum.
 *
 * Built in the sdk-pi02w image: arm-Buildroot-linux-gnueabihf-gcc -O2 x_pair_probe.c
 */
#include <stdio.h>
#include <time.h>

static double now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec * 1e-9;
}

#define REPS 2000000
#define STR_(x) #x
#define STR(x) STR_(x)

#define INT8                                                                              \
    "eor r0, r0, r8, ror #5\n eor r1, r1, r8, ror #19\n add r2, r2, r8, ror #6\n"          \
    "add r3, r3, r8, ror #11\n eor r4, r4, r8, ror #2\n eor r5, r5, r8, ror #13\n"         \
    "add r6, r6, r8, ror #22\n add r7, r7, r8, ror #7\n"
#define NEONQ8                                                                            \
    "veor q8, q8, q0\n vadd.i32 q9, q9, q1\n vsri.32 q10, q2, #7\n veor q11, q11, q0\n"   \
    "vadd.i32 q12, q12, q1\n vsri.32 q13, q2, #18\n veor q14, q14, q0\n"                  \
    "vadd.i32 q15, q15, q1\n"
#define NEOND8                                                                            \
    "veor d16, d16, d0\n vadd.i32 d17, d17, d1\n vsri.32 d18, d2, #7\n veor d19, d19, d0\n" \
    "vadd.i32 d20, d20, d1\n vsri.32 d21, d2, #18\n veor d22, d22, d0\n"                  \
    "vadd.i32 d23, d23, d1\n"
#define MIXQ8                                                                             \
    "veor q8, q8, q0\n eor r0, r0, r8, ror #5\n vadd.i32 q9, q9, q1\n"                    \
    "eor r1, r1, r8, ror #19\n vsri.32 q10, q2, #7\n add r2, r2, r8, ror #6\n"             \
    "veor q11, q11, q0\n add r3, r3, r8, ror #11\n vadd.i32 q12, q12, q1\n"               \
    "eor r4, r4, r8, ror #2\n vsri.32 q13, q2, #18\n eor r5, r5, r8, ror #13\n"            \
    "veor q14, q14, q0\n add r6, r6, r8, ror #22\n vadd.i32 q15, q15, q1\n"               \
    "add r7, r7, r8, ror #7\n"
#define MIXD8                                                                             \
    "veor d16, d16, d0\n eor r0, r0, r8, ror #5\n vadd.i32 d17, d17, d1\n"                \
    "eor r1, r1, r8, ror #19\n vsri.32 d18, d2, #7\n add r2, r2, r8, ror #6\n"             \
    "veor d19, d19, d0\n add r3, r3, r8, ror #11\n vadd.i32 d20, d20, d1\n"               \
    "eor r4, r4, r8, ror #2\n vsri.32 d21, d2, #18\n eor r5, r5, r8, ror #13\n"            \
    "veor d22, d22, d0\n add r6, r6, r8, ror #22\n vadd.i32 d23, d23, d1\n"               \
    "add r7, r7, r8, ror #7\n"

#define LOOP(name, body)                                                                  \
    static void name(void)                                                               \
    {                                                                                    \
        __asm__ volatile("mov r8, #3\n ldr r12, =" STR(REPS) "\n"                         \
                         "1:\n" body body "subs r12, r12, #1\n bne 1b\n"                  \
                         :                                                               \
                         :                                                               \
                         : "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r12",  \
                           "cc", "q0", "q1", "q2", "q8", "q9", "q10", "q11", "q12",      \
                           "q13", "q14", "q15");                                        \
    }

LOOP(loop_int, INT8)
LOOP(loop_neonq, NEONQ8)
LOOP(loop_neond, NEOND8)
LOOP(loop_mixq, MIXQ8)
LOOP(loop_mixd, MIXD8)

static void run(const char* name, void (*f)(void), int insns)
{
    double best = 1e9;
    for (int i = 0; i < 5; i++) {
        const double t0 = now();
        f();
        const double dt = now() - t0;
        best = dt < best ? dt : best;
    }
    const double ns = best * 1e9 / REPS;
    printf("%-32s %6.2f ns per iteration of %2d instructions (+2 loop): %.2f per ns\n", name,
           ns, insns, (insns + 2) / ns);
}

int main(void)
{
    run("integer, shifted operands", loop_int, 16);
    run("NEON Q", loop_neonq, 16);
    run("NEON D", loop_neond, 16);
    run("integer and NEON Q interleaved", loop_mixq, 32);
    run("integer and NEON D interleaved", loop_mixd, 32);
    return 0;
}
