/*
 * GPU exploration: run a command on one CPU core (the board's busybox has no taskset), to
 * model a single-core board such as the Pi Zero W on the Pi Zero 2 W. Threads the command
 * starts inherit the affinity.
 *
 *   x_gpu_pin <cpu> <command> [args...]
 */
#define _GNU_SOURCE
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

int main(int argc, char** argv)
{
    if (argc < 3) {
        fprintf(stderr, "usage: x_gpu_pin <cpu> <command> [args...]\n");
        return 2;
    }
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(atoi(argv[1]), &set);
    if (sched_setaffinity(0, sizeof(set), &set)) {
        perror("sched_setaffinity");
        return 1;
    }
    execvp(argv[2], argv + 2);
    perror("execvp");
    return 127;
}
