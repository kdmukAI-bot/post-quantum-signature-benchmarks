/*
 * Firmware facts through /dev/vcio for boards whose image has no vcgencmd (the Pi Zero
 * W): SoC temperature, clocks (set and measured), the firmware's memory, and the
 * throttling flags from sysfs. Property calls only: it never enables the QPUs or runs GPU
 * code.
 *
 *   x_gpu_info           one line for logs
 *   x_gpu_info temp      the SoC temperature in whole degrees C (for scripts)
 *   x_gpu_info heap      also the largest block the firmware will allocate now (allocates
 *                        and frees at once, never locks or maps; 64 KB resolution)
 */
#include "x_gpu_mbox.h"

static uint32_t prop1(int mb, uint32_t tag, uint32_t id)
{
    uint32_t w[2] = {id, 0};
    if (x_gpu_property(mb, tag, w, 1, 2))
        return 0;
    return w[1];
}

static int try_alloc(int mb, uint32_t size)
{
    uint32_t w[3] = {size, 4096, X_GPU_MEM_FLAG_COHERENT};
    if (x_gpu_property(mb, 0x3000c, w, 3, 1) || w[0] == 0)
        return 0;
    x_gpu_property(mb, 0x3000f, w, 1, 1);
    return 1;
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "line";
    int mb = open("/dev/vcio", O_RDWR);
    if (mb < 0) {
        perror("/dev/vcio");
        return 1;
    }
    uint32_t temp = prop1(mb, 0x00030006, 0);
    if (!strcmp(mode, "temp")) {
        printf("%u\n", temp / 1000);
        close(mb);
        return 0;
    }
    uint32_t tmax = prop1(mb, 0x0003000a, 0);
    uint32_t arm = prop1(mb, 0x00030002, 3), core = prop1(mb, 0x00030002, 4),
             v3d = prop1(mb, 0x00030002, 5);
    uint32_t arm_m = prop1(mb, 0x00030047, 3), core_m = prop1(mb, 0x00030047, 4),
             v3d_m = prop1(mb, 0x00030047, 5);
    uint32_t vc_base = 0, vc_size = 0;
    x_gpu_vc_mem(mb, &vc_base, &vc_size);
    char thr[32] = "?";
    FILE *f = fopen("/sys/devices/platform/soc/soc:firmware/get_throttled", "r");
    if (f) {
        if (!fgets(thr, sizeof thr, f))
            strcpy(thr, "?");
        thr[strcspn(thr, "\n")] = 0;
        fclose(f);
    }
    printf("temp %.1f C (limit %.0f) arm %u MHz (measured %u) core %u (%u) v3d %u (%u) "
           "throttled 0x%s vcmem 0x%08x+0x%08x",
           temp / 1000.0, tmax / 1000.0, arm / 1000000, arm_m / 1000000, core / 1000000,
           core_m / 1000000, v3d / 1000000, v3d_m / 1000000, thr, vc_base, vc_size);
    if (!strcmp(mode, "heap")) {
        /* largest allocatable size, by bisection over 64 KB units */
        uint32_t lo = 0, hi = vc_size / 65536 + 1;
        while (hi - lo > 1) {
            uint32_t mid = (lo + hi) / 2;
            if (try_alloc(mb, mid * 65536))
                lo = mid;
            else
                hi = mid;
        }
        printf(" largest_alloc %u KB", lo * 64);
    }
    printf("\n");
    close(mb);
    return 0;
}
