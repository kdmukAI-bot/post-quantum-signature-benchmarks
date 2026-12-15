/*
 * Desktop driver for p521_verify.c, used by scripts/test_p521_verify.py. Reads one case
 * per line from stdin and prints one result line per case:
 *
 *   v QXY DIGEST RS   verification, one core and in parts: prints "v ONE SPLIT", each 1
 *                     (valid) or 0 (not valid)
 *   x X Y Z R         p521v_x_is() on the Jacobian point (X, Y, Z): prints "x 1" or "x 0"
 *   t QXY DIGEST RS N times N verifications of one case on one core and in parts (one
 *                     thread, so the parts run one after the other): prints "t US_ONE
 *                     US_SPLIT", microseconds per verification
 *
 * Built with P521V_HW_MUL, it also stands in for a board's multiplier (below).
 *
 * Every value is hexadecimal, big-endian: QXY 264 digits (x || y), RS 264 (r || s), X, Y,
 * Z, and R 132 each; DIGEST any even number of digits ("-" for none).
 */
#define _POSIX_C_SOURCE 199309L

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "p521_verify.h"

#ifdef P521V_HW_MUL
/* With P521V_HW_MUL: a stand-in for a board's multiplier, to test the paired steps'
 * other path. As the ESP32-S3's RSA unit does, it copies the operands when started and
 * writes the product when finished. */
static uint32_t hw_a[P521V_LIMBS], hw_b[P521V_LIMBS];
static int hw_busy;

void p521v_hw_init(void)
{
}

int p521v_hw_start(const uint32_t a[P521V_LIMBS], const uint32_t b[P521V_LIMBS])
{
    if (hw_busy) {
        abort();
    }
    memcpy(hw_a, a, sizeof(hw_a));
    memcpy(hw_b, b, sizeof(hw_b));
    hw_busy = 1;
    return 1;
}

void p521v_hw_finish(uint32_t r[P521V_HW_LIMBS])
{
    if (!hw_busy) {
        abort();
    }
    memset(r, 0, P521V_HW_LIMBS * sizeof(uint32_t));
    for (int i = 0; i < P521V_LIMBS; i++) {
        uint64_t c = 0;
        for (int j = 0; j < P521V_LIMBS; j++) {
            c += (uint64_t)hw_a[i] * hw_b[j] + r[i + j];
            r[i + j] = (uint32_t)c;
            c >>= 32;
        }
        r[i + P521V_LIMBS] = (uint32_t)c;
    }
    hw_busy = 0;
}
#endif

static int hex_to_bytes(const char* hex, uint8_t* out, size_t max, size_t* len)
{
    if (!strcmp(hex, "-")) {
        *len = 0;
        return 0;
    }
    const size_t n = strlen(hex);
    if (n % 2 || n / 2 > max) {
        return -1;
    }
    for (size_t i = 0; i < n / 2; i++) {
        unsigned v;
        if (sscanf(hex + 2 * i, "%2x", &v) != 1) {
            return -1;
        }
        out[i] = (uint8_t)v;
    }
    *len = n / 2;
    return 0;
}

static int fixed(const char* hex, uint8_t* out, size_t want)
{
    size_t len;
    return hex_to_bytes(hex, out, want, &len) || len != want ? -1 : 0;
}

static void fe_from_hex(p521v_fe_t* fe, const uint8_t b[P521V_LEN])
{
    memset(fe, 0, sizeof(*fe));
    for (int i = 0; i < P521V_LEN; i++) {
        const int bit = 8 * (P521V_LEN - 1 - i);
        fe->v[bit / 32] |= (uint32_t)b[i] << (bit % 32);
    }
}

static int both(const uint8_t* q, const uint8_t* dig, size_t dlen, const uint8_t* rs, int* split)
{
    p521v_t v;
    *split = 0;
    if (p521v_begin(&v, q, dig, dlen, rs)) {
        p521v_g_part(&v);
        p521v_q_part(&v);
        *split = p521v_end(&v);
    }
    return p521v_verify(q, dig, dlen, rs);
}

static double now_us(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1e6 + ts.tv_nsec / 1e3;
}

int main(void)
{
    static char line[4096];
    char a[1024], b[1024], c[1024], d[1024], e[1024];
    setvbuf(stdout, NULL, _IOLBF, 0); /* one reply per line, error replies included */
    while (fgets(line, sizeof(line), stdin)) {
        uint8_t q[2 * P521V_LEN], rs[2 * P521V_LEN], dig[512];
        size_t dlen;
        if (line[0] == 'v' && sscanf(line, "v %1023s %1023s %1023s", a, b, c) == 3) {
            if (fixed(a, q, sizeof(q)) || hex_to_bytes(b, dig, sizeof(dig), &dlen)
                || fixed(c, rs, sizeof(rs))) {
                printf("error\n");
                continue;
            }
            int split;
            const int one = both(q, dig, dlen, rs, &split);
            printf("v %d %d\n", one, split);
        } else if (line[0] == 'x'
                   && sscanf(line, "x %1023s %1023s %1023s %1023s", a, b, c, d) == 4) {
            uint8_t xb[P521V_LEN], yb[P521V_LEN], zb[P521V_LEN], rb[P521V_LEN];
            if (fixed(a, xb, P521V_LEN) || fixed(b, yb, P521V_LEN) || fixed(c, zb, P521V_LEN)
                || fixed(d, rb, P521V_LEN)) {
                printf("error\n");
                continue;
            }
            p521v_jac_t pt;
            p521v_fe_t rfe;
            fe_from_hex(&pt.x, xb);
            fe_from_hex(&pt.y, yb);
            fe_from_hex(&pt.z, zb);
            fe_from_hex(&rfe, rb);
            printf("x %d\n", p521v_x_is(&pt, rfe.v));
        } else if (line[0] == 't'
                   && sscanf(line, "t %1023s %1023s %1023s %1023s", a, b, c, e) == 4) {
            const int n = atoi(e);
            if (fixed(a, q, sizeof(q)) || hex_to_bytes(b, dig, sizeof(dig), &dlen)
                || fixed(c, rs, sizeof(rs)) || n < 1) {
                printf("error\n");
                continue;
            }
            int ok = 1;
            double t0 = now_us();
            for (int i = 0; i < n; i++) {
                ok &= p521v_verify(q, dig, dlen, rs);
            }
            const double one = (now_us() - t0) / n;
            t0 = now_us();
            for (int i = 0; i < n; i++) {
                p521v_t v;
                ok &= p521v_begin(&v, q, dig, dlen, rs);
                p521v_g_part(&v);
                p521v_q_part(&v);
                ok &= p521v_end(&v);
            }
            const double split = (now_us() - t0) / n;
            printf(ok ? "t %.1f %.1f\n" : "error\n", one, split);
        } else {
            printf("error\n");
        }
    }
    return 0;
}
