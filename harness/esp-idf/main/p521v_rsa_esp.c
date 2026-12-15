/*
 * ESP32-S3 and ESP32-P4, PQB_P521V_RSA=1: the RSA accelerator as a multiplier beside the
 * processor for this harness's own P-521 verification (harness/common/ecc/p521_verify.c,
 * built with P521V_HW_MUL). The verifier's doublings and additions compute their products
 * in independent pairs (fe_mul2() there): the unit computes one of each pair while the
 * processor computes the other.
 *
 * The unit is driven as x_s3_p521.c drives it on the ESP32-S3 for signing
 * (PQB_P521_HWMUL; the chips' TRMs, RSA accelerator, and
 * docs/knowledge/mbedtls-p521-inversion-and-comb-split.md): turned on once and left on,
 * Z = X * Y for 17-word operands with X in the X block (words 17 to 33 zero), Y in the
 * upper half of the Z block (the lower half zero), and 33 in the length register. The
 * ESP32-P4's unit has the same layout under other register names. Nothing else in these
 * builds uses the unit (CONFIG_MBEDTLS_HARDWARE_MPI is off), and PQB_P521_HWMUL must not
 * be built with this.
 */
#include <stdbool.h>
#include <stdint.h>

#include "esp_attr.h"
#include "esp_cpu.h"
#include "sdkconfig.h"
#include "soc/soc.h"

#include "ecc/p521_verify.h"

#ifdef PQB_P521_HWMUL
#error "PQB_P521V_RSA and PQB_P521_HWMUL both drive the RSA unit"
#endif

#if CONFIG_IDF_TARGET_ESP32S3
#include "soc/hwcrypto_reg.h"
#define X_MEM RSA_MEM_X_BLOCK_BASE
#define Z_MEM RSA_MEM_Z_BLOCK_BASE
#define LENGTH_REG RSA_LENGTH_REG
#define START_REG RSA_MULT_START_REG
#define DONE_REG RSA_QUERY_INTERRUPT_REG /* 1 when the product is ready */
#define CLEAR_REG RSA_CLEAR_INTERRUPT_REG
#define INT_ENA_REG RSA_INTERRUPT_REG
#define BARRIER() __asm__ volatile("memw" ::: "memory")
#elif CONFIG_IDF_TARGET_ESP32P4
#include "soc/rsa_reg.h"
#define X_MEM RSA_X_MEM
#define Z_MEM RSA_Z_MEM
#define LENGTH_REG RSA_MODE_REG
#define START_REG RSA_SET_START_MULT_REG
#define DONE_REG RSA_QUERY_IDLE_REG /* 1 when idle */
#define CLEAR_REG RSA_INT_CLR_REG
#define INT_ENA_REG RSA_INT_ENA_REG
#define BARRIER() __asm__ volatile("fence" ::: "memory")
#else
#error "p521v_rsa_esp.c: ESP32-S3 or ESP32-P4"
#endif

#define N P521V_LIMBS

/* esp_security/include/esp_crypto_periph_clk.h (main does not require esp_security): the
 * RSA unit's clock, power, and reset */
void esp_crypto_mpi_enable_periph_clk(bool enable);

static int s_core = -1; /* the core that uses the unit */

void p521v_hw_init(void)
{
    if (s_core < 0) {
        esp_crypto_mpi_enable_periph_clk(true);
        while (REG_READ(RSA_QUERY_CLEAN_REG) == 0) {
        }
        REG_WRITE(INT_ENA_REG, 0);
        REG_WRITE(LENGTH_REG, 2 * N - 1);
        volatile uint32_t* x = (volatile uint32_t*)X_MEM;
        for (int i = N; i < 2 * N; i++) {
            x[i] = 0;
        }
    }
    s_core = (int)esp_cpu_get_core_id();
}

IRAM_ATTR int p521v_hw_start(const uint32_t a[N], const uint32_t b[N])
{
    if ((int)esp_cpu_get_core_id() != s_core) {
        return 0;
    }
    volatile uint32_t* x = (volatile uint32_t*)X_MEM;
    volatile uint32_t* z = (volatile uint32_t*)Z_MEM;
    for (int i = 0; i < N; i++) {
        x[i] = a[i];
        z[i] = 0;
        z[N + i] = b[i];
    }
    BARRIER(); /* the operand writes before the start */
    REG_WRITE(START_REG, 1);
    return 1;
}

/* Waits for the unit, then reads its product: on the ESP32-S3 with 128-bit vector loads
 * (EE.VLD.128.IP, which cost less per word than 32-bit loads from the unit), 36 words,
 * the product's 34 and two more; on the ESP32-P4 the 34 words one by one. */
IRAM_ATTR void p521v_hw_finish(uint32_t r[P521V_HW_LIMBS])
{
    while (REG_READ(DONE_REG) == 0) {
    }
    REG_WRITE(CLEAR_REG, 1);
    BARRIER();
#if CONFIG_IDF_TARGET_ESP32S3
    const uint32_t* zp = (const uint32_t*)Z_MEM;
    uint32_t* rp = r;
    for (int k = 0; k < P521V_HW_LIMBS / 4; k++) {
        __asm__ __volatile__("ee.vld.128.ip q0, %0, 16\n\t"
                             "ee.vst.128.ip q0, %1, 16"
                             : "+r"(zp), "+r"(rp)
                             :
                             : "memory");
    }
#else
    const volatile uint32_t* z = (const volatile uint32_t*)Z_MEM;
    for (int i = 0; i < 2 * N; i++) {
        r[i] = z[i];
    }
#endif
}
