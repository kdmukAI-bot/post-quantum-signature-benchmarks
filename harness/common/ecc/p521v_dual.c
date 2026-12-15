/*
 * P-521 verification on two cores, for the harness's op own_p521_verify_dual (op_ecc.c).
 * The calling core checks the inputs and computes the scalars (p521v_begin()), hands u1 G
 * (p521v_g_part(): 131 doublings and about 88 additions) to a worker on another core,
 * computes u2 Q itself (p521v_q_part(): Q's table, 521 doublings, and about 87
 * additions), waits for the worker, and adds the two (p521v_end()). On one core,
 * p521v_verify() shares the doublings instead, so the gain is about G's additions.
 *
 * The worker starts once, untimed (p521v_dual_init()), and waits between verifications:
 *   - ESP32 boards and the RP2350: a FreeRTOS task pinned to the core the caller isn't
 *     running on, woken by a task notification, notifying the caller back.
 *   - Linux: a thread (on the Pi Zero 2 W the kernel runs it on another of the four
 *     cores), woken by a condition variable.
 */
#include "p521v_dual.h"

#include "p521_verify.h"

#if defined(ESP_PLATFORM) || defined(PICO_RP2350)

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#ifdef ESP_PLATFORM
#define THIS_CORE() ((BaseType_t)xPortGetCoreID())
#else
#define THIS_CORE() ((BaseType_t)portGET_CORE_ID())
#endif

static TaskHandle_t s_worker;
static TaskHandle_t volatile s_caller;
static p521v_t* volatile s_job;

static void worker(void* arg)
{
    (void)arg;
    for (;;) {
        ulTaskNotifyTake(pdTRUE, portMAX_DELAY);
        p521v_g_part(s_job);
        xTaskNotifyGive(s_caller);
    }
}

int p521v_dual_init(void)
{
    if (s_worker) {
        return 0;
    }
    const BaseType_t other = THIS_CORE() == 0 ? 1 : 0;
    return xTaskCreatePinnedToCore(worker, "p521v", 8192, NULL, 5, &s_worker, other) == pdPASS
               ? 0
               : -1;
}

static void start_g_part(p521v_t* v)
{
    s_job = v;
    s_caller = xTaskGetCurrentTaskHandle();
    xTaskNotifyGive(s_worker);
}

static void wait_g_part(void)
{
    ulTaskNotifyTake(pdTRUE, portMAX_DELAY);
}

#elif defined(__linux__)

#include <pthread.h>

static pthread_mutex_t s_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t s_cond = PTHREAD_COND_INITIALIZER;
static p521v_t* s_job; /* set by the caller, cleared by the worker when done */
static int s_started;

static void* worker(void* arg)
{
    (void)arg;
    pthread_mutex_lock(&s_lock);
    for (;;) {
        while (!s_job) {
            pthread_cond_wait(&s_cond, &s_lock);
        }
        p521v_t* v = s_job;
        pthread_mutex_unlock(&s_lock);
        p521v_g_part(v);
        pthread_mutex_lock(&s_lock);
        s_job = NULL;
        pthread_cond_broadcast(&s_cond);
    }
    return NULL;
}

int p521v_dual_init(void)
{
    if (s_started) {
        return 0;
    }
    pthread_t th;
    if (pthread_create(&th, NULL, worker, NULL) != 0) {
        return -1;
    }
    pthread_detach(th);
    s_started = 1;
    return 0;
}

static void start_g_part(p521v_t* v)
{
    pthread_mutex_lock(&s_lock);
    s_job = v;
    pthread_cond_broadcast(&s_cond);
    pthread_mutex_unlock(&s_lock);
}

static void wait_g_part(void)
{
    pthread_mutex_lock(&s_lock);
    while (s_job) {
        pthread_cond_wait(&s_cond, &s_lock);
    }
    pthread_mutex_unlock(&s_lock);
}

#else
#error "p521v_dual.c: no worker for this platform"
#endif

int p521v_verify_dual(const uint8_t q[132], const uint8_t* digest, size_t dlen,
                      const uint8_t rs[132])
{
    p521v_t v;
    if (!p521v_begin(&v, q, digest, dlen, rs)) {
        return 0;
    }
    start_g_part(&v);
    p521v_q_part(&v);
    wait_g_part();
    return p521v_end(&v);
}
