#include "alarm.h"

#include <stdatomic.h>

#include "esp_check.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "sdkconfig.h"
#if CONFIG_MOONSTONE_ALARM_SPEAKER
#include "speaker.h"
#endif

static const char *TAG = "alarm";

#define TASK_STACK     4096
#define TASK_PRIO      3

static TaskHandle_t s_task;
static SemaphoreHandle_t s_pending;        /* counting: one token per queued beep */
static StaticSemaphore_t s_pending_buf;
static SemaphoreHandle_t s_spk_lock;       /* one speaker session at a time: beeps vs speech */
static StaticSemaphore_t s_spk_lock_buf;
static atomic_bool s_sound = true;         /* owner setting "Alarm sound" (off = log only) */

void alarm_set_output(bool sound, unsigned volume_pct)
{
    atomic_store(&s_sound, sound);
#if CONFIG_MOONSTONE_ALARM_SPEAKER
    const long amp = (long)CONFIG_MOONSTONE_SPEAKER_AMPLITUDE * (long)volume_pct / 100;
    speaker_set_amplitude((int)(amp > 32767 ? 32767 : amp));
#else
    (void)volume_pct;
#endif
}

bool alarm_sound_on(void)
{
    return atomic_load(&s_sound);
}

#if CONFIG_MOONSTONE_ALARM_SPEAKER

/* One power session for the whole burst: rail on, beeps, rail off. */
static void play_burst(void)
{
    if (!atomic_load(&s_sound)) {          /* silenced by the owner: the log line only */
        while (xSemaphoreTake(s_pending, 0) == pdTRUE) {
        }
        return;
    }
    (void)xSemaphoreTake(s_spk_lock, portMAX_DELAY);
    if (speaker_session_begin(16000) != ESP_OK) {
        /* Drain the burst so we don't retry the hardware in a tight loop. */
        while (xSemaphoreTake(s_pending, 0) == pdTRUE) {
        }
        xSemaphoreGive(s_spk_lock);
        return;
    }
    do {
        if (speaker_beep() != ESP_OK) break;
        vTaskDelay(pdMS_TO_TICKS(CONFIG_MOONSTONE_BEEP_GAP_MS));
    } while (xSemaphoreTake(s_pending, 0) == pdTRUE);
    speaker_session_end();
    xSemaphoreGive(s_spk_lock);
}

esp_err_t alarm_pcm_play(const int16_t *mono, size_t n, uint32_t rate_hz, alarm_cancel_fn cancel, void *ctx)
{
    ESP_RETURN_ON_FALSE(s_spk_lock != NULL, ESP_ERR_INVALID_STATE, TAG, "not initialised");
    ESP_RETURN_ON_FALSE(mono != NULL && n > 0, ESP_ERR_INVALID_ARG, TAG, "pcm");
    if (!atomic_load(&s_sound)) {
        ESP_LOGI(TAG, "speech not played: alarm sound is off (setting)");
        return ESP_OK;
    }
    (void)xSemaphoreTake(s_spk_lock, portMAX_DELAY);
    if (cancel != NULL && cancel(ctx)) {
        xSemaphoreGive(s_spk_lock);
        return ESP_ERR_INVALID_STATE;
    }
    esp_err_t err = speaker_session_begin(rate_hz);
    if (err == ESP_OK) {
        /* In chunks of ~40 ms so a newer alarm can stop it quickly. */
        const size_t chunk = rate_hz / 25 > 0 ? rate_hz / 25 : 1;
        for (size_t i = 0; i < n && err == ESP_OK; i += chunk) {
            if (cancel != NULL && cancel(ctx)) {
                err = ESP_ERR_INVALID_STATE;
                break;
            }
            err = speaker_write(mono + i, n - i < chunk ? n - i : chunk);
        }
        static const int16_t tail[256];   /* flush the DMA buffers with silence */
        if (err == ESP_OK) err = speaker_write(tail, sizeof(tail) / sizeof(tail[0]));
        speaker_session_end();
    }
    xSemaphoreGive(s_spk_lock);
    return err;
}

#else   /* log only */

static void play_burst(void)
{
}

esp_err_t alarm_pcm_play(const int16_t *mono, size_t n, uint32_t rate_hz, alarm_cancel_fn cancel, void *ctx)
{
    (void)mono;
    (void)rate_hz;
    (void)cancel;
    (void)ctx;
    ESP_LOGI(TAG, "speech (%u samples) not played: alarm output is log-only", (unsigned)n);
    return ESP_OK;
}

#endif

static void alarm_task(void *arg)
{
    (void)arg;
    for (;;) {
        if (xSemaphoreTake(s_pending, portMAX_DELAY) != pdTRUE) continue;
        play_burst();
    }
}

esp_err_t alarm_init(void)
{
    ESP_RETURN_ON_FALSE(s_task == NULL, ESP_ERR_INVALID_STATE, TAG, "already initialised");
    s_pending = xSemaphoreCreateCountingStatic(ALARM_MAX_PENDING, 0, &s_pending_buf);
    s_spk_lock = xSemaphoreCreateMutexStatic(&s_spk_lock_buf);
    ESP_RETURN_ON_FALSE(s_pending != NULL, ESP_ERR_NO_MEM, TAG, "semaphore");
#if CONFIG_MOONSTONE_ALARM_SPEAKER
    ESP_LOGI(TAG, "output: onboard speaker, %d Hz (audio rail powered only while beeping)",
             CONFIG_MOONSTONE_SPEAKER_TONE_HZ);
#else
    ESP_LOGI(TAG, "output: log only");
#endif
    ESP_RETURN_ON_FALSE(xTaskCreate(alarm_task, "alarm", TASK_STACK, NULL, TASK_PRIO, &s_task) == pdPASS,
                        ESP_ERR_NO_MEM, TAG, "task");
    /* Power-up beep: an audible hardware check, no intrusion needed. */
    ESP_LOGI(TAG, "power-up test beep");
    xSemaphoreGive(s_pending);
    return ESP_OK;
}

void alarm_beep(void)
{
    if (s_pending == NULL) {
        ESP_LOGW(TAG, "ALARM");
        return;
    }
    /* Fails when a beep is already waiting: drop it, log nothing. */
    if (xSemaphoreGive(s_pending) == pdTRUE) ESP_LOGW(TAG, "ALARM");
}
