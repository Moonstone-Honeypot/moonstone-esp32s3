#include "settings.h"

#include <stdio.h>
#include <string.h>
#include "esp_check.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "nvs.h"
#include "storage.h"

static const char *TAG = "settings";

#define NVS_KEY     "settings"
#define TASK_STACK  4096
#define TASK_PRIO   3
#define QUEUE_LEN   4

typedef struct {
    bool action;
    settings_action_t act;
    char key[8 + SETTINGS_TRAP_ID_MAX];
    char val[SETTINGS_LOCATION_MAX * 3 + 1];
} msg_t;

static settings_defaults_t s_def;
static settings_t s_cur;                 /* under s_lock */
static SemaphoreHandle_t s_lock;
static QueueHandle_t s_q;
static settings_change_fn s_on_change;
static settings_action_fn s_on_action;

void settings_get(settings_t *out)
{
    if (out == NULL) return;
    if (s_lock == NULL) {
        settings_core_defaults(out, &s_def);
        return;
    }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    *out = s_cur;
    xSemaphoreGive(s_lock);
}

void settings_tz(char *out, size_t cap)
{
    if (out == NULL || cap == 0) return;
    settings_t s;
    settings_get(&s);
    snprintf(out, cap, "%s", settings_core_tz(&s, &s_def));
}

bool settings_request(const char *key, size_t klen, const char *val, size_t vlen, const char **err)
{
    const char *dummy;
    if (err == NULL) err = &dummy;
    *err = "not ready";
    if (s_q == NULL || key == NULL || val == NULL) return false;
    msg_t m = { 0 };
    if (klen >= sizeof(m.key) || vlen >= sizeof(m.val)) return *err = "too long", false;
    /* Validate now (the answer the dashboard shows), apply in the task. */
    settings_t probe;
    settings_get(&probe);
    if (!settings_core_set(&probe, &s_def, key, klen, val, vlen, err)) return false;
    memcpy(m.key, key, klen);
    memcpy(m.val, val, vlen);
    if (xQueueSend(s_q, &m, 0) != pdTRUE) return *err = "busy, try again", false;
    *err = NULL;
    return true;
}

bool settings_request_action(const char *name, size_t len, const char **err)
{
    const char *dummy;
    if (err == NULL) err = &dummy;
    const settings_action_t a = settings_core_action(name, len);
    if (a == SETTINGS_ACT_NONE) return *err = "unknown action", false;
    if (s_q == NULL) return *err = "not ready", false;
    const msg_t m = { .action = true, .act = a };
    if (xQueueSend(s_q, &m, 0) != pdTRUE) return *err = "busy, try again", false;
    *err = NULL;
    return true;
}

void settings_json(jw_t *w, bool clear_enabled)
{
    settings_t s;
    settings_get(&s);
    settings_core_json(w, &s, &s_def, clear_enabled);
}

/* Internal RAM stack: the only place that writes the settings to flash. */
static void settings_task(void *arg)
{
    (void)arg;
    msg_t m;
    for (;;) {
        if (xQueueReceive(s_q, &m, portMAX_DELAY) != pdTRUE) continue;
        if (m.action) {
            ESP_LOGW(TAG, "action %d requested by the dashboard session%s", (int)m.act,
                     settings_core_action_reduces(m.act) ? " (reduces protection; rescan later)" : "");
            if (s_on_action != NULL) s_on_action(m.act);
            continue;
        }
        settings_t old, now;
        settings_get(&old);
        now = old;
        const char *err;
        if (!settings_core_set(&now, &s_def, m.key, strlen(m.key), m.val, strlen(m.val), &err)) {
            ESP_LOGW(TAG, "%s: refused on apply: %s", m.key, err ? err : "?");
            continue;
        }
        if (memcmp(&old, &now, sizeof(now)) == 0) continue;           /* no change */
        const esp_err_t e = storage_set_blob(NVS_KEY, &now, sizeof(now));
        if (e != ESP_OK) {
            ESP_LOGE(TAG, "%s: not stored (%s); not applied", m.key, esp_err_to_name(e));
            continue;
        }
        xSemaphoreTake(s_lock, portMAX_DELAY);
        s_cur = now;
        xSemaphoreGive(s_lock);
        ESP_LOGW(TAG, "%s set to \"%s\" by the dashboard session%s", m.key, m.val,
                 settings_core_reduces(&old, &now) ? " (reduces protection; rescan later)" : "");
        if (s_on_change != NULL) s_on_change(&old, &now);
    }
}

esp_err_t settings_init(const settings_defaults_t *d, settings_change_fn on_change, settings_action_fn on_action)
{
    ESP_RETURN_ON_FALSE(d != NULL && s_lock == NULL, ESP_ERR_INVALID_STATE, TAG, "init");
    s_def = *d;
    settings_t s;
    size_t len = sizeof(s);
    memset(&s, 0, sizeof(s));
    const esp_err_t e = storage_get_blob(NVS_KEY, &s, &len);
    if (e != ESP_OK || len != sizeof(s)) {
        if (e != ESP_ERR_NVS_NOT_FOUND) ESP_LOGW(TAG, "stored settings unusable (%s, %u bytes): defaults", esp_err_to_name(e), (unsigned)len);
        settings_core_defaults(&s, &s_def);
    } else {
        settings_core_sanitize(&s, &s_def);
    }
    s_cur = s;
    s_on_change = on_change;
    s_on_action = on_action;
    s_lock = xSemaphoreCreateMutex();
    s_q = xQueueCreate(QUEUE_LEN, sizeof(msg_t));
    ESP_RETURN_ON_FALSE(s_lock != NULL && s_q != NULL, ESP_ERR_NO_MEM, TAG, "alloc");
    if (on_change != NULL) on_change(NULL, &s_cur);
    ESP_RETURN_ON_FALSE(xTaskCreate(settings_task, "settings", TASK_STACK, NULL, TASK_PRIO, NULL) == pdPASS,
                        ESP_ERR_NO_MEM, TAG, "task");
    ESP_LOGI(TAG, "loaded: sound %s, voice %s, volume %u, tz %s, scan-back %s, gateway watch %s, location \"%s\"",
             s.speaker ? "on" : "off", s.voice ? "on" : "off", (unsigned)s.volume, settings_core_tz(&s, &s_def),
             s.scanback ? "on" : "off", s.arpwatch ? "on" : "off", s.location);
    return ESP_OK;
}
