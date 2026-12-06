#include "storage.h"

#include <stdatomic.h>
#include <stdbool.h>
#include "esp_check.h"
#include "esp_attr.h"
#include "esp_log.h"
#include "esp_system.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "nvs.h"
#include "nvs_flash.h"

static const char *TAG = "storage";

#define NVS_NAMESPACE   "moonstone"
#define KEY_BOOTS       "boots"
#define KEY_DETECTIONS  "detections"
#define KEY_UNIT_ID     "unit_id"
#define FLUSH_PERIOD_US (60ULL * 1000 * 1000)

static _Atomic uint32_t s_boots;
static _Atomic uint32_t s_detections;
static _Atomic bool s_dirty;
static uint16_t s_unit_id;                 /* set once in storage_init */
static esp_timer_handle_t s_flush_timer;

static esp_err_t write_u32(const char *key, uint32_t val)
{
    nvs_handle_t h;
    ESP_RETURN_ON_ERROR(nvs_open(NVS_NAMESPACE, NVS_READWRITE, &h), TAG, "open");
    esp_err_t err = nvs_set_u32(h, key, val);
    if (err == ESP_OK) err = nvs_commit(h);
    nvs_close(h);
    return err;
}

static uint32_t read_u32(nvs_handle_t h, const char *key)
{
    uint32_t v = 0;
    const esp_err_t err = nvs_get_u32(h, key, &v);
    if (err != ESP_OK && err != ESP_ERR_NVS_NOT_FOUND) {
        ESP_LOGW(TAG, "read %s: %s", key, esp_err_to_name(err));
    }
    return v;
}

static void flush_cb(void *arg)
{
    (void)arg;
    if (!atomic_exchange(&s_dirty, false)) return;
    const esp_err_t err = write_u32(KEY_DETECTIONS, atomic_load(&s_detections));
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "flush detections: %s", esp_err_to_name(err));
        atomic_store(&s_dirty, true);   /* retry next period */
    }
}

/* Factory reset (D-13): a marker that survives esp_restart() but not a power
 * cycle; the next boot erases NVS before anything opens it. Erasing while
 * other tasks hold NVS handles would be unsafe, hence the reboot first. */
#define RESET_MAGIC 0x4D4F4F4EUL          /* "MOON" */
static RTC_NOINIT_ATTR uint32_t s_reset_marker;

void storage_factory_reset(void)
{
    ESP_LOGW(TAG, "factory reset: erasing NVS on the next boot, rebooting");
    s_reset_marker = RESET_MAGIC;
    esp_restart();
}

esp_err_t storage_init(void)
{
    if (s_reset_marker == RESET_MAGIC) {
        s_reset_marker = 0;
        ESP_LOGW(TAG, "factory reset: erasing NVS");
        ESP_RETURN_ON_ERROR(nvs_flash_erase(), TAG, "factory erase");
    }
    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_LOGW(TAG, "NVS needs erase (%s)", esp_err_to_name(err));
        ESP_RETURN_ON_ERROR(nvs_flash_erase(), TAG, "erase");
        err = nvs_flash_init();
    }
    ESP_RETURN_ON_ERROR(err, TAG, "nvs_flash_init");

    /* Read-write handle: a read-only open fails if the namespace doesn't exist yet (first boot). */
    nvs_handle_t h;
    ESP_RETURN_ON_ERROR(nvs_open(NVS_NAMESPACE, NVS_READWRITE, &h), TAG, "open");
    const uint32_t boots = read_u32(h, KEY_BOOTS);
    const uint32_t detections = read_u32(h, KEY_DETECTIONS);
    err = nvs_get_u16(h, KEY_UNIT_ID, &s_unit_id);
    if (err == ESP_ERR_NVS_NOT_FOUND) {
        s_unit_id = (uint16_t)esp_random();
        err = nvs_set_u16(h, KEY_UNIT_ID, s_unit_id);
        if (err == ESP_OK) err = nvs_commit(h);
    }
    nvs_close(h);
    if (err != ESP_OK) ESP_LOGW(TAG, "unit id: %s (using 0x%04x this boot)", esp_err_to_name(err), s_unit_id);

    atomic_store(&s_boots, boots < UINT32_MAX ? boots + 1 : boots);
    atomic_store(&s_detections, detections);
    ESP_RETURN_ON_ERROR(write_u32(KEY_BOOTS, atomic_load(&s_boots)), TAG, "write boots");

    const esp_timer_create_args_t targs = { .callback = flush_cb, .name = "nvs_flush" };
    ESP_RETURN_ON_ERROR(esp_timer_create(&targs, &s_flush_timer), TAG, "timer");
    ESP_RETURN_ON_ERROR(esp_timer_start_periodic(s_flush_timer, FLUSH_PERIOD_US), TAG, "timer start");

    ESP_LOGI(TAG, "boot #%" PRIu32 ", %" PRIu32 " detections recorded so far",
             atomic_load(&s_boots), detections);
    return ESP_OK;
}

uint32_t storage_boot_count(void)
{
    return atomic_load(&s_boots);
}

uint32_t storage_total_detections(void)
{
    return atomic_load(&s_detections);
}

esp_err_t storage_get_blob(const char *key, void *buf, size_t *len)
{
    ESP_RETURN_ON_FALSE(key != NULL && buf != NULL && len != NULL, ESP_ERR_INVALID_ARG, TAG, "args");
    nvs_handle_t h;
    ESP_RETURN_ON_ERROR(nvs_open(NVS_NAMESPACE, NVS_READONLY, &h), TAG, "open");
    const esp_err_t err = nvs_get_blob(h, key, buf, len);
    nvs_close(h);
    return err;
}

esp_err_t storage_set_blob(const char *key, const void *buf, size_t len)
{
    ESP_RETURN_ON_FALSE(key != NULL && buf != NULL && len > 0, ESP_ERR_INVALID_ARG, TAG, "args");
    nvs_handle_t h;
    ESP_RETURN_ON_ERROR(nvs_open(NVS_NAMESPACE, NVS_READWRITE, &h), TAG, "open");
    esp_err_t err = nvs_set_blob(h, key, buf, len);
    if (err == ESP_OK) err = nvs_commit(h);
    nvs_close(h);
    return err;
}

uint16_t storage_unit_id(void)
{
    return s_unit_id;
}

void storage_count_detection(void)
{
    uint32_t v = atomic_load(&s_detections);
    while (v < UINT32_MAX && !atomic_compare_exchange_weak(&s_detections, &v, v + 1)) {
    }
    atomic_store(&s_dirty, true);
}
