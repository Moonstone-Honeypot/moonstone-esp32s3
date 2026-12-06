#include "packs.h"

#include <stdbool.h>
#include "esp_attr.h"
#include "esp_check.h"
#include "esp_log.h"

static const char *TAG = "packs";

/* The blob compiled by tools/packc.py and embedded in the firmware image. */
extern const uint8_t packs_bin_start[] asm("_binary_packs_bin_start");
extern const uint8_t packs_bin_end[]   asm("_binary_packs_bin_end");
extern const uint8_t intel_bin_start[] asm("_binary_intel_bin_start");
extern const uint8_t intel_bin_end[]   asm("_binary_intel_bin_end");

static pack_t s_pack;            /* ~11 KB, parsed once, read-only after */
static bool s_loaded;

/* The one place that knows where the blob lives. Moving packs to their own
 * flash partition (D-14) changes only this function. */
static const uint8_t *pack_blob(size_t *len)
{
    *len = (size_t)(packs_bin_end - packs_bin_start);
    return packs_bin_start;
}

esp_err_t packs_load(void)
{
    ESP_RETURN_ON_FALSE(!s_loaded, ESP_ERR_INVALID_STATE, TAG, "already loaded");
    size_t len = 0;
    const uint8_t *blob = pack_blob(&len);
    const pack_err_t err = pack_parse(blob, len, &s_pack);
    if (err != PACK_OK) {
        ESP_LOGE(TAG, "pack rejected (%s, %u bytes): no decoys", pack_strerror(err), (unsigned)len);
        return ESP_ERR_INVALID_STATE;
    }
    s_loaded = true;
    ESP_LOGI(TAG, "persona %s: %u trap(s), %u known defaults (%u bytes)", s_pack.persona.id,
             s_pack.n_traps, s_pack.n_creds, (unsigned)len);
    return ESP_OK;
}

const pack_t *packs_get(void)
{
    return s_loaded ? &s_pack : NULL;
}

/* ~7 KB of vendor names: PSRAM. The OUI table itself stays in the blob. */
EXT_RAM_BSS_ATTR static intel_t s_intel;
static int s_intel_state;      /* 0 not tried, 1 ok, -1 rejected; app_main only */

const intel_t *packs_intel(void)
{
    if (s_intel_state == 0) {
        const size_t len = (size_t)(intel_bin_end - intel_bin_start);
        const intel_err_t err = intel_parse(intel_bin_start, len, &s_intel);
        s_intel_state = err == INTEL_OK ? 1 : -1;
        if (err == INTEL_OK) {
            ESP_LOGI(TAG, "intel: %u vendors, %u MAC prefixes, %u scan-back ports (%u bytes)",
                     s_intel.n_vendors, (unsigned)s_intel.n_oui, s_intel.n_ports, (unsigned)len);
        } else {
            ESP_LOGE(TAG, "intel rejected (error %d, %u bytes): no vendor names, no scan-back",
                     (int)err, (unsigned)len);
        }
    }
    return s_intel_state == 1 ? &s_intel : NULL;
}
