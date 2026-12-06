#pragma once

#include <stdint.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Initialise NVS (erasing it if the layout changed), load the persistent
 * counters and increment the boot count. Call once, early in app_main.
 */
esp_err_t storage_init(void);

/** Number of boots, including this one. */
uint32_t storage_boot_count(void);

/** Detections recorded across all boots. */
uint32_t storage_total_detections(void);

/**
 * Count one new detection. Safe from any task. The value is kept in RAM and
 * written to flash at most once per minute (flash wear), so up to a minute
 * of increments can be lost on power failure.
 */
void storage_count_detection(void);

/**
 * Random 16-bit ID drawn on first boot and then kept in NVS, so per-unit
 * identity (e.g. the DHCP hostname suffix) is stable across reboots but
 * differs between units. Wiped with NVS (factory reset).
 */
uint16_t storage_unit_id(void);

/**
 * Per-unit blob in NVS (e.g. the SSH host key). get: *len is the buffer size
 * in, the blob size out; ESP_ERR_NVS_NOT_FOUND if absent. Keys <= 15 chars.
 */
esp_err_t storage_get_blob(const char *key, void *buf, size_t *len);
esp_err_t storage_set_blob(const char *key, const void *buf, size_t len);

/** Erase all of NVS on the next boot, then reboot now (never returns).
 *  Internal-RAM tasks only (rule 11 does not apply: no flash I/O here). */
void storage_factory_reset(void);

#ifdef __cplusplus
}
#endif
