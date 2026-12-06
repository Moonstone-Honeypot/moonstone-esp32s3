#pragma once

#include "esp_err.h"
#include "intel.h"
#include "pack.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Parse the compiled pack (persona, traps, known defaults). Call once at boot.
 * On failure the device keeps running without decoys (a bad pack must never
 * brick a unit, D-09); packs_get() then returns NULL.
 */
esp_err_t packs_load(void);

/** The loaded pack, or NULL if packs_load() failed or wasn't called. */
const pack_t *packs_get(void);

/**
 * LAN intel (vendors by MAC prefix, scan-back ports), parsed on first call.
 * NULL if the blob is rejected: identification then runs without vendor
 * names or scan-back.
 */
const intel_t *packs_intel(void);

#ifdef __cplusplus
}
#endif
