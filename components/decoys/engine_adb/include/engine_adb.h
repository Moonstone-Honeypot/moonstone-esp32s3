#pragma once

#include "esp_err.h"
#include "pack.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Register one adb trap from the pack with decoy_core on every port the
 * persona gives it. See adb.h for the behaviour (nothing is ever executed).
 * Call before decoy_core_start(); trap must stay valid.
 */
esp_err_t engine_adb_register(const pack_trap_t *trap);

#ifdef __cplusplus
}
#endif
