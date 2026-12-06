#pragma once

#include "esp_err.h"
#include "pack.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Register one rtsp trap from the pack with decoy_core on every port the
 * persona gives it. See rtsp.h for the behaviour. Call before
 * decoy_core_start(); pack and trap must stay valid.
 */
esp_err_t engine_rtsp_register(const pack_t *pack, const pack_trap_t *trap);

#ifdef __cplusplus
}
#endif
