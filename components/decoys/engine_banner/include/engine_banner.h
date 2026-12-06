#pragma once

#include "esp_err.h"
#include "pack.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Register one banner trap (e.g. SSH) from the pack with decoy_core on every
 * port the persona gives it: send the banner, record the client's first
 * line, close. Call before decoy_core_start(); trap must stay valid.
 */
esp_err_t engine_banner_register(const pack_trap_t *trap, const char *hostname);

#ifdef __cplusplus
}
#endif
