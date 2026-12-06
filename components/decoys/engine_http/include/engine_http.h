#pragma once

#include "esp_err.h"
#include "http_login.h"
#include "pack.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Register one http-login trap from the pack with decoy_core on every port
 * the persona gives it. See http_login.h for the behaviour. Call before
 * decoy_core_start(); pack and trap must stay valid.
 */
esp_err_t engine_http_register(const pack_t *pack, const pack_trap_t *trap, const char *hostname);

/** The owner routes (D-11) for every http-login trap; before decoy_core_start(). */
void engine_http_set_owner(const http_owner_t *owner);

#ifdef __cplusplus
}
#endif
