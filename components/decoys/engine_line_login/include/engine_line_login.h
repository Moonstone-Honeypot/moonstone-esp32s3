#pragma once

#include "esp_err.h"
#include "pack.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Register one line-login trap from the pack with decoy_core, on every port
 * the persona gives it. `hostname` is our persona hostname (prompt
 * {hostname}). Behaviour comes from the trap: negotiation, banner, prompts,
 * max attempts, always the failure text, never a shell, byte/idle/deadline
 * limits. Usernames are reported to detect (sanitised there); passwords are
 * classified against the pack's known defaults and wiped, never stored.
 * Call before decoy_core_start(). pack and trap must stay valid.
 */
esp_err_t engine_line_login_register(const pack_t *pack, const pack_trap_t *trap, const char *hostname);

#ifdef __cplusplus
}
#endif
