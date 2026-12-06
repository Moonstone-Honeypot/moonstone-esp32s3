#pragma once

#include "esp_err.h"
#include "pack.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Register one ssh-login trap (wolfSSH) with decoy_core on every port the
 * persona gives it. A real SSH server up to authentication: version string
 * from the trap (prompts.banner), full key exchange with a persistent
 * per-unit host key (generated once, kept in NVS so returning clients don't
 * see "host key changed"), then password auth that always fails, at most
 * limits.max_attempts times, then disconnect. Never a shell.
 *
 * Usernames are reported to detect; each password is classified against the
 * pack's known defaults and never stored (D-08). At most ENGINE_SSH_MAX_SESSIONS
 * run at once (RAM); extra connections are closed after the handshake report.
 * Call before decoy_core_start(); pack and trap must stay valid.
 */
esp_err_t engine_ssh_register(const pack_t *pack, const pack_trap_t *trap);

#define ENGINE_SSH_MAX_SESSIONS 2

#ifdef __cplusplus
}
#endif
