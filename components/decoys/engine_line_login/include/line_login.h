#pragma once

/*
 * line-login engine: a Telnet-style login that never succeeds, configured
 * entirely by a trap pack (negotiation bytes, banner, prompts, attempts,
 * failure text and delay, limits). Pure C on top of the decoy_core handler
 * API, so the host replay tests run the real session code.
 *
 * Passwords (D-08): read with echo off, classified against the pack's
 * known-default list, then wiped. Only the classification is reported.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "decoy_core.h"
#include "pack.h"

#ifdef __cplusplus
extern "C" {
#endif

#define LINE_LOGIN_PROMPT_MAX   (PACK_STR_MAX + PACK_ID_MAX + 32)
#define LINE_LOGIN_GREETING_MAX (PACK_NEG_MAX + PACK_BANNER_MAX + LINE_LOGIN_PROMPT_MAX)

typedef struct {
    const pack_t *pack;                    /* known-default list */
    const pack_trap_t *trap;
    uint32_t (*random)(void);              /* failure-delay jitter source */
    size_t greeting_len;
    size_t prompt_len;
    uint8_t greeting[LINE_LOGIN_GREETING_MAX];  /* negotiation + banner + first prompt */
    char prompt[LINE_LOGIN_PROMPT_MAX + 1];     /* login prompt, {hostname} expanded */
} line_login_cfg_t;

/**
 * Build the session config for one line-login trap. `hostname` is our own
 * persona hostname (never attacker text); pack and trap must outlive cfg.
 * False if the trap isn't line-login or a prompt doesn't fit.
 */
bool line_login_prepare(line_login_cfg_t *cfg, const pack_t *pack, const pack_trap_t *trap,
                        const char *hostname, uint32_t (*random)(void));

/** decoy_core session handler; ctx is a prepared line_login_cfg_t. */
void line_login_session(decoy_session_t *s, void *ctx);

#ifdef __cplusplus
}
#endif
