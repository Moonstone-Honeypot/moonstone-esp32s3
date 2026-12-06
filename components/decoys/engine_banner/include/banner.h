#pragma once

/*
 * banner engine: send the trap's banner on connect, read the client's first
 * line (e.g. an SSH client's version string, which travels in plain text
 * before any encryption), report it, close. Configured by the trap pack.
 * Pure C on the decoy_core handler API, so host replay runs the real code.
 */

#include <stdbool.h>
#include <stddef.h>
#include "decoy_core.h"
#include "pack.h"

#ifdef __cplusplus
extern "C" {
#endif

#define BANNER_TEXT_MAX  (PACK_BANNER_MAX + PACK_ID_MAX + 32)
#define BANNER_HELLO_MAX 255    /* bytes of the client's first line looked at */

typedef struct {
    const pack_trap_t *trap;
    size_t text_len;
    char text[BANNER_TEXT_MAX + 1];   /* banner, {hostname} expanded */
} banner_cfg_t;

/** False if the trap isn't a banner trap or the banner doesn't fit. */
bool banner_prepare(banner_cfg_t *cfg, const pack_trap_t *trap, const char *hostname);

/** decoy_core session handler; ctx is a prepared banner_cfg_t. */
void banner_session(decoy_session_t *s, void *ctx);

#ifdef __cplusplus
}
#endif
