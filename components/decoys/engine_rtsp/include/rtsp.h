#pragma once

/*
 * rtsp engine: a camera/NVR RTSP server that answers OPTIONS and demands
 * authentication for everything else, forever. Configured by the trap pack
 * (Server header, Public method list, Digest or Basic realm, max attempts,
 * failure delay). Several requests per connection (RTSP keeps it open).
 *
 *   - Every request line is reported (scanner paths such as /live.sdp).
 *   - A request with credentials is a login attempt. Basic: the password is
 *     classified against the known defaults and wiped. Digest: the password
 *     is never sent; for each known default with that username we compute
 *     the response it would give and compare, so a known default is still
 *     recognised (D-08). After max_attempts the connection closes.
 *
 * Pure C on the decoy_core handler API: host replay and fuzzing run it.
 */

#include <stdbool.h>
#include <stdint.h>
#include "decoy_core.h"
#include "pack.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    const pack_t *pack;
    const pack_trap_t *trap;
    uint32_t (*random)(void);       /* nonce and failure-delay source */
} rtsp_cfg_t;

bool rtsp_prepare(rtsp_cfg_t *cfg, const pack_t *pack, const pack_trap_t *trap, uint32_t (*random)(void));

/** decoy_core session handler; ctx is a prepared rtsp_cfg_t. */
void rtsp_session(decoy_session_t *s, void *ctx);

/**
 * Classify a Digest response against the known defaults (exposed for tests):
 * the known-default id whose password reproduces it, or DETECT_CRED_UNKNOWN.
 */
uint16_t rtsp_classify_digest(const pack_t *pack, const char *auth, size_t auth_len,
                              const char *method, size_t method_len, const char *realm, const char *nonce,
                              char user_out[65], size_t *user_len);

#ifdef __cplusplus
}
#endif
