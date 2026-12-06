#pragma once

/*
 * http-login engine: an embedded web server's login page that never lets
 * anyone in. Configured by the trap pack (Server header, auth style, realm,
 * page HTML with {hostname} / {error}, form field names, failure text and
 * delay). One request per connection (Connection: close).
 *
 *   - Every request line is reported (scanner paths, exploit attempts).
 *   - Credentials from "Authorization: Basic" (any mode) or the form POST
 *     (form mode) are a login attempt: username reported, password
 *     classified against the known defaults and wiped (D-08).
 *
 * The owner (D-11): with an http_owner_t set, two requests are not the trap.
 *   - GET /<TOKEN> (the QR): redeem() burns it and starts a session; the
 *     answer is only a 303 to "/" with the session cookie. Nothing is ever
 *     served at the token URL. The request line is reported with the path
 *     masked ('*'), so the token never reaches the event log.
 *   - A request carrying a live session cookie: serve() answers it (the
 *     dashboard). Its request line is reported like any other visit.
 *   Everything else, including a wrong, used or expired token, is the trap.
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

#include "http_req.h"

#define HTTP_SESSION_COOKIE "SESSIONID"
#define HTTP_SID_MAX        64

typedef struct {
    /* path is "/..." as sent. On a match write the new session id (NUL-terminated). */
    bool (*redeem)(decoy_session_t *s, const char *path, size_t path_len, char sid[HTTP_SID_MAX + 1], void *ctx);
    /* true if sid is the live session, from the address it belongs to (refreshes it). */
    bool (*session)(decoy_session_t *s, const char *sid, size_t sid_len, void *ctx);
    /* Answer one owner request completely; server = the trap's Server header. */
    void (*serve)(decoy_session_t *s, const http_req_t *req, const char *server, void *ctx);
    void *ctx;
} http_owner_t;

typedef struct {
    const http_owner_t *owner;           /* NULL: the trap only */
    const pack_t *pack;
    const pack_trap_t *trap;
    uint32_t (*random)(void);
    char hostname[PACK_STR_MAX + 1];
} http_login_cfg_t;

bool http_login_prepare(http_login_cfg_t *cfg, const pack_t *pack, const pack_trap_t *trap,
                        const char *hostname, uint32_t (*random)(void));

/** decoy_core session handler; ctx is a prepared http_login_cfg_t. */
void http_login_session(decoy_session_t *s, void *ctx);

#ifdef __cplusplus
}
#endif
