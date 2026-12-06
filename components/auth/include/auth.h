#pragma once
/*
 * Home-mode login (D-11) on the persona's HTTP trap port: the IDF side of
 * auth_core (lock, hardware RNG, uptime) and the owner routes the http-login
 * engine calls (engine_http_set_owner). See http_login.h for the routing.
 *
 * With a live session:
 *   GET /            dashboard page        GET /app.js       script
 *   GET /api/status  status JSON           GET /api/events   events JSON
 *   POST /api/clear  (CONFIG_MOONSTONE_WEBUI_ALLOW_CLEAR)    else 404
 * Every response carries the trap's Server header.
 */
#include <stdbool.h>
#include <stdint.h>
#include "auth_core.h"
#include "esp_err.h"

/** on_token: called after a login burns the token (redraw the QR). Before the decoys start. */
esp_err_t auth_init(void (*on_token)(void));

/** The current QR token; gen changes whenever it does. false if none. */
bool auth_qr_token(char out[AUTH_TOKEN_LEN + 1], uint32_t *gen);

/** End every web session (ARP spoof, D-10). */
void auth_end_sessions(void);
