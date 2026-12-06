#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

#define WEBUI_PORT 8080

/**
 * Start the read-only status UI on port 8080.
 *   GET /            page (embedded www/index.html)
 *   GET /app.js      script (separate file so CSP can forbid inline JS)
 *   GET /api/status  device status JSON
 *   GET /api/events  detections JSON, newest first
 *   POST /api/clear  clear detections (only with CONFIG_MOONSTONE_WEBUI_ALLOW_CLEAR;
 *                    requires header "X-Moonstone-Action: clear")
 * Off unless CONFIG_MOONSTONE_WEBUI_8080 (default n): then this returns
 * ESP_OK and opens nothing. Requests to :8080 are never reported.
 */
esp_err_t webui_start(void);

/* ---- content, shared with the owner routes on the HTTP trap (D-11) -------
 * None of these touch flash: they run on decoy workers (PSRAM stacks). */

/** Header lines (CSP etc.), each ending in CRLF. */
const char *webui_security_headers(void);

/** "/" and "/app.js": the embedded page and script. false for other paths. */
bool webui_asset(const char *path, size_t path_len, const char **body, size_t *len, const char **type);

/** Status JSON into buf; returns its length, 0 if it didn't fit. */
size_t webui_status_json(char *buf, size_t cap);

typedef bool (*webui_send_fn)(void *ctx, const char *buf, size_t len);
/** Events JSON, newest first, in pieces through send. */
bool webui_events_json(webui_send_fn send, void *ctx);

bool webui_clear_enabled(void);   /* CONFIG_MOONSTONE_WEBUI_ALLOW_CLEAR */
void webui_clear(void);           /* detections, scan limits, gateway relearn */

/** Tell the UI which decoy ports are listening (copied; max 8). */
void webui_set_decoy_ports(const uint16_t *ports, size_t n);

#ifdef __cplusplus
}
#endif
