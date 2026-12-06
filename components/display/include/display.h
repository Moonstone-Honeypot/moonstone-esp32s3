#pragma once

#include <stdbool.h>
#include "esp_err.h"
#include "idle_screen.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Power and initialise the e-paper. Call once, after board_init(). */
esp_err_t display_init(void);

/**
 * Full-screen message: up to two short text lines, centred.
 * Supported glyphs: A-Z (lower case is upper-cased), 0-9, space . : / -
 * line2 may be NULL. Not thread-safe: call from one task only. Blocks ~2 s.
 */
esp_err_t display_show_message(const char *line1, const char *line2);

/**
 * Draw a QR code encoding `payload` with `caption` printed beneath it.
 * Use an upper-case URL (e.g. "HTTP://192.168.1.16/") so the QR uses the
 * compact alphanumeric mode. Not thread-safe. Blocks ~2 s.
 */
esp_err_t display_show_qr(const char *payload, const char *caption);

/**
 * The idle screen (D-18): header, QR for qr_payload (upper-case URL), status
 * line, IP. partial: refresh without the full-screen flash (only the header
 * should differ). Not thread-safe. Blocks ~0.5 s (partial) or ~2 s.
 */
esp_err_t display_show_idle(const idle_screen_t *scr, const char *qr_payload, bool partial);

#ifdef __cplusplus
}
#endif
