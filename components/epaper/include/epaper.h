#pragma once

#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

/* 1.54" 200x200 B/W panel, SSD1681-class controller (Waveshare V2 board). */
#define EPAPER_WIDTH   200
#define EPAPER_HEIGHT  200
#define EPAPER_STRIDE  (EPAPER_WIDTH / 8)               /* bytes per row */
#define EPAPER_FB_SIZE (EPAPER_STRIDE * EPAPER_HEIGHT)  /* 5000 bytes */

/*
 * Framebuffer format: row-major, 1 bit per pixel, MSB = leftmost pixel,
 * bit set = WHITE, bit clear = BLACK.  Pixel (x,y) lives at
 *   fb[y * EPAPER_STRIDE + x / 8], bit (7 - x % 8).
 */

/** Power the panel, set up SPI and GPIO. Call once, after board_init(). */
esp_err_t epaper_init(void);

/**
 * Full (flicker) refresh with the given framebuffer, then put the controller
 * into deep sleep. len must equal EPAPER_FB_SIZE. Blocks ~2 s.
 */
esp_err_t epaper_show(const uint8_t *fb, size_t len);

/**
 * Partial refresh: only pixels that differ from the last image change, no
 * full-screen flash (~0.5 s). Ghosting builds up: do a full refresh now and
 * then (idle screen: nightly). Falls back to a full refresh if nothing has
 * been shown yet.
 */
esp_err_t epaper_show_partial(const uint8_t *fb, size_t len);

#ifdef __cplusplus
}
#endif
