#pragma once

#include <stdint.h>

#define FONT_W 5
#define FONT_H 7

/**
 * Column bitmap (5 bytes, bit 0 = top row) for character c.
 * Lower case maps to upper case; unsupported characters map to '?'.
 * Also: space . : / - ! and '*', which draws a filled dot (status bullet).
 */
const uint8_t *font5x7_glyph(char c);
