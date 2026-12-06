#include "display.h"

#include <stdbool.h>
#include <string.h>
#include "epaper.h"
#include "esp_check.h"
#include "esp_log.h"
#include "font5x7.h"
#include "idle_screen.h"
#include "qrcode.h"

static const char *TAG = "display";

/* Layout (200x200) */
#define TEXT_SCALE      2
#define CHAR_ADV        ((FONT_W + 1) * TEXT_SCALE)   /* 12 px per glyph */
#define TEXT_H          (FONT_H * TEXT_SCALE)         /* 14 px */
#define CAPTION_AREA_H  24                            /* bottom band for the IP */
#define QR_QUIET        4                             /* modules of quiet zone per side */
#define QR_MAX_VERSION  5                             /* 37x37 modules: plenty for a URL */
#define MAX_TEXT_CHARS  (EPAPER_WIDTH / CHAR_ADV)     /* 16 */

/* Static .bss is internal DRAM, so it is DMA-capable for the SPI transfer. */
static uint8_t s_fb[EPAPER_FB_SIZE] __attribute__((aligned(4)));
static bool s_ready;

/* esp_qrcode's callback takes no context argument; display calls are
 * single-task by contract, so file-scope slots are safe. */
static esp_err_t s_qr_result;
static int s_qr_top, s_qr_area, s_qr_quiet, s_qr_max_scale;   /* box the QR goes in */

/* ---- drawing primitives ------------------------------------------------ */

static void fb_clear(void)
{
    memset(s_fb, 0xFF, sizeof(s_fb));   /* all white */
}

static void fb_black(int x, int y)
{
    if (x < 0 || y < 0 || x >= EPAPER_WIDTH || y >= EPAPER_HEIGHT) {
        return;
    }
    s_fb[y * EPAPER_STRIDE + (x >> 3)] &= (uint8_t)~(0x80u >> (x & 7));
}

static void fb_fill_black(int x0, int y0, int w, int h)
{
    for (int y = y0; y < y0 + h; y++) {
        for (int x = x0; x < x0 + w; x++) {
            fb_black(x, y);
        }
    }
}

static void fb_white(int x, int y)
{
    if (x < 0 || y < 0 || x >= EPAPER_WIDTH || y >= EPAPER_HEIGHT) return;
    s_fb[y * EPAPER_STRIDE + (x >> 3)] |= (uint8_t)(0x80u >> (x & 7));
}

/* Advance of one character in pixels at scale: glyph + 1 px gap per scale
 * step; a space is half that when narrow (status line). */
static int char_adv(char c, int scale, bool narrow_space)
{
    return (c == ' ' && narrow_space ? (FONT_W + 1) / 2 : FONT_W + 1) * scale;
}

/* Text at (x, y) top-left, glyphs scale x scale. white: draw white pixels
 * (on a black band). */
static void draw_text_ex(const char *s, int x, int y, int scale, bool white, bool narrow_space)
{
    for (; *s != '\0'; x += char_adv(*s, scale, narrow_space), s++) {
        const uint8_t *g = font5x7_glyph(*s);
        for (int col = 0; col < FONT_W; col++) {
            for (int row = 0; row < FONT_H; row++) {
                if (!(g[col] & (1u << row))) continue;
                for (int dy = 0; dy < scale; dy++) {
                    for (int dx = 0; dx < scale; dx++) {
                        if (white) fb_white(x + col * scale + dx, y + row * scale + dy);
                        else fb_black(x + col * scale + dx, y + row * scale + dy);
                    }
                }
            }
        }
    }
}

static void draw_text_at(const char *s, int x, int y, int scale, bool white)
{
    draw_text_ex(s, x, y, scale, white, false);
}

static int text_width_ex(const char *s, int scale, bool narrow_space)
{
    int w = 0;
    for (; *s != '\0'; s++) w += char_adv(*s, scale, narrow_space);
    return w > 0 ? w - scale : 0;                /* no gap after the last glyph */
}

static int text_width(const char *s, int scale)
{
    return text_width_ex(s, scale, false);
}

/* Draw text centred horizontally with top at y. Over-long text is rejected. */
static esp_err_t draw_text_centered(const char *s, int y)
{
    const size_t n = strnlen(s, MAX_TEXT_CHARS + 1);
    ESP_RETURN_ON_FALSE(n <= MAX_TEXT_CHARS, ESP_ERR_INVALID_SIZE, TAG,
                        "text longer than %d chars", MAX_TEXT_CHARS);
    const int width = (int)n * CHAR_ADV - TEXT_SCALE;   /* no trailing gap */
    int x = (EPAPER_WIDTH - width) / 2;

    for (size_t i = 0; i < n; i++, x += CHAR_ADV) {
        const uint8_t *g = font5x7_glyph(s[i]);
        for (int col = 0; col < FONT_W; col++) {
            for (int row = 0; row < FONT_H; row++) {
                if (g[col] & (1u << row)) {
                    fb_fill_black(x + col * TEXT_SCALE, y + row * TEXT_SCALE, TEXT_SCALE, TEXT_SCALE);
                }
            }
        }
    }
    return ESP_OK;
}

/* ---- QR ---------------------------------------------------------------- */

static void qr_draw_cb(esp_qrcode_handle_t qr)
{
    const int modules = esp_qrcode_get_size(qr);
    const int area = s_qr_area;
    int scale = modules > 0 ? area / (modules + 2 * s_qr_quiet) : 0;
    if (scale > s_qr_max_scale) scale = s_qr_max_scale;
    if (modules <= 0 || scale < 2) {
        ESP_LOGE(TAG, "QR too large: %d modules", modules);
        s_qr_result = ESP_ERR_INVALID_SIZE;
        return;
    }
    const int side = modules * scale;
    const int x0 = (EPAPER_WIDTH - side) / 2;
    const int y0 = s_qr_top + (area - side) / 2;

    for (int my = 0; my < modules; my++) {
        for (int mx = 0; mx < modules; mx++) {
            if (esp_qrcode_get_module(qr, mx, my)) {
                fb_fill_black(x0 + mx * scale, y0 + my * scale, scale, scale);
            }
        }
    }
    ESP_LOGI(TAG, "QR %dx%d modules, %d px/module", modules, modules, scale);
    s_qr_result = ESP_OK;
}

/* ---- public ------------------------------------------------------------ */

esp_err_t display_init(void)
{
    ESP_RETURN_ON_FALSE(!s_ready, ESP_ERR_INVALID_STATE, TAG, "already initialised");
    ESP_RETURN_ON_ERROR(epaper_init(), TAG, "epaper");
    s_ready = true;
    return ESP_OK;
}

esp_err_t display_show_message(const char *line1, const char *line2)
{
    ESP_RETURN_ON_FALSE(s_ready, ESP_ERR_INVALID_STATE, TAG, "not initialised");
    ESP_RETURN_ON_FALSE(line1 != NULL, ESP_ERR_INVALID_ARG, TAG, "line1 NULL");

    fb_clear();
    if (line2 == NULL) {
        ESP_RETURN_ON_ERROR(draw_text_centered(line1, (EPAPER_HEIGHT - TEXT_H) / 2), TAG, "line1");
    } else {
        ESP_RETURN_ON_ERROR(draw_text_centered(line1, EPAPER_HEIGHT / 2 - TEXT_H - 6), TAG, "line1");
        ESP_RETURN_ON_ERROR(draw_text_centered(line2, EPAPER_HEIGHT / 2 + 6), TAG, "line2");
    }
    return epaper_show(s_fb, sizeof(s_fb));
}

esp_err_t display_show_qr(const char *payload, const char *caption)
{
    ESP_RETURN_ON_FALSE(s_ready, ESP_ERR_INVALID_STATE, TAG, "not initialised");
    ESP_RETURN_ON_FALSE(payload != NULL && caption != NULL, ESP_ERR_INVALID_ARG, TAG, "NULL arg");

    fb_clear();
    s_qr_result = ESP_FAIL;
    s_qr_top = 0;
    s_qr_area = EPAPER_HEIGHT - CAPTION_AREA_H;                   /* 176 px square budget */
    s_qr_quiet = QR_QUIET;
    s_qr_max_scale = 64;
    esp_qrcode_config_t cfg = {
        .display_func = qr_draw_cb,
        .max_qrcode_version = QR_MAX_VERSION,
        .qrcode_ecc_level = ESP_QRCODE_ECC_MED,   /* library boosts ECC if it fits */
    };
    ESP_RETURN_ON_ERROR(esp_qrcode_generate(&cfg, payload), TAG, "QR encode");
    ESP_RETURN_ON_ERROR(s_qr_result, TAG, "QR draw");

    const int caption_y = EPAPER_HEIGHT - CAPTION_AREA_H + (CAPTION_AREA_H - TEXT_H) / 2;
    ESP_RETURN_ON_ERROR(draw_text_centered(caption, caption_y), TAG, "caption");
    return epaper_show(s_fb, sizeof(s_fb));
}

/* ---- idle screen (D-18) -------------------------------------------------- */

/* Layout, 200 x 200 (the brand is the largest text, the
 * time a reference line beneath it; centred vertically, even gaps). Rows
 * take 171 px; the 29 px left are 4 px top and bottom and 5-6 px between:
 *   y   4..24  MOONSTONE, scale 3, centred (159 px wide)
 *   y  30..43  DEC 05 15:07, scale 2, centred (142 px wide)
 *   y  50..149 QR, 4 px modules (25 x 25); the white around it is its quiet zone
 *   y 155..176 status, scale 3 (2 if it doesn't fit); alert: white on black
 *   y 182..195 IP (scale 2)
 */
#define IDLE_BRAND_Y    4
#define IDLE_TIME_Y     30
#define IDLE_QR_TOP     50
#define IDLE_QR_AREA    100
#define IDLE_STATUS_Y   155
#define IDLE_STATUS_H   22
#define IDLE_IP_Y       182

esp_err_t display_show_idle(const idle_screen_t *scr, const char *qr_payload, bool partial)
{
    ESP_RETURN_ON_FALSE(s_ready, ESP_ERR_INVALID_STATE, TAG, "not initialised");
    ESP_RETURN_ON_FALSE(scr != NULL && qr_payload != NULL, ESP_ERR_INVALID_ARG, TAG, "NULL arg");

    fb_clear();
    /* Brand large and centred; the date and time small beneath it. */
    draw_text_at("MOONSTONE", (EPAPER_WIDTH - text_width("MOONSTONE", 3)) / 2, IDLE_BRAND_Y, 3, false);
    const int hw = text_width(scr->header, 2);
    ESP_RETURN_ON_FALSE(hw <= EPAPER_WIDTH - 4, ESP_ERR_INVALID_SIZE, TAG, "time line too long");
    draw_text_at(scr->header, (EPAPER_WIDTH - hw) / 2, IDLE_TIME_Y, 2, false);

    /* QR: 4 px modules at most (version 2-3 fits the box). */
    s_qr_result = ESP_FAIL;
    s_qr_top = IDLE_QR_TOP;
    s_qr_area = IDLE_QR_AREA;
    s_qr_quiet = 0;                     /* the gaps around the QR are its quiet zone */
    s_qr_max_scale = 4;
    esp_qrcode_config_t cfg = {
        .display_func = qr_draw_cb,
        .max_qrcode_version = 3,
        .qrcode_ecc_level = ESP_QRCODE_ECC_MED,
    };
    ESP_RETURN_ON_ERROR(esp_qrcode_generate(&cfg, qr_payload), TAG, "QR encode");
    ESP_RETURN_ON_ERROR(s_qr_result, TAG, "QR draw");

    /* Status: as large as fits; an alert is white on a black band. */
    int scale = text_width_ex(scr->status, 3, true) <= EPAPER_WIDTH - 4 ? 3 : 2;
    const int sw = text_width_ex(scr->status, scale, true);
    ESP_RETURN_ON_FALSE(sw <= EPAPER_WIDTH - 4, ESP_ERR_INVALID_SIZE, TAG, "status too long");
    const int sy = IDLE_STATUS_Y + (IDLE_STATUS_H - FONT_H * scale) / 2;
    if (scr->alert) fb_fill_black(0, IDLE_STATUS_Y, EPAPER_WIDTH, IDLE_STATUS_H);
    draw_text_ex(scr->status, (EPAPER_WIDTH - sw) / 2, sy, scale, scr->alert, true);   /* narrow spaces */

    if (scr->ip[0] != '\0') {
        ESP_RETURN_ON_ERROR(draw_text_centered(scr->ip, IDLE_IP_Y), TAG, "ip");
    } else {
        ESP_RETURN_ON_ERROR(draw_text_centered("NOT CONNECTED", IDLE_IP_Y), TAG, "ip");
    }
    return partial ? epaper_show_partial(s_fb, sizeof(s_fb)) : epaper_show(s_fb, sizeof(s_fb));
}
