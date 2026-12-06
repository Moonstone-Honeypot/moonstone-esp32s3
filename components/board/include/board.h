#pragma once

#include <stdbool.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Waveshare ESP32-S3-ePaper-1.54 V2 pin map (from Waveshare user_config.h). */
#define BOARD_EPD_SPI_HOST   SPI2_HOST
#define BOARD_EPD_PIN_DC     10
#define BOARD_EPD_PIN_CS     11
#define BOARD_EPD_PIN_SCK    12
#define BOARD_EPD_PIN_MOSI   13
#define BOARD_EPD_PIN_RST    9
#define BOARD_EPD_PIN_BUSY   8

/**
 * Bring the board into a known state. Call first thing in app_main.
 *  - Audio rail OFF and held (GPIO42 high): codec, speaker amp and microphone
 *    unpowered. Only the alarm turns it on, briefly, via board_audio_rail().
 *  - E-paper power rail OFF (GPIO6 high) until board_epd_power(true).
 */
esp_err_t board_init(void);

/**
 * Switch the audio rail (GPIO42, active low): speaker amp + ES8311 codec +
 * microphone. Only the alarm's speaker backend may call this, and only for
 * the length of a beep. The microphone is never recorded.
 */
esp_err_t board_audio_rail(bool on);

/** Switch the e-paper power rail (GPIO6, active low). */
esp_err_t board_epd_power(bool on);

#ifdef __cplusplus
}
#endif
