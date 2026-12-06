#pragma once

/* Onboard speaker (J2) backend: ES8311 DAC -> NS4150B amp. Private to alarm. */

#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"

/**
 * Power the audio rail, configure the ES8311 for PLAYBACK ONLY and start an
 * I2S TX-only channel. On failure everything is torn down again (rail off).
 */
esp_err_t speaker_session_begin(uint32_t rate_hz);

/** Play one short beep. Only between begin and end, in a 16 kHz session. */
esp_err_t speaker_beep(void);

/** Beep peak (of 32767); takes effect at the next beep. */
void speaker_set_amplitude(int amp);

/** Play mono 16-bit PCM at the session's rate (blocks until queued). */
esp_err_t speaker_write(const int16_t *mono, size_t n);

/** Silence, tear down I2S and I2C, power the rail OFF. Always safe to call. */
void speaker_session_end(void);
