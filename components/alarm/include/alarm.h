#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Start the alarm task and queue the power-up test beep. */
esp_err_t alarm_init(void);

/**
 * One short beep (and an "ALARM" log line). Non-blocking, safe from any task.
 * At most one beep waits to be played; calls while one is waiting are
 * dropped, so a flood can't build up a queue of beeps.
 */
void alarm_beep(void);

#define ALARM_MAX_PENDING 1

/** Polled during playback; return true to stop at once. */
typedef bool (*alarm_cancel_fn)(void *ctx);

/**
 * Play mono 16-bit PCM through the speaker in its own session (audio rail on
 * only for the playback). Blocks until done; waits for a waiting beep first.
 * cancel (may be NULL) is polled every ~40 ms; when it returns true playback
 * stops and ESP_ERR_INVALID_STATE is returned. Callers pass only audio
 * Moonstone generated itself (rule 8).
 */
/** Owner settings (S4): sound on/off (off = log only) and the level, a
 *  percentage of the Kconfig beep amplitude. Takes effect at the next beep. */
void alarm_set_output(bool sound, unsigned volume_pct);
bool alarm_sound_on(void);

esp_err_t alarm_pcm_play(const int16_t *mono, size_t n, uint32_t rate_hz, alarm_cancel_fn cancel, void *ctx);

#ifdef __cplusplus
}
#endif
