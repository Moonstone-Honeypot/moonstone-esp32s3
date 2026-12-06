#pragma once
/*
 * Spoken alarm (D-19): one beep, then one announcement per alarm.
 * Sentences come from packs/voice/announcements.yaml (see announce.h); a
 * newer alarm cancels the one still being prepared or spoken.
 */
#include <stdbool.h>
#include <stddef.h>
#include "announce.h"
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

/** True when the firmware was built with CONFIG_MOONSTONE_VOICE. */
bool voice_enabled(void);

/** Call once after alarm_init(): runs the voice self-test in the background. */
esp_err_t voice_init(void);

/**
 * Raise an alarm: beep now (if beep), then speak the sentence for v. Returns at once.
 * Anything still being prepared or spoken for an earlier alarm is dropped.
 * The only way to make Moonstone speak (rule 8): typed values, no text.
 * Without the voice (or if its self-test failed): the beep alone.
 */
void voice_alarm(const announce_vars_t *v, bool beep);

/**
 * Speak an identification update (v->kind is forced to ANNOUNCE_IDENTIFIED),
 * no beep. Lower priority than an alarm: dropped while an alarm is being
 * prepared or spoken, cancelled by a new one. Returns at once.
 */
void voice_identified(const announce_vars_t *v);

/** State and the last announcement's timings as a JSON object (never the sentence). */
void voice_status_json(char *buf, size_t cap);

/** Owner settings (S4): spoken announcements on/off (off = beep only) and
 *  the level, a percentage of CONFIG_MOONSTONE_VOICE_PEAK. */
void voice_set_output(bool on, unsigned volume_pct);

#ifdef __cplusplus
}
#endif
