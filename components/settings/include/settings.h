#pragma once
/*
 * Owner settings on the board (S4): settings_core plus NVS and one task.
 *
 * Requests come from the dashboard, which runs on decoy workers (PSRAM
 * stacks: rule 11, never touch flash). So settings_request() and
 * settings_action() only validate and queue; the settings task (internal
 * RAM stack) writes NVS, swaps the live copy and calls the callbacks.
 */
#include <stdbool.h>
#include <stddef.h>
#include "esp_err.h"
#include "json_writer.h"
#include "settings_core.h"

/* Called in the settings task after a change was stored (old -> new), and
 * once from settings_init() with old == NULL. */
typedef void (*settings_change_fn)(const settings_t *old, const settings_t *now);
typedef void (*settings_action_fn)(settings_action_t a);

/** From app_main (internal RAM): load, sanitize, apply once, start the task. */
esp_err_t settings_init(const settings_defaults_t *d, settings_change_fn on_change, settings_action_fn on_action);

/** A copy of the live settings (defaults before settings_init). */
void settings_get(settings_t *out);

/** The POSIX TZ string now in force. */
void settings_tz(char *out, size_t cap);

/** Validate and queue one change. false + *err (static text) if refused. Any task. */
bool settings_request(const char *key, size_t klen, const char *val, size_t vlen, const char **err);

/** Queue an action. false + *err if unknown or the queue is full. Any task. */
bool settings_request_action(const char *name, size_t len, const char **err);

/** {"settings":[...],"actions":[...]} for the dashboard. */
void settings_json(jw_t *w, bool clear_enabled);
