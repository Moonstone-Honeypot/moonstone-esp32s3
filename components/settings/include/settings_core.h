#pragma once
/*
 * Owner settings (S4), pure C, host-tested (test_settings).
 *
 * One fixed table: alarm and voice, location and time, protection (traps,
 * scan-back, gateway watch). Every setting carries what it does to
 * protection ("reduces": when turned off, or when lowered); rescan-to-confirm
 * (D-11) will guard those. Until it exists they apply with the session
 * alone. Values arrive as text from the dashboard (an
 * authenticated session, still untrusted input): parsed strictly, owner
 * text reduced to printable ASCII. Defaults come from Kconfig and the pack
 * via settings_defaults_t; this file knows neither.
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "json_writer.h"

#define SETTINGS_VERSION      1
#define SETTINGS_LOCATION_MAX 32
#define SETTINGS_TZ_ID_MAX    15
#define SETTINGS_MAX_TRAPS    8
#define SETTINGS_TRAP_ID_MAX  32       /* = PACK_ID_MAX */
#define SETTINGS_LABEL_MAX    64
#define SETTINGS_VOLUME_MIN   1
#define SETTINGS_VOLUME_MAX   5

typedef struct {
    char id[SETTINGS_TRAP_ID_MAX + 1];
    char label[SETTINGS_LABEL_MAX + 1];  /* "Telnet (23, 2323)" */
    bool locked;                         /* can't be turned off (hosts the dashboard login) */
} settings_trap_t;

typedef struct {
    bool speaker, voice, scanback, arpwatch;
    uint8_t volume;
    char tz_posix[48];                   /* Kconfig default; a zone id if it matches one */
    uint8_t n_traps;
    settings_trap_t traps[SETTINGS_MAX_TRAPS];
} settings_defaults_t;

/* Stored as one NVS blob: keep the layout; bump SETTINGS_VERSION on change.
 * Flags are uint8_t, not bool: a corrupt blob must not hold an invalid bool
 * (undefined behaviour); sanitize maps any non-zero to 1. */
typedef struct {
    uint8_t version;
    uint8_t speaker;                     /* alarm sound on (off = log only) */
    uint8_t voice;                       /* spoken announcements (off = beep only) */
    uint8_t volume;                      /* 1..5 */
    char location[SETTINGS_LOCATION_MAX + 1];
    char tz[SETTINGS_TZ_ID_MAX + 1];     /* zone id from the table, or "" = the Kconfig default */
    uint8_t scanback;
    uint8_t arpwatch;
    uint8_t n_traps;
    char trap_id[SETTINGS_MAX_TRAPS][SETTINGS_TRAP_ID_MAX + 1];
    uint8_t trap_on[SETTINGS_MAX_TRAPS];
} settings_t;

void settings_core_defaults(settings_t *s, const settings_defaults_t *d);

/* After loading a stored blob: keep what is valid, default the rest, follow
 * the pack's current traps (unknown ids dropped, new ones on, locked on). */
void settings_core_sanitize(settings_t *s, const settings_defaults_t *d);

/* Set one value from the dashboard. key/val are not NUL-terminated. On
 * failure s is unchanged and *err says why (static text). */
bool settings_core_set(settings_t *s, const settings_defaults_t *d, const char *key, size_t klen,
                       const char *val, size_t vlen, const char **err);

/* true if going from a to b reduces protection (rescan, later). */
bool settings_core_reduces(const settings_t *a, const settings_t *b);

/* true if trap `id` is on (unknown ids: on). */
bool settings_core_trap_on(const settings_t *s, const char *id);

/* The POSIX TZ string for s (the zone's, or the Kconfig default). */
const char *settings_core_tz(const settings_t *s, const settings_defaults_t *d);

/* Volume level to a percentage of the Kconfig output level (level 4 = 100). */
unsigned settings_core_volume_pct(uint8_t level);

/* {"settings":[...],"actions":[...]} with labels, types, options, values. */
void settings_core_json(jw_t *w, const settings_t *s, const settings_defaults_t *d, bool clear_enabled);

/* The dashboard actions (POST /api/action do=...). */
typedef enum {
    SETTINGS_ACT_NONE = 0,
    SETTINGS_ACT_TEST_ALARM,
    SETTINGS_ACT_CLEAR,
    SETTINGS_ACT_ACCEPT_GATEWAY,
    SETTINGS_ACT_REBOOT,
    SETTINGS_ACT_FACTORY_RESET,
} settings_action_t;

settings_action_t settings_core_action(const char *name, size_t len);
bool settings_core_action_reduces(settings_action_t a);
