#include "settings_core.h"

#include <string.h>

/* ---- time zones (POSIX TZ; the setup portal will offer the same list) ---- */

typedef struct {
    const char *id, *label, *posix;
} zone_t;

static const zone_t ZONES[] = {
    { "utc",          "UTC",                          "UTC0" },
    { "us_hawaii",    "US Hawaii",                    "HST10" },
    { "us_alaska",    "US Alaska",                    "AKST9AKDT,M3.2.0,M11.1.0" },
    { "us_pacific",   "US Pacific",                   "PST8PDT,M3.2.0,M11.1.0" },
    { "us_mountain",  "US Mountain",                  "MST7MDT,M3.2.0,M11.1.0" },
    { "us_arizona",   "US Arizona",                   "MST7" },
    { "us_central",   "US Central",                   "CST6CDT,M3.2.0,M11.1.0" },
    { "us_eastern",   "US Eastern",                   "EST5EDT,M3.2.0,M11.1.0" },
    { "ca_atlantic",  "Canada Atlantic",              "AST4ADT,M3.2.0,M11.1.0" },
    { "br_saopaulo",  "Brazil (Sao Paulo)",           "<-03>3" },
    { "eu_west",      "UK, Ireland, Portugal",        "GMT0BST,M3.5.0/1,M10.5.0" },
    { "eu_central",   "Central Europe",               "CET-1CEST,M3.5.0,M10.5.0/3" },
    { "eu_east",      "Eastern Europe",               "EET-2EEST,M3.5.0/3,M10.5.0/4" },
    { "za",           "South Africa",                 "SAST-2" },
    { "ru_moscow",    "Moscow",                       "MSK-3" },
    { "ae",           "Gulf (UAE)",                   "<+04>-4" },
    { "in",           "India",                        "IST-5:30" },
    { "cn_sg",        "China, Singapore",             "<+08>-8" },
    { "au_west",      "Australia Western",            "AWST-8" },
    { "jp_kr",        "Japan, Korea",                 "JST-9" },
    { "au_east",      "Australia Eastern",            "AEST-10AEDT,M10.1.0,M4.1.0/3" },
    { "nz",           "New Zealand",                  "NZST-12NZDT,M9.5.0,M4.1.0/3" },
};
#define N_ZONES (sizeof(ZONES) / sizeof(ZONES[0]))

static const zone_t *zone_by_id(const char *id, size_t n)
{
    for (size_t i = 0; i < N_ZONES; i++) {
        if (strlen(ZONES[i].id) == n && memcmp(ZONES[i].id, id, n) == 0) return &ZONES[i];
    }
    return NULL;
}

static const zone_t *zone_by_posix(const char *posix)
{
    for (size_t i = 0; i < N_ZONES; i++) {
        if (strcmp(ZONES[i].posix, posix) == 0) return &ZONES[i];
    }
    return NULL;
}

/* ---- helpers ---------------------------------------------------------------- */

static bool eq(const char *p, size_t n, const char *lit)
{
    return n == strlen(lit) && memcmp(p, lit, n) == 0;
}

static void cpy(char *dst, size_t cap, const char *src)
{
    size_t n = 0;
    while (src[n] != '\0' && n + 1 < cap) n++;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static bool parse_bool(const char *v, size_t n, bool *out)
{
    if (eq(v, n, "1") || eq(v, n, "true") || eq(v, n, "on")) return *out = true, true;
    if (eq(v, n, "0") || eq(v, n, "false") || eq(v, n, "off")) return *out = false, true;
    return false;
}

static bool printable_str(const char *s, size_t cap)
{
    const void *z = memchr(s, '\0', cap);
    if (z == NULL) return false;
    for (const char *p = s; *p != '\0'; p++) {
        if ((unsigned char)*p < 0x20 || (unsigned char)*p > 0x7E) return false;
    }
    return true;
}

static int trap_index(const settings_t *s, const char *id, size_t n)
{
    for (int i = 0; i < s->n_traps; i++) {
        if (strlen(s->trap_id[i]) == n && memcmp(s->trap_id[i], id, n) == 0) return i;
    }
    return -1;
}

static const settings_trap_t *dtrap(const settings_defaults_t *d, const char *id)
{
    for (int i = 0; i < d->n_traps && i < SETTINGS_MAX_TRAPS; i++) {
        if (strcmp(d->traps[i].id, id) == 0) return &d->traps[i];
    }
    return NULL;
}

/* ---- API ---------------------------------------------------------------------- */

void settings_core_defaults(settings_t *s, const settings_defaults_t *d)
{
    memset(s, 0, sizeof(*s));
    s->version = SETTINGS_VERSION;
    s->speaker = d->speaker;
    s->voice = d->voice;
    s->volume = d->volume >= SETTINGS_VOLUME_MIN && d->volume <= SETTINGS_VOLUME_MAX ? d->volume : 4;
    const zone_t *z = zone_by_posix(d->tz_posix);
    if (z != NULL) cpy(s->tz, sizeof(s->tz), z->id);       /* else "": the Kconfig string */
    s->scanback = d->scanback;
    s->arpwatch = d->arpwatch;
    s->n_traps = d->n_traps <= SETTINGS_MAX_TRAPS ? d->n_traps : SETTINGS_MAX_TRAPS;
    for (int i = 0; i < s->n_traps; i++) {
        cpy(s->trap_id[i], sizeof(s->trap_id[i]), d->traps[i].id);
        s->trap_on[i] = true;
    }
}

void settings_core_sanitize(settings_t *s, const settings_defaults_t *d)
{
    settings_t def;
    settings_core_defaults(&def, d);
    if (s->version != SETTINGS_VERSION) {
        *s = def;
        return;
    }
    s->speaker = s->speaker != 0;
    s->voice = s->voice != 0;
    s->scanback = s->scanback != 0;
    s->arpwatch = s->arpwatch != 0;
    if (s->volume < SETTINGS_VOLUME_MIN || s->volume > SETTINGS_VOLUME_MAX) s->volume = def.volume;
    if (!printable_str(s->location, sizeof(s->location))) s->location[0] = '\0';
    if (memchr(s->tz, '\0', sizeof(s->tz)) == NULL || (s->tz[0] != '\0' && zone_by_id(s->tz, strlen(s->tz)) == NULL)) {
        memcpy(s->tz, def.tz, sizeof(s->tz));
    }
    /* Traps follow the pack: the stored state for ids it still has. */
    bool on[SETTINGS_MAX_TRAPS];
    for (int i = 0; i < def.n_traps; i++) {
        on[i] = true;
        if (d->traps[i].locked) continue;
        const int n = s->n_traps <= SETTINGS_MAX_TRAPS ? s->n_traps : 0;
        for (int k = 0; k < n; k++) {
            if (memchr(s->trap_id[k], '\0', sizeof(s->trap_id[k])) != NULL && strcmp(s->trap_id[k], def.trap_id[i]) == 0) {
                on[i] = s->trap_on[k] != 0;
            }
        }
    }
    s->n_traps = def.n_traps;
    memcpy(s->trap_id, def.trap_id, sizeof(s->trap_id));
    for (int i = 0; i < SETTINGS_MAX_TRAPS; i++) s->trap_on[i] = i < def.n_traps ? on[i] : false;
}

bool settings_core_set(settings_t *s, const settings_defaults_t *d, const char *key, size_t klen,
                       const char *val, size_t vlen, const char **err)
{
    static const char *const E_VAL = "bad value", *const E_KEY = "unknown setting";
    const char *dummy;
    if (err == NULL) err = &dummy;
    *err = E_KEY;
    if (s == NULL || d == NULL || key == NULL || val == NULL) return false;
    settings_t n = *s;
    bool b;
    if (eq(key, klen, "speaker") || eq(key, klen, "voice") || eq(key, klen, "scanback") || eq(key, klen, "arpwatch")) {
        if (!parse_bool(val, vlen, &b)) return *err = E_VAL, false;
        if (eq(key, klen, "speaker")) n.speaker = b;
        else if (eq(key, klen, "voice")) n.voice = b;
        else if (eq(key, klen, "scanback")) n.scanback = b;
        else n.arpwatch = b;
    } else if (eq(key, klen, "volume")) {
        if (vlen != 1 || val[0] < '0' + SETTINGS_VOLUME_MIN || val[0] > '0' + SETTINGS_VOLUME_MAX) return *err = E_VAL, false;
        n.volume = (uint8_t)(val[0] - '0');
    } else if (eq(key, klen, "tz")) {
        const zone_t *z = zone_by_id(val, vlen);
        if (z == NULL) return *err = "unknown time zone", false;
        cpy(n.tz, sizeof(n.tz), z->id);
    } else if (eq(key, klen, "location")) {
        while (vlen > 0 && val[0] == ' ') val++, vlen--;              /* trim */
        while (vlen > 0 && val[vlen - 1] == ' ') vlen--;
        if (vlen > SETTINGS_LOCATION_MAX) return *err = "location too long (32 characters at most)", false;
        for (size_t i = 0; i < vlen; i++) {
            if ((unsigned char)val[i] < 0x20 || (unsigned char)val[i] > 0x7E) return *err = "location: letters, digits and punctuation only", false;
        }
        memcpy(n.location, val, vlen);
        n.location[vlen] = '\0';
    } else if (klen > 5 && memcmp(key, "trap.", 5) == 0) {
        const int i = trap_index(&n, key + 5, klen - 5);
        if (i < 0) return false;
        if (!parse_bool(val, vlen, &b)) return *err = E_VAL, false;
        const settings_trap_t *t = dtrap(d, n.trap_id[i]);
        if (!b && t != NULL && t->locked) return *err = "this trap hosts the dashboard login and can't be turned off", false;
        n.trap_on[i] = b;
    } else {
        return false;
    }
    *s = n;
    *err = NULL;
    return true;
}

bool settings_core_reduces(const settings_t *a, const settings_t *b)
{
    if ((a->speaker && !b->speaker) || (a->voice && !b->voice) || b->volume < a->volume ||
        (a->scanback && !b->scanback) || (a->arpwatch && !b->arpwatch)) {
        return true;
    }
    for (int i = 0; i < a->n_traps && i < SETTINGS_MAX_TRAPS; i++) {
        if (a->trap_on[i] && !settings_core_trap_on(b, a->trap_id[i])) return true;
    }
    return false;
}

bool settings_core_trap_on(const settings_t *s, const char *id)
{
    const int i = trap_index(s, id, strlen(id));
    return i < 0 || s->trap_on[i];
}

const char *settings_core_tz(const settings_t *s, const settings_defaults_t *d)
{
    const zone_t *z = s->tz[0] && memchr(s->tz, '\0', sizeof(s->tz)) != NULL ? zone_by_id(s->tz, strlen(s->tz)) : NULL;
    return z != NULL ? z->posix : d->tz_posix;
}

unsigned settings_core_volume_pct(uint8_t level)
{
    static const unsigned PCT[] = { 25, 45, 70, 100, 115 };
    if (level < SETTINGS_VOLUME_MIN || level > SETTINGS_VOLUME_MAX) level = 4;
    return PCT[level - 1];
}

/* ---- JSON ----------------------------------------------------------------------- */

static void j_bool(jw_t *w, bool *first, const char *key, const char *label, bool v, const char *reduces, bool reboot,
                   bool locked)
{
    jw_fmt(w, "%s{\"key\":", *first ? "" : ",");
    *first = false;
    jw_str(w, key);
    JW_LIT(w, ",\"label\":");
    jw_str(w, label);
    jw_fmt(w, ",\"type\":\"bool\",\"value\":%s", v ? "true" : "false");
    if (reduces) jw_fmt(w, ",\"reduces\":\"%s\"", reduces);
    if (reboot) JW_LIT(w, ",\"reboot\":true");
    if (locked) JW_LIT(w, ",\"locked\":\"hosts the dashboard login\"");
    JW_LIT(w, "}");
}

void settings_core_json(jw_t *w, const settings_t *s, const settings_defaults_t *d, bool clear_enabled)
{
    bool first = true;
    JW_LIT(w, "{\"settings\":[");
    j_bool(w, &first, "speaker", "Alarm sound", s->speaker, "off", false, false);
    j_bool(w, &first, "voice", "Spoken announcements", s->voice, "off", false, false);
    jw_fmt(w, ",{\"key\":\"volume\",\"label\":\"Volume\",\"type\":\"int\",\"min\":%d,\"max\":%d,\"value\":%u,"
              "\"reduces\":\"lower\"}", SETTINGS_VOLUME_MIN, SETTINGS_VOLUME_MAX, (unsigned)s->volume);
    JW_LIT(w, ",{\"key\":\"location\",\"label\":\"Location\",\"type\":\"text\",\"max\":32,\"value\":");
    jw_str(w, s->location);
    JW_LIT(w, "},{\"key\":\"tz\",\"label\":\"Time zone\",\"type\":\"choice\",\"value\":");
    jw_str(w, s->tz[0] ? s->tz : "");
    JW_LIT(w, ",\"options\":[");
    if (s->tz[0] == '\0') {                          /* the built-in default isn't in the list */
        JW_LIT(w, "{\"id\":\"\",\"label\":");
        jw_str(w, d->tz_posix);
        JW_LIT(w, "},");
    }
    for (size_t i = 0; i < N_ZONES; i++) {
        jw_fmt(w, "%s{\"id\":", i ? "," : "");
        jw_str(w, ZONES[i].id);
        JW_LIT(w, ",\"label\":");
        jw_str(w, ZONES[i].label);
        JW_LIT(w, "}");
    }
    JW_LIT(w, "]}");
    j_bool(w, &first, "scanback", "Scan back the source of an alarm", s->scanback, "off", false, false);
    j_bool(w, &first, "arpwatch", "Watch the gateway (ARP spoofing)", s->arpwatch, "off", false, false);
    for (int i = 0; i < s->n_traps && i < SETTINGS_MAX_TRAPS; i++) {
        const settings_trap_t *t = dtrap(d, s->trap_id[i]);
        char key[6 + SETTINGS_TRAP_ID_MAX];
        memcpy(key, "trap.", 5);
        cpy(key + 5, sizeof(key) - 5, s->trap_id[i]);
        char label[8 + SETTINGS_LABEL_MAX];
        memcpy(label, "Trap: ", 6);
        cpy(label + 6, sizeof(label) - 6, t != NULL ? t->label : s->trap_id[i]);
        j_bool(w, &first, key, label, s->trap_on[i], "off", true, t != NULL && t->locked);
    }
    JW_LIT(w, "],\"actions\":[{\"do\":\"test_alarm\",\"label\":\"Test alarm\"}");
    if (clear_enabled) JW_LIT(w, ",{\"do\":\"clear\",\"label\":\"Clear detections\",\"reduces\":true}");
    JW_LIT(w, ",{\"do\":\"accept_gateway\",\"label\":\"Accept the current gateway (re-learn its MAC)\"}"
              ",{\"do\":\"reboot\",\"label\":\"Reboot\"}"
              ",{\"do\":\"factory_reset\",\"label\":\"Factory reset\",\"reduces\":true,"
              "\"confirm\":\"Erase all settings, the gateway baseline and the SSH host key, then reboot?\"}]}");
}

settings_action_t settings_core_action(const char *name, size_t len)
{
    if (name == NULL) return SETTINGS_ACT_NONE;
    if (eq(name, len, "test_alarm")) return SETTINGS_ACT_TEST_ALARM;
    if (eq(name, len, "clear")) return SETTINGS_ACT_CLEAR;
    if (eq(name, len, "accept_gateway")) return SETTINGS_ACT_ACCEPT_GATEWAY;
    if (eq(name, len, "reboot")) return SETTINGS_ACT_REBOOT;
    if (eq(name, len, "factory_reset")) return SETTINGS_ACT_FACTORY_RESET;
    return SETTINGS_ACT_NONE;
}

bool settings_core_action_reduces(settings_action_t a)
{
    return a == SETTINGS_ACT_CLEAR || a == SETTINGS_ACT_FACTORY_RESET;
}
