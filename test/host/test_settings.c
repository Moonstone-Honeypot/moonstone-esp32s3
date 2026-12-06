/* Host tests for components/settings/settings_core.c (owner settings, S4). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "settings_core.h"

static int checks, failures;
#define CHECK(c) do { checks++; if (!(c)) { failures++; printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #c); } } while (0)

static bool set(settings_t *s, const settings_defaults_t *d, const char *k, const char *v, const char **err)
{
    return settings_core_set(s, d, k, strlen(k), v, strlen(v), err);
}

static settings_defaults_t defaults(void)
{
    settings_defaults_t d = { .speaker = true, .voice = true, .scanback = true, .arpwatch = true, .volume = 4 };
    strcpy(d.tz_posix, "UTC0");
    d.n_traps = 3;
    strcpy(d.traps[0].id, "telnet-busybox");
    strcpy(d.traps[0].label, "Telnet (23, 2323)");
    strcpy(d.traps[1].id, "http-lighttpd");
    strcpy(d.traps[1].label, "Web login (80)");
    d.traps[1].locked = true;
    strcpy(d.traps[2].id, "adb-p281");
    strcpy(d.traps[2].label, "Android debug (5555)");
    return d;
}

int main(void)
{
    settings_defaults_t d = defaults();
    settings_t s;
    const char *err;
    settings_core_defaults(&s, &d);
    CHECK(s.version == SETTINGS_VERSION && s.speaker && s.voice && s.volume == 4 && strcmp(s.tz, "utc") == 0);
    CHECK(s.n_traps == 3 && s.trap_on[0] && s.trap_on[1] && s.trap_on[2]);
    CHECK(strcmp(settings_core_tz(&s, &d), "UTC0") == 0);

    /* A Kconfig zone not in the list: kept as "" and used as is. */
    settings_defaults_t d2 = d;
    strcpy(d2.tz_posix, "XYZ-7");
    settings_t s2;
    settings_core_defaults(&s2, &d2);
    CHECK(s2.tz[0] == '\0' && strcmp(settings_core_tz(&s2, &d2), "XYZ-7") == 0);
    strcpy(d2.tz_posix, "PST8PDT,M3.2.0,M11.1.0");
    settings_core_defaults(&s2, &d2);
    CHECK(strcmp(s2.tz, "us_pacific") == 0);

    /* Booleans and volume. */
    settings_t a = s;
    CHECK(set(&s, &d, "speaker", "0", &err) && !s.speaker && err == NULL);
    CHECK(settings_core_reduces(&a, &s));
    CHECK(set(&s, &d, "speaker", "true", &err) && s.speaker && !settings_core_reduces(&a, &s));
    CHECK(!set(&s, &d, "speaker", "yes", &err) && err != NULL && s.speaker);
    CHECK(!set(&s, &d, "speaker", "", &err));
    CHECK(set(&s, &d, "voice", "off", &err) && !s.voice);
    CHECK(set(&s, &d, "voice", "on", &err) && s.voice);
    CHECK(set(&s, &d, "volume", "2", &err) && s.volume == 2 && settings_core_reduces(&a, &s));
    CHECK(set(&s, &d, "volume", "5", &err) && s.volume == 5 && !settings_core_reduces(&a, &s));
    CHECK(!set(&s, &d, "volume", "0", &err) && !set(&s, &d, "volume", "6", &err) && !set(&s, &d, "volume", "33", &err));
    CHECK(s.volume == 5);
    CHECK(settings_core_volume_pct(4) == 100 && settings_core_volume_pct(1) < settings_core_volume_pct(2) &&
          settings_core_volume_pct(9) == 100);
    CHECK(set(&s, &d, "scanback", "0", &err) && !s.scanback && settings_core_reduces(&a, &s));
    CHECK(set(&s, &d, "scanback", "1", &err) && set(&s, &d, "arpwatch", "0", &err) && settings_core_reduces(&a, &s));
    CHECK(set(&s, &d, "arpwatch", "1", &err));

    /* Time zone. */
    CHECK(set(&s, &d, "tz", "us_pacific", &err) && strcmp(settings_core_tz(&s, &d), "PST8PDT,M3.2.0,M11.1.0") == 0);
    CHECK(!set(&s, &d, "tz", "us_pacifi", &err) && !set(&s, &d, "tz", "PST8PDT", &err) && !set(&s, &d, "tz", "", &err));
    CHECK(strcmp(s.tz, "us_pacific") == 0);

    /* Location: trimmed, printable, 32 at most. */
    CHECK(set(&s, &d, "location", "  Living room  ", &err) && strcmp(s.location, "Living room") == 0);
    CHECK(set(&s, &d, "location", "<script>&\"x\"", &err) && strcmp(s.location, "<script>&\"x\"") == 0);
    CHECK(set(&s, &d, "location", "", &err) && s.location[0] == '\0');
    CHECK(set(&s, &d, "location", "12345678901234567890123456789012", &err) && strlen(s.location) == 32);
    CHECK(!set(&s, &d, "location", "123456789012345678901234567890123", &err) && strlen(s.location) == 32);
    CHECK(!settings_core_set(&s, &d, "location", 8, "a\nb", 3, &err));
    CHECK(!settings_core_set(&s, &d, "location", 8, "a\x80" "b", 3, &err));

    /* Traps: off (reboot), locked one refused, unknown id refused. */
    CHECK(set(&s, &d, "trap.adb-p281", "0", &err) && !settings_core_trap_on(&s, "adb-p281"));
    CHECK(settings_core_reduces(&a, &s));
    CHECK(!set(&s, &d, "trap.http-lighttpd", "0", &err) && err != NULL && strstr(err, "dashboard") != NULL);
    CHECK(settings_core_trap_on(&s, "http-lighttpd") && settings_core_trap_on(&s, "nope"));
    CHECK(!set(&s, &d, "trap.nope", "0", &err) && !set(&s, &d, "trap.", "0", &err) && !set(&s, &d, "trap.adb-p28", "0", &err));
    CHECK(set(&s, &d, "trap.http-lighttpd", "1", &err));
    CHECK(!set(&s, &d, "bogus", "1", &err) && !set(&s, &d, "", "1", &err));
    CHECK(!settings_core_set(NULL, &d, "voice", 5, "1", 1, &err) && !settings_core_set(&s, &d, NULL, 0, "1", 1, NULL));

    /* Sanitize: a stored blob with junk keeps the good parts. */
    settings_t st = s;
    st.volume = 77;
    st.speaker = 9;
    memset(st.location, 'x', sizeof(st.location));                  /* no terminator */
    strcpy(st.tz, "mars");
    settings_core_sanitize(&st, &d);
    CHECK(st.volume == 4 && st.speaker == true && st.location[0] == '\0' && strcmp(st.tz, "utc") == 0);
    CHECK(!settings_core_trap_on(&st, "adb-p281") && settings_core_trap_on(&st, "telnet-busybox"));
    /* The pack changed: a trap gone, one new, and the locked one forced on. */
    settings_defaults_t d3 = d;
    strcpy(d3.traps[0].id, "ssh-dropbear");
    st.trap_on[1] = false;                                           /* stored off: refused for a locked trap */
    settings_core_sanitize(&st, &d3);
    CHECK(st.n_traps == 3 && settings_core_trap_on(&st, "ssh-dropbear") && settings_core_trap_on(&st, "http-lighttpd"));
    CHECK(!settings_core_trap_on(&st, "adb-p281"));
    for (int i = 0; i < st.n_traps; i++) CHECK(strcmp(st.trap_id[i], "telnet-busybox") != 0);
    st.version = 99;
    settings_core_sanitize(&st, &d);
    CHECK(st.version == SETTINGS_VERSION && settings_core_trap_on(&st, "adb-p281") && st.volume == 4);
    /* Random blobs never leave anything unterminated or out of range. */
    unsigned seed = 1;
    for (int i = 0; i < 20000; i++) {
        unsigned char *b = (unsigned char *)&st;
        for (size_t k = 0; k < sizeof(st); k++) b[k] = (unsigned char)((seed = seed * 1103515245u + 12345u) >> 16);
        if (i % 2) st.version = SETTINGS_VERSION;
        settings_core_sanitize(&st, &d);
        CHECK(st.volume >= 1 && st.volume <= 5 && memchr(st.location, 0, sizeof(st.location)) != NULL &&
              memchr(st.tz, 0, sizeof(st.tz)) != NULL && st.n_traps == 3 && settings_core_trap_on(&st, "http-lighttpd"));
    }

    /* JSON: valid shape, escaped location, all keys, trap lock. */
    settings_core_defaults(&s, &d);
    set(&s, &d, "location", "a\"<b>", &err);
    static char buf[8192];
    jw_t w = { .buf = buf, .cap = sizeof(buf) };
    settings_core_json(&w, &s, &d, true);
    CHECK(!w.overflow);
    buf[w.len < sizeof(buf) ? w.len : sizeof(buf) - 1] = '\0';
    CHECK(strncmp(buf, "{\"settings\":[{\"key\":\"speaker\"", 29) == 0);
    CHECK(strstr(buf, "\"key\":\"trap.http-lighttpd\"") != NULL && strstr(buf, "\"locked\":\"hosts the dashboard login\"") != NULL);
    CHECK(strstr(buf, "\"value\":\"a\\\"\\u003cb\\u003e\"") != NULL || strstr(buf, "\"value\":\"a\\\"\\u003Cb\\u003E\"") != NULL);
    CHECK(strstr(buf, "<") == NULL);
    CHECK(strstr(buf, "\"do\":\"clear\"") != NULL && strstr(buf, "\"do\":\"factory_reset\"") != NULL);
    w.len = 0;
    settings_core_json(&w, &s, &d, false);
    buf[w.len] = '\0';
    CHECK(strstr(buf, "\"do\":\"clear\"") == NULL);
    jw_t small = { .buf = buf, .cap = 100 };
    settings_core_json(&small, &s, &d, true);
    CHECK(small.overflow);

    /* Actions. */
    CHECK(settings_core_action("reboot", 6) == SETTINGS_ACT_REBOOT && settings_core_action("rebootx", 7) == SETTINGS_ACT_NONE);
    CHECK(settings_core_action("factory_reset", 13) == SETTINGS_ACT_FACTORY_RESET && settings_core_action(NULL, 0) == SETTINGS_ACT_NONE);
    CHECK(settings_core_action_reduces(SETTINGS_ACT_CLEAR) && !settings_core_action_reduces(SETTINGS_ACT_TEST_ALARM));

    printf("test_settings: %d checks, %d failures\n", checks, failures);
    return failures != 0;
}
