/* Host tests for the idle screen policy (components/display/idle_screen.c, D-18). */
#include <stdio.h>
#include <string.h>
#include "idle_screen.h"

static int checks, fails;
#define CHECK(c) do { checks++; if (!(c)) { fails++; printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #c); } } while (0)

static idle_input_t at(int y, int mo, int d, int h, int mi)
{
    idle_input_t in = { .clock_set = true, .now = { y, mo, d, h, mi } };
    const unsigned char ip[4] = { 192, 168, 1, 97 };
    memcpy(&in.ip, ip, 4);
    return in;
}

int main(void)
{
    idle_state_t st = { 0 };
    idle_screen_t s;
    bool night;

    /* Before the clock is set. */
    idle_input_t in = at(2026, 12, 5, 15, 7);
    in.clock_set = false;
    CHECK(idle_plan(&st, &in, &s, &night) == IDLE_FULL && !night);
    CHECK(strcmp(s.header, "--:--") == 0 && strcmp(s.status, "* ALL QUIET") == 0 && !s.alert);
    CHECK(strcmp(s.ip, "192.168.1.97") == 0);
    CHECK(idle_plan(&st, &in, &s, &night) == IDLE_NONE);

    /* Clock set: the time line changes -> partial, once per minute. */
    in = at(2026, 12, 5, 15, 7);
    CHECK(idle_plan(&st, &in, &s, &night) == IDLE_PARTIAL && strcmp(s.header, "DEC 05 15:07") == 0);
    CHECK(idle_plan(&st, &in, &s, &night) == IDLE_NONE);             /* same minute */
    in = at(2026, 12, 5, 15, 8);
    CHECK(idle_plan(&st, &in, &s, &night) == IDLE_PARTIAL && strcmp(s.header, "DEC 05 15:08") == 0);

    /* An alarm: full refresh, inverted status with its time. */
    in = at(2026, 12, 5, 15, 12);
    in.alert = true;
    in.alert_time_set = true;
    in.alert_at = (idle_time_t){ 2026, 12, 5, 15, 11 };
    CHECK(idle_plan(&st, &in, &s, &night) == IDLE_FULL && s.alert && strcmp(s.status, "! ALERT 15:11") == 0);
    CHECK(idle_plan(&st, &in, &s, &night) == IDLE_NONE);
    in.alert_at.min = 14;                                       /* a newer alarm */
    CHECK(idle_plan(&st, &in, &s, &night) == IDLE_FULL && strcmp(s.status, "! ALERT 15:14") == 0);
    in.alert_time_set = false;
    CHECK(idle_plan(&st, &in, &s, &night) == IDLE_FULL && strcmp(s.status, "! ALERT") == 0);
    in.alert = false;                                           /* /api/clear */
    CHECK(idle_plan(&st, &in, &s, &night) == IDLE_FULL && strcmp(s.status, "* ALL QUIET") == 0 && !s.alert);

    /* IP change: full. */
    const unsigned char ip2[4] = { 10, 0, 0, 5 };
    memcpy(&in.ip, ip2, 4);
    CHECK(idle_plan(&st, &in, &s, &night) == IDLE_FULL && strcmp(s.ip, "10.0.0.5") == 0);
    in.ip = 0;
    CHECK(idle_plan(&st, &in, &s, &night) == IDLE_FULL && s.ip[0] == '\0');
    memcpy(&in.ip, ip2, 4);
    CHECK(idle_plan(&st, &in, &s, &night) == IDLE_FULL);

    /* Midnight: date changes in the header (partial), no nightly yet. */
    in = at(2026, 12, 6, 0, 0);
    memcpy(&in.ip, ip2, 4);
    in.alert = true;
    CHECK(idle_plan(&st, &in, &s, &night) == IDLE_FULL && !night && s.alert);   /* status changed */
    in = at(2026, 12, 6, 0, 5);
    memcpy(&in.ip, ip2, 4);
    in.alert = true;
    CHECK(idle_plan(&st, &in, &s, &night) == IDLE_PARTIAL && strcmp(s.header, "DEC 06 00:05") == 0 && !night);
    /* 03:00: nightly full refresh, alert cleared once. */
    in = at(2026, 12, 6, 3, 0);
    memcpy(&in.ip, ip2, 4);
    in.alert = true;
    CHECK(idle_plan(&st, &in, &s, &night) == IDLE_FULL && night && !s.alert && strcmp(s.status, "* ALL QUIET") == 0);
    in.alert = false;                                            /* the caller forgot it */
    in.now.min = 1;
    CHECK(idle_plan(&st, &in, &s, &night) == IDLE_PARTIAL && !night && !s.alert);
    in.alert = true;                                             /* a new alarm after the night */
    CHECK(idle_plan(&st, &in, &s, &night) == IDLE_FULL && !night && s.alert);
    /* Next night, across a month and year end. */
    st.night_key = 0;
    in = at(2026, 12, 31, 23, 59);
    memcpy(&in.ip, ip2, 4);
    idle_plan(&st, &in, &s, &night);
    in = at(2027, 1, 1, 2, 59);
    memcpy(&in.ip, ip2, 4);
    CHECK(idle_plan(&st, &in, &s, &night) == IDLE_PARTIAL && !night && strcmp(s.header, "JAN 01 02:59") == 0);
    in = at(2027, 1, 1, 3, 0);
    memcpy(&in.ip, ip2, 4);
    CHECK(idle_plan(&st, &in, &s, &night) == IDLE_FULL && night);

    /* First clock after boot at 01:00 sets the key; 03:00 the same day is nightly. */
    idle_state_t st2 = { 0 };
    in = at(2026, 12, 7, 1, 0);
    idle_plan(&st2, &in, &s, &night);
    CHECK(!night);
    in = at(2026, 12, 7, 3, 0);
    CHECK(idle_plan(&st2, &in, &s, &night) == IDLE_FULL && night);

    /* Bad input: a time out of range counts as no clock; NULLs are refused. */
    idle_state_t st3 = { 0 };
    in = at(2026, 13, 1, 10, 0);
    CHECK(idle_plan(&st3, &in, &s, &night) == IDLE_FULL && strcmp(s.header, "--:--") == 0);
    in = at(2026, 12, 7, 10, 0);
    in.alert = true;
    in.alert_time_set = true;
    in.alert_at = (idle_time_t){ 2026, 12, 7, 24, 0 };
    CHECK(idle_plan(&st3, &in, &s, &night) == IDLE_FULL && strcmp(s.status, "! ALERT") == 0);
    CHECK(idle_plan(NULL, &in, &s, &night) == IDLE_NONE && idle_plan(&st3, NULL, &s, NULL) == IDLE_NONE);

    /* Every text fits the screen line. */
    in = at(9999, 12, 31, 23, 59);
    in.alert = true;
    in.alert_time_set = true;
    in.alert_at = in.now;
    const unsigned char ipmax[4] = { 255, 255, 255, 255 };
    memcpy(&in.ip, ipmax, 4);
    idle_state_t st4 = { 0 };
    idle_plan(&st4, &in, &s, &night);
    CHECK(strlen(s.header) <= 12 && strlen(s.status) <= 13 && strlen(s.ip) == 15);

    /* A new login token (QR): full refresh, the time line alone stays partial. */
    {
        idle_state_t q = { 0 };
        idle_input_t qi = at(2026, 12, 5, 16, 0);
        CHECK(idle_plan(&q, &qi, &s, &night) == IDLE_FULL);
        CHECK(idle_plan(&q, &qi, &s, &night) == IDLE_NONE);
        qi.qr_gen = 7;
        CHECK(idle_plan(&q, &qi, &s, &night) == IDLE_FULL);
        CHECK(idle_plan(&q, &qi, &s, &night) == IDLE_NONE);
        qi.now.min = 1;
        CHECK(idle_plan(&q, &qi, &s, &night) == IDLE_PARTIAL);
    }
    printf("test_idle: %d checks, %d failures\n", checks, fails);
    return fails != 0;
}
