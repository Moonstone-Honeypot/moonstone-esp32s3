#include "idle_screen.h"

#include <stdio.h>
#include <string.h>

static const char *const MONTHS[12] = { "JAN", "FEB", "MAR", "APR", "MAY", "JUN",
                                        "JUL", "AUG", "SEP", "OCT", "NOV", "DEC" };

/* Days since 1970-01-01 for a civil date (Howard Hinnant's algorithm). */
static long days_from_civil(int y, int m, int d)
{
    y -= m <= 2;
    const long era = (y >= 0 ? y : y - 399) / 400;
    const unsigned yoe = (unsigned)(y - era * 400);
    const unsigned doy = (unsigned)((153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1);
    const unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + (long)doe - 719468;
}

static bool time_ok(const idle_time_t *t)
{
    return t->year >= 2026 && t->year <= 9999 && t->mon >= 1 && t->mon <= 12 && t->mday >= 1 &&
           t->mday <= 31 && t->hour >= 0 && t->hour <= 23 && t->min >= 0 && t->min <= 59;
}

/* Nightly boundary: the day whose IDLE_NIGHT_HOUR has most recently passed. */
static long night_key(const idle_time_t *t)
{
    return days_from_civil(t->year, t->mon, t->mday) - (t->hour < IDLE_NIGHT_HOUR ? 1 : 0);
}

static long slot_key(const idle_time_t *t)
{
    return days_from_civil(t->year, t->mon, t->mday) * (24 * 60 / IDLE_SLOT_MIN) + (t->hour * 60 + t->min) / IDLE_SLOT_MIN;
}

idle_action_t idle_plan(idle_state_t *st, const idle_input_t *in, idle_screen_t *out, bool *nightly)
{
    if (nightly != NULL) *nightly = false;
    if (st == NULL || in == NULL || out == NULL) return IDLE_NONE;
    memset(out, 0, sizeof(*out));

    const bool clock = in->clock_set && time_ok(&in->now);
    const long night = clock ? night_key(&in->now) : 0;
    const bool is_nightly = st->drawn && clock && st->night_key != 0 && night != st->night_key;
    if (nightly != NULL) *nightly = is_nightly;

    if (clock) {
        const int m = in->now.min - in->now.min % IDLE_SLOT_MIN;     /* the slot's start */
        snprintf(out->header, sizeof(out->header), "%s %02d %02d:%02d", MONTHS[in->now.mon - 1], in->now.mday,
                 in->now.hour, m);
    } else {
        snprintf(out->header, sizeof(out->header), "--:--");
    }
    out->alert = in->alert && !is_nightly;
    if (!out->alert) {
        snprintf(out->status, sizeof(out->status), "* ALL QUIET");
    } else if (in->alert_time_set && time_ok(&in->alert_at)) {
        snprintf(out->status, sizeof(out->status), "! ALERT %02d:%02d", in->alert_at.hour, in->alert_at.min);
    } else {
        snprintf(out->status, sizeof(out->status), "! ALERT");
    }
    const uint8_t *b = (const uint8_t *)&in->ip;     /* network order: first octet first */
    if (in->ip != 0) snprintf(out->ip, sizeof(out->ip), "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);

    idle_action_t act = IDLE_NONE;
    if (!st->drawn || is_nightly || in->ip != st->shown_ip || in->qr_gen != st->shown_qr_gen ||
        out->alert != st->shown.alert ||
        strcmp(out->status, st->shown.status) != 0) {
        act = IDLE_FULL;
    } else if (strcmp(out->header, st->shown.header) != 0) {
        act = IDLE_PARTIAL;
    }
    if (act != IDLE_NONE) {
        st->drawn = true;
        st->shown = *out;
        st->shown_ip = in->ip;
        st->shown_qr_gen = in->qr_gen;
    }
    if (clock) {
        if (st->night_key == 0 || is_nightly) st->night_key = night;
        st->slot_key = slot_key(&in->now);
    }
    return act;
}
