#include "json_writer.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

void jw_raw(jw_t *w, const char *s, size_t n)
{
    if (w->overflow || w->len >= w->cap || n >= w->cap - w->len) {
        w->overflow = true;
        return;
    }
    memcpy(w->buf + w->len, s, n);
    w->len += n;
    w->buf[w->len] = '\0';
}

void jw_fmt(jw_t *w, const char *fmt, ...)
{
    if (w->overflow || w->len >= w->cap) {
        w->overflow = true;
        return;
    }
    va_list ap;
    va_start(ap, fmt);
    const int n = vsnprintf(w->buf + w->len, w->cap - w->len, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= w->cap - w->len) {
        w->overflow = true;
        return;
    }
    w->len += (size_t)n;
}

void jw_str(jw_t *w, const char *s)
{
    JW_LIT(w, "\"");
    for (; s != NULL && *s != '\0' && !w->overflow; s++) {
        const unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\') {
            const char esc[2] = { '\\', (char)c };
            jw_raw(w, esc, 2);
        } else if (c < 0x20 || c > 0x7E || c == '<' || c == '>' || c == '&') {
            jw_fmt(w, "\\u%04x", c);
        } else {
            jw_raw(w, (const char *)&c, 1);
        }
    }
    JW_LIT(w, "\"");
}

/* Days since 1970-01-01 -> civil date (Howard Hinnant's algorithm; proleptic
 * Gregorian, no libc time zone code, so it behaves the same on the host). */
static void civil(long long days, int *y, unsigned *m, unsigned *d)
{
    days += 719468;
    const long long era = (days >= 0 ? days : days - 146096) / 146097;
    const unsigned doe = (unsigned)(days - era * 146097);
    const unsigned yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    const unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const unsigned mp = (5 * doy + 2) / 153;
    *d = doy - (153 * mp + 2) / 5 + 1;
    *m = mp < 10 ? mp + 3 : mp - 9;
    *y = (int)(yoe + era * 400 + (*m <= 2));
}

#define JW_EPOCH_MAX 253402300799LL   /* 9999-12-31T23:59:59Z */

bool jw_time_str(long long epoch, char *buf, size_t cap)
{
    if (buf == NULL || cap == 0) return false;
    buf[0] = '\0';
    if (epoch < JW_EPOCH_MIN || epoch > JW_EPOCH_MAX || cap < 21) return false;
    int y;
    unsigned mo, d;
    civil(epoch / 86400, &y, &mo, &d);
    const unsigned sod = (unsigned)(epoch % 86400);
    const int n = snprintf(buf, cap, "%04d-%02u-%02uT%02u:%02u:%02uZ", y, mo, d, sod / 3600, sod / 60 % 60, sod % 60);
    if (n != 20) {
        buf[0] = '\0';
        return false;
    }
    return true;
}

void jw_time(jw_t *w, long long epoch)
{
    char b[24];
    if (jw_time_str(epoch, b, sizeof(b))) {
        jw_fmt(w, "\"%s\"", b);
    } else {
        JW_LIT(w, "null");
    }
}
