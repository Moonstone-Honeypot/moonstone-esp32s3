#pragma once

/*
 * Bounded JSON writer into a caller-owned buffer. Pure C (host-tested).
 * Once anything fails to fit, `overflow` is set, later writes are ignored,
 * and the caller must discard the output.
 */

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    char *buf;
    size_t cap;
    size_t len;
    bool overflow;
} jw_t;

/** Append n raw bytes (no escaping). */
void jw_raw(jw_t *w, const char *s, size_t n);

/** Append a string literal; length computed by the compiler. */
/* String literals only: `"" lit ""` fails to compile for a pointer or a
 * ?: expression, where sizeof would silently be the pointer size. */
#define JW_LIT(w, lit) jw_raw((w), "" lit "", sizeof(lit) - 1)

/** Append printf-formatted text (no escaping: numbers and trusted text only). */
__attribute__((format(printf, 2, 3)))
void jw_fmt(jw_t *w, const char *fmt, ...);

/**
 * Append a quoted JSON string. Escapes ", \, control and non-ASCII bytes, and
 * also <, >, & so attacker strings stay inert even if mis-rendered as HTML.
 * NULL is written as "".
 */
void jw_str(jw_t *w, const char *s);

/** Earliest wall-clock time Moonstone accepts as set (2026-01-01T00:00:00Z):
 * anything before means the clock has not been synchronised. */
#define JW_EPOCH_MIN 1767225600LL

/**
 * Append a quoted UTC time, ISO 8601 with a Z ("2026-12-05T14:22:31Z"), for
 * epoch seconds in [JW_EPOCH_MIN, year 9999]; anything else writes null.
 */
void jw_time(jw_t *w, long long epoch);

/** The same text into buf (cap >= 21); false (buf "") outside that range. */
bool jw_time_str(long long epoch, char *buf, size_t cap);

#ifdef __cplusplus
}
#endif
