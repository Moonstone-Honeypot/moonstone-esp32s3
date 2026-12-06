#pragma once

/*
 * Telnet input processing for the decoy: strips IAC option negotiation and
 * subnegotiation, assembles lines (CR LF, CR NUL, bare CR or bare LF), and
 * produces local echo. Pure C99, no I/O and no allocation: host-testable and
 * fuzzable. All input is hostile; every buffer is fixed-size and bounded.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define TELNET_LINE_MAX 64     /* bytes kept per line; excess is dropped */
#define TELNET_ECHO_MAX 128    /* echo bytes buffered per telnet_feed call */

/* Telnet commands (RFC 854) */
#define TEL_SE   240
#define TEL_SB   250
#define TEL_WILL 251
#define TEL_WONT 252
#define TEL_DO   253
#define TEL_DONT 254
#define TEL_IAC  255
#define TELOPT_ECHO 1
#define TELOPT_SGA  3
#define TELOPT_NAWS 31
#define TELOPT_LFLOW 33

typedef struct {
    uint8_t state;             /* internal */
    bool skip_nl;              /* swallow LF/NUL right after CR */
    bool echo;                 /* echo printable input back (off for passwords) */
    bool line_ready;           /* line[] holds a complete line */
    bool truncated;            /* the current line exceeded TELNET_LINE_MAX */
    size_t line_len;
    char line[TELNET_LINE_MAX + 1];   /* raw bytes, NUL-terminated; may contain any byte */
    size_t echo_len;
    uint8_t echo_buf[TELNET_ECHO_MAX];
} telnet_parser_t;

void telnet_init(telnet_parser_t *p);

/** Enable/disable echo of subsequent input (disable before reading a password). */
void telnet_set_echo(telnet_parser_t *p, bool on);

/**
 * Consume input. Stops right after a line terminator (returns true; the line
 * is in p->line / p->line_len) or when the echo buffer is nearly full or the
 * input is exhausted (returns false). *consumed (<= n) says how much input was
 * used; the caller re-feeds the rest. The caller must send and then clear
 * echo_buf/echo_len after every call. A completed line stays available until
 * the next telnet_feed call.
 */
bool telnet_feed(telnet_parser_t *p, const uint8_t *in, size_t n, size_t *consumed);

/** Overwrite the line buffer (call after reading a password). */
void telnet_wipe_line(telnet_parser_t *p);

#ifdef __cplusplus
}
#endif
