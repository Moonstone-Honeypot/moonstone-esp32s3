#include "telnet_proto.h"

#include <string.h>

enum {
    ST_DATA = 0,   /* ordinary input */
    ST_IAC,        /* saw IAC */
    ST_OPT,        /* saw IAC WILL/WONT/DO/DONT, expecting the option byte */
    ST_SB,         /* inside subnegotiation */
    ST_SB_IAC,     /* saw IAC inside subnegotiation */
};

void telnet_init(telnet_parser_t *p)
{
    if (p == NULL) return;
    memset(p, 0, sizeof(*p));
    p->echo = true;
}

void telnet_set_echo(telnet_parser_t *p, bool on)
{
    if (p != NULL) p->echo = on;
}

void telnet_wipe_line(telnet_parser_t *p)
{
    if (p == NULL) return;
    volatile char *v = p->line;
    for (size_t i = 0; i < sizeof(p->line); i++) v[i] = 0;
    p->line_len = 0;
}

static void echo_bytes(telnet_parser_t *p, const char *s, size_t n)
{
    if (!p->echo || n > TELNET_ECHO_MAX - p->echo_len) return;
    memcpy(p->echo_buf + p->echo_len, s, n);
    p->echo_len += n;
}

static void data_byte(telnet_parser_t *p, uint8_t c)
{
    if (c == 0x08 || c == 0x7F) {                  /* backspace / delete */
        if (p->line_len > 0) {
            p->line[--p->line_len] = '\0';
            echo_bytes(p, "\b \b", 3);
        }
        return;
    }
    if (p->line_len < TELNET_LINE_MAX) {
        p->line[p->line_len++] = (char)c;
        p->line[p->line_len] = '\0';
        if (c >= 0x20 && c <= 0x7E) {              /* never reflect control bytes */
            const char ch = (char)c;
            echo_bytes(p, &ch, 1);
        }
    } else {
        p->truncated = true;
    }
}

/* Worst-case echo produced by one input byte ("\b \b" or "\r\n"). */
#define ECHO_PER_BYTE_MAX 3

bool telnet_feed(telnet_parser_t *p, const uint8_t *in, size_t n, size_t *consumed)
{
    if (consumed != NULL) *consumed = 0;
    if (p == NULL || consumed == NULL || (in == NULL && n > 0)) return false;

    if (p->line_ready) {                           /* start a fresh line */
        p->line_ready = false;
        p->truncated = false;
        p->line_len = 0;
        p->line[0] = '\0';
    }

    size_t i = 0;
    for (; i < n; i++) {
        if (TELNET_ECHO_MAX - p->echo_len < ECHO_PER_BYTE_MAX) break;   /* let caller flush */
        const uint8_t c = in[i];

        switch (p->state) {
        case ST_DATA:
            if (c == TEL_IAC) {
                p->state = ST_IAC;
            } else if (c == '\r' || (c == '\n' && !p->skip_nl)) {
                p->skip_nl = (c == '\r');
                p->line_ready = true;
                echo_bytes(p, "\r\n", 2);
                *consumed = i + 1;
                return true;
            } else if ((c == '\n' || c == '\0') && p->skip_nl) {
                p->skip_nl = false;                /* second half of CR LF / CR NUL */
            } else if (c == '\0') {
                /* stray NUL: ignore */
            } else {
                p->skip_nl = false;
                data_byte(p, c);
            }
            break;

        case ST_IAC:
            if (c == TEL_IAC) {                    /* escaped 0xFF data byte */
                p->skip_nl = false;
                data_byte(p, c);
                p->state = ST_DATA;
            } else if (c >= TEL_WILL) {            /* WILL WONT DO DONT */
                p->state = ST_OPT;
            } else if (c == TEL_SB) {
                p->state = ST_SB;
            } else {                               /* NOP, GA, IP, AYT, SE, ...: ignore */
                p->state = ST_DATA;
            }
            break;

        case ST_OPT:
            p->state = ST_DATA;                    /* option byte: ignored */
            break;

        case ST_SB:
            if (c == TEL_IAC) p->state = ST_SB_IAC;
            break;

        case ST_SB_IAC:
            p->state = (c == TEL_SE) ? ST_DATA : ST_SB;   /* IAC IAC inside SB stays in SB */
            break;

        default:
            p->state = ST_DATA;
            break;
        }
    }
    *consumed = i;
    return false;
}
