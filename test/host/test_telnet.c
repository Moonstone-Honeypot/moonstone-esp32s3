/* Unit tests for the telnet IAC filter / line parser (telnet_proto.c). */
#include <stdio.h>
#include <string.h>
#include "telnet_proto.h"

static int fails, checks;
#define CHECK(c) do { checks++; if (!(c)) { fails++; printf("  FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

/* Feed a whole buffer like the session handler does; collect up to max lines. */
typedef struct {
    char lines[8][TELNET_LINE_MAX + 1];
    size_t lens[8];
    bool trunc[8];
    int n;
    char echo[2048];
    size_t echo_len;
} result_t;

static void run(telnet_parser_t *p, const void *data, size_t n, result_t *r)
{
    const uint8_t *in = data;
    size_t off = 0;
    int guard = 0;
    while (off < n && guard++ < 100000) {
        size_t used = 0;
        const bool done = telnet_feed(p, in + off, n - off, &used);
        off += used;
        if (p->echo_len && r->echo_len + p->echo_len < sizeof(r->echo)) {
            memcpy(r->echo + r->echo_len, p->echo_buf, p->echo_len);
            r->echo_len += p->echo_len;
        }
        p->echo_len = 0;
        if (done && r->n < 8) {
            memcpy(r->lines[r->n], p->line, p->line_len + 1);
            r->lens[r->n] = p->line_len;
            r->trunc[r->n] = p->truncated;
            r->n++;
        }
    }
    CHECK(guard < 100000);   /* always makes progress */
}

static void test_simple_line(void)
{
    telnet_parser_t p; telnet_init(&p); result_t r = { 0 };
    run(&p, "root\r\n", 6, &r);
    CHECK(r.n == 1 && strcmp(r.lines[0], "root") == 0);
    CHECK(r.echo_len == 6 && memcmp(r.echo, "root\r\n", 6) == 0);
}

static void test_terminators(void)
{
    telnet_parser_t p; telnet_init(&p); result_t r = { 0 };
    /* CR NUL, bare LF, CR LF, bare CR */
    const char in[] = "a\r\0b\nc\r\nd\re";
    run(&p, in, sizeof(in) - 1, &r);
    CHECK(r.n == 4);
    CHECK(strcmp(r.lines[0], "a") == 0 && strcmp(r.lines[1], "b") == 0);
    CHECK(strcmp(r.lines[2], "c") == 0 && strcmp(r.lines[3], "d") == 0);
    CHECK(p.line_len == 1 && p.line[0] == 'e');   /* partial line pending */
}

static void test_cr_lf_split_across_reads(void)
{
    telnet_parser_t p; telnet_init(&p); result_t r = { 0 };
    run(&p, "user\r", 5, &r);
    run(&p, "\npass\r\n", 7, &r);
    CHECK(r.n == 2 && strcmp(r.lines[0], "user") == 0 && strcmp(r.lines[1], "pass") == 0);
}

static void test_iac_stripped(void)
{
    telnet_parser_t p; telnet_init(&p); result_t r = { 0 };
    const uint8_t in[] = { 'r', 'o', TEL_IAC, TEL_WILL, 24, 'o', TEL_IAC, TEL_DO, 1, 't',
                           TEL_IAC, 241 /* NOP */, '\r', '\n' };
    run(&p, in, sizeof(in), &r);
    CHECK(r.n == 1 && strcmp(r.lines[0], "root") == 0);
}

static void test_subnegotiation(void)
{
    telnet_parser_t p; telnet_init(&p); result_t r = { 0 };
    /* NAWS SB with an escaped 0xFF inside, then data */
    const uint8_t in[] = { TEL_IAC, TEL_SB, TELOPT_NAWS, 0, 80, TEL_IAC, TEL_IAC, 24,
                           TEL_IAC, TEL_SE, 'o', 'k', '\n' };
    run(&p, in, sizeof(in), &r);
    CHECK(r.n == 1 && strcmp(r.lines[0], "ok") == 0);
}

static void test_escaped_ff_is_data_not_echoed(void)
{
    telnet_parser_t p; telnet_init(&p); result_t r = { 0 };
    const uint8_t in[] = { 'a', TEL_IAC, TEL_IAC, 'b', '\n' };
    run(&p, in, sizeof(in), &r);
    CHECK(r.n == 1 && r.lens[0] == 3 && (uint8_t)r.lines[0][1] == 0xFF);
    CHECK(r.echo_len == 4 && memcmp(r.echo, "ab\r\n", 4) == 0);   /* 0xFF never reflected */
}

static void test_backspace(void)
{
    telnet_parser_t p; telnet_init(&p); result_t r = { 0 };
    run(&p, "rooo\x7ft\x08t\r\n", 10, &r);
    CHECK(r.n == 1 && strcmp(r.lines[0], "root") == 0);
    CHECK(strstr(r.echo, "\b \b") != NULL);
    /* backspace on an empty line is harmless */
    telnet_parser_t q; telnet_init(&q); result_t r2 = { 0 };
    run(&q, "\x08\x08x\n", 4, &r2);
    CHECK(r2.n == 1 && strcmp(r2.lines[0], "x") == 0);
}

static void test_overlong_line(void)
{
    telnet_parser_t p; telnet_init(&p); result_t r = { 0 };
    char in[1003];
    memset(in, 'A', 1000);
    memcpy(in + 1000, "\r\n", 2);
    run(&p, in, 1002, &r);
    CHECK(r.n == 1 && r.lens[0] == TELNET_LINE_MAX && r.trunc[0]);
    CHECK(strlen(r.lines[0]) == TELNET_LINE_MAX);
}

static void test_echo_off_for_password(void)
{
    telnet_parser_t p; telnet_init(&p); result_t r = { 0 };
    telnet_set_echo(&p, false);
    run(&p, "hunter2\r\n", 9, &r);
    CHECK(r.n == 1 && strcmp(r.lines[0], "hunter2") == 0);
    CHECK(r.echo_len == 0);
    telnet_wipe_line(&p);
    CHECK(p.line_len == 0 && memchr(p.line, 'h', sizeof(p.line)) == NULL);
}

static void test_multiple_lines_one_buffer(void)
{
    telnet_parser_t p; telnet_init(&p); result_t r = { 0 };
    run(&p, "admin\r\npassword\r\nroot\r\n", 23, &r);
    CHECK(r.n == 3 && strcmp(r.lines[2], "root") == 0);
}

static void test_echo_buffer_backpressure(void)
{
    telnet_parser_t p; telnet_init(&p);
    /* "x" + DEL pairs echo 4 bytes each ("x" then "\b \b") without ever
     * filling the line, so the echo buffer is what limits progress. */
    char in[300];
    for (size_t i = 0; i < sizeof(in); i++) in[i] = (i & 1) ? 0x7f : 'x';
    size_t used = 0;
    const bool done = telnet_feed(&p, (const uint8_t *)in, sizeof(in), &used);
    CHECK(!done && used > 0 && used < sizeof(in));      /* stopped to let caller flush */
    CHECK(p.echo_len <= TELNET_ECHO_MAX);
}

static void test_bad_args(void)
{
    size_t used = 123;
    CHECK(!telnet_feed(NULL, (const uint8_t *)"a", 1, &used) && used == 0);
    telnet_parser_t p; telnet_init(&p);
    CHECK(!telnet_feed(&p, NULL, 5, &used));
    CHECK(!telnet_feed(&p, (const uint8_t *)"a", 1, NULL));
    CHECK(!telnet_feed(&p, NULL, 0, &used) && used == 0);
    telnet_init(NULL);
    telnet_wipe_line(NULL);
}

int main(void)
{
    test_simple_line();
    test_terminators();
    test_cr_lf_split_across_reads();
    test_iac_stripped();
    test_subnegotiation();
    test_escaped_ff_is_data_not_echoed();
    test_backspace();
    test_overlong_line();
    test_echo_off_for_password();
    test_multiple_lines_one_buffer();
    test_echo_buffer_backpressure();
    test_bad_args();
    printf("test_telnet: %d/%d checks passed\n", checks - fails, checks);
    return fails != 0;
}
