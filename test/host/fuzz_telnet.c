/*
 * libFuzzer target for the telnet parser, wired the way the session handler
 * uses it, with the parsed username flowing into detect (sanitise + ring).
 *
 *   clang:  make fuzz          (real libFuzzer, coverage-guided)
 *   gcc:    make fuzz-smoke    (FUZZ_STANDALONE: random + mutated inputs)
 *
 * Input layout: byte 0 = control (chunk size, echo toggling), rest = wire data.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "detect_core.h"

#define H(P_, S_) (&(detect_hit_t){ .port = (uint16_t)(P_), .service = (S_), .trap = "t", .severity = DETECT_SEV_HIGH })
#include "telnet_proto.h"

#define INVARIANT(c) do { if (!(c)) { fprintf(stderr, "invariant failed: %s\n", #c); abort(); } } while (0)

static detect_ring_t g_ring;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1) return 0;
    const uint8_t ctl = data[0];
    data++;
    size--;

    const size_t chunk = 1 + (ctl & 0x3F);          /* simulate arbitrary recv() splits */
    telnet_parser_t p;
    telnet_init(&p);
    if (g_ring.next_id == 0) detect_ring_init(&g_ring);
    const moonstone_addr_t src = { .family = 4, .addr = { 10, 0, 0, (uint8_t)ctl } };

    size_t off = 0;
    unsigned lines = 0, stalls = 0;
    while (off < size) {
        const size_t n = (size - off < chunk) ? size - off : chunk;
        size_t used = 0;
        const bool done = telnet_feed(&p, data + off, n, &used);

        INVARIANT(used <= n);
        INVARIANT(p.line_len <= TELNET_LINE_MAX);
        INVARIANT(p.line[p.line_len] == '\0');
        INVARIANT(p.echo_len <= TELNET_ECHO_MAX);
        INVARIANT(!done || used > 0);
        stalls = (used == 0) ? stalls + 1 : 0;
        INVARIANT(stalls < 2);                       /* flushed echo => must progress */

        off += used;
        p.echo_len = 0;                              /* caller always flushes */
        if (done) {
            lines++;
            if (ctl & 0x40) telnet_set_echo(&p, (lines & 1) == 0);   /* login/password alternate */
            bool is_new;
            detect_event_t *e = detect_ring_login(&g_ring, lines, &src, 1, H(23, "telnet"),
                                                  p.line, p.line_len, DETECT_CRED_UNCLASSIFIED, &is_new);
            INVARIANT(e != NULL);
            for (uint8_t i = 0; i < e->n_usernames; i++) {
                size_t L = 0;
                while (L <= DETECT_USERNAME_MAX && e->usernames[i][L] != '\0') L++;
                INVARIANT(L <= DETECT_USERNAME_MAX);
                for (size_t k = 0; k < L; k++) {
                    INVARIANT(e->usernames[i][k] >= 0x20 && e->usernames[i][k] <= 0x7E);
                }
            }
        }
    }
    return 0;
}

#ifdef FUZZ_STANDALONE
/* gcc fallback driver: random buffers plus mutations of telnet-shaped seeds. */
int main(int argc, char **argv)
{
    const long iters = (argc > 1) ? strtol(argv[1], NULL, 10) : 2000000;
    static const uint8_t seeds[][32] = {
        { 0x05, 'r', 'o', 'o', 't', '\r', '\n', 'p', 'w', '\r', '\0' },
        { 0x41, 0xff, 0xfb, 0x18, 0xff, 0xfa, 0x1f, 0, 80, 0xff, 0xff, 0xff, 0xf0, 'a', '\n' },
        { 0x3f, 'a', 0x7f, 0x08, 0xff, 0xff, '\r', '\r', '\n', '\n' },
    };
    uint8_t buf[4096];
    srand(1);
    for (long it = 0; it < iters; it++) {
        size_t len;
        if (it % 3 == 0) {
            len = (size_t)(rand() % (int)sizeof(buf));
            for (size_t i = 0; i < len; i++) {
                /* bias toward telnet-significant bytes */
                const int r = rand() % 16;
                buf[i] = r == 0 ? 0xff : r == 1 ? '\r' : r == 2 ? '\n' : r == 3 ? 0xfa :
                         r == 4 ? 0xf0 : r == 5 ? 0x08 : (uint8_t)rand();
            }
        } else {
            const uint8_t *s = seeds[it % 3];
            len = 32;
            memcpy(buf, s, len);
            for (int k = 0, m = 1 + rand() % 8; k < m; k++) buf[rand() % len] = (uint8_t)rand();
            /* repeat the seed to make long inputs */
            const size_t reps = 1 + (size_t)(rand() % 100);
            for (size_t k = 1; k < reps && (k + 1) * 32 <= sizeof(buf); k++) memcpy(buf + k * 32, buf, 32);
            len = 32 * reps < sizeof(buf) ? 32 * reps : sizeof(buf);
        }
        LLVMFuzzerTestOneInput(buf, len);
    }
    printf("fuzz_telnet (standalone): %ld inputs, no invariant failures\n", iters);
    return 0;
}
#endif
