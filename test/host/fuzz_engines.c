/*
 * Fuzz the protocol engines' real session code (line_login.c, banner.c)
 * with random attacker byte streams delivered in random chunk sizes.
 *
 *   fuzz_engines <packs.bin> [iterations]      (gcc random driver, no clang)
 *
 * Invariants checked after every session (ASan/UBSan catch memory errors):
 *   - the session ends on its own (bounded by the input and attempt limits)
 *   - every stored username / client hello is printable ASCII and bounded
 * (That passwords never reach an event is checked by the pack replay.)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "adb.h"
#include "banner.h"
#include "http_login.h"
#include "rtsp.h"
#include "decoy_core.h"
#include "detect_core.h"
#include "line_login.h"
#include "pack.h"

#define INVARIANT(c) do { if (!(c)) { fprintf(stderr, "INVARIANT FAILED %s:%d: %s\n", __FILE__, __LINE__, #c); abort(); } } while (0)

struct decoy_session {
    int dummy;
};

static uint8_t s_in[2048];
static size_t s_in_len, s_in_off;
static uint32_t s_rng = 1;
static detect_ring_t s_ring;
static const pack_trap_t *s_trap;
static size_t s_sent;
static unsigned s_recv_calls;
static const moonstone_addr_t s_src = { .family = 4, .addr = { 198, 51, 100, 9 } };

static uint32_t rnd(void)
{
    s_rng ^= s_rng << 13;
    s_rng ^= s_rng >> 17;
    s_rng ^= s_rng << 5;
    return s_rng;
}

size_t decoy_recv(decoy_session_t *s, uint8_t *buf, size_t cap)
{
    (void)s;
    INVARIANT(++s_recv_calls < 100000);              /* a session must not spin */
    if (s_in_off >= s_in_len || cap == 0) return 0;
    size_t n = 1 + rnd() % 64;
    if (n > cap) n = cap;
    if (n > s_in_len - s_in_off) n = s_in_len - s_in_off;
    memcpy(buf, s_in + s_in_off, n);
    s_in_off += n;
    return n;
}

bool decoy_send(decoy_session_t *s, const void *buf, size_t len)
{
    (void)s;
    INVARIANT(buf != NULL || len == 0);
    s_sent += len;
    return (rnd() % 512) != 0;                       /* occasionally the peer vanishes */
}

bool decoy_sleep(decoy_session_t *s, uint32_t ms)
{
    (void)s;
    INVARIANT(ms <= 5000);
    return (rnd() % 256) != 0;
}

static detect_hit_t hit(uint8_t sev)
{
    return (detect_hit_t){ .port = s_trap->ports[0], .service = s_trap->service, .trap = s_trap->id,
                           .severity = sev };
}

void decoy_report_login(decoy_session_t *s, const char *username, size_t len, uint16_t cred)
{
    (void)s;
    INVARIANT(len <= 64);
    INVARIANT(cred == DETECT_CRED_UNCLASSIFIED || cred <= 9999);
    const detect_hit_t h = hit(s_trap->sev_login);
    bool is_new;
    INVARIANT(detect_ring_login(&s_ring, 1, &s_src, 4000, &h, username, len, cred, &is_new) != NULL);
}

void decoy_report_client(decoy_session_t *s, const char *hello, size_t len)
{
    (void)s;
    INVARIANT(len > 0 && len <= BANNER_HELLO_MAX);
    const detect_hit_t h = hit(s_trap->sev_handshake);
    bool is_new;
    INVARIANT(detect_ring_client(&s_ring, 1, &s_src, 4000, &h, hello, len, &is_new) != NULL);
}

static void check_printable(const char *s, size_t max)
{
    size_t n = 0;
    while (n <= max && s[n] != '\0') {
        INVARIANT(s[n] >= 0x20 && s[n] <= 0x7E);
        n++;
    }
    INVARIANT(n <= max);
}

static void check_ring(void)
{
    for (size_t i = 0; i < s_ring.count; i++) {
        const detect_event_t *e = detect_ring_newest(&s_ring, i);
        INVARIANT(e != NULL && e->n_usernames <= DETECT_MAX_USERNAMES && e->n_known <= DETECT_MAX_KNOWN);
        for (uint8_t u = 0; u < e->n_usernames; u++) check_printable(e->usernames[u], DETECT_USERNAME_MAX);
        INVARIANT(e->n_clients <= DETECT_MAX_CLIENTS);
        for (uint8_t c = 0; c < e->n_clients; c++) check_printable(e->clients[c], DETECT_CLIENT_MAX);
        for (uint8_t t = 0; t < e->n_targets; t++) check_printable(e->targets[t].trap, DETECT_TRAP_MAX);
    }
}

/* Mostly random bytes, sometimes salted with protocol-shaped fragments. */
static void make_input(void)
{
    /* Valid adb headers so the fuzzer gets past the magic check. */
    static const char *frags[] = {
        "CNXN\x00\x00\x00\x01\x00\x10\x00\x00\x07\x00\x00\x00\x32\x02\x00\x00\xbc\xb1\xa7\xb1host::",
        "OPEN\x07\x00\x00\x00\x00\x00\x00\x00\x10\x00\x00\x00\x00\x00\x00\x00\xb0\xaf\xba\xb1shell:id;wget x",
        "AUTH\x03\x00\x00\x00\x00\x00\x00\x00\x08\x00\x00\x00\x00\x00\x00\x00\xbe\xaa\xab\xb7QAAAAKey",
        "WRTE\x01\x00\x00\x00\x07\x00\x00\x00\xff\xff\x00\x00\x00\x00\x00\x00\xa8\xad\xab\xba",
        "OPTIONS / RTSP/1.0\r\n", "DESCRIBE rtsp://x/ RTSP/1.0\r\n", "CSeq: 7\r\n",
                                   "CSeq: 1\rX\r\n", "Authorization: Digest username=\"admin\", response=\"",
                                   "18db128f01a1e387d57049f0f019f8d1\", uri=\"rtsp://x/\"\r\n", "\r\n\r\nDESCRIBE ",
                                   "GET / HTTP/1.1\r\n", "POST /login.cgi HTTP/1.1\r\n",
                                   "Content-Length: 29\r\n", "Content-Length: 99999\r\n",
                                   "Content-Type: application/x-www-form-urlencoded\r\n",
                                   "Authorization: Basic cm9vdDp4YzM1MTE=\r\n", "Authorization: Basic ===\r\n",
                                   "username=a%41&password=%zz+x&", "\r\n\r\n", "root\r\n", "admin\r\n", "xc3511\r\n", "\r\n", "\r", "\n",
                                   "\xff\xfd\x01", "\xff\xfa\x1f", "\xff\xf0", "\xff\xff",
                                   "SSH-2.0-x\r\n", "\x08\x7f", "\x00" };
    s_in_len = rnd() % sizeof(s_in);
    for (size_t i = 0; i < s_in_len;) {
        if (rnd() % 4 == 0) {
            const char *f = frags[rnd() % (sizeof(frags) / sizeof(frags[0]))];
            size_t n = strlen(f);
            if (n == 0) n = 1;                         /* the "\0" fragment */
            for (size_t k = 0; k < n && i < s_in_len; k++) s_in[i++] = (uint8_t)f[k];
        } else {
            s_in[i++] = (uint8_t)rnd();
        }
    }
    s_in_off = 0;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: fuzz_engines <packs.bin> [iterations]\n");
        return 2;
    }
    static uint8_t blob[70000];
    FILE *f = fopen(argv[1], "rb");
    if (f == NULL) { perror(argv[1]); return 2; }
    const size_t blen = fread(blob, 1, sizeof(blob), f);
    fclose(f);
    static pack_t pack;
    if (pack_parse(blob, blen, &pack) != PACK_OK) { fprintf(stderr, "bad pack\n"); return 2; }
    const long iters = argc > 2 ? atol(argv[2]) : 200000;

    /* No persona trap uses the generic banner engine right now (SSH moved
     * to wolfSSH): add a synthetic one so the engine stays fuzzed. */
    if (pack.n_traps < PACK_MAX_TRAPS) {
        pack_trap_t *b = &pack.traps[pack.n_traps++];
        memset(b, 0, sizeof(*b));
        snprintf(b->id, sizeof(b->id), "fuzz-banner");
        snprintf(b->service, sizeof(b->service), "banner");
        snprintf(b->banner, sizeof(b->banner), "220 {hostname} FTP ready\r\n");
        b->engine = PACK_ENGINE_BANNER;
        b->n_ports = 1;
        b->ports[0] = 21;
        b->sev_handshake = b->sev_login = PACK_SEV_HIGH;
    }

    static line_login_cfg_t ll[PACK_MAX_TRAPS];
    static banner_cfg_t bn[PACK_MAX_TRAPS];
    static http_login_cfg_t ht[PACK_MAX_TRAPS];
    static rtsp_cfg_t rt[PACK_MAX_TRAPS];
    static adb_cfg_t ad[PACK_MAX_TRAPS];
    bool fuzzable[PACK_MAX_TRAPS] = { false };
    unsigned engines = 0;
    for (uint8_t t = 0; t < pack.n_traps; t++) {
        const pack_trap_t *tr = &pack.traps[t];
        if (tr->engine == PACK_ENGINE_LINE_LOGIN) INVARIANT(fuzzable[t] = line_login_prepare(&ll[t], &pack, tr, "android-b074", rnd));
        if (tr->engine == PACK_ENGINE_BANNER) INVARIANT(fuzzable[t] = banner_prepare(&bn[t], tr, "android-b074"));
        if (tr->engine == PACK_ENGINE_HTTP_LOGIN) INVARIANT(fuzzable[t] = http_login_prepare(&ht[t], &pack, tr, "android-b074", rnd));
        if (tr->engine == PACK_ENGINE_RTSP) INVARIANT(fuzzable[t] = rtsp_prepare(&rt[t], &pack, tr, rnd));
        if (tr->engine == PACK_ENGINE_ADB_CNXN) INVARIANT(fuzzable[t] = adb_prepare(&ad[t], tr, rnd));
        engines |= 1u << tr->engine;     /* ssh-login (wolfSSH) is fuzzed upstream, not here */
    }
    INVARIANT(engines & (1u << PACK_ENGINE_LINE_LOGIN));
    INVARIANT(engines & (1u << PACK_ENGINE_BANNER));
    INVARIANT(engines & (1u << PACK_ENGINE_HTTP_LOGIN));
    INVARIANT(engines & (1u << PACK_ENGINE_RTSP));
    INVARIANT(engines & (1u << PACK_ENGINE_ADB_CNXN));

    detect_ring_init(&s_ring);
    struct decoy_session sess = { 0 };
    for (long i = 0; i < iters; i++) {
        const uint8_t t = (uint8_t)(rnd() % pack.n_traps);
        if (!fuzzable[t]) continue;
        s_trap = &pack.traps[t];
        make_input();
        s_recv_calls = 0;
        if (s_trap->engine == PACK_ENGINE_LINE_LOGIN) line_login_session(&sess, &ll[t]);
        else if (s_trap->engine == PACK_ENGINE_BANNER) banner_session(&sess, &bn[t]);
        else if (s_trap->engine == PACK_ENGINE_HTTP_LOGIN) http_login_session(&sess, &ht[t]);
        else if (s_trap->engine == PACK_ENGINE_RTSP) rtsp_session(&sess, &rt[t]);
        else if (s_trap->engine == PACK_ENGINE_ADB_CNXN) adb_session(&sess, &ad[t]);
        check_ring();
        if (i % 5000 == 0) detect_ring_clear(&s_ring);
    }
    printf("fuzz_engines (standalone): %ld sessions over %u traps, no invariant failures\n", iters, pack.n_traps);
    return 0;
}
