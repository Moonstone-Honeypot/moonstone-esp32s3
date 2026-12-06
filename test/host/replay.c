/*
 * Pack replay: run a trap's real engine code (line_login.c, banner.c, http_login.c) against a
 * recorded transcript and print the resulting detection event as JSON.
 *
 *   replay <packs.bin> <trap-id> <transcript> <hostname>
 *
 * Transcript lines (see packs/traps/telnet-busybox/tests/):
 *   < text   Moonstone must have sent this (in order) before the next input
 *   > text   attacker sends text + "\r\n" (no CRLF if the line ends in '\')
 *   # ...    comment
 * Escapes in text: \r \n \\ \xHH; {hostname} expands to <hostname>.
 *
 * Exit 0 and the event JSON on stdout if every expectation matched, the
 * engine closed the session itself, and no '>' line was left unread.
 * replay_check.py then compares the JSON with the trap's expect.yaml.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "decoy_core.h"
#include "detect_core.h"
#include "event_schema.h"
#include "adb.h"
#include "banner.h"
#include "http_login.h"
#include "rtsp.h"
#include "line_login.h"
#include "pack.h"

#define MAX_STEPS 256
#define STEP_MAX  512
#define OUT_MAX   65536

typedef struct {
    char kind;                    /* '<' or '>' */
    size_t len;
    char text[STEP_MAX];
} step_t;

struct decoy_session {
    int dummy;
};

static step_t s_steps[MAX_STEPS];
static size_t s_n_steps, s_next;  /* next step to process */
static size_t s_step_off;         /* bytes of the current '>' step already delivered */
static char s_out[OUT_MAX];       /* everything the engine sent */
static size_t s_out_len, s_out_seen;
static int s_fail;
static detect_ring_t s_ring;
static const pack_trap_t *s_trap;
static const moonstone_addr_t s_src = { .family = 4, .addr = { 192, 0, 2, 7 } };
static const uint16_t s_src_port = 40001;

static void fail(const char *what, const char *detail)
{
    fprintf(stderr, "replay: FAIL: %s%s%s\n", what, detail ? ": " : "", detail ? detail : "");
    s_fail = 1;
}

/* Decode escapes and {hostname}. */
static size_t decode(const char *in, const char *host, char *out, size_t cap)
{
    size_t w = 0;
    while (*in && w + 1 < cap) {
        if (strncmp(in, "{hostname}", 10) == 0) {
            const size_t n = strlen(host);
            if (w + n >= cap) break;
            memcpy(out + w, host, n);
            w += n;
            in += 10;
        } else if (in[0] == '\\' && in[1]) {
            const char c = in[1];
            if (c == 'r') { out[w++] = '\r'; in += 2; }
            else if (c == 'n') { out[w++] = '\n'; in += 2; }
            else if (c == '\\') { out[w++] = '\\'; in += 2; }
            else if (c == 'x' && in[2] && in[3]) {
                char hex[3] = { in[2], in[3], 0 };
                out[w++] = (char)strtol(hex, NULL, 16);
                in += 4;
            } else { out[w++] = *in++; }
        } else {
            out[w++] = *in++;
        }
    }
    out[w] = '\0';
    return w;
}

static int load_transcript(const char *path, const char *host)
{
    FILE *f = fopen(path, "r");
    if (f == NULL) return -1;
    char line[STEP_MAX];
    while (fgets(line, sizeof(line), f)) {
        size_t n = strcspn(line, "\r\n");
        line[n] = '\0';
        if (strcmp(line, ">") == 0) strcpy(line, "> ");     /* bare ">" = empty line (editors strip spaces) */
        if ((line[0] != '<' && line[0] != '>') || line[1] != ' ') continue;   /* comments, blanks */
        if (s_n_steps == MAX_STEPS) break;
        step_t *st = &s_steps[s_n_steps++];
        st->kind = line[0];
        char *text = line + 2;
        bool crlf = st->kind == '>';
        n = strlen(text);
        if (st->kind == '>' && n > 0 && text[n - 1] == '\\' && (n < 2 || text[n - 2] != '\\')) {
            text[n - 1] = '\0';
            crlf = false;
        }
        st->len = decode(text, host, st->text, sizeof(st->text) - 2);
        if (crlf) {
            st->text[st->len++] = '\r';
            st->text[st->len++] = '\n';
            st->text[st->len] = '\0';
        }
    }
    fclose(f);
    return 0;
}

/* Find needle in the unseen part of the output; advance past it. */
static bool consume_expected(const step_t *st)
{
    for (size_t i = s_out_seen; i + st->len <= s_out_len; i++) {
        if (memcmp(s_out + i, st->text, st->len) == 0) {
            s_out_seen = i + st->len;
            return true;
        }
    }
    return false;
}

/* Check every '<' step up to the next '>' against what was sent so far. */
static void check_expectations(void)
{
    while (s_next < s_n_steps && s_steps[s_next].kind == '<') {
        if (!consume_expected(&s_steps[s_next])) {
            fail("expected output not sent", s_steps[s_next].text);
            s_next = s_n_steps;
            return;
        }
        s_next++;
    }
}

/* ---- decoy_core API, simulated ------------------------------------------- */

size_t decoy_recv(decoy_session_t *s, uint8_t *buf, size_t cap)
{
    (void)s;
    if (s_step_off == 0) check_expectations();
    if (s_fail || s_next >= s_n_steps) return 0;            /* attacker hangs up */
    /* Deliver the current input line, possibly over several reads (binary
     * engines read exact sizes: a 24-byte header, then the payload). */
    const step_t *st = &s_steps[s_next];
    const size_t left = st->len - s_step_off;
    const size_t n = left < cap ? left : cap;
    memcpy(buf, st->text + s_step_off, n);
    s_step_off += n;
    if (s_step_off == st->len) {
        s_step_off = 0;
        s_next++;
    }
    return n;
}

bool decoy_send(decoy_session_t *s, const void *buf, size_t len)
{
    (void)s;
    if (len > OUT_MAX - s_out_len) return false;
    memcpy(s_out + s_out_len, buf, len);
    s_out_len += len;
    return true;
}

bool decoy_sleep(decoy_session_t *s, uint32_t ms)
{
    (void)s;
    (void)ms;
    return true;
}

void decoy_report_login(decoy_session_t *s, const char *username, size_t len, uint16_t cred)
{
    (void)s;
    const detect_hit_t hit = { .port = s_trap->ports[0], .service = s_trap->service, .trap = s_trap->id,
                               .severity = s_trap->sev_login };
    bool is_new;
    detect_ring_login(&s_ring, 1, &s_src, s_src_port, &hit, username, len, cred, &is_new);
}

void decoy_report_client(decoy_session_t *s, const char *hello, size_t len)
{
    (void)s;
    const detect_hit_t hit = { .port = s_trap->ports[0], .service = s_trap->service, .trap = s_trap->id,
                               .severity = s_trap->sev_handshake };
    bool is_new;
    detect_ring_client(&s_ring, 1, &s_src, s_src_port, &hit, hello, len, &is_new);
}

static uint32_t fixed_random(void)
{
    return 0;
}

int main(int argc, char **argv)
{
    if (argc != 5) {
        fprintf(stderr, "usage: replay <packs.bin> <trap-id> <transcript> <hostname>\n");
        return 2;
    }
    static uint8_t blob[70000];
    FILE *f = fopen(argv[1], "rb");
    if (f == NULL) { perror(argv[1]); return 2; }
    const size_t blen = fread(blob, 1, sizeof(blob), f);
    fclose(f);

    static pack_t pack;
    const pack_err_t perr = pack_parse(blob, blen, &pack);
    if (perr != PACK_OK) { fprintf(stderr, "replay: pack: %s\n", pack_strerror(perr)); return 2; }
    s_trap = pack_find_trap(&pack, argv[2]);
    if (s_trap == NULL) { fprintf(stderr, "replay: no trap %s in pack\n", argv[2]); return 2; }
    if (load_transcript(argv[3], argv[4]) != 0) { perror(argv[3]); return 2; }

    /* The engine under test, exactly as the firmware runs it. */
    static line_login_cfg_t ll_cfg;
    static banner_cfg_t bn_cfg;
    static http_login_cfg_t ht_cfg;
    static rtsp_cfg_t rt_cfg;
    static adb_cfg_t ad_cfg;
    decoy_handler_t handler = NULL;
    void *engine_ctx = NULL;
    if (s_trap->engine == PACK_ENGINE_LINE_LOGIN && line_login_prepare(&ll_cfg, &pack, s_trap, argv[4], fixed_random)) {
        handler = line_login_session;
        engine_ctx = &ll_cfg;
    } else if (s_trap->engine == PACK_ENGINE_HTTP_LOGIN &&
               http_login_prepare(&ht_cfg, &pack, s_trap, argv[4], fixed_random)) {
        handler = http_login_session;
        engine_ctx = &ht_cfg;
    } else if (s_trap->engine == PACK_ENGINE_RTSP && rtsp_prepare(&rt_cfg, &pack, s_trap, fixed_random)) {
        handler = rtsp_session;
        engine_ctx = &rt_cfg;
    } else if (s_trap->engine == PACK_ENGINE_ADB_CNXN && adb_prepare(&ad_cfg, s_trap, fixed_random)) {
        handler = adb_session;
        engine_ctx = &ad_cfg;
    } else if (s_trap->engine == PACK_ENGINE_BANNER && banner_prepare(&bn_cfg, s_trap, argv[4])) {
        handler = banner_session;
        engine_ctx = &bn_cfg;
    } else {
        fprintf(stderr, "replay: trap %s: engine not supported by replay or bad config\n", argv[2]);
        return 2;
    }

    detect_ring_init(&s_ring);
    bool is_new;
    const detect_hit_t hs = { .port = s_trap->ports[0], .service = s_trap->service, .trap = s_trap->id,
                              .severity = s_trap->sev_handshake };
    detect_ring_connection(&s_ring, 0, &s_src, s_src_port, &hs, &is_new);   /* the handshake */

    struct decoy_session sess = { 0 };
    handler(&sess, engine_ctx);                              /* returns = Moonstone closed */
    check_expectations();
    if (s_step_off != 0) fail("transcript input left unread (partly read line)", s_steps[s_next].text);
    for (size_t i = s_next; i < s_n_steps && !s_fail; i++) {
        if (s_steps[i].kind == '>') { fail("transcript input left unread", s_steps[i].text); break; }
    }

    const detect_event_t *e = detect_ring_newest(&s_ring, 0);
    if (e == NULL || s_ring.count != 1) fail("expected exactly one event", NULL);
    if (s_fail) return 1;

    static char json[4096];
    jw_t w = { .buf = json, .cap = sizeof(json) };
    const event_ctx_t ctx = { .now_s = 1, .persona = pack.persona.id };
    event_to_json(&w, e, &ctx, EVENT_VIEW_ALL);
    if (w.overflow) { fail("event JSON overflow", NULL); return 1; }
    /* The raw output too, so the checker can confirm no shell prompt appeared. */
    printf("%s\n", json);
    return 0;
}
