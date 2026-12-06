#include "adb.h"

#include <assert.h>
#include <string.h>

/* ---- wire format ----------------------------------------------------------- */

static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void wr32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

bool adb_hdr_decode(const uint8_t b[ADB_HDR_LEN], adb_hdr_t *h)
{
    if (b == NULL || h == NULL) return false;
    h->command = rd32(b);
    h->arg0 = rd32(b + 4);
    h->arg1 = rd32(b + 8);
    h->data_length = rd32(b + 12);
    h->data_check = rd32(b + 16);
    h->magic = rd32(b + 20);
    return h->magic == (h->command ^ 0xffffffffu);
}

size_t adb_msg_build(uint8_t *out, size_t cap, uint32_t command, uint32_t arg0, uint32_t arg1,
                     const void *payload, size_t payload_len)
{
    if (out == NULL || (payload == NULL && payload_len > 0) || payload_len > ADB_MAX_PAYLOAD ||
        cap < ADB_HDR_LEN + payload_len) {
        return 0;
    }
    uint32_t sum = 0;                     /* protocol 0x01000000: byte sum of the payload */
    const uint8_t *p = payload;
    for (size_t i = 0; i < payload_len; i++) sum += p[i];
    wr32(out, command);
    wr32(out + 4, arg0);
    wr32(out + 8, arg1);
    wr32(out + 12, (uint32_t)payload_len);
    wr32(out + 16, sum);
    wr32(out + 20, command ^ 0xffffffffu);
    if (payload_len > 0 && p != out + ADB_HDR_LEN) memcpy(out + ADB_HDR_LEN, payload, payload_len);
    return ADB_HDR_LEN + payload_len;
}

/* ---- canned shell -------------------------------------------------------------- */

#define WORD_MAX 32

/* Append n bytes, never past cap-1. */
static void put(char *out, size_t cap, size_t *w, const char *s, size_t n)
{
    if (*w + 1 >= cap) return;
    if (n > cap - 1 - *w) n = cap - 1 - *w;
    memcpy(out + *w, s, n);
    *w += n;
}

/* Word k (0-based) of part, printable and quote-free, into buf. */
static void word(const char *p, size_t n, int k, char buf[WORD_MAX + 1])
{
    size_t i = 0, w = 0;
    for (int cur = 0; cur <= k && i < n; cur++) {
        while (i < n && p[i] == ' ') i++;
        w = 0;
        while (i < n && p[i] != ' ') {
            const char c = p[i++];
            if (cur == k && w < WORD_MAX && c >= 0x21 && c <= 0x7E && c != '"' && c != '\'') buf[w++] = c;
        }
    }
    buf[w] = '\0';
}

/* Expand {cmd} / {arg1} in a template. */
static void expand(const char *tpl, size_t tn, const char *cmd, const char *arg1, char *out, size_t cap, size_t *w)
{
    for (size_t i = 0; i < tn;) {
        if (tn - i >= 5 && memcmp(tpl + i, "{cmd}", 5) == 0) {
            put(out, cap, w, cmd, strlen(cmd));
            i += 5;
        } else if (tn - i >= 6 && memcmp(tpl + i, "{arg1}", 6) == 0) {
            put(out, cap, w, arg1, strlen(arg1));
            i += 6;
        } else {
            put(out, cap, w, tpl + i, 1);
            i++;
        }
    }
}

/* echo: print the rest, quotes dropped, -n honoured. Printable only. */
static void echo(const char *p, size_t n, char *out, size_t cap, size_t *w)
{
    size_t i = 4;                                   /* "echo" */
    while (i < n && p[i] == ' ') i++;
    bool newline = true;
    if (n - i >= 2 && p[i] == '-' && p[i + 1] == 'n' && (n - i == 2 || p[i + 2] == ' ')) {
        newline = false;
        i += 2;
        while (i < n && p[i] == ' ') i++;
    }
    for (; i < n; i++) {
        const char c = p[i];
        if (c != '"' && c != '\'' && c >= 0x20 && c <= 0x7E) put(out, cap, w, &c, 1);
    }
    if (newline) put(out, cap, w, "\n", 1);
}

/* One part of a chain: trimmed, non-empty. Returns its exit code. */
static int answer_part(const pack_trap_t *t, const char *p, size_t n, char *out, size_t cap, size_t *w)
{
    if (n >= 4 && memcmp(p, "echo", 4) == 0 && (n == 4 || p[4] == ' ')) {
        echo(p, n, out, cap, w);
        return 0;
    }
    char cmd[WORD_MAX + 1], arg1[WORD_MAX + 1];
    word(p, n, 0, cmd);
    word(p, n, 1, arg1);
    const char *best_out = NULL;
    size_t best_cl = 0, best_ol = 0;
    uint8_t best_exit = 0;
    for (uint8_t i = 0;; i++) {
        const char *c, *o;
        size_t cl, ol;
        uint8_t ex;
        if (!pack_adb_response(t, i, &c, &cl, &o, &ol, &ex)) break;
        const bool hit = (n == cl && memcmp(p, c, cl) == 0) || (n > cl && memcmp(p, c, cl) == 0 && p[cl] == ' ');
        if (hit && cl > best_cl) {
            best_out = o;
            best_cl = cl;
            best_ol = ol;
            best_exit = ex;
        }
    }
    if (best_out != NULL) {
        expand(best_out, best_ol, cmd, arg1, out, cap, w);
        return best_exit;
    }
    const char *nf = t->adb_not_found[0] != '\0' ? t->adb_not_found : "/system/bin/sh: {cmd}: not found\n";
    expand(nf, strlen(nf), cmd, arg1, out, cap, w);
    return 127;
}

size_t adb_shell_respond(const pack_trap_t *t, const char *line, size_t len, char *out, size_t cap,
                         int *exit_code)
{
    size_t w = 0;
    int code = 0;
    if (t == NULL || line == NULL || out == NULL || cap == 0) return 0;
    size_t i = 0;
    while (i < len) {
        /* Next separator: ; && || newline. */
        size_t j = i, sep = 0;
        while (j < len) {
            if (line[j] == ';' || line[j] == '\n') { sep = 1; break; }
            if (j + 1 < len && ((line[j] == '&' && line[j + 1] == '&') || (line[j] == '|' && line[j + 1] == '|'))) {
                sep = 2;
                break;
            }
            j++;
        }
        size_t a = i, b = j;
        while (a < b && (line[a] == ' ' || line[a] == '\t')) a++;
        while (b > a && (line[b - 1] == ' ' || line[b - 1] == '\t' || line[b - 1] == '\r')) b--;
        if (b > a) code = answer_part(t, line + a, b - a, out, cap, &w);
        i = j + sep;
    }
    out[w < cap ? w : cap - 1] = '\0';
    if (exit_code) *exit_code = code;
    return w;
}

/* ---- engine ------------------------------------------------------------------- */

#define REPORT_MAX 255

bool adb_prepare(adb_cfg_t *cfg, const pack_trap_t *trap, uint32_t (*random)(void))
{
    if (cfg == NULL || trap == NULL || trap->engine != PACK_ENGINE_ADB_CNXN || trap->banner[0] == '\0' ||
        trap->max_attempts == 0 || random == NULL ||
        (trap->adb_auth != ADB_AUTH_NONE && trap->adb_auth != ADB_AUTH_TOKEN)) {
        return false;
    }
    *cfg = (adb_cfg_t){ .trap = trap, .random = random };
    return true;
}

/* Read exactly n bytes. False if the session must end. */
static bool read_exact(decoy_session_t *s, uint8_t *buf, size_t n)
{
    size_t got = 0;
    while (got < n) {
        const size_t r = decoy_recv(s, buf + got, n - got);
        if (r == 0) return false;
        got += r;
    }
    return true;
}

static bool send_msg(decoy_session_t *s, uint32_t cmd, uint32_t a0, uint32_t a1, const void *p, size_t n)
{
    uint8_t out[ADB_HDR_LEN + 300];
    const size_t len = adb_msg_build(out, sizeof(out), cmd, a0, a1, p, n);
    return len > 0 && decoy_send(s, out, len);
}

static bool send_token(decoy_session_t *s, const adb_cfg_t *c)
{
    uint8_t token[20];
    for (size_t i = 0; i < sizeof(token); i += 4) {
        const uint32_t r = c->random();
        memcpy(token + i, &r, 4);
    }
    return send_msg(s, ADB_AUTH, 1 /* TOKEN */, 0, token, sizeof(token));
}

/* "shell:<cmd>" or "shell,v2,TERM=..,raw:<cmd>": answer from the canned table.
 * shell_v2 framing: [id u8][len u32 LE][data], id 1 stdout, id 3 exit code. */
static bool shell_reply(decoy_session_t *s, uint32_t local, uint32_t remote, const pack_trap_t *t,
                        const uint8_t *svc, size_t n)
{
    const uint8_t *nul = memchr(svc, 0, n);
    if (nul) n = (size_t)(nul - svc);
    if (n < 6 || memcmp(svc, "shell", 5) != 0 || (svc[5] != ':' && svc[5] != ',')) return true;  /* not a shell */
    const uint8_t *colon = memchr(svc, ':', n);
    if (colon == NULL) return true;
    bool v2 = false;
    for (const uint8_t *p = svc + 5; p + 2 < colon; p++) {
        if (p[0] == 'v' && p[1] == '2' && (p[2] == ',' || p + 2 == colon)) v2 = true;
    }
    const char *cmd = (const char *)colon + 1;
    const size_t cmd_len = n - (size_t)(colon + 1 - svc);
    if (cmd_len == 0) return true;                 /* interactive shell: not emulated (D-08) */

    /* One buffer, built in place: [adb header][v2 stdout hdr][text][v2 exit]. */
    static_assert(ADB_SHELL_OUT_MAX + 11 <= ADB_MAX_PAYLOAD, "reply must fit one WRTE");
    uint8_t msg[ADB_HDR_LEN + 5 + ADB_SHELL_OUT_MAX + 1 + 6];
    uint8_t *pl = msg + ADB_HDR_LEN;
    const size_t off = v2 ? 5 : 0;
    int code = 0;
    const size_t tl = adb_shell_respond(t, cmd, cmd_len, (char *)pl + off, ADB_SHELL_OUT_MAX + 1, &code);
    size_t pn = off + tl;
    if (v2) {
        pl[0] = 1;                                  /* stdout */
        pl[1] = (uint8_t)tl;
        pl[2] = (uint8_t)(tl >> 8);
        pl[3] = 0;
        pl[4] = 0;
        const uint8_t ex[6] = { 3, 1, 0, 0, 0, (uint8_t)code };   /* exit status */
        memcpy(pl + pn, ex, sizeof(ex));
        pn += sizeof(ex);
    }
    if (pn == 0) return true;
    const size_t ml = adb_msg_build(msg, sizeof(msg), ADB_WRTE, local, remote, pl, pn);
    return ml > 0 && decoy_send(s, msg, ml);
}

/* Payloads are text (banners, service strings, keys) or binary junk: report
 * up to the first NUL, bounded; detect sanitises it. */
static void report_payload(decoy_session_t *s, const uint8_t *p, size_t n)
{
    const uint8_t *nul = memchr(p, 0, n);
    size_t len = nul ? (size_t)(nul - p) : n;
    if (len > REPORT_MAX) len = REPORT_MAX;
    if (len > 0) decoy_report_client(s, (const char *)p, len);
}

void adb_session(decoy_session_t *s, void *ctx)
{
    const adb_cfg_t *c = ctx;
    if (c == NULL || c->trap == NULL) return;
    const pack_trap_t *t = c->trap;

    uint8_t payload[ADB_MAX_PAYLOAD];
    bool connected = false;              /* we answered CNXN with our banner */
    uint8_t attempts = 0;
    uint32_t next_local = 1 + (c->random() & 0xffu);   /* our stream ids */

    for (;;) {
        uint8_t hb[ADB_HDR_LEN];
        adb_hdr_t h;
        if (!read_exact(s, hb, sizeof(hb))) break;
        if (!adb_hdr_decode(hb, &h) || h.data_length > ADB_MAX_PAYLOAD) break;   /* not adb: real adbd drops it */
        if (h.data_length > 0 && !read_exact(s, payload, h.data_length)) break;

        switch (h.command) {
        case ADB_CNXN:
            report_payload(s, payload, h.data_length);       /* "host::features=..." names the tool */
            if (t->adb_auth == ADB_AUTH_TOKEN) {
                if (!send_token(s, c)) goto done;
            } else if (!connected) {
                if (!send_msg(s, ADB_CNXN, ADB_VERSION, ADB_MAX_PAYLOAD, t->banner, strlen(t->banner))) goto done;
                connected = true;
            }
            break;

        case ADB_AUTH:
            if (t->adb_auth != ADB_AUTH_TOKEN) break;
            if (h.arg0 == 3 /* RSAPUBLICKEY */) {
                report_payload(s, payload, h.data_length);   /* the key: links one actor's attacks */
                if (++attempts >= t->max_attempts) goto done;
            }
            /* Signature or key: never accepted. A real device now waits for
             * the user to tap "Allow"; ask again instead. */
            if (!send_token(s, c)) goto done;
            break;

        case ADB_OPEN:
            if (!connected) goto done;                      /* adbd ignores OPEN before CNXN */
            /* The service string: "shell:...", "sync:", "tcp:...". Reported, never run. */
            report_payload(s, payload, h.data_length);
            if (!send_msg(s, ADB_OKAY, next_local, h.arg0, NULL, 0) || !shell_reply(s, next_local, h.arg0, t, payload, h.data_length) ||
                !send_msg(s, ADB_CLSE, next_local, h.arg0, NULL, 0)) {
                goto done;
            }
            next_local++;
            if (++attempts >= t->max_attempts) goto done;
            break;

        case ADB_STLS:
            goto done;                                      /* no TLS: give up like old adbd */

        default:                                            /* WRTE / OKAY / CLSE on dead streams */
            break;
        }
    }
done:
    memset(payload, 0, sizeof(payload));
}
