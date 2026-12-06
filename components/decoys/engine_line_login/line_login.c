#include "line_login.h"

#include <string.h>
#include "telnet_proto.h"

bool line_login_prepare(line_login_cfg_t *cfg, const pack_t *pack, const pack_trap_t *trap,
                        const char *hostname, uint32_t (*random)(void))
{
    if (cfg == NULL || pack == NULL || trap == NULL || hostname == NULL ||
        trap->engine != PACK_ENGINE_LINE_LOGIN || trap->max_attempts == 0) {
        return false;
    }
    memset(cfg, 0, sizeof(*cfg));
    cfg->pack = pack;
    cfg->trap = trap;
    cfg->random = random;
    if (!pack_expand(trap->login, hostname, cfg->prompt, sizeof(cfg->prompt))) return false;
    cfg->prompt_len = strlen(cfg->prompt);

    /* Negotiation, banner and first prompt go out as ONE send (one TCP
     * segment): nmap's BusyBox match needs bytes after the negotiation in
     * its first read; separate segments made that a race. */
    const size_t banner_len = strlen(trap->banner);
    if (trap->negotiation_len + banner_len + cfg->prompt_len > sizeof(cfg->greeting)) return false;
    uint8_t *g = cfg->greeting;
    memcpy(g, trap->negotiation, trap->negotiation_len);
    g += trap->negotiation_len;
    memcpy(g, trap->banner, banner_len);
    g += banner_len;
    memcpy(g, cfg->prompt, cfg->prompt_len);
    cfg->greeting_len = trap->negotiation_len + banner_len + cfg->prompt_len;
    return true;
}

/* ---- session ------------------------------------------------------------- */

typedef struct {
    decoy_session_t *s;
    telnet_parser_t p;
    size_t rx_len;
    size_t rx_off;
    uint8_t rx[256];
} lsess_t;

/* Overwrite memory that held a password; volatile so it isn't optimised out. */
static void wipe(void *buf, size_t n)
{
    volatile uint8_t *p = buf;
    while (n--) *p++ = 0;
}

static bool send_str(lsess_t *t, const char *s)
{
    const size_t n = strlen(s);
    return n == 0 || decoy_send(t->s, s, n);
}

static bool flush_echo(lsess_t *t)
{
    bool ok = true;
    if (t->p.echo_len > 0) ok = decoy_send(t->s, t->p.echo_buf, t->p.echo_len);
    t->p.echo_len = 0;      /* always cleared, or telnet_feed could stall */
    return ok;
}

/* Next complete line into t->p.line. False when the session must end. */
static bool next_line(lsess_t *t)
{
    for (;;) {
        while (t->rx_off < t->rx_len) {
            size_t used = 0;
            const bool done = telnet_feed(&t->p, t->rx + t->rx_off, t->rx_len - t->rx_off, &used);
            t->rx_off += used;
            if (!flush_echo(t)) return false;
            if (done) return true;
        }
        const size_t n = decoy_recv(t->s, t->rx, sizeof(t->rx));
        if (n == 0) return false;          /* closed, idle, deadline or byte cap */
        t->rx_len = n;
        t->rx_off = 0;
    }
}

static uint32_t failure_delay(const line_login_cfg_t *c)
{
    const pack_range_t r = c->trap->failure_delay_ms;
    if (r.max <= r.min || c->random == NULL) return r.min;
    return r.min + c->random() % ((uint32_t)(r.max - r.min) + 1u);
}

void line_login_session(decoy_session_t *s, void *ctx)
{
    const line_login_cfg_t *c = ctx;
    if (c == NULL || c->trap == NULL) return;
    const pack_trap_t *trap = c->trap;
    lsess_t t = { .s = s };
    telnet_init(&t.p);

    char user[TELNET_LINE_MAX + 1];
    bool first = true;
    int attempts = 0;
    while (attempts < trap->max_attempts) {
        telnet_set_echo(&t.p, true);
        const bool sent = first ? decoy_send(s, c->greeting, c->greeting_len)
                                : decoy_send(s, c->prompt, c->prompt_len);
        first = false;
        if (!sent) break;
        if (!next_line(&t)) break;
        if (t.p.line_len == 0) continue;   /* empty Enter: re-prompt, like login(1) */

        attempts++;
        const size_t user_len = t.p.line_len < TELNET_LINE_MAX ? t.p.line_len : TELNET_LINE_MAX;
        memcpy(user, t.p.line, user_len);
        user[user_len] = '\0';

        /* Password: echo off, classify, wipe. It never leaves this block. */
        telnet_set_echo(&t.p, false);
        uint16_t cred = DETECT_CRED_UNCLASSIFIED;
        bool got_pw = send_str(&t, trap->password) && next_line(&t);
        if (got_pw && trap->credentials == PACK_CREDS_CLASSIFY) {
            cred = pack_classify(c->pack, user, user_len, t.p.line, t.p.line_len);
        }
        telnet_wipe_line(&t.p);
        wipe(t.rx, t.rx_off);              /* consumed input held the raw password */

        decoy_report_login(s, user, user_len, cred);
        if (!got_pw) break;
        if (!send_str(&t, "\r\n")) break;  /* end the unechoed password line */
        if (!decoy_sleep(s, failure_delay(c))) break;
        if (!send_str(&t, trap->failure)) break;
    }
    /* Out of attempts (on_exhausted: close) or session over. The core closes. */
    telnet_wipe_line(&t.p);
    wipe(t.rx, sizeof(t.rx));
}
