#include "banner.h"

#include <string.h>

bool banner_prepare(banner_cfg_t *cfg, const pack_trap_t *trap, const char *hostname)
{
    if (cfg == NULL || trap == NULL || hostname == NULL || trap->engine != PACK_ENGINE_BANNER ||
        trap->banner[0] == '\0') {
        return false;
    }
    memset(cfg, 0, sizeof(*cfg));
    cfg->trap = trap;
    if (!pack_expand(trap->banner, hostname, cfg->text, sizeof(cfg->text))) return false;
    cfg->text_len = strlen(cfg->text);
    return true;
}

void banner_session(decoy_session_t *s, void *ctx)
{
    const banner_cfg_t *c = ctx;
    if (c == NULL || !decoy_send(s, c->text, c->text_len)) return;

    /* The client's first line: everything up to CR/LF, at most
     * BANNER_HELLO_MAX bytes. Binary junk is fine: detect sanitises it. */
    char hello[BANNER_HELLO_MAX];
    size_t len = 0;
    bool eol = false;
    while (!eol && len < sizeof(hello)) {
        uint8_t buf[64];
        const size_t want = sizeof(hello) - len < sizeof(buf) ? sizeof(hello) - len : sizeof(buf);
        const size_t n = decoy_recv(s, buf, want);
        if (n == 0) break;                         /* closed, idle, deadline, byte cap */
        for (size_t i = 0; i < n && len < sizeof(hello); i++) {
            if (buf[i] == '\r' || buf[i] == '\n') {
                eol = true;
                break;
            }
            hello[len++] = (char)buf[i];
        }
    }
    if (len > 0) decoy_report_client(s, hello, len);
    /* Nothing more: a real server would start key exchange; we close. */
}
