#include "rtsp.h"

#include <stdio.h>
#include <string.h>
#include "digest.h"
#include "http_req.h"

bool rtsp_prepare(rtsp_cfg_t *cfg, const pack_t *pack, const pack_trap_t *trap, uint32_t (*random)(void))
{
    if (cfg == NULL || pack == NULL || trap == NULL || trap->engine != PACK_ENGINE_RTSP ||
        trap->max_attempts == 0 || random == NULL) {
        return false;
    }
    *cfg = (rtsp_cfg_t){ .pack = pack, .trap = trap, .random = random };
    return true;
}

uint16_t rtsp_classify_digest(const pack_t *pack, const char *auth, size_t auth_len,
                              const char *method, size_t method_len, const char *realm, const char *nonce,
                              char user_out[65], size_t *user_len)
{
    user_out[0] = '\0';
    *user_len = 0;
    digest_auth_t d;
    if (!digest_parse(auth, auth_len, &d)) return DETECT_CRED_UNCLASSIFIED;
    *user_len = d.username_len < 64 ? d.username_len : 64;
    memcpy(user_out, d.username, *user_len);
    user_out[*user_len] = '\0';
    for (uint8_t i = 0; pack != NULL && i < pack->n_creds; i++) {
        const pack_cred_t *c = &pack->creds[i];
        if (strlen(c->user) != d.username_len || memcmp(c->user, d.username, d.username_len) != 0) continue;
        if (digest_check(&d, method, method_len, realm, nonce, c->pass, strlen(c->pass))) return c->id;
    }
    return DETECT_CRED_UNKNOWN;
}

/* ---- responses ---------------------------------------------------------------- */

/* CSeq is echoed only if it is 1..10 digits: nothing attacker-shaped goes back. */
static int cseq_echo(const http_req_t *q, char *out, size_t cap)
{
    if (q == NULL || q->cseq == NULL || q->cseq_len == 0 || q->cseq_len > 10) return 0;
    for (size_t i = 0; i < q->cseq_len; i++) {
        if (q->cseq[i] < '0' || q->cseq[i] > '9') return 0;
    }
    return snprintf(out, cap, "CSeq: %.*s\r\n", (int)q->cseq_len, q->cseq);
}

static bool reply(decoy_session_t *s, const rtsp_cfg_t *c, const http_req_t *q, const char *status,
                  const char *extra)
{
    char cseq[24] = "";
    if (cseq_echo(q, cseq, sizeof(cseq)) < 0) cseq[0] = '\0';
    char h[512];
    const int n = snprintf(h, sizeof(h), "RTSP/1.0 %s\r\n%sServer: %s\r\n%s\r\n", status, cseq,
                           c->trap->http_server, extra != NULL ? extra : "");
    if (n < 0 || (size_t)n >= sizeof(h)) return false;
    return decoy_send(s, h, (size_t)n);
}

static bool challenge(decoy_session_t *s, const rtsp_cfg_t *c, const http_req_t *q, const char *nonce)
{
    char extra[200];
    int n;
    if (c->trap->http_auth == PACK_HTTP_AUTH_DIGEST) {
        n = snprintf(extra, sizeof(extra), "WWW-Authenticate: Digest realm=\"%s\", nonce=\"%s\"\r\n",
                     c->trap->http_realm, nonce);
    } else {
        n = snprintf(extra, sizeof(extra), "WWW-Authenticate: Basic realm=\"%s\"\r\n", c->trap->http_realm);
    }
    if (n < 0 || (size_t)n >= sizeof(extra)) return false;
    return reply(s, c, q, "401 Unauthorized", extra);
}

/* ---- session --------------------------------------------------------------------- */

#define REPORT_MAX 255

static void wipe(void *p, size_t n)
{
    volatile char *w = p;
    while (n--) *w++ = 0;
}

static uint32_t failure_delay(const rtsp_cfg_t *c)
{
    const pack_range_t r = c->trap->failure_delay_ms;
    if (r.max <= r.min) return r.min;
    return r.min + c->random() % ((uint32_t)(r.max - r.min) + 1u);
}

static bool method_is(const http_req_t *q, const char *m)
{
    return q->method_len == strlen(m) && memcmp(q->method_str, m, q->method_len) == 0;
}

void rtsp_session(decoy_session_t *s, void *ctx)
{
    const rtsp_cfg_t *c = ctx;
    if (c == NULL || c->trap == NULL) return;
    const pack_trap_t *t = c->trap;

    char nonce[17];                              /* fresh per connection */
    snprintf(nonce, sizeof(nonce), "%08lx%08lx", (unsigned long)c->random(), (unsigned long)c->random());

    char buf[HTTP_HDR_MAX + HTTP_BODY_MAX];
    size_t len = 0;
    uint8_t attempts = 0;
    for (;;) {
        http_req_t q;
        http_parse_t st = rtsp_parse(buf, len, &q);
        while (st == HTTP_PARSE_INCOMPLETE && len < sizeof(buf)) {
            const size_t n = decoy_recv(s, (uint8_t *)buf + len, sizeof(buf) - len);
            if (n == 0) goto done;               /* closed, idle, deadline, byte cap */
            len += n;
            st = rtsp_parse(buf, len, &q);
        }
        if (st != HTTP_PARSE_OK) {
            const char *nl = memchr(buf, '\n', len);
            const size_t ln = nl ? (size_t)(nl - buf) : len;
            if (ln > 0) decoy_report_client(s, buf, ln < REPORT_MAX ? ln : REPORT_MAX);
            reply(s, c, NULL, "400 Bad Request", NULL);
            goto done;
        }
        if (q.line_len > 0) decoy_report_client(s, q.line, q.line_len < REPORT_MAX ? q.line_len : REPORT_MAX);

        bool keep = true;
        if (method_is(&q, "OPTIONS")) {
            char extra[PACK_PUBLIC_MAX + 16];
            snprintf(extra, sizeof(extra), "Public: %s\r\n", t->rtsp_public);
            keep = reply(s, c, &q, "200 OK", extra);
        } else if (method_is(&q, "DESCRIBE") || method_is(&q, "SETUP") || method_is(&q, "PLAY") ||
                   method_is(&q, "PAUSE") || method_is(&q, "TEARDOWN") || method_is(&q, "GET_PARAMETER") ||
                   method_is(&q, "SET_PARAMETER") || method_is(&q, "ANNOUNCE") || method_is(&q, "RECORD")) {
            if (q.auth != NULL) {
                /* A login attempt. Only the username and a classification leave here. */
                char user[HTTP_CRED_MAX + 1], pass[HTTP_CRED_MAX + 1];
                size_t ulen = 0, plen = 0;
                uint16_t cred = DETECT_CRED_UNCLASSIFIED;
                if (http_basic_decode(q.auth, q.auth_len, user, &ulen, pass, &plen)) {
                    if (t->credentials == PACK_CREDS_CLASSIFY) cred = pack_classify(c->pack, user, ulen, pass, plen);
                    wipe(pass, sizeof(pass));
                } else {
                    cred = rtsp_classify_digest(c->pack, q.auth, q.auth_len, q.method_str, q.method_len,
                                                t->http_realm, nonce, user, &ulen);
                    if (t->credentials != PACK_CREDS_CLASSIFY) cred = DETECT_CRED_UNCLASSIFIED;
                }
                decoy_report_login(s, user, ulen, cred);
                attempts++;
                if (!decoy_sleep(s, failure_delay(c))) goto done;
                keep = challenge(s, c, &q, nonce) && attempts < t->max_attempts;
            } else {
                keep = challenge(s, c, &q, nonce);
            }
        } else {
            keep = reply(s, c, &q, "501 Not Implemented", NULL);
        }
        if (!keep) goto done;
        /* Drop this request; keep any pipelined bytes after it. */
        memmove(buf, buf + q.total_len, len - q.total_len);
        wipe(buf + len - q.total_len, q.total_len);
        len -= q.total_len;
    }
done:
    wipe(buf, sizeof(buf));
}
