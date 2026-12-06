#include "http_login.h"

#include <stdio.h>
#include <string.h>
#include "http_req.h"

bool http_login_prepare(http_login_cfg_t *cfg, const pack_t *pack, const pack_trap_t *trap,
                        const char *hostname, uint32_t (*random)(void))
{
    if (cfg == NULL || pack == NULL || trap == NULL || hostname == NULL ||
        trap->engine != PACK_ENGINE_HTTP_LOGIN || trap->http_page == NULL ||
        strlen(hostname) >= sizeof(cfg->hostname)) {
        return false;
    }
    memset(cfg, 0, sizeof(*cfg));
    cfg->pack = pack;
    cfg->trap = trap;
    cfg->random = random;
    memcpy(cfg->hostname, hostname, strlen(hostname) + 1);
    return true;
}

/* ---- page template: {hostname} and {error} -------------------------------- */

typedef struct {
    const char *key;
    const char *val;
} subst_t;

/* Walk the page, either counting the expanded length (s == NULL) or sending it. */
static bool page_walk(decoy_session_t *s, const char *page, size_t n, const subst_t *sub, size_t nsub,
                      size_t *total)
{
    size_t run = 0;                      /* literal bytes not yet sent */
    *total = 0;
    for (size_t i = 0; i < n;) {
        const subst_t *hit = NULL;
        for (size_t k = 0; k < nsub; k++) {
            const size_t kl = strlen(sub[k].key);
            if (n - i >= kl && memcmp(page + i, sub[k].key, kl) == 0) {
                hit = &sub[k];
                break;
            }
        }
        if (hit == NULL) {
            run++;
            i++;
            continue;
        }
        if (s != NULL && run > 0 && !decoy_send(s, page + i - run, run)) return false;
        *total += run;
        run = 0;
        const size_t vl = strlen(hit->val);
        if (s != NULL && vl > 0 && !decoy_send(s, hit->val, vl)) return false;
        *total += vl;
        i += strlen(hit->key);
    }
    if (s != NULL && run > 0 && !decoy_send(s, page + n - run, run)) return false;
    *total += run;
    return true;
}

/* ---- responses -------------------------------------------------------------- */

static bool send_head(decoy_session_t *s, const pack_trap_t *t, const char *status,
                      size_t content_length, bool challenge)
{
    char h[320];
    int n = snprintf(h, sizeof(h),
                     "HTTP/1.1 %s\r\n"
                     "Server: %s\r\n"
                     "Content-Type: text/html\r\n"
                     "Content-Length: %u\r\n"
                     "%s%s%s"
                     "Connection: close\r\n\r\n",
                     status, t->http_server, (unsigned)content_length,
                     challenge ? "WWW-Authenticate: Basic realm=\"" : "",
                     challenge ? t->http_realm : "",
                     challenge ? "\"\r\n" : "");
    if (n < 0 || (size_t)n >= sizeof(h)) return false;
    return decoy_send(s, h, (size_t)n);
}

/* The trap's page, {error} filled in; status 200 (form) or 401 + challenge (basic). */
static void send_page(decoy_session_t *s, const http_login_cfg_t *c, bool head_only, bool failed)
{
    const pack_trap_t *t = c->trap;
    const subst_t sub[] = { { "{hostname}", c->hostname }, { "{error}", failed ? t->http_error : "" } };
    size_t len = 0;
    page_walk(NULL, t->http_page, t->http_page_len, sub, 2, &len);
    const bool basic = t->http_auth == PACK_HTTP_AUTH_BASIC;
    if (!send_head(s, t, basic ? "401 Unauthorized" : "200 OK", len, basic)) return;
    if (!head_only) page_walk(s, t->http_page, t->http_page_len, sub, 2, &len);
}

static void send_simple(decoy_session_t *s, const pack_trap_t *t, const char *status)
{
    char body[96];
    const int n = snprintf(body, sizeof(body), "<html><body><h1>%s</h1></body></html>\n", status);
    if (n < 0 || (size_t)n >= sizeof(body)) return;
    if (send_head(s, t, status, (size_t)n, false)) decoy_send(s, body, (size_t)n);
}

/* ---- session ------------------------------------------------------------------ */

/* Report a client line: never empty, never longer than detect looks at. */
#define REPORT_MAX 255
static void report_line(decoy_session_t *s, const char *line, size_t n)
{
    if (n == 0) return;
    decoy_report_client(s, line, n < REPORT_MAX ? n : REPORT_MAX);
}

static void wipe(void *p, size_t n)
{
    volatile char *w = p;
    while (n--) *w++ = 0;
}

static uint32_t failure_delay(const http_login_cfg_t *c)
{
    const pack_range_t r = c->trap->failure_delay_ms;
    if (r.max <= r.min || c->random == NULL) return r.min;
    return r.min + c->random() % ((uint32_t)(r.max - r.min) + 1u);
}

/* ---- owner (D-11) ------------------------------------------------------------ */

/* The token redeemed: report the line with the path masked, answer with the
 * cookie and a redirect, nothing else. SameSite=Lax, not Strict: a QR scan
 * opens the browser from another app, which Chrome treats as cross-site and
 * so withholds Strict cookies on the redirect to "/". Lax still keeps the
 * cookie off cross-site POSTs (CSRF). */
static void owner_login(decoy_session_t *s, const pack_trap_t *t, const http_req_t *req, const char *sid)
{
    char line[REPORT_MAX];
    size_t n = req->line_len < sizeof(line) ? req->line_len : sizeof(line);
    memcpy(line, req->line, n);
    const size_t at = (size_t)(req->path - req->line);
    for (size_t i = at + 1; i < at + req->path_len && i < n; i++) line[i] = '*';
    report_line(s, line, n);
    wipe(line, sizeof(line));

    char h[384];
    const int k = snprintf(h, sizeof(h),
                           "HTTP/1.1 303 See Other\r\n"
                           "Server: %s\r\n"
                           "Location: /\r\n"
                           "Set-Cookie: " HTTP_SESSION_COOKIE "=%s; Path=/; HttpOnly; SameSite=Lax\r\n"
                           "Cache-Control: no-store\r\n"
                           "Referrer-Policy: no-referrer\r\n"
                           "Content-Length: 0\r\n"
                           "Connection: close\r\n\r\n",
                           t->http_server, sid);
    if (k > 0 && (size_t)k < sizeof(h)) decoy_send(s, h, (size_t)k);
    wipe(h, sizeof(h));
}

/* true if the owner took the request (the trap must not answer it). */
static bool owner_route(decoy_session_t *s, const http_login_cfg_t *c, const http_req_t *req)
{
    const http_owner_t *o = c->owner;
    if (o == NULL || req->method == HTTP_M_OTHER) return false;
    if (req->method == HTTP_M_GET && o->redeem != NULL) {
        char sid[HTTP_SID_MAX + 1];
        if (o->redeem(s, req->path, req->path_len, sid, o->ctx)) {
            owner_login(s, c->trap, req, sid);
            wipe(sid, sizeof(sid));
            return true;
        }
    }
    const char *v;
    size_t vn;
    if (req->cookie != NULL && o->session != NULL && o->serve != NULL &&
        http_cookie_get(req->cookie, req->cookie_len, HTTP_SESSION_COOKIE, &v, &vn) && o->session(s, v, vn, o->ctx)) {
        report_line(s, req->line, req->line_len);          /* the owner's visits are logged too */
        o->serve(s, req, c->trap->http_server, o->ctx);
        return true;
    }
    return false;
}

void http_login_session(decoy_session_t *s, void *ctx)
{
    const http_login_cfg_t *c = ctx;
    if (c == NULL || c->trap == NULL) return;
    const pack_trap_t *t = c->trap;

    char buf[HTTP_HDR_MAX + HTTP_BODY_MAX];
    size_t len = 0;
    http_req_t req;
    http_parse_t st = HTTP_PARSE_INCOMPLETE;
    while (st == HTTP_PARSE_INCOMPLETE && len < sizeof(buf)) {
        const size_t n = decoy_recv(s, (uint8_t *)buf + len, sizeof(buf) - len);
        if (n == 0) break;                         /* closed, idle, deadline, byte cap */
        len += n;
        st = http_parse(buf, len, &req);
    }
    if (len == 0) return;                          /* connected and said nothing */

    if (st != HTTP_PARSE_OK) {
        /* Report what arrived (first line, sanitised by detect), then 400. */
        const char *nl = memchr(buf, '\n', len);
        report_line(s, buf, nl ? (size_t)(nl - buf) : len);
        send_simple(s, t, "400 Bad Request");
        wipe(buf, len);
        return;
    }
    if (owner_route(s, c, &req)) {
        wipe(buf, len);                            /* held the token or the cookie */
        return;
    }
    report_line(s, req.line, req.line_len);

    if (req.method == HTTP_M_OTHER) {
        send_simple(s, t, "501 Not Implemented");
        wipe(buf, len);
        return;
    }

    /* Credentials: Basic auth header (bots send it whatever the page says),
     * or the login form's POST body. */
    char user[HTTP_CRED_MAX + 1], pass[HTTP_CRED_MAX + 1];
    size_t ulen = 0, plen = 0;
    bool attempt = req.auth != NULL && http_basic_decode(req.auth, req.auth_len, user, &ulen, pass, &plen);
    if (!attempt && req.method == HTTP_M_POST && t->http_auth == PACK_HTTP_AUTH_FORM && req.body != NULL &&
        http_form_field(req.body, req.body_len, t->http_user_field, user, &ulen)) {
        attempt = true;
        if (!http_form_field(req.body, req.body_len, t->http_pass_field, pass, &plen)) plen = 0;
    }

    if (attempt) {
        uint16_t cred = DETECT_CRED_UNCLASSIFIED;
        if (t->credentials == PACK_CREDS_CLASSIFY) cred = pack_classify(c->pack, user, ulen, pass, plen);
        wipe(pass, sizeof(pass));
        wipe(buf, len);                            /* raw request held the password too */
        decoy_report_login(s, user, ulen, cred);
        if (!decoy_sleep(s, failure_delay(c))) return;
        send_page(s, c, req.method == HTTP_M_HEAD, true);
        return;
    }
    send_page(s, c, req.method == HTTP_M_HEAD, false);
    wipe(buf, len);
}
