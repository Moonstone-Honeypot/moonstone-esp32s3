/* Host tests for the owner routes of the http-login engine (D-11): the QR
 * token only redirects, a live session cookie gets the dashboard, all else
 * is the trap; the token never reaches a reported line. */
#include <stdio.h>
#include <string.h>

#include "http_login.h"

static int checks, failures;
#define CHECK(c) do { checks++; if (!(c)) { failures++; printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #c); } } while (0)

/* ---- decoy_core, simulated ------------------------------------------------ */
struct decoy_session { int unused; };
static const char *s_in;
static size_t s_in_len, s_in_off;
static char s_out[8192];
static size_t s_out_len;
static char s_reported[4][256];
static int s_n_reported, s_n_logins;

size_t decoy_recv(decoy_session_t *s, uint8_t *buf, size_t cap)
{
    (void)s;
    size_t n = s_in_len - s_in_off;
    if (n > cap) n = cap;
    memcpy(buf, s_in + s_in_off, n);
    s_in_off += n;
    return n;
}
bool decoy_send(decoy_session_t *s, const void *buf, size_t len)
{
    (void)s;
    if (len >= sizeof(s_out) - s_out_len) return false;
    memcpy(s_out + s_out_len, buf, len);
    s_out_len += len;
    s_out[s_out_len] = '\0';
    return true;
}
bool decoy_sleep(decoy_session_t *s, uint32_t ms) { (void)s; (void)ms; return true; }
void decoy_report_login(decoy_session_t *s, const char *u, size_t n, uint16_t cred)
{
    (void)s; (void)u; (void)n; (void)cred;
    s_n_logins++;
}
void decoy_report_client(decoy_session_t *s, const char *hello, size_t len)
{
    (void)s;
    if (s_n_reported < 4) {
        snprintf(s_reported[s_n_reported], sizeof(s_reported[0]), "%.*s", (int)len, hello);
        s_n_reported++;
    }
}
uint16_t pack_classify(const pack_t *p, const char *user, size_t user_len, const char *pass, size_t pass_len)
{
    (void)p; (void)user; (void)user_len; (void)pass; (void)pass_len;
    return 0;
}

/* ---- the owner, simulated ------------------------------------------------- */
#define TOKEN "/ABCDEFGHJKLMN234"
#define SID   "00112233445566778899aabbccddeeff"
static bool s_token_live = true;
static int s_served;

static bool o_redeem(decoy_session_t *s, const char *path, size_t n, char sid[HTTP_SID_MAX + 1], void *ctx)
{
    (void)ctx;
    (void)s;
    if (!s_token_live || n != strlen(TOKEN) || memcmp(path, TOKEN, n) != 0) return false;
    s_token_live = false;
    strcpy(sid, SID);
    return true;
}
static bool o_session(decoy_session_t *s, const char *sid, size_t n, void *ctx)
{
    (void)ctx;
    (void)s;
    return n == strlen(SID) && memcmp(sid, SID, n) == 0;
}
static void o_serve(decoy_session_t *s, const http_req_t *req, const char *server, void *ctx)
{
    (void)ctx;
    s_served++;
    char h[128];
    const int n = snprintf(h, sizeof(h), "HTTP/1.1 200 OK\r\nServer: %s\r\n\r\nDASH %.*s", server,
                           (int)req->path_len, req->path);
    decoy_send(s, h, (size_t)n);
}
static const http_owner_t OWNER = { o_redeem, o_session, o_serve, NULL };

static void run(http_login_cfg_t *cfg, const char *req)
{
    s_in = req;
    s_in_len = strlen(req);
    s_in_off = 0;
    s_out_len = 0;
    s_out[0] = '\0';
    s_n_reported = 0;
    s_n_logins = 0;
    s_served = 0;
    struct decoy_session sess = { 0 };
    http_login_session(&sess, cfg);
}

int main(void)
{
    static pack_t pack;
    static pack_trap_t trap;
    static const char page[] = "<html>LOGIN {hostname}{error}</html>";
    trap.engine = PACK_ENGINE_HTTP_LOGIN;
    trap.http_auth = PACK_HTTP_AUTH_FORM;
    trap.credentials = PACK_CREDS_CLASSIFY;
    strcpy(trap.http_server, "lighttpd/1.4.59");
    strcpy(trap.http_user_field, "username");
    strcpy(trap.http_pass_field, "password");
    strcpy(trap.http_error, "bad");
    trap.http_page = page;
    trap.http_page_len = (uint16_t)strlen(page);
    http_login_cfg_t cfg;
    CHECK(http_login_prepare(&cfg, &pack, &trap, "android-1234", NULL));

    /* No owner set: the token path is just the trap. */
    run(&cfg, "GET " TOKEN " HTTP/1.1\r\n\r\n");
    CHECK(strstr(s_out, "LOGIN") != NULL && strstr(s_out, "Set-Cookie") == NULL);

    cfg.owner = &OWNER;

    /* A wrong token: the trap, reported as sent. */
    run(&cfg, "GET /ABCDEFGHJKLMN235 HTTP/1.1\r\n\r\n");
    CHECK(strstr(s_out, "LOGIN") != NULL && strstr(s_out, "Set-Cookie") == NULL);
    CHECK(s_n_reported == 1 && strcmp(s_reported[0], "GET /ABCDEFGHJKLMN235 HTTP/1.1") == 0);

    /* The token: only a redirect with the cookie; the reported line is masked. */
    run(&cfg, "GET " TOKEN " HTTP/1.1\r\nHost: x\r\n\r\n");
    CHECK(strncmp(s_out, "HTTP/1.1 303 See Other\r\n", 24) == 0);
    CHECK(strstr(s_out, "Location: /\r\n") != NULL);
    CHECK(strstr(s_out, "Set-Cookie: SESSIONID=" SID "; Path=/; HttpOnly; SameSite=Lax\r\n") != NULL);
    CHECK(strstr(s_out, "Server: lighttpd/1.4.59\r\n") != NULL);
    CHECK(strstr(s_out, "Content-Length: 0\r\n") != NULL && strstr(s_out, "LOGIN") == NULL && s_served == 0);
    CHECK(s_n_reported == 1 && strcmp(s_reported[0], "GET /**************** HTTP/1.1") == 0);
    CHECK(strstr(s_reported[0], "ABCD") == NULL);

    /* Used once: the same token again is the trap (and now reported as sent). */
    run(&cfg, "GET " TOKEN " HTTP/1.1\r\n\r\n");
    CHECK(strstr(s_out, "LOGIN") != NULL && strstr(s_out, "Set-Cookie") == NULL);

    /* HEAD or POST to the token path never redeems. */
    s_token_live = true;
    run(&cfg, "HEAD " TOKEN " HTTP/1.1\r\n\r\n");
    CHECK(strstr(s_out, "303") == NULL && s_token_live);
    run(&cfg, "POST " TOKEN " HTTP/1.1\r\nContent-Length: 0\r\n\r\n");
    CHECK(strstr(s_out, "303") == NULL && s_token_live);

    /* A live session: the dashboard, the visit reported, no login counted. */
    run(&cfg, "GET /api/events HTTP/1.1\r\nCookie: x=1; SESSIONID=" SID "\r\n\r\n");
    CHECK(s_served == 1 && strstr(s_out, "DASH /api/events") != NULL && strstr(s_out, "LOGIN") == NULL);
    CHECK(s_n_reported == 1 && strcmp(s_reported[0], "GET /api/events HTTP/1.1") == 0);
    run(&cfg, "POST /api/clear HTTP/1.1\r\nCookie: SESSIONID=" SID "\r\nAuthorization: Basic YWRtaW46YWRtaW4=\r\n\r\n");
    CHECK(s_served == 1 && s_n_logins == 0);

    /* A wrong or stale cookie: the trap, and credentials still count. */
    run(&cfg, "GET / HTTP/1.1\r\nCookie: SESSIONID=00112233445566778899aabbccddeefe\r\n\r\n");
    CHECK(s_served == 0 && strstr(s_out, "LOGIN") != NULL);
    run(&cfg, "GET / HTTP/1.1\r\nCookie: sessionid=" SID "\r\n\r\n");
    CHECK(s_served == 0 && strstr(s_out, "LOGIN") != NULL);
    run(&cfg, "GET / HTTP/1.1\r\nCookie: SESSIONID=" SID "x\r\nAuthorization: Basic YWRtaW46YWRtaW4=\r\n\r\n");
    CHECK(s_served == 0 && s_n_logins == 1);

    /* RTSP-shaped or other methods never reach the owner. */
    run(&cfg, "DELETE / HTTP/1.1\r\nCookie: SESSIONID=" SID "\r\n\r\n");
    CHECK(s_served == 0 && strstr(s_out, "501") != NULL);

    printf("test_owner: %d checks, %d failures\n", checks, failures);
    return failures != 0;
}
