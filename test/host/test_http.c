/* Host tests for the http-login request parser (engine_http/http_req.c). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "digest.h"
#include "http_req.h"

static int fails, checks;
#define CHECK(c) do { checks++; if (!(c)) { fails++; printf("  FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

static bool eq(const char *p, size_t n, const char *lit)
{
    return p != NULL && n == strlen(lit) && memcmp(p, lit, n) == 0;
}

static void test_get(void)
{
    const char r[] = "GET /index.html HTTP/1.1\r\nHost: x\r\nAuthorization:  Basic abc \r\n\r\n";
    http_req_t q;
    CHECK(http_parse(r, sizeof(r) - 1, &q) == HTTP_PARSE_OK);
    CHECK(q.method == HTTP_M_GET);
    CHECK(eq(q.line, q.line_len, "GET /index.html HTTP/1.1"));
    CHECK(eq(q.path, q.path_len, "/index.html"));
    CHECK(eq(q.auth, q.auth_len, "Basic abc"));
    CHECK(q.body == NULL && !q.form);
    /* Every strict prefix is incomplete, never bad, never OK. */
    for (size_t n = 0; n < sizeof(r) - 1; n++) CHECK(http_parse(r, n, &q) == HTTP_PARSE_INCOMPLETE);
    /* Bare-LF line endings. */
    const char lf[] = "HEAD / HTTP/1.0\nX: y\n\n";
    CHECK(http_parse(lf, sizeof(lf) - 1, &q) == HTTP_PARSE_OK && q.method == HTTP_M_HEAD);
}

static void test_post(void)
{
    const char r[] = "POST /login.cgi HTTP/1.1\r\ncontent-type: Application/X-WWW-Form-Urlencoded; charset=utf-8\r\n"
                     "Content-Length: 29\r\n\r\nusername=admin&password=admin";
    http_req_t q;
    CHECK(http_parse(r, sizeof(r) - 1, &q) == HTTP_PARSE_OK);
    CHECK(q.method == HTTP_M_POST && q.form && eq(q.body, q.body_len, "username=admin&password=admin"));
    CHECK(http_parse(r, sizeof(r) - 2, &q) == HTTP_PARSE_INCOMPLETE);   /* body one byte short */
    CHECK(http_parse(r, sizeof(r) - 1, &q) == HTTP_PARSE_OK);

    char v[HTTP_CRED_MAX + 1];
    size_t vn;
    CHECK(http_form_field(q.body, q.body_len, "username", v, &vn) && strcmp(v, "admin") == 0 && vn == 5);
    CHECK(http_form_field(q.body, q.body_len, "password", v, &vn) && strcmp(v, "admin") == 0);
    CHECK(!http_form_field(q.body, q.body_len, "user", v, &vn) && v[0] == '\0');

    const char enc[] = "a=1&us%65r=r%6F%6Ft+x&p=%zz%4&q=%41";
    CHECK(http_form_field(enc, sizeof(enc) - 1, "user", v, &vn) && strcmp(v, "root x") == 0);
    CHECK(http_form_field(enc, sizeof(enc) - 1, "p", v, &vn) && strcmp(v, "%zz%4") == 0);   /* bad escapes kept */
    CHECK(http_form_field(enc, sizeof(enc) - 1, "q", v, &vn) && strcmp(v, "A") == 0);
    char big[300];
    memset(big, 'x', sizeof(big));
    memcpy(big, "u=", 2);
    CHECK(http_form_field(big, sizeof(big), "u", v, &vn) && vn == HTTP_CRED_MAX && strlen(v) == HTTP_CRED_MAX);
}

static void test_bad(void)
{
    http_req_t q;
    const char *bad[] = {
        "GET\r\n\r\n", " / HTTP/1.1\r\n\r\n", "GET / FTP/1.0\r\n\r\n", "GET  HTTP/1.1\r\n\r\n",
        "POST / HTTP/1.1\r\nContent-Length: 513\r\n\r\n", "POST / HTTP/1.1\r\nContent-Length: 1x\r\n\r\n",
        "POST / HTTP/1.1\r\nContent-Length: 3\r\nContent-Length: 3\r\n\r\nabc",
        "POST / HTTP/1.1\r\nContent-Length: 99999999999999999999999\r\n\r\n",
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) CHECK(http_parse(bad[i], strlen(bad[i]), &q) == HTTP_PARSE_BAD);
    static char huge[HTTP_HDR_MAX + 10];
    memset(huge, 'A', sizeof(huge));
    CHECK(http_parse(huge, sizeof(huge), &q) == HTTP_PARSE_BAD);           /* no end of headers in 2 KB */
    CHECK(http_parse(huge, HTTP_HDR_MAX - 1, &q) == HTTP_PARSE_INCOMPLETE);
    const char other[] = "PROPFIND / HTTP/1.1\r\n\r\n";
    CHECK(http_parse(other, sizeof(other) - 1, &q) == HTTP_PARSE_OK && q.method == HTTP_M_OTHER);
    CHECK(http_parse(NULL, 0, &q) == HTTP_PARSE_BAD);
}

static void test_basic(void)
{
    char u[HTTP_CRED_MAX + 1], p[HTTP_CRED_MAX + 1];
    size_t un, pn;
    CHECK(http_basic_decode("Basic cm9vdDp4YzM1MTE=", 22, u, &un, p, &pn) && strcmp(u, "root") == 0 && strcmp(p, "xc3511") == 0);
    CHECK(http_basic_decode("basic YWRtaW46", 14, u, &un, p, &pn) && strcmp(u, "admin") == 0 && pn == 0);   /* "admin:" */
    CHECK(http_basic_decode("BASIC OmVtcHR5dXNlcg==", 22, u, &un, p, &pn) && un == 0 && strcmp(p, "emptyuser") == 0);
    CHECK(!http_basic_decode("Basic bm9jb2xvbg==", 18, u, &un, p, &pn) && u[0] == '\0');   /* "nocolon" */
    CHECK(!http_basic_decode("Bearer abc", 10, u, &un, p, &pn));
    CHECK(!http_basic_decode("Basic ***", 9, u, &un, p, &pn));
    CHECK(!http_basic_decode("Basic", 5, u, &un, p, &pn));
    /* Very long input: only the first ~130 decoded bytes are looked at. A
     * colon beyond that isn't seen (not a credential); an early colon with a
     * huge password is truncated. Never overflows either way. */
    char hdr[1200] = "Basic ";
    for (int i = 0; i < 1000; i++) hdr[6 + i] = (char)("QUFB"[i % 4]);    /* "AAA..." */
    memcpy(hdr + 6 + 500, "Ojo6", 4);                                       /* ":::" far in */
    CHECK(!http_basic_decode(hdr, 1006, u, &un, p, &pn));
    memcpy(hdr + 6, "Ojo6", 4);                                             /* ":::" at the start */
    CHECK(http_basic_decode(hdr, 1006, u, &un, p, &pn) && un == 0 && pn == HTTP_CRED_MAX &&
          strlen(p) == HTTP_CRED_MAX);
}

/* Random mutations of valid requests: never crash, results stay in bounds. */
static void test_mutations(void)
{
    const char *seeds[] = {
        "POST /login.cgi HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 29\r\n\r\nusername=admin&password=admin",
        "GET / HTTP/1.0\r\nAuthorization: Basic cm9vdDp4YzM1MTE=\r\n\r\n",
        "GET /api/events HTTP/1.1\r\nCookie: a=1; SESSIONID=00112233445566778899aabbccddeeff; b\r\n\r\n",
    };
    unsigned seed = 7;
    static char m[HTTP_HDR_MAX + HTTP_BODY_MAX];
    for (int i = 0; i < 50000; i++) {
        const char *s = seeds[i % 3];
        size_t n = strlen(s);
        memcpy(m, s, n);
        for (int k = 0; k < 1 + i % 5; k++) {
            seed = seed * 1103515245u + 12345u;
            m[(seed >> 8) % n] = (char)(seed >> 16);
        }
        seed = seed * 1103515245u + 12345u;
        if (seed % 3 == 0) n = (seed >> 8) % (n + 1);                       /* sometimes truncate */
        http_req_t q;
        if (http_parse(m, n, &q) == HTTP_PARSE_OK) {
            CHECK(q.line_len <= n && q.path_len <= q.line_len);
            CHECK(q.body == NULL || (q.body >= m && q.body + q.body_len <= m + n && q.body_len <= HTTP_BODY_MAX));
            char u[HTTP_CRED_MAX + 1], p[HTTP_CRED_MAX + 1];
            size_t un, pn;
            if (q.auth) (void)http_basic_decode(q.auth, q.auth_len, u, &un, p, &pn);
            if (q.body) (void)http_form_field(q.body, q.body_len, "username", u, &un);
            const char *cv;
            size_t cn;
            if (q.cookie && http_cookie_get(q.cookie, q.cookie_len, "SESSIONID", &cv, &cn)) {
                CHECK(cv >= q.cookie && cv + cn <= q.cookie + q.cookie_len);
            }
        }
    }
}

static void md5hex(const char *in, size_t n, char out[33])
{
    md5_ctx_t c;
    uint8_t d[16];
    md5_init(&c);
    md5_update(&c, in, n);
    md5_final(&c, d);
    for (int i = 0; i < 16; i++) snprintf(out + 2 * i, 3, "%02x", d[i]);
}

static void test_md5_digest(void)
{
    char h[33];
    /* RFC 1321 appendix A.5 */
    md5hex("", 0, h);                CHECK(strcmp(h, "d41d8cd98f00b204e9800998ecf8427e") == 0);
    md5hex("abc", 3, h);             CHECK(strcmp(h, "900150983cd24fb0d6963f7d28e17f72") == 0);
    md5hex("message digest", 14, h); CHECK(strcmp(h, "f96b697d7cb7938d525a2f31aaf161d0") == 0);
    const char *n80 = "12345678901234567890123456789012345678901234567890123456789012345678901234567890";
    md5hex(n80, 80, h);              CHECK(strcmp(h, "57edf4a22be3c955ac49da2e2107b67a") == 0);
    /* Split updates give the same digest. */
    md5_ctx_t c;
    uint8_t d[16];
    md5_init(&c);
    for (int i = 0; i < 80; i++) md5_update(&c, n80 + i, 1);
    md5_final(&c, d);
    char h2[33];
    for (int i = 0; i < 16; i++) snprintf(h2 + 2 * i, 3, "%02x", d[i]);
    CHECK(strcmp(h2, "57edf4a22be3c955ac49da2e2107b67a") == 0);

    /* RFC 2617 section 3.5 worked example (qop=auth). */
    const char a[] = "Digest username=\"Mufasa\", realm=\"testrealm@host.com\", "
                     "nonce=\"dcd98b7102dd2f0e8b11d0f600bfb0c093\", uri=\"/dir/index.html\", qop=auth, "
                     "nc=00000001, cnonce=\"0a4f113b\", response=\"6629fae49393a05397450978507c4ef1\", "
                     "opaque=\"5ccc069c403ebaf9f0171e9517f40e41\"";
    digest_auth_t da;
    CHECK(digest_parse(a, sizeof(a) - 1, &da));
    CHECK(eq(da.username, da.username_len, "Mufasa") && eq(da.cnonce, da.cnonce_len, "0a4f113b"));
    CHECK(digest_check(&da, "GET", 3, "testrealm@host.com", "dcd98b7102dd2f0e8b11d0f600bfb0c093", "Circle Of Life", 14));
    CHECK(!digest_check(&da, "GET", 3, "testrealm@host.com", "dcd98b7102dd2f0e8b11d0f600bfb0c093", "Circle Of Lif", 13));
    CHECK(!digest_check(&da, "GET", 3, "otherrealm", "dcd98b7102dd2f0e8b11d0f600bfb0c093", "Circle Of Life", 14));
    CHECK(!digest_check(&da, "POST", 4, "testrealm@host.com", "dcd98b7102dd2f0e8b11d0f600bfb0c093", "Circle Of Life", 14));
    CHECK(!digest_parse("Basic abc", 9, &da));
    CHECK(!digest_parse("Digest realm=\"x\"", 17, &da));          /* no username/response */
    CHECK(!digest_check(NULL, "GET", 3, "r", "n", "p", 1));
}

static void test_rtsp(void)
{
    const char r[] = "OPTIONS rtsp://192.168.1.33:554/ RTSP/1.0\r\nCSeq: 2\r\nUser-Agent: LibVLC\r\n\r\n"
                     "DESCRIBE rtsp://192.168.1.33/ RTSP/1.0\r\nCSeq: 3\r\n\r\n";
    http_req_t q;
    CHECK(rtsp_parse(r, sizeof(r) - 1, &q) == HTTP_PARSE_OK);
    CHECK(eq(q.method_str, q.method_len, "OPTIONS") && eq(q.cseq, q.cseq_len, "2") && q.method == HTTP_M_OTHER);
    CHECK(q.total_len < sizeof(r) - 1);                                   /* stops at the first request */
    CHECK(rtsp_parse(r + q.total_len, sizeof(r) - 1 - q.total_len, &q) == HTTP_PARSE_OK);
    CHECK(eq(q.method_str, q.method_len, "DESCRIBE") && eq(q.cseq, q.cseq_len, "3"));
    CHECK(http_parse(r, sizeof(r) - 1, &q) == HTTP_PARSE_BAD);            /* RTSP is not HTTP */
    const char nmap_probe[] = "OPTIONS / RTSP/1.0\r\n\r\n";
    CHECK(rtsp_parse(nmap_probe, sizeof(nmap_probe) - 1, &q) == HTTP_PARSE_OK && q.cseq == NULL);
}

static void test_cookie(void)
{
    const char r[] = "GET / HTTP/1.1\r\nCookie: x=1\r\ncookie:  theme=dark;SESSIONID=abc ; SESSIONIDX=no \r\n\r\n";
    http_req_t q;
    CHECK(http_parse(r, sizeof(r) - 1, &q) == HTTP_PARSE_OK);
    CHECK(eq(q.cookie, q.cookie_len, "theme=dark;SESSIONID=abc ; SESSIONIDX=no"));   /* last header wins */
    const char *v;
    size_t n;
    CHECK(http_cookie_get(q.cookie, q.cookie_len, "SESSIONID", &v, &n) && eq(v, n, "abc"));
    CHECK(http_cookie_get(q.cookie, q.cookie_len, "SESSIONIDX", &v, &n) && eq(v, n, "no"));
    CHECK(http_cookie_get(q.cookie, q.cookie_len, "theme", &v, &n) && eq(v, n, "dark"));
    CHECK(!http_cookie_get(q.cookie, q.cookie_len, "sessionid", &v, &n));          /* case-sensitive */
    CHECK(!http_cookie_get(q.cookie, q.cookie_len, "SESSION", &v, &n));            /* no prefix match */
    CHECK(!http_cookie_get(q.cookie, q.cookie_len, "", &v, &n));
    CHECK(!http_cookie_get(NULL, 0, "SESSIONID", &v, &n));
    CHECK(http_cookie_get("SESSIONID=", 10, "SESSIONID", &v, &n) && n == 0);
    CHECK(!http_cookie_get(";;;", 3, "SESSIONID", &v, &n));
    CHECK(!http_cookie_get("SESSIONID", 9, "SESSIONID", &v, &n));
    const char none[] = "GET / HTTP/1.1\r\n\r\n";
    CHECK(http_parse(none, sizeof(none) - 1, &q) == HTTP_PARSE_OK && q.cookie == NULL);
}

int main(void)
{
    test_cookie();
    test_md5_digest();
    test_rtsp();
    test_get();
    test_post();
    test_bad();
    test_basic();
    test_mutations();
    printf("test_http: %d/%d checks passed\n", checks - fails, checks);
    return fails != 0;
}
