#include "http_req.h"

#include <string.h>

/* ---- small helpers --------------------------------------------------------- */

static char lower(char c)
{
    return (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c;
}

/* Case-insensitive prefix match of s[0..n) against lit. */
static bool starts_ci(const char *s, size_t n, const char *lit)
{
    const size_t m = strlen(lit);
    if (n < m) return false;
    for (size_t i = 0; i < m; i++) {
        if (lower(s[i]) != lower(lit[i])) return false;
    }
    return true;
}

static const char *find(const char *s, size_t n, const char *needle)
{
    const size_t m = strlen(needle);
    for (size_t i = 0; m <= n && i <= n - m; i++) {
        if (memcmp(s + i, needle, m) == 0) return s + i;
    }
    return NULL;
}

static void trim(const char **s, size_t *n)
{
    while (*n > 0 && (**s == ' ' || **s == '\t')) {
        (*s)++;
        (*n)--;
    }
    while (*n > 0 && ((*s)[*n - 1] == ' ' || (*s)[*n - 1] == '\t' || (*s)[*n - 1] == '\r')) (*n)--;
}

/* ---- request ------------------------------------------------------------------ */

static http_parse_t req_parse(const char *buf, size_t len, const char *proto, http_req_t *out)
{
    if (buf == NULL || out == NULL) return HTTP_PARSE_BAD;
    memset(out, 0, sizeof(*out));

    /* End of headers: CRLFCRLF (or bare LFLF from sloppy clients). */
    const size_t scan = len < HTTP_HDR_MAX ? len : HTTP_HDR_MAX;
    const char *end = find(buf, scan, "\r\n\r\n");
    size_t hdr_len = end ? (size_t)(end - buf) + 4 : 0;
    if (end == NULL) {
        const char *lf = find(buf, scan, "\n\n");
        if (lf != NULL) hdr_len = (size_t)(lf - buf) + 2;
    }
    if (hdr_len == 0) return len >= HTTP_HDR_MAX ? HTTP_PARSE_BAD : HTTP_PARSE_INCOMPLETE;

    /* Request line: METHOD SP target SP HTTP/1.x */
    const char *nl = memchr(buf, '\n', hdr_len);
    if (nl == NULL) return HTTP_PARSE_BAD;
    out->line = buf;
    out->line_len = (size_t)(nl - buf);
    if (out->line_len > 0 && buf[out->line_len - 1] == '\r') out->line_len--;
    const char *sp1 = memchr(buf, ' ', out->line_len);
    if (sp1 == NULL || sp1 == buf) return HTTP_PARSE_BAD;
    const size_t mlen = (size_t)(sp1 - buf);
    const char *rest = sp1 + 1;
    const size_t rest_len = out->line_len - mlen - 1;
    const char *sp2 = memchr(rest, ' ', rest_len);
    if (sp2 == NULL || sp2 == rest) return HTTP_PARSE_BAD;
    out->path = rest;
    out->path_len = (size_t)(sp2 - rest);
    if (!starts_ci(sp2 + 1, rest_len - out->path_len - 1, proto)) return HTTP_PARSE_BAD;
    out->method_str = buf;
    out->method_len = mlen;
    if (mlen == 3 && memcmp(buf, "GET", 3) == 0) out->method = HTTP_M_GET;
    else if (mlen == 4 && memcmp(buf, "HEAD", 4) == 0) out->method = HTTP_M_HEAD;
    else if (mlen == 4 && memcmp(buf, "POST", 4) == 0) out->method = HTTP_M_POST;
    else out->method = HTTP_M_OTHER;

    /* Headers we care about. */
    size_t content_length = 0;
    bool has_cl = false;
    const char *p = nl + 1;
    const char *hdr_end = buf + hdr_len;
    while (p < hdr_end) {
        const char *e = memchr(p, '\n', (size_t)(hdr_end - p));
        if (e == NULL) break;
        const char *h = p;
        size_t hn = (size_t)(e - p);
        p = e + 1;
        if (hn > 0 && h[hn - 1] == '\r') hn--;
        if (hn == 0) break;                              /* blank line */
        const char *colon = memchr(h, ':', hn);
        if (colon == NULL) continue;                     /* tolerate junk header lines */
        const size_t name_len = (size_t)(colon - h);
        const char *v = colon + 1;
        size_t vn = hn - name_len - 1;
        trim(&v, &vn);
        if (name_len == 13 && starts_ci(h, name_len, "authorization")) {
            out->auth = v;
            out->auth_len = vn;
        } else if (name_len == 12 && starts_ci(h, name_len, "content-type")) {
            out->form = starts_ci(v, vn, "application/x-www-form-urlencoded");
        } else if (name_len == 6 && starts_ci(h, name_len, "cookie")) {
            out->cookie = v;                             /* the last Cookie header wins */
            out->cookie_len = vn;
        } else if (name_len == 4 && starts_ci(h, name_len, "cseq")) {
            out->cseq = v;
            out->cseq_len = vn;
        } else if (name_len == 14 && starts_ci(h, name_len, "content-length")) {
            if (vn == 0 || has_cl) return HTTP_PARSE_BAD;     /* duplicate CL: smuggling-shaped */
            for (size_t i = 0; i < vn; i++) {
                if (v[i] < '0' || v[i] > '9') return HTTP_PARSE_BAD;
                content_length = content_length * 10 + (size_t)(v[i] - '0');
                if (content_length > HTTP_BODY_MAX) return HTTP_PARSE_BAD;
            }
            has_cl = true;
        }
    }

    if (has_cl && content_length > 0) {
        if (len - hdr_len < content_length) return HTTP_PARSE_INCOMPLETE;
        out->body = buf + hdr_len;
        out->body_len = content_length;
    }
    out->total_len = hdr_len + out->body_len;
    return HTTP_PARSE_OK;
}

http_parse_t http_parse(const char *buf, size_t len, http_req_t *out)
{
    return req_parse(buf, len, "HTTP/1.", out);
}

http_parse_t rtsp_parse(const char *buf, size_t len, http_req_t *out)
{
    return req_parse(buf, len, "RTSP/1.", out);
}

/* ---- Basic auth ---------------------------------------------------------------- */

static int b64val(char c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

bool http_basic_decode(const char *auth, size_t auth_len,
                       char user[HTTP_CRED_MAX + 1], size_t *user_len,
                       char pass[HTTP_CRED_MAX + 1], size_t *pass_len)
{
    if (auth == NULL || user == NULL || pass == NULL || user_len == NULL || pass_len == NULL) return false;
    user[0] = pass[0] = '\0';
    *user_len = *pass_len = 0;
    if (!starts_ci(auth, auth_len, "basic ")) return false;
    const char *b = auth + 6;
    size_t bn = auth_len - 6;
    trim(&b, &bn);

    /* Decode into a bounded scratch buffer: user:pass is at most 2*64+1 we keep. */
    char dec[2 * HTTP_CRED_MAX + 2];
    size_t dn = 0;
    unsigned acc = 0;
    int bits = 0;
    for (size_t i = 0; i < bn; i++) {
        if (b[i] == '=') break;
        const int v = b64val(b[i]);
        if (v < 0) return false;
        acc = (acc << 6) | (unsigned)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (dn < sizeof(dec)) dec[dn++] = (char)((acc >> bits) & 0xFF);
        }
    }
    const char *colon = memchr(dec, ':', dn);
    bool ok = colon != NULL;
    if (ok) {
        const size_t un = (size_t)(colon - dec);
        const size_t pn = dn - un - 1;
        *user_len = un < HTTP_CRED_MAX ? un : HTTP_CRED_MAX;
        *pass_len = pn < HTTP_CRED_MAX ? pn : HTTP_CRED_MAX;
        memcpy(user, dec, *user_len);
        memcpy(pass, colon + 1, *pass_len);
        user[*user_len] = '\0';
        pass[*pass_len] = '\0';
    }
    /* The scratch held the password. */
    volatile char *w = dec;
    for (size_t i = 0; i < sizeof(dec); i++) w[i] = 0;
    return ok;
}

/* ---- form fields ----------------------------------------------------------------- */

static int hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* URL-decode src[0..n) into out (cap incl. NUL). Returns bytes written. */
static size_t url_decode(const char *src, size_t n, char *out, size_t cap)
{
    size_t w = 0;
    for (size_t i = 0; i < n && w + 1 < cap; i++) {
        char c = src[i];
        if (c == '+') {
            c = ' ';
        } else if (c == '%' && i + 2 < n && hexval(src[i + 1]) >= 0 && hexval(src[i + 2]) >= 0) {
            c = (char)(hexval(src[i + 1]) * 16 + hexval(src[i + 2]));
            i += 2;
        }
        out[w++] = c;
    }
    out[w] = '\0';
    return w;
}

bool http_form_field(const char *body, size_t body_len, const char *name,
                     char out[HTTP_CRED_MAX + 1], size_t *out_len)
{
    if (body == NULL || name == NULL || out == NULL || out_len == NULL) return false;
    out[0] = '\0';
    *out_len = 0;
    const size_t name_len = strlen(name);
    size_t i = 0;
    while (i < body_len) {
        const char *amp = memchr(body + i, '&', body_len - i);
        const size_t pair_len = amp ? (size_t)(amp - (body + i)) : body_len - i;
        const char *pair = body + i;
        const char *eq = memchr(pair, '=', pair_len);
        if (eq != NULL) {
            char key[40];                       /* field names are <= 32 chars */
            const size_t kn = url_decode(pair, (size_t)(eq - pair), key, sizeof(key));
            if (kn == name_len && memcmp(key, name, name_len) == 0) {
                *out_len = url_decode(eq + 1, pair_len - (size_t)(eq - pair) - 1, out, HTTP_CRED_MAX + 1);
                return true;
            }
        }
        i += pair_len + 1;
    }
    return false;
}

/* ---- Cookie ------------------------------------------------------------------- */

bool http_cookie_get(const char *cookie, size_t cookie_len, const char *name,
                     const char **val, size_t *val_len)
{
    if (cookie == NULL || name == NULL || val == NULL || val_len == NULL) return false;
    const size_t nl = strlen(name);
    if (nl == 0) return false;
    size_t i = 0;
    while (i < cookie_len) {
        size_t end = i;                                  /* one "name=value" pair, up to ';' */
        while (end < cookie_len && cookie[end] != ';') end++;
        const char *pair = cookie + i;
        size_t pn = end - i;
        trim(&pair, &pn);
        if (pn > nl && pair[nl] == '=' && memcmp(pair, name, nl) == 0) {   /* names are case-sensitive */
            *val = pair + nl + 1;
            *val_len = pn - nl - 1;
            return true;
        }
        i = end + 1;
    }
    return false;
}
