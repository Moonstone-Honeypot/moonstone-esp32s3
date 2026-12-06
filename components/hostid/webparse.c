#include "webparse.h"

#include <string.h>

static char lower(uint8_t c)
{
    return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : (char)c;
}

/* Case-insensitive search for lit (lowercase) in p[from..len). */
static size_t find_ci(const uint8_t *p, size_t len, size_t from, const char *lit)
{
    const size_t l = strlen(lit);
    for (size_t i = from; l <= len && i <= len - l; i++) {
        size_t k = 0;
        while (k < l && lower(p[i + k]) == lit[k]) k++;
        if (k == l) return i;
    }
    return len;
}

static bool is_ws(uint8_t c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

/* ---- text out --------------------------------------------------------------- */

typedef struct {
    char *dst;
    size_t cap, w;
    bool space;           /* a whitespace run is pending */
} txt_t;

static void put(txt_t *t, uint8_t c)
{
    if (is_ws(c)) {
        t->space = t->w > 0;
        return;
    }
    if (t->space) {
        if (t->w + 1 < t->cap) t->dst[t->w++] = ' ';
        t->space = false;
    }
    if (t->w + 1 < t->cap) t->dst[t->w++] = (c >= 0x20 && c <= 0x7E) ? (char)c : '?';
}

/* &amp; &lt; &gt; &quot; &apos; &#N; &#xH; at s[i]; returns bytes consumed (0 = not an entity). */
static size_t entity(const uint8_t *s, size_t n, size_t i, uint8_t *out)
{
    static const struct { const char *name; uint8_t c; } named[] = {
        { "&amp;", '&' }, { "&lt;", '<' }, { "&gt;", '>' }, { "&quot;", '"' }, { "&apos;", '\'' },
    };
    for (size_t k = 0; k < sizeof(named) / sizeof(named[0]); k++) {
        const size_t l = strlen(named[k].name);
        if (l <= n - i && memcmp(s + i, named[k].name, l) == 0) {
            *out = named[k].c;
            return l;
        }
    }
    if (n - i < 4 || s[i + 1] != '#') return 0;
    size_t j = i + 2;
    const bool hex = s[j] == 'x' || s[j] == 'X';
    if (hex) j++;
    uint32_t v = 0;
    size_t digits = 0;
    for (; j < n && digits < 7; j++, digits++) {
        const uint8_t c = s[j];
        uint32_t d;
        if (c >= '0' && c <= '9') d = c - '0';
        else if (hex && lower(c) >= 'a' && lower(c) <= 'f') d = (uint32_t)(lower(c) - 'a' + 10);
        else break;
        v = v * (hex ? 16u : 10u) + d;
    }
    if (digits == 0 || j >= n || s[j] != ';') return 0;
    *out = (v >= 0x20 && v <= 0x7E) ? (uint8_t)v : '?';
    return j + 1 - i;
}

static bool text_out(char *dst, size_t cap, const uint8_t *s, size_t n, bool entities)
{
    if (dst == NULL || cap == 0) return false;
    txt_t t = { .dst = dst, .cap = cap };
    for (size_t i = 0; i < n;) {
        uint8_t c = s[i];
        size_t used = 1;
        if (entities && c == '&') {
            const size_t e = entity(s, n, i, &c);
            if (e > 0) used = e;
        }
        put(&t, c);
        i += used;
    }
    dst[t.w] = '\0';
    return t.w > 0;
}

/* ---- HTTP response ---------------------------------------------------------- */

static bool key_is(const uint8_t *s, size_t klen, const char *key)
{
    if (strlen(key) != klen) return false;
    for (size_t i = 0; i < klen; i++) {
        if (lower(s[i]) != key[i]) return false;
    }
    return true;
}

/* Decode a chunked body in place; returns the decoded length. */
static size_t dechunk(uint8_t *b, size_t n)
{
    size_t r = 0, w = 0;
    for (;;) {
        size_t size = 0, digits = 0;
        while (r < n && digits < 8) {
            const char c = lower(b[r]);
            if (c >= '0' && c <= '9') size = size * 16 + (size_t)(c - '0');
            else if (c >= 'a' && c <= 'f') size = size * 16 + (size_t)(c - 'a' + 10);
            else break;
            r++;
            digits++;
        }
        if (digits == 0) return w;
        while (r < n && b[r] != '\n') r++;             /* chunk extensions, CR */
        if (r >= n) return w;
        r++;
        if (size == 0) return w;
        const size_t take = size < n - r ? size : n - r;
        memmove(b + w, b + r, take);
        w += take;
        r += take;
        if (take < size) return w;                     /* cut at the cap: keep what arrived */
        if (r < n && b[r] == '\r') r++;
        if (r < n && b[r] == '\n') r++;
        else return w;
    }
}

bool web_parse_response(uint8_t *buf, size_t len, web_resp_t *out)
{
    if (buf == NULL || out == NULL) return false;
    memset(out, 0, sizeof(*out));
    if (len < 12 || memcmp(buf, "HTTP/1.", 7) != 0 || buf[8] != ' ') return false;
    int st = 0;
    for (size_t i = 9; i < 12; i++) {
        if (buf[i] < '0' || buf[i] > '9') return false;
        st = st * 10 + (buf[i] - '0');
    }
    out->status = st;
    /* End of the header block. */
    size_t end = len, body = len;
    for (size_t i = 0; i + 1 < len; i++) {
        if (buf[i] == '\n' && buf[i + 1] == '\n') {
            end = i;
            body = i + 2;
            break;
        }
        if (buf[i] == '\n' && buf[i + 1] == '\r' && i + 2 < len && buf[i + 2] == '\n') {
            end = i;
            body = i + 3;
            break;
        }
    }
    if (end == len) return false;
    bool chunked = false;
    size_t clen = (size_t)-1;
    size_t i = 0;
    while (i < end) {
        const uint8_t *s = buf + i;
        const uint8_t *nl = memchr(s, '\n', end - i);
        size_t n = nl != NULL ? (size_t)(nl - s) : end - i;
        i += n + 1;
        if (n > 0 && s[n - 1] == '\r') n--;
        const uint8_t *colon = memchr(s, ':', n);
        if (colon == NULL) continue;
        const size_t klen = (size_t)(colon - s);
        const uint8_t *v = colon + 1;
        size_t vl = n - klen - 1;
        while (vl > 0 && (*v == ' ' || *v == '\t')) {
            v++;
            vl--;
        }
        if (key_is(s, klen, "server") && out->server[0] == '\0') {
            text_out(out->server, sizeof(out->server), v, vl, false);
        } else if (key_is(s, klen, "transfer-encoding")) {
            chunked = find_ci(v, vl, 0, "chunked") < vl;
        } else if (key_is(s, klen, "content-length")) {
            size_t x = 0, d = 0;
            while (d < vl && d < 9 && v[d] >= '0' && v[d] <= '9') x = x * 10 + (size_t)(v[d++] - '0');
            if (d > 0) clen = x;
        }
    }
    out->body_off = body;
    out->body_len = len - body;
    if (chunked) {
        out->body_len = dechunk(buf + body, len - body);
    } else if (clen < out->body_len) {
        out->body_len = clen;
    }
    return true;
}

/* ---- HTML title -------------------------------------------------------------- */

bool web_html_title(const uint8_t *body, size_t len, char *out, size_t cap)
{
    if (out == NULL || cap == 0) return false;
    out[0] = '\0';
    if (body == NULL) return false;
    size_t at = 0;
    for (;;) {
        at = find_ci(body, len, at, "<title");
        if (at >= len) return false;
        const size_t after = at + 6;
        if (after < len && (body[after] == '>' || is_ws(body[after]))) break;
        at = after;
    }
    const uint8_t *gt = memchr(body + at, '>', len - at);
    if (gt == NULL) return false;
    const size_t start = (size_t)(gt - body) + 1;
    const size_t stop = find_ci(body, len, start, "</");
    return text_out(out, cap, body + start, stop - start, true);
}

/* ---- XML ---------------------------------------------------------------------- */

static bool name_char(uint8_t c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' ||
           c == '-' || c == '.' || c == ':';
}

bool web_xml_value(const uint8_t *body, size_t len, const char *key, char *out, size_t cap)
{
    if (out == NULL || cap == 0) return false;
    out[0] = '\0';
    if (body == NULL || key == NULL) return false;
    const char *at = strchr(key, '@');
    const size_t tl = at != NULL ? (size_t)(at - key) : strlen(key);
    const char *attr = at != NULL ? at + 1 : NULL;
    if (tl == 0 || (attr != NULL && *attr == '\0')) return false;

    for (size_t i = 0; i < len; i++) {
        if (body[i] != '<' || i + 1 >= len || !name_char(body[i + 1]) || body[i + 1] == ':') continue;
        size_t j = i + 1, local = i + 1;
        while (j < len && name_char(body[j])) {
            if (body[j] == ':') local = j + 1;
            j++;
        }
        if (j - local != tl || memcmp(body + local, key, tl) != 0) continue;
        if (j < len && body[j] != '>' && body[j] != '/' && !is_ws(body[j])) continue;
        /* End of the start tag (quotes respected). */
        size_t k = j;
        uint8_t q = 0;
        for (; k < len; k++) {
            if (q) {
                if (body[k] == q) q = 0;
            } else if (body[k] == '"' || body[k] == '\'') {
                q = body[k];
            } else if (body[k] == '>') {
                break;
            }
        }
        if (k >= len) return false;
        if (attr != NULL) {
            const size_t al = strlen(attr);
            size_t a = j;
            while (a < k) {
                while (a < k && is_ws(body[a])) a++;
                const size_t ns = a;
                while (a < k && name_char(body[a])) a++;
                const size_t ne = a;
                while (a < k && is_ws(body[a])) a++;
                if (ne == ns || a >= k || body[a] != '=') {
                    a = ne + 1;
                    continue;
                }
                a++;
                while (a < k && is_ws(body[a])) a++;
                if (a >= k || (body[a] != '"' && body[a] != '\'')) return false;
                const uint8_t qq = body[a++];
                const size_t vs = a;
                while (a < k && body[a] != qq) a++;
                if (ne - ns == al && memcmp(body + ns, attr, al) == 0) return text_out(out, cap, body + vs, a - vs, true);
                a++;
            }
            return false;
        }
        if (k > j && body[k - 1] == '/') return false;          /* <tag/> */
        size_t s = k + 1;
        static const char cdata[] = "<![CDATA[";
        if (len - s >= sizeof(cdata) - 1 && memcmp(body + s, cdata, sizeof(cdata) - 1) == 0) {
            s += sizeof(cdata) - 1;
            size_t e = s;
            while (e + 2 < len && !(body[e] == ']' && body[e + 1] == ']' && body[e + 2] == '>')) e++;
            return text_out(out, cap, body + s, (e + 2 < len ? e : len) - s, false);
        }
        const uint8_t *lt = memchr(body + s, '<', len - s);
        const size_t e = lt != NULL ? (size_t)(lt - body) : len;
        return text_out(out, cap, body + s, e - s, true);
    }
    return false;
}

/* ---- JSON ------------------------------------------------------------------------ */

typedef struct {
    const uint8_t *p;
    size_t n, i;
} js_t;

static void js_ws(js_t *j)
{
    while (j->i < j->n && is_ws(j->p[j->i])) j->i++;
}

/* A string at j->i (opening quote); decoded into out (may be NULL). */
static bool js_string(js_t *j, char *out, size_t cap, size_t *outlen)
{
    if (j->i >= j->n || j->p[j->i] != '"') return false;
    j->i++;
    size_t w = 0;
    while (j->i < j->n) {
        uint8_t c = j->p[j->i++];
        if (c == '"') {
            if (out != NULL && cap > 0) out[w < cap ? w : cap - 1] = '\0';
            if (outlen != NULL) *outlen = w;
            return true;
        }
        if (c == '\\') {
            if (j->i >= j->n) return false;
            const uint8_t e = j->p[j->i++];
            switch (e) {
            case 'n': case 't': case 'r': case 'b': case 'f': c = ' '; break;
            case 'u':
                if (j->n - j->i < 4) return false;
                for (int k = 0; k < 4; k++) {
                    const char h = lower(j->p[j->i + (size_t)k]);
                    if (!((h >= '0' && h <= '9') || (h >= 'a' && h <= 'f'))) return false;
                }
                c = '?';
                {
                    uint32_t v = 0;
                    for (int k = 0; k < 4; k++) {
                        const char h = lower(j->p[j->i + (size_t)k]);
                        v = v * 16 + (uint32_t)(h <= '9' ? h - '0' : h - 'a' + 10);
                    }
                    if (v >= 0x20 && v <= 0x7E) c = (uint8_t)v;
                }
                j->i += 4;
                break;
            default: c = e; break;
            }
        }
        if (out != NULL && w + 1 < cap) out[w] = (char)c;
        w++;
    }
    return false;
}

static bool js_skip(js_t *j, int depth)
{
    js_ws(j);
    if (j->i >= j->n || depth > WEB_JSON_DEPTH) return false;
    const uint8_t c = j->p[j->i];
    if (c == '"') return js_string(j, NULL, 0, NULL);
    if (c == '{' || c == '[') {
        const uint8_t close = c == '{' ? '}' : ']';
        j->i++;
        js_ws(j);
        if (j->i < j->n && j->p[j->i] == close) {
            j->i++;
            return true;
        }
        for (;;) {
            if (c == '{') {
                js_ws(j);
                if (!js_string(j, NULL, 0, NULL)) return false;
                js_ws(j);
                if (j->i >= j->n || j->p[j->i++] != ':') return false;
            }
            if (!js_skip(j, depth + 1)) return false;
            js_ws(j);
            if (j->i >= j->n) return false;
            const uint8_t d = j->p[j->i++];
            if (d == close) return true;
            if (d != ',') return false;
        }
    }
    const size_t s = j->i;
    while (j->i < j->n && (name_char(j->p[j->i]) || j->p[j->i] == '+')) j->i++;
    return j->i > s;
}

bool web_json_value(const uint8_t *body, size_t len, const char *path, char *out, size_t cap)
{
    if (out == NULL || cap == 0) return false;
    out[0] = '\0';
    if (body == NULL || path == NULL || *path == '\0') return false;
    js_t j = { .p = body, .n = len, .i = 0 };
    const char *seg = path;
    for (;;) {
        const char *dot = strchr(seg, '.');
        const size_t sl = dot != NULL ? (size_t)(dot - seg) : strlen(seg);
        js_ws(&j);
        if (sl == 0 || j.i >= j.n || j.p[j.i] != '{') return false;
        j.i++;
        bool found = false;
        for (;;) {
            js_ws(&j);
            if (j.i < j.n && j.p[j.i] == '}') return false;
            char key[64];
            size_t kl = 0;
            if (!js_string(&j, key, sizeof(key), &kl)) return false;
            js_ws(&j);
            if (j.i >= j.n || j.p[j.i++] != ':') return false;
            if (kl == sl && kl < sizeof(key) && memcmp(key, seg, sl) == 0) {
                found = true;
                break;
            }
            if (!js_skip(&j, 1)) return false;
            js_ws(&j);
            if (j.i >= j.n || j.p[j.i] != ',') return false;
            j.i++;
        }
        if (!found) return false;
        if (dot == NULL) break;
        seg = dot + 1;
    }
    js_ws(&j);
    if (j.i >= j.n) return false;
    if (j.p[j.i] == '"') {
        char tmp[256];
        size_t tl = 0;
        if (!js_string(&j, tmp, sizeof(tmp), &tl)) return false;
        return text_out(out, cap, (const uint8_t *)tmp, tl < sizeof(tmp) ? tl : sizeof(tmp) - 1, false);
    }
    if (j.p[j.i] == '{' || j.p[j.i] == '[' || j.p[j.i] == 'n') return false;
    const size_t s = j.i;
    while (j.i < j.n && (name_char(j.p[j.i]) || j.p[j.i] == '+')) j.i++;
    return text_out(out, cap, j.p + s, j.i - s, false);
}

/* ---- LOCATION ----------------------------------------------------------------------- */

static bool parse_ipv4(const char *s, size_t n, uint8_t ip[4])
{
    size_t i = 0;
    for (int part = 0; part < 4; part++) {
        unsigned v = 0, d = 0;
        while (i < n && s[i] >= '0' && s[i] <= '9' && d < 3) {
            v = v * 10 + (unsigned)(s[i++] - '0');
            d++;
        }
        if (d == 0 || v > 255) return false;
        ip[part] = (uint8_t)v;
        if (part < 3) {
            if (i >= n || s[i] != '.') return false;
            i++;
        }
    }
    return i == n;
}

/* Scheme length ("http://" 7, "https://" 8) or 0; *tls for https. */
static size_t scheme(const char *url, bool *tls)
{
    static const char h[] = "http://", hs[] = "https://";
    size_t i = 0;
    while (i < 7 && url[i] && lower((uint8_t)url[i]) == h[i]) i++;
    if (i == 7) {
        *tls = false;
        return 7;
    }
    i = 0;
    while (i < 8 && url[i] && lower((uint8_t)url[i]) == hs[i]) i++;
    if (i == 8) {
        *tls = true;
        return 8;
    }
    return 0;
}

bool web_location_ok(const char *url, const uint8_t ip[4], uint16_t *port, char *path, size_t cap)
{
    if (url == NULL || ip == NULL || port == NULL || path == NULL || cap == 0) return false;
    path[0] = '\0';
    bool tls = false;
    const size_t s = scheme(url, &tls);
    if (s == 0 || tls) return false;
    const char *h = url + s;
    size_t hl = 0;
    while (h[hl] && h[hl] != ':' && h[hl] != '/') hl++;
    uint8_t a[4];
    if (!parse_ipv4(h, hl, a) || memcmp(a, ip, 4) != 0) return false;
    const char *r = h + hl;
    uint32_t p = 80;
    if (*r == ':') {
        r++;
        p = 0;
        size_t d = 0;
        while (*r >= '0' && *r <= '9' && d < 5) {
            p = p * 10 + (uint32_t)(*r++ - '0');
            d++;
        }
        if (d == 0 || p == 0 || p > 65535) return false;
    }
    if (*r == '\0') r = "/";
    if (*r != '/') return false;
    const size_t pl = strlen(r);
    if (pl > WEB_PATH_MAX || pl + 1 > cap) return false;
    for (size_t i = 0; i < pl; i++) {
        if (r[i] <= 0x20 || r[i] > 0x7E) return false;
    }
    memcpy(path, r, pl + 1);
    *port = (uint16_t)p;
    return true;
}

bool web_location_other_host(const char *url, const uint8_t ip[4])
{
    if (url == NULL || ip == NULL) return false;
    bool tls = false;
    const size_t s = scheme(url, &tls);
    if (s == 0) return false;                 /* not a URL we understand: no claim */
    const char *h = url + s;
    size_t hl = 0;
    while (h[hl] && h[hl] != ':' && h[hl] != '/') hl++;
    if (hl == 0) return false;
    uint8_t a[4];
    return !parse_ipv4(h, hl, a) || memcmp(a, ip, 4) != 0;
}
