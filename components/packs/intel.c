#include "intel.h"

#include <string.h>

static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static uint16_t rd16(const uint8_t *p)
{
    return (uint16_t)(p[0] | p[1] << 8);
}

/* 1..cap printable ASCII bytes, copied NUL-terminated. */
static bool get_text(char *dst, size_t cap, const uint8_t *v, uint32_t len)
{
    if (len == 0 || len > cap) return false;
    for (uint32_t i = 0; i < len; i++) {
        if (v[i] < 0x20 || v[i] > 0x7E) return false;
    }
    memcpy(dst, v, len);
    dst[len] = '\0';
    return true;
}

/* Like get_text, but 0 bytes is allowed (empty string). */
static bool get_opt_text(char *dst, size_t cap, const uint8_t *v, uint32_t len)
{
    if (len == 0) {
        dst[0] = '\0';
        return true;
    }
    return get_text(dst, cap, v, len);
}

static bool cls_os_ok(uint8_t cls, uint8_t os, uint8_t strength)
{
    return cls <= IDENT_CLASS_MAX_ && os <= IDENT_OS_MAX_ && strength <= IDENT_CONF_MAX_;
}

/* A length-prefixed piece: u8 len then len bytes, inside [*i, vl). */
static bool take(const uint8_t *v, uint32_t vl, uint32_t *i, const uint8_t **s, uint32_t *sl)
{
    if (*i >= vl) return false;
    *sl = v[(*i)++];
    if (*sl > vl - *i) return false;
    *s = v + *i;
    *i += *sl;
    return true;
}

static intel_err_t parse_tcpsig(const uint8_t *v, uint32_t vl, intel_tcpsig_t *s);
static intel_err_t parse_hint(const uint8_t *v, uint32_t vl, intel_hint_t *h);
static intel_err_t parse_probe(const uint8_t *v, uint32_t vl, intel_probe_t *p);

/* n x 4-byte {prefix[3], vendor} entries, strictly ascending, naming a real vendor. */
static bool prefix_table_ok(const uint8_t *t, uint32_t n, uint8_t n_vendors, bool universal_only)
{
    for (uint32_t i = 0; i < n; i++) {
        const uint8_t *e = t + 4 * i;
        if (e[3] >= n_vendors) return false;
        if (e[0] & 0x01) return false;                          /* multicast: never a host */
        if (universal_only && (e[0] & 0x02)) return false;      /* IEEE prefixes are universal */
        if (i > 0 && memcmp(e - 4, e, 3) >= 0) return false;
    }
    return true;
}

intel_err_t intel_parse(const uint8_t *blob, size_t len, intel_t *out)
{
    if (blob == NULL || out == NULL) return INTEL_ERR_ARG;
    memset(out, 0, sizeof(*out));
    if (len < INTEL_HEADER_LEN || memcmp(blob, "MSIN", 4) != 0 || blob[4] != INTEL_FORMAT) {
        return INTEL_ERR_HEADER;
    }
    if ((size_t)rd32(blob + 8) != len - INTEL_HEADER_LEN) return INTEL_ERR_HEADER;

    const uint8_t *p = blob + INTEL_HEADER_LEN;
    size_t left = len - INTEL_HEADER_LEN;
    bool have_oui = false, have_pfx = false;
    while (left > 0) {
        if (left < 5) return INTEL_ERR_TRUNCATED;
        const uint8_t tag = p[0];
        const uint32_t vl = rd32(p + 1);
        if ((size_t)vl > left - 5) return INTEL_ERR_TRUNCATED;
        const uint8_t *v = p + 5;
        p += 5 + vl;
        left -= 5 + (size_t)vl;

        switch (tag) {
        case IT_VENDOR: {
            if (out->n_vendors >= INTEL_MAX_VENDORS) return INTEL_ERR_LIMIT;
            intel_vendor_t *ven = &out->vendors[out->n_vendors];
            if (vl < 2 || v[0] > IDENT_CLASS_MAX_ || !get_text(ven->name, INTEL_VENDOR_MAX, v + 1, vl - 1)) {
                return INTEL_ERR_FIELD;
            }
            ven->cls = v[0];
            out->n_vendors++;
            break;
        }
        case IT_OUI:
        case IT_MACPFX: {
            const bool oui = tag == IT_OUI;
            if ((oui ? have_oui : have_pfx) || vl % 4 != 0) return INTEL_ERR_FIELD;
            if (vl / 4 > (oui ? INTEL_MAX_OUI : INTEL_MAX_MACPFX)) return INTEL_ERR_LIMIT;
            if (oui) {
                out->oui = v;
                out->n_oui = vl / 4;
                have_oui = true;
            } else {
                out->macpfx = v;
                out->n_macpfx = vl / 4;
                have_pfx = true;
            }
            break;
        }
        case IT_PORT: {
            if (out->n_ports >= INTEL_MAX_PORTS) return INTEL_ERR_LIMIT;
            intel_port_t *ip = &out->ports[out->n_ports];
            if (vl < 7) return INTEL_ERR_FIELD;
            ip->port = rd16(v);
            ip->flags = v[2];
            ip->cls = v[3];
            ip->os = v[4];
            ip->strength = v[5];
            if (ip->port == 0 || (ip->flags & ~(INTEL_PORT_BANNER | INTEL_PORT_HTTP)) != 0 ||
                !cls_os_ok(ip->cls, ip->os, ip->strength) || !get_text(ip->hint, INTEL_HINT_MAX, v + 6, vl - 6)) {
                return INTEL_ERR_FIELD;
            }
            for (uint8_t i = 0; i < out->n_ports; i++) {
                if (out->ports[i].port == ip->port) return INTEL_ERR_FIELD;
            }
            out->n_ports++;
            break;
        }
        case IT_TCPSIG: {
            if (out->n_tcpsigs >= INTEL_MAX_TCPSIGS) return INTEL_ERR_LIMIT;
            const intel_err_t e = parse_tcpsig(v, vl, &out->tcpsigs[out->n_tcpsigs]);
            if (e != INTEL_OK) return e;
            out->n_tcpsigs++;
            break;
        }
        case IT_HINT: {
            if (out->n_hints >= INTEL_MAX_HINTS) return INTEL_ERR_LIMIT;
            const intel_err_t e = parse_hint(v, vl, &out->hints[out->n_hints]);
            if (e != INTEL_OK) return e;
            out->n_hints++;
            break;
        }
        case IT_PROBE: {
            if (out->n_probes >= INTEL_MAX_PROBES) return INTEL_ERR_LIMIT;
            const intel_err_t e = parse_probe(v, vl, &out->probes[out->n_probes]);
            if (e != INTEL_OK) return e;
            out->n_probes++;
            break;
        }
        case IT_RULE: {
            if (out->n_rules >= INTEL_MAX_RULES) return INTEL_ERR_LIMIT;
            intel_rule_t *r = &out->rules[out->n_rules];
            if (vl != 11) return INTEL_ERR_FIELD;
            r->all = rd32(v);
            r->none = rd32(v + 4);
            r->cls = v[8];
            r->os = v[9];
            r->strength = v[10];
            const uint32_t valid = (uint32_t)((1ull << IDENT_EV_COUNT_) - 1);
            if (r->all == 0 || ((r->all | r->none) & ~valid) != 0 || (r->all & r->none) != 0 ||
                !cls_os_ok(r->cls, r->os, r->strength) || r->strength == 0) {
                return INTEL_ERR_FIELD;
            }
            out->n_rules++;
            break;
        }
        case IT_PARAM:
            if (vl != 3) return INTEL_ERR_FIELD;
            switch (v[0]) {
            case INTEL_PARAM_RTT_PS_MIN_MS: out->rtt_ps_min_ms = rd16(v + 1); break;
            case INTEL_PARAM_RTT_PS_SPREAD_MS: out->rtt_ps_spread_ms = rd16(v + 1); break;
            default: break;     /* newer packc */
            }
            break;
        default:
            break;      /* newer packc, older firmware */
        }
    }
    if (!prefix_table_ok(out->oui, out->n_oui, out->n_vendors, true) ||
        !prefix_table_ok(out->macpfx, out->n_macpfx, out->n_vendors, false)) {
        return INTEL_ERR_FIELD;
    }
    return INTEL_OK;
}

/* Layout: tokens M N W S T E or ?<1-3 digits>, comma separated; "" allowed. */
static bool valid_layout(const char *s)
{
    if (*s == '\0') return true;
    for (;;) {
        if (*s == '?') {
            s++;
            int d = 0;
            while (*s >= '0' && *s <= '9' && d < 3) {
                s++;
                d++;
            }
            if (d == 0) return false;
        } else if (*s && strchr("MNWSTE", *s) != NULL) {
            s++;
        } else {
            return false;
        }
        if (*s == '\0') return true;
        if (*s++ != ',') return false;
    }
}

static intel_err_t parse_tcpsig(const uint8_t *v, uint32_t vl, intel_tcpsig_t *s)
{
    if (vl < 5) return INTEL_ERR_FIELD;
    s->ittl = v[0];
    if (s->ittl != 0 && s->ittl != 32 && s->ittl != 64 && s->ittl != 128 && s->ittl != 255) return INTEL_ERR_FIELD;
    if (v[1] & ~INTEL_SIG_ANY_LAYOUT) return INTEL_ERR_FIELD;
    s->any_layout = v[1] & INTEL_SIG_ANY_LAYOUT;
    s->os = v[2];
    if (s->os > IDENT_OS_MAX_) return INTEL_ERR_FIELD;
    s->n_win = v[3];
    if (s->n_win > INTEL_SIG_WIN_MAX) return INTEL_ERR_FIELD;
    uint32_t i = 4;
    if (vl - i < 2u * s->n_win + 1u) return INTEL_ERR_FIELD;
    for (uint8_t k = 0; k < s->n_win; k++, i += 2) s->win[k] = rd16(v + i);
    const uint32_t ll = v[i++];
    if (ll > INTEL_LAYOUT_MAX || vl - i < ll + 1) return INTEL_ERR_FIELD;
    if (ll > 0 && !get_text(s->layout, INTEL_LAYOUT_MAX, v + i, ll)) return INTEL_ERR_FIELD;
    if (!valid_layout(s->layout)) return INTEL_ERR_FIELD;
    i += ll;
    if (!get_text(s->label, INTEL_LABEL_MAX, v + i, vl - i)) return INTEL_ERR_FIELD;
    return INTEL_OK;
}

static intel_err_t parse_hint(const uint8_t *v, uint32_t vl, intel_hint_t *h)
{
    if (vl < 7) return INTEL_ERR_FIELD;
    h->source = v[0];
    h->match = v[1];
    h->cls = v[2];
    h->os = v[3];
    h->strength = v[4];
    if (h->source >= INTEL_SRC_COUNT_ || h->match >= INTEL_MATCH_COUNT_ || !cls_os_ok(h->cls, h->os, h->strength)) {
        return INTEL_ERR_FIELD;
    }
    uint32_t i = 5, sl;
    const uint8_t *s;
    if (!take(v, vl, &i, &s, &sl) || !get_opt_text(h->vendor, INTEL_VENDOR_MAX, s, sl)) return INTEL_ERR_FIELD;
    if (!get_text(h->pattern, INTEL_PATTERN_MAX, v + i, vl - i)) return INTEL_ERR_FIELD;
    for (const char *c = h->pattern; *c; c++) {
        if (*c >= 'A' && *c <= 'Z') return INTEL_ERR_FIELD;     /* packc lowercases */
    }
    /* A hint must say something. */
    if (h->vendor[0] == '\0' && (h->strength == 0 || (h->cls == 0 && h->os == 0))) return INTEL_ERR_FIELD;
    return INTEL_OK;
}

static bool id_ok(const char *s)
{
    for (; *s; s++) {
        if (!((*s >= 'a' && *s <= 'z') || (*s >= '0' && *s <= '9') || *s == '_')) return false;
    }
    return true;
}

static intel_err_t parse_probe(const uint8_t *v, uint32_t vl, intel_probe_t *p)
{
    if (vl < 6) return INTEL_ERR_FIELD;
    p->port = rd16(v);
    p->format = v[2];
    p->cls = v[3];
    p->os = v[4];
    p->strength = v[5];
    if (p->port == 0 || (p->format != INTEL_FMT_JSON && p->format != INTEL_FMT_XML) ||
        !cls_os_ok(p->cls, p->os, p->strength)) {
        return INTEL_ERR_FIELD;
    }
    uint32_t i = 6, sl;
    const uint8_t *s;
    if (!take(v, vl, &i, &s, &sl) || !get_text(p->id, INTEL_PROBE_ID_MAX, s, sl) || !id_ok(p->id)) {
        return INTEL_ERR_FIELD;
    }
    if (!take(v, vl, &i, &s, &sl) || !get_opt_text(p->vendor, INTEL_VENDOR_MAX, s, sl)) return INTEL_ERR_FIELD;
    if (!take(v, vl, &i, &s, &sl) || !get_text(p->path, INTEL_PATH_MAX, s, sl) || p->path[0] != '/') {
        return INTEL_ERR_FIELD;
    }
    for (const char *c = p->path; *c; c++) {
        if (*c == ' ' || *c == '%' || *c == '\\') return INTEL_ERR_FIELD;   /* request line stays sane */
    }
    if (i >= vl) return INTEL_ERR_FIELD;
    p->n_fields = v[i++];
    if (p->n_fields == 0 || p->n_fields > INTEL_MAX_FIELDS) return INTEL_ERR_FIELD;
    for (uint8_t k = 0; k < p->n_fields; k++) {
        intel_probe_field_t *f = &p->fields[k];
        if (i >= vl) return INTEL_ERR_FIELD;
        f->target = v[i++];
        if (f->target == 0 || f->target > INTEL_FIELD_MAX_) return INTEL_ERR_FIELD;
        if (!take(v, vl, &i, &s, &sl) || !get_text(f->key, INTEL_KEY_MAX, s, sl)) return INTEL_ERR_FIELD;
    }
    if (i != vl) return INTEL_ERR_FIELD;
    return INTEL_OK;
}

bool intel_mac_randomised(const uint8_t mac[6])
{
    return mac != NULL && (mac[0] & 0x02) != 0;
}

static const uint8_t *bsearch3(const uint8_t *t, uint32_t n, const uint8_t mac[6])
{
    uint32_t lo = 0, hi = n;
    while (t != NULL && lo < hi) {
        const uint32_t mid = lo + (hi - lo) / 2;
        const int c = memcmp(t + 4 * mid, mac, 3);
        if (c == 0) return t + 4 * mid;
        if (c < 0) lo = mid + 1; else hi = mid;
    }
    return NULL;
}

const intel_vendor_t *intel_vendor_for(const intel_t *in, const uint8_t mac[6])
{
    if (in == NULL || mac == NULL || (mac[0] & 0x01) != 0) return NULL;
    const uint8_t *e = bsearch3(in->macpfx, in->n_macpfx, mac);
    if (e == NULL && !(mac[0] & 0x02)) e = bsearch3(in->oui, in->n_oui, mac);
    return e != NULL ? &in->vendors[e[3]] : NULL;
}

static char lower(char c)
{
    return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
}

/* pattern (lowercase) at text[at..], case-insensitively. */
static bool match_at(const char *text, size_t len, size_t at, const char *pat, size_t pl)
{
    if (pl > len - at) return false;
    for (size_t i = 0; i < pl; i++) {
        if (lower(text[at + i]) != pat[i]) return false;
    }
    return true;
}

const intel_hint_t *intel_hint_for(const intel_t *in, uint8_t source, const char *text, size_t len)
{
    if (in == NULL || text == NULL || len == 0) return NULL;
    for (uint8_t i = 0; i < in->n_hints; i++) {
        const intel_hint_t *h = &in->hints[i];
        if (h->source != source) continue;
        const size_t pl = strlen(h->pattern);
        bool hit = false;
        switch (h->match) {
        case INTEL_MATCH_PREFIX: hit = match_at(text, len, 0, h->pattern, pl); break;
        case INTEL_MATCH_EXACT: hit = len == pl && match_at(text, len, 0, h->pattern, pl); break;
        default:
            for (size_t at = 0; !hit && pl <= len && at <= len - pl; at++) hit = match_at(text, len, at, h->pattern, pl);
            break;
        }
        if (hit) return h;
    }
    return NULL;
}

const intel_port_t *intel_port_for(const intel_t *in, uint16_t port)
{
    for (uint8_t i = 0; in != NULL && i < in->n_ports; i++) {
        if (in->ports[i].port == port) return &in->ports[i];
    }
    return NULL;
}
