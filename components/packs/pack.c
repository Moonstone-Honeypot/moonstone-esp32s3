#include "pack.h"

#include <string.h>

/* ---- record reader -------------------------------------------------------- */

typedef struct {
    const uint8_t *p;
    size_t left;
} rd_t;

/* Next record. 1 = got one, 0 = end, PACK_ERR_TRUNCATED on a short record. */
static int next(rd_t *r, uint8_t *tag, const uint8_t **val, uint16_t *len)
{
    if (r->left == 0) return 0;
    if (r->left < 3) return PACK_ERR_TRUNCATED;
    *tag = r->p[0];
    *len = (uint16_t)(r->p[1] | (r->p[2] << 8));
    if ((size_t)*len > r->left - 3) return PACK_ERR_TRUNCATED;
    *val = r->p + 3;
    r->p += 3 + *len;
    r->left -= 3 + (size_t)*len;
    return 1;
}

/* ---- field decoders --------------------------------------------------------- */

/* String of 0..cap-1 bytes, no NUL inside. */
static bool get_str(char *dst, size_t cap, const uint8_t *v, uint16_t len)
{
    if ((size_t)len >= cap || memchr(v, 0, len) != NULL) return false;
    memcpy(dst, v, len);
    dst[len] = '\0';
    return true;
}

static bool get_u8(uint8_t *dst, const uint8_t *v, uint16_t len, uint8_t lo, uint8_t hi)
{
    if (len != 1 || v[0] < lo || v[0] > hi) return false;
    *dst = v[0];
    return true;
}

static bool get_u16(uint16_t *dst, const uint8_t *v, uint16_t len, uint16_t lo, uint16_t hi)
{
    if (len != 2) return false;
    const uint16_t x = (uint16_t)(v[0] | (v[1] << 8));
    if (x < lo || x > hi) return false;
    *dst = x;
    return true;
}

static bool get_range(pack_range_t *dst, const uint8_t *v, uint16_t len, uint16_t hi)
{
    if (len != 4) return false;
    const uint16_t a = (uint16_t)(v[0] | (v[1] << 8)), b = (uint16_t)(v[2] | (v[3] << 8));
    if (a > b || b > hi) return false;
    dst->min = a;
    dst->max = b;
    return true;
}

/* [a-z0-9] then [a-z0-9-], 2..32 chars: same rule as the schema. */
static bool valid_id(const char *s)
{
    const size_t n = strlen(s);
    if (n < 2 || n > PACK_ID_MAX) return false;
    for (size_t i = 0; i < n; i++) {
        const char c = s[i];
        const bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || (i > 0 && c == '-');
        if (!ok) return false;
    }
    return true;
}

/* Header-safe: printable ASCII, no CR/LF (goes into HTTP headers). */
static bool printable(const char *s)
{
    for (; *s; s++) {
        if (*s < 0x20 || *s > 0x7E) return false;
    }
    return true;
}

/* Form field name: [A-Za-z0-9_-], 1..32. */
static bool valid_field(const char *s)
{
    if (*s == '\0') return false;
    for (; *s; s++) {
        const char c = *s;
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-')) {
            return false;
        }
    }
    return true;
}

/* Canned adb answers: walk the whole list once; every entry in bounds. */
static bool adb_responses_valid(const uint8_t *v, uint16_t len, uint8_t *count)
{
    size_t i = 0;
    unsigned n = 0;
    while (i < len) {
        const size_t cl = v[i++];
        if (cl == 0 || cl > PACK_ADB_CMD_MAX || len - i < cl + 2) return false;
        for (size_t k = 0; k < cl; k++) {
            if (v[i + k] < 0x20 || v[i + k] > 0x7E) return false;
        }
        i += cl;
        const size_t ol = (size_t)(v[i] | (v[i + 1] << 8));
        i += 2;
        if (ol > PACK_ADB_OUT_MAX || len - i < ol + 1 || memchr(v + i, 0, ol) != NULL) return false;
        i += ol + 1;                                /* + exit code */
        if (++n > PACK_ADB_MAX_RESPONSES) return false;
    }
    *count = (uint8_t)n;
    return true;
}

/* Lower-case letters, digits, '-' and the "{rand4hex}" placeholder only. */
static bool valid_hostname_tpl(const char *s)
{
    static const char ph[] = "{rand4hex}";
    if (s[0] == '\0') return false;
    while (*s) {
        if (strncmp(s, ph, sizeof(ph) - 1) == 0) {
            s += sizeof(ph) - 1;
            continue;
        }
        const char c = *s++;
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')) return false;
    }
    return true;
}

/* A DNS name: labels of [a-z0-9-] (any case), dots between, at least one dot
 * and one letter (so never an IP literal), no empty label, no '-' at a label's
 * ends. Never a LAN host by schema; this only keeps the bytes sane. */
static bool valid_dns_name(const char *s)
{
    size_t label = 0;
    bool dot = false, letter = false;
    char prev = '.';
    for (; *s; prev = *s++) {
        const char c = *s;
        if (c == '.') {
            if (label == 0 || prev == '-') return false;
            dot = true;
            label = 0;
            continue;
        }
        const bool alpha = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
        if (!alpha && !(c >= '0' && c <= '9') && c != '-') return false;
        if (c == '-' && label == 0) return false;
        letter = letter || alpha;
        if (++label > 63) return false;
    }
    return dot && letter && label > 0 && prev != '-';
}

/* ---- containers --------------------------------------------------------------- */

static pack_err_t parse_persona(const uint8_t *v, uint16_t len, pack_persona_t *ps)
{
    rd_t r = { v, len };
    uint8_t tag;
    const uint8_t *fv;
    uint16_t fl;
    int got;
    bool ok = true;
    while (ok && (got = next(&r, &tag, &fv, &fl)) == 1) {
        switch (tag) {
        case PF_ID:            ok = get_str(ps->id, sizeof(ps->id), fv, fl) && valid_id(ps->id); break;
        case PF_HOSTNAME:      ok = get_str(ps->hostname, sizeof(ps->hostname), fv, fl) &&
                                    valid_hostname_tpl(ps->hostname); break;
        case PF_DHCP_VENDOR:   ok = get_str(ps->dhcp_vendor_class, sizeof(ps->dhcp_vendor_class), fv, fl) &&
                                    printable(ps->dhcp_vendor_class); break;
        case PF_DEVICE_TYPE:   ok = get_str(ps->device_type, sizeof(ps->device_type), fv, fl); break;
        case PF_CONNECT_DELAY: ok = get_range(&ps->connect_delay_ms, fv, fl, 5000); break;
        case PF_JITTER:        ok = get_range(&ps->response_jitter_ms, fv, fl, 5000); break;
        case PF_NTP_HOST:      ok = get_str(ps->ntp_host, sizeof(ps->ntp_host), fv, fl) &&
                                    valid_dns_name(ps->ntp_host); break;
        case PF_NTP_EVERY:     ok = get_range(&ps->ntp_every_min, fv, fl, 1440) && ps->ntp_every_min.min >= 15; break;
        default: break;        /* unknown: skip */
        }
    }
    if (!ok) return PACK_ERR_FIELD;
    if (got < 0) return (pack_err_t)got;
    if (ps->id[0] == '\0' || ps->hostname[0] == '\0') return PACK_ERR_MISSING;
    return PACK_OK;
}

static pack_err_t parse_trap(const uint8_t *v, uint16_t len, pack_trap_t *t)
{
    rd_t r = { v, len };
    uint8_t tag;
    const uint8_t *fv;
    uint16_t fl;
    int got;
    bool ok = true;
    bool have_limits[3] = { false, false, false };
    while (ok && (got = next(&r, &tag, &fv, &fl)) == 1) {
        switch (tag) {
        case TF_ID:          ok = get_str(t->id, sizeof(t->id), fv, fl) && valid_id(t->id); break;
        case TF_ENGINE:      ok = get_u8(&t->engine, fv, fl, 1, PACK_ENGINE_MAX_); break;
        case TF_SERVICE:     ok = get_str(t->service, sizeof(t->service), fv, fl) && t->service[0] != '\0'; break;
        case TF_HTTP_SERVER: ok = get_str(t->http_server, sizeof(t->http_server), fv, fl) && printable(t->http_server); break;
        case TF_HTTP_AUTH:   ok = get_u8(&t->http_auth, fv, fl, PACK_HTTP_AUTH_FORM, PACK_HTTP_AUTH_DIGEST); break;
        case TF_ADB_AUTH:    ok = get_u8(&t->adb_auth, fv, fl, 1, 2); break;
        case TF_ADB_NOT_FOUND: ok = get_str(t->adb_not_found, sizeof(t->adb_not_found), fv, fl); break;
        case TF_ADB_RESPONSES: ok = adb_responses_valid(fv, fl, &t->adb_n_responses);
            if (ok) {
                t->adb_responses = fv;           /* kept in the blob, never copied */
                t->adb_responses_len = fl;
            }
            break;
        case TF_RTSP_PUBLIC: ok = get_str(t->rtsp_public, sizeof(t->rtsp_public), fv, fl) && printable(t->rtsp_public); break;
        case TF_HTTP_REALM:  ok = get_str(t->http_realm, sizeof(t->http_realm), fv, fl) && printable(t->http_realm) &&
                                  strchr(t->http_realm, '"') == NULL; break;
        case TF_HTTP_USER_FIELD: ok = get_str(t->http_user_field, sizeof(t->http_user_field), fv, fl) &&
                                      valid_field(t->http_user_field); break;
        case TF_HTTP_PASS_FIELD: ok = get_str(t->http_pass_field, sizeof(t->http_pass_field), fv, fl) &&
                                      valid_field(t->http_pass_field); break;
        case TF_HTTP_ERROR:  ok = get_str(t->http_error, sizeof(t->http_error), fv, fl); break;
        case TF_HTTP_PAGE:
            /* Large: kept in place (the blob outlives the pack), never copied. */
            ok = fl > 0 && fl <= PACK_HTTP_PAGE_MAX && memchr(fv, 0, fl) == NULL;
            if (ok) {
                t->http_page = (const char *)fv;
                t->http_page_len = fl;
            }
            break;
        case TF_PORT:
            if (t->n_ports >= PACK_MAX_PORTS) return PACK_ERR_LIMIT;
            ok = get_u16(&t->ports[t->n_ports], fv, fl, 1, 65535);
            for (uint8_t i = 0; ok && i < t->n_ports; i++) ok = t->ports[i] != t->ports[t->n_ports];
            if (ok) t->n_ports++;
            break;
        case TF_MAX_BYTES:   ok = have_limits[0] = get_u16(&t->max_bytes, fv, fl, 64, 8192); break;
        case TF_IDLE_MS:     ok = have_limits[1] = get_u16(&t->idle_timeout_ms, fv, fl, 1000, 30000); break;
        case TF_DEADLINE_MS: ok = have_limits[2] = get_u16(&t->session_deadline_ms, fv, fl, 1000, 60000); break;
        case TF_MAX_ATTEMPTS: ok = get_u8(&t->max_attempts, fv, fl, 1, 50); break;
        case TF_NEGOTIATION:
            ok = fl <= PACK_NEG_MAX;
            if (ok) {
                memcpy(t->negotiation, fv, fl);
                t->negotiation_len = (uint8_t)fl;
            }
            break;
        case TF_BANNER:      ok = get_str(t->banner, sizeof(t->banner), fv, fl); break;
        case TF_LOGIN:       ok = get_str(t->login, sizeof(t->login), fv, fl); break;
        case TF_PASSWORD:    ok = get_str(t->password, sizeof(t->password), fv, fl); break;
        case TF_FAILURE:     ok = get_str(t->failure, sizeof(t->failure), fv, fl); break;
        case TF_FAILURE_DELAY: ok = get_range(&t->failure_delay_ms, fv, fl, 5000); break;
        case TF_SEV_HANDSHAKE: ok = get_u8(&t->sev_handshake, fv, fl, PACK_SEV_LOW, PACK_SEV_HIGH); break;
        case TF_SEV_LOGIN:   ok = get_u8(&t->sev_login, fv, fl, PACK_SEV_LOW, PACK_SEV_HIGH); break;
        case TF_CREDENTIALS: ok = get_u8(&t->credentials, fv, fl, PACK_CREDS_IGNORE, PACK_CREDS_CLASSIFY); break;
        default: break;
        }
    }
    if (!ok) return PACK_ERR_FIELD;
    if (got < 0) return (pack_err_t)got;
    if (t->id[0] == '\0' || t->engine == 0 || t->service[0] == '\0' || t->n_ports == 0 || t->sev_handshake == 0 ||
        !have_limits[0] || !have_limits[1] || !have_limits[2]) {
        return PACK_ERR_MISSING;
    }
    if (t->engine == PACK_ENGINE_LINE_LOGIN && (t->max_attempts == 0 || t->login[0] == '\0')) {
        return PACK_ERR_MISSING;
    }
    if (t->engine == PACK_ENGINE_BANNER && t->banner[0] == '\0') return PACK_ERR_MISSING;
    if (t->engine == PACK_ENGINE_ADB_CNXN &&
        (t->adb_auth == 0 || t->max_attempts == 0 || strncmp(t->banner, "device::", 8) != 0)) {
        return PACK_ERR_MISSING;
    }
    if (t->engine == PACK_ENGINE_RTSP &&
        (t->http_server[0] == '\0' || t->http_realm[0] == '\0' || t->rtsp_public[0] == '\0' ||
         (t->http_auth != PACK_HTTP_AUTH_BASIC && t->http_auth != PACK_HTTP_AUTH_DIGEST) || t->max_attempts == 0)) {
        return PACK_ERR_MISSING;
    }
    if (t->engine == PACK_ENGINE_HTTP_LOGIN &&
        (t->http_auth == 0 || t->http_auth == PACK_HTTP_AUTH_DIGEST || t->http_server[0] == '\0' || t->http_page == NULL ||
         (t->http_auth == PACK_HTTP_AUTH_FORM && (t->http_user_field[0] == '\0' || t->http_pass_field[0] == '\0')) ||
         (t->http_auth == PACK_HTTP_AUTH_BASIC && t->http_realm[0] == '\0'))) {
        return PACK_ERR_MISSING;
    }
    if (t->engine == PACK_ENGINE_SSH_LOGIN) {
        /* banner = the SSH version line: "SSH-2.0-...\r\n" (RFC 4253 4.2). */
        const size_t n = strlen(t->banner);
        if (t->max_attempts == 0 || n < 10 || strncmp(t->banner, "SSH-2.0-", 8) != 0 ||
            strcmp(t->banner + n - 2, "\r\n") != 0) {
            return PACK_ERR_MISSING;
        }
    }
    if (t->sev_login == 0) t->sev_login = t->sev_handshake;
    return PACK_OK;
}

static pack_err_t parse_cred(const uint8_t *v, uint16_t len, pack_cred_t *c)
{
    rd_t r = { v, len };
    uint8_t tag;
    const uint8_t *fv;
    uint16_t fl;
    int got;
    bool ok = true, have_user = false, have_pass = false;
    while (ok && (got = next(&r, &tag, &fv, &fl)) == 1) {
        switch (tag) {
        case CF_ID:   ok = get_u16(&c->id, fv, fl, 1, 9999); break;
        case CF_USER: ok = have_user = get_str(c->user, sizeof(c->user), fv, fl); break;
        case CF_PASS: ok = have_pass = get_str(c->pass, sizeof(c->pass), fv, fl); break;
        default: break;
        }
    }
    if (!ok) return PACK_ERR_FIELD;
    if (got < 0) return (pack_err_t)got;
    return (c->id != 0 && have_user && have_pass) ? PACK_OK : PACK_ERR_MISSING;
}

/* ---- public ------------------------------------------------------------------- */

pack_err_t pack_parse(const uint8_t *blob, size_t len, pack_t *out)
{
    if (blob == NULL || out == NULL) return PACK_ERR_ARG;
    memset(out, 0, sizeof(*out));
    if (len < PACK_HEADER_LEN || memcmp(blob, "MSPK", 4) != 0 || blob[4] != PACK_FORMAT) {
        return PACK_ERR_HEADER;
    }
    const size_t payload = (size_t)(blob[6] | (blob[7] << 8));
    if (payload != len - PACK_HEADER_LEN) return PACK_ERR_HEADER;

    rd_t r = { blob + PACK_HEADER_LEN, payload };
    uint8_t tag;
    const uint8_t *v;
    uint16_t vl;
    int got;
    bool have_persona = false;
    pack_err_t err = PACK_OK;
    while (err == PACK_OK && (got = next(&r, &tag, &v, &vl)) == 1) {
        switch (tag) {
        case PT_PERSONA:
            if (have_persona) return PACK_ERR_FIELD;     /* exactly one persona */
            err = parse_persona(v, vl, &out->persona);
            have_persona = true;
            break;
        case PT_TRAP:
            if (out->n_traps >= PACK_MAX_TRAPS) return PACK_ERR_LIMIT;
            err = parse_trap(v, vl, &out->traps[out->n_traps]);
            if (err == PACK_OK) {
                for (uint8_t i = 0; i < out->n_traps; i++) {
                    if (strcmp(out->traps[i].id, out->traps[out->n_traps].id) == 0) return PACK_ERR_FIELD;
                }
                out->n_traps++;
            }
            break;
        case PT_CRED:
            if (out->n_creds >= PACK_MAX_CREDS) return PACK_ERR_LIMIT;
            err = parse_cred(v, vl, &out->creds[out->n_creds]);
            if (err == PACK_OK) out->n_creds++;
            break;
        default:
            break;
        }
    }
    if (err != PACK_OK) return err;
    if (got < 0) return (pack_err_t)got;
    if (!have_persona || out->n_traps == 0) return PACK_ERR_MISSING;
    /* No port may be claimed by two traps. */
    for (uint8_t a = 0; a < out->n_traps; a++) {
        for (uint8_t b = (uint8_t)(a + 1); b < out->n_traps; b++) {
            for (uint8_t i = 0; i < out->traps[a].n_ports; i++) {
                for (uint8_t j = 0; j < out->traps[b].n_ports; j++) {
                    if (out->traps[a].ports[i] == out->traps[b].ports[j]) return PACK_ERR_FIELD;
                }
            }
        }
    }
    return PACK_OK;
}

const char *pack_strerror(pack_err_t err)
{
    switch (err) {
    case PACK_OK:            return "ok";
    case PACK_ERR_ARG:       return "bad argument";
    case PACK_ERR_HEADER:    return "bad header";
    case PACK_ERR_TRUNCATED: return "truncated record";
    case PACK_ERR_FIELD:     return "bad field";
    case PACK_ERR_LIMIT:     return "too many entries";
    case PACK_ERR_MISSING:   return "missing field";
    }
    return "?";
}

static bool same_bytes(const char *stored, const char *s, size_t n)
{
    return strlen(stored) == n && memcmp(stored, s, n) == 0;
}

uint16_t pack_classify(const pack_t *p, const char *user, size_t user_len,
                       const char *pass, size_t pass_len)
{
    if (p == NULL || user == NULL || pass == NULL) return 0;
    for (uint8_t i = 0; i < p->n_creds; i++) {
        if (same_bytes(p->creds[i].user, user, user_len) && same_bytes(p->creds[i].pass, pass, pass_len)) {
            return p->creds[i].id;
        }
    }
    return 0;
}

/* Copy tpl into out, replacing every `key` with `val`. */
static bool subst(const char *tpl, const char *key, const char *val, char *out, size_t cap)
{
    if (out == NULL || cap == 0) return false;
    out[0] = '\0';
    if (tpl == NULL || val == NULL) return false;
    const size_t klen = strlen(key), vlen = strlen(val);
    size_t w = 0;
    while (*tpl) {
        const char *src;
        size_t n;
        if (strncmp(tpl, key, klen) == 0) {
            src = val;
            n = vlen;
            tpl += klen;
        } else {
            src = tpl;
            n = 1;
            tpl++;
        }
        if (n >= cap - w) {
            out[0] = '\0';
            return false;
        }
        memcpy(out + w, src, n);
        w += n;
    }
    out[w] = '\0';
    return true;
}

bool pack_hostname(const pack_persona_t *persona, uint16_t unit_id, char *out, size_t cap)
{
    if (persona == NULL) return false;
    static const char hex[] = "0123456789abcdef";
    const char rnd[5] = { hex[(unit_id >> 12) & 0xF], hex[(unit_id >> 8) & 0xF],
                          hex[(unit_id >> 4) & 0xF], hex[unit_id & 0xF], '\0' };
    return subst(persona->hostname, "{rand4hex}", rnd, out, cap);
}

bool pack_expand(const char *tpl, const char *hostname, char *out, size_t cap)
{
    return subst(tpl, "{hostname}", hostname, out, cap);
}

bool pack_adb_response(const pack_trap_t *t, uint8_t idx, const char **cmd, size_t *cmd_len,
                       const char **out, size_t *out_len, uint8_t *exit_code)
{
    if (t == NULL || t->adb_responses == NULL || idx >= t->adb_n_responses) return false;
    const uint8_t *v = t->adb_responses;
    size_t i = 0;
    for (uint8_t n = 0;; n++) {                    /* layout validated at parse */
        const size_t cl = v[i];
        const size_t ol = (size_t)(v[i + 1 + cl] | (v[i + 2 + cl] << 8));
        if (n == idx) {
            *cmd = (const char *)v + i + 1;
            *cmd_len = cl;
            *out = (const char *)v + i + 3 + cl;
            *out_len = ol;
            if (exit_code) *exit_code = v[i + 3 + cl + ol];
            return true;
        }
        i += 4 + cl + ol;
    }
}

const pack_trap_t *pack_find_trap(const pack_t *p, const char *id)
{
    if (p == NULL || id == NULL) return NULL;
    for (uint8_t i = 0; i < p->n_traps; i++) {
        if (strcmp(p->traps[i].id, id) == 0) return &p->traps[i];
    }
    return NULL;
}
