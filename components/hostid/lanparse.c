#include "lanparse.h"

#include <stdio.h>
#include <string.h>

void lan_text(char *dst, size_t cap, const uint8_t *src, size_t len)
{
    if (dst == NULL || cap == 0) return;
    size_t w = 0;
    for (size_t i = 0; src != NULL && i < len && w + 1 < cap; i++) {
        const uint8_t c = src[i];
        dst[w++] = (c >= 0x20 && c <= 0x7E) ? (char)c : '?';
    }
    dst[w] = '\0';
}

/* ---- mDNS ------------------------------------------------------------------- */

#define DNS_HDR       12
#define DNS_MAX_JUMPS 16
#define DNS_MAX_RRS   64

/*
 * Decode a (possibly compressed) DNS name at off into out ("a.b.c",
 * truncated to cap, labels sanitised). *next = offset after the name in the
 * record. Compression pointers must point strictly backwards, so they can
 * never loop. False on malformed input.
 */
static bool dns_name(const uint8_t *p, size_t len, size_t off, char *out, size_t cap, size_t *next)
{
    size_t w = 0, total = 0;
    unsigned jumps = 0;
    bool jumped = false;
    size_t pos = off;
    out[0] = '\0';
    for (;;) {
        if (pos >= len) return false;
        const uint8_t b = p[pos];
        if ((b & 0xC0) == 0xC0) {
            if (pos + 1 >= len || ++jumps > DNS_MAX_JUMPS) return false;
            const size_t target = (size_t)(b & 0x3F) << 8 | p[pos + 1];
            if (target >= pos) return false;            /* backwards only: no loops */
            if (!jumped) *next = pos + 2;
            jumped = true;
            pos = target;
            continue;
        }
        if ((b & 0xC0) != 0) return false;               /* 0x40 / 0x80: reserved */
        if (b == 0) {
            if (!jumped) *next = pos + 1;
            return true;
        }
        if ((size_t)b > len - pos - 1) return false;
        total += (size_t)b + 1;
        if (total > 255) return false;
        for (size_t k = 0; k <= b && w + 1 < cap; k++) {
            if (k == 0) {
                if (w > 0) out[w++] = '.';
                continue;
            }
            const uint8_t c = p[pos + k];
            out[w++] = (c >= 0x20 && c <= 0x7E) ? (char)c : '?';
        }
        out[w] = '\0';
        pos += (size_t)b + 1;
    }
}

static uint16_t be16(const uint8_t *p)
{
    return (uint16_t)(p[0] << 8 | p[1]);
}

static bool ends_with(const char *s, const char *suffix)
{
    const size_t a = strlen(s), b = strlen(suffix);
    return a >= b && strcmp(s + a - b, suffix) == 0;
}

static bool key_is(const uint8_t *s, size_t klen, const char *key)
{
    if (strlen(key) != klen) return false;
    for (size_t i = 0; i < klen; i++) {
        uint8_t c = s[i];
        if (c >= 'A' && c <= 'Z') c = (uint8_t)(c + 32);
        if (c != (uint8_t)key[i]) return false;
    }
    return true;
}

/* ---- reverse DNS -------------------------------------------------------------- */

size_t lan_reverse_name(const uint8_t ip[4], char *out, size_t cap)
{
    if (ip == NULL || out == NULL) return 0;
    const int n = snprintf(out, cap, "%u.%u.%u.%u.in-addr.arpa", ip[3], ip[2], ip[1], ip[0]);
    return (n > 0 && (size_t)n < cap) ? (size_t)n : 0;
}

#define ptr_name lan_reverse_name

/* Append a dotted name as DNS labels; 0 on error (empty or > 63-byte label, no room). */
static size_t put_name(const char *name, uint8_t *buf, size_t w, size_t cap)
{
    const char *s = name;
    if (*s == '\0') return 0;
    while (*s) {
        const char *dot = strchr(s, '.');
        const size_t l = dot ? (size_t)(dot - s) : strlen(s);
        if (l == 0 || l > 63 || w + 1 + l + 1 > cap) return 0;
        buf[w++] = (uint8_t)l;
        memcpy(buf + w, s, l);
        w += l;
        s += l + (dot != NULL);
    }
    buf[w++] = 0;
    return w;
}

size_t lan_ptr_query(const uint8_t ip[4], uint16_t id, uint8_t *buf, size_t cap)
{
    char name[32];
    if (ip == NULL || buf == NULL || cap < DNS_HDR + 4 || ptr_name(ip, name, sizeof(name)) == 0) return 0;
    memset(buf, 0, DNS_HDR);
    buf[0] = (uint8_t)(id >> 8);
    buf[1] = (uint8_t)id;
    buf[2] = 0x01;                      /* RD */
    buf[5] = 1;                         /* QDCOUNT */
    size_t w = put_name(name, buf, DNS_HDR, cap - 4);
    if (w == 0) return 0;
    buf[w++] = 0; buf[w++] = 12;        /* PTR */
    buf[w++] = 0; buf[w++] = 1;         /* IN */
    return w;
}

size_t lan_dns_query(uint16_t id, const char *const *names, const uint16_t *types, size_t n, uint8_t *buf,
                     size_t cap)
{
    if (names == NULL || types == NULL || buf == NULL || n == 0 || n > 4 || cap < DNS_HDR) return 0;
    memset(buf, 0, DNS_HDR);
    buf[0] = (uint8_t)(id >> 8);
    buf[1] = (uint8_t)id;
    buf[5] = (uint8_t)n;                /* QDCOUNT; no RD: mDNS */
    size_t w = DNS_HDR;
    for (size_t i = 0; i < n; i++) {
        if (names[i] == NULL || cap < 4) return 0;
        w = put_name(names[i], buf, w, cap - 4);
        if (w == 0) return 0;
        buf[w++] = (uint8_t)(types[i] >> 8);
        buf[w++] = (uint8_t)types[i];
        buf[w++] = 0;
        buf[w++] = 1;                   /* IN, QU bit clear: legacy unicast answers us directly */
    }
    return w;
}

static bool name_eq(const char *a, const char *b)
{
    for (; *a && *b; a++, b++) {
        char x = *a, y = *b;
        if (x >= 'A' && x <= 'Z') x = (char)(x + 32);
        if (y >= 'A' && y <= 'Z') y = (char)(y + 32);
        if (x != y) return false;
    }
    return *a == *b;
}

bool lan_parse_ptr(const uint8_t *p, size_t len, uint16_t id, const uint8_t ip[4], char *name, size_t cap)
{
    if (name == NULL || cap == 0) return false;
    name[0] = '\0';
    char want[32], got[256];
    if (p == NULL || ip == NULL || len < DNS_HDR || ptr_name(ip, want, sizeof(want)) == 0) return false;
    if (be16(p) != id || !(p[2] & 0x80) || (p[2] & 0x78) != 0 || (p[3] & 0x0F) != 0) return false;
    if (be16(p + 4) != 1) return false;
    size_t next = 0;
    if (!dns_name(p, len, DNS_HDR, got, sizeof(got), &next) || next + 4 > len || !name_eq(got, want) ||
        be16(p + next) != 12) {
        return false;
    }
    size_t pos = next + 4;
    unsigned an = be16(p + 6);
    if (an > DNS_MAX_RRS) an = DNS_MAX_RRS;
    for (unsigned r = 0; r < an; r++) {
        if (!dns_name(p, len, pos, got, sizeof(got), &next) || next + 10 > len) return false;
        const uint16_t type = be16(p + next);
        const size_t rdlen = be16(p + next + 8), rd = next + 10;
        if (rdlen > len - rd) return false;
        char target[256];
        size_t tn = 0;
        if (type == 12 && name_eq(got, want) && dns_name(p, rd + rdlen, rd, target, sizeof(target), &tn) &&
            target[0] != '\0') {
            lan_text(name, cap, (const uint8_t *)target, strlen(target));
            return true;
        }
        pos = rd + rdlen;
    }
    return false;
}

/* ---- mDNS (unicast) ----------------------------------------------------------- */

void lan_mdns_init(lan_mdns_t *m)
{
    if (m != NULL) memset(m, 0, sizeof(*m));
}

static void mdns_txt(const uint8_t *v, size_t vl, lan_mdns_t *out)
{
    static const char *const model_keys[] = { "md", "model", "am", "rpmd", "usb_mdl", "ty", "product" };
    size_t i = 0;
    while (i < vl) {
        const size_t sl = v[i++];
        if (sl > vl - i) return;
        const uint8_t *s = v + i;
        const uint8_t *eq = memchr(s, '=', sl);
        if (eq != NULL) {
            const size_t klen = (size_t)(eq - s), val_len = sl - klen - 1;
            if (out->friendly[0] == '\0' && key_is(s, klen, "fn") && val_len > 0) {
                lan_text(out->friendly, sizeof(out->friendly), eq + 1, val_len);
            }
            for (size_t k = 0; k < sizeof(model_keys) / sizeof(model_keys[0]); k++) {
                if (out->model[0] == '\0' && val_len > 0 && key_is(s, klen, model_keys[k])) {
                    lan_text(out->model, sizeof(out->model), eq + 1, val_len);
                }
            }
        }
        i += sl;
    }
}

/* "_googlecast._tcp.local" -> "_googlecast._tcp" (no meta, no subtypes). */
static bool service_of(const char *name, char svc[LAN_SERVICE_MAX + 1])
{
    if (name[0] != '_' || !ends_with(name, ".local") || strstr(name, "._sub.") != NULL ||
        strncmp(name, "_services._dns-sd.", 18) == 0) {
        return false;
    }
    const size_t n = strlen(name) - 6;
    if (n == 0 || n > LAN_SERVICE_MAX) return false;
    memcpy(svc, name, n);
    svc[n] = '\0';
    return true;
}

static void add_service(lan_mdns_t *m, const char *svc)
{
    for (uint8_t i = 0; i < m->n_services; i++) {
        if (strcmp(m->services[i], svc) == 0) return;
    }
    if (m->n_services < LAN_MAX_SERVICES) {
        memcpy(m->services[m->n_services++], svc, strlen(svc) + 1);
    }
}

/* Index of an instance name, adding it if there is room; -1 otherwise. */
static int instance_of(lan_mdns_t *m, const char *name, bool add)
{
    for (uint8_t i = 0; i < m->n_instances; i++) {
        if (strcmp(m->instances[i], name) == 0) return i;
    }
    if (!add || m->n_instances >= LAN_MAX_INSTANCES || strlen(name) > LAN_INSTANCE_MAX) return -1;
    memcpy(m->instances[m->n_instances], name, strlen(name) + 1);
    m->instance_txt[m->n_instances] = false;
    return m->n_instances++;
}

static void set_host(lan_mdns_t *m, const char *name)
{
    if (m->hostname[0] == '\0' && name[0] != '\0') {
        lan_text(m->hostname, sizeof(m->hostname), (const uint8_t *)name, strlen(name));
    }
}

bool lan_parse_mdns(const uint8_t *p, size_t len, uint16_t id, const uint8_t src_ip[4], lan_mdns_t *m)
{
    if (p == NULL || m == NULL || src_ip == NULL) return false;
    if (len < DNS_HDR || be16(p) != id || !(p[2] & 0x80) || (p[3] & 0x0F) != 0) return false;
    const unsigned qd = be16(p + 4);
    unsigned rr = (unsigned)be16(p + 6) + be16(p + 8) + be16(p + 10);
    if (rr > DNS_MAX_RRS) rr = DNS_MAX_RRS;
    char rev[32] = "";
    (void)ptr_name(src_ip, rev, sizeof(rev));

    char name[256], target[256];
    size_t pos = DNS_HDR, next = 0;
    for (unsigned q = 0; q < qd && q < DNS_MAX_RRS; q++) {
        if (!dns_name(p, len, pos, name, sizeof(name), &next) || next + 4 > len) return true;
        pos = next + 4;
    }
    for (unsigned r = 0; r < rr; r++) {
        if (!dns_name(p, len, pos, name, sizeof(name), &next) || next + 10 > len) break;
        const uint16_t type = be16(p + next);
        const size_t rdlen = be16(p + next + 8);
        const size_t rd = next + 10;
        if (rdlen > len - rd) break;
        size_t tn = 0;
        switch (type) {
        case LAN_TYPE_A:
            if (rdlen == 4) {
                if (memcmp(p + rd, src_ip, 4) == 0) {
                    m->a_own = true;
                    set_host(m, name);
                } else {
                    m->a_other = true;
                }
            }
            break;
        case LAN_TYPE_AAAA:
            /* fe80::/64 with ff:fe in the middle: modified EUI-64 from a MAC. */
            if (rdlen == 16 && p[rd] == 0xFE && (p[rd + 1] & 0xC0) == 0x80 && p[rd + 11] == 0xFF &&
                p[rd + 12] == 0xFE && !m->eui64) {
                const uint8_t *a = p + rd;
                const uint8_t mac[6] = { (uint8_t)(a[8] ^ 0x02), a[9], a[10], a[13], a[14], a[15] };
                memcpy(m->eui64_mac, mac, 6);
                m->eui64 = true;
            }
            break;
        case LAN_TYPE_PTR:
            if (!dns_name(p, rd + rdlen, rd, target, sizeof(target), &tn) || target[0] == '\0') break;
            if (name_eq(name, rev)) {
                set_host(m, target);                        /* reverse PTR: our own question */
            } else if (strcmp(name, "_services._dns-sd._udp.local") == 0) {
                char svc[LAN_SERVICE_MAX + 1];
                if (service_of(target, svc)) add_service(m, svc);
            } else {
                char svc[LAN_SERVICE_MAX + 1];
                if (service_of(name, svc)) {
                    add_service(m, svc);
                    (void)instance_of(m, target, true);
                }
            }
            break;
        case LAN_TYPE_TXT: {
            mdns_txt(p + rd, rdlen, m);
            const int k = instance_of(m, name, false);
            if (k >= 0) m->instance_txt[k] = true;
            break;
        }
        case LAN_TYPE_SRV:
            if (rdlen > 6 && dns_name(p, rd + rdlen, rd + 6, target, sizeof(target), &tn)) set_host(m, target);
            break;
        default:
            break;
        }
        pos = rd + rdlen;
    }
    return true;
}

/* ---- SSDP ----------------------------------------------------------------------- */

#define SSDP_MAX_LINES 32

static bool starts(const uint8_t *s, size_t n, const char *lit)
{
    const size_t l = strlen(lit);
    return n >= l && memcmp(s, lit, l) == 0;
}

size_t lan_ssdp_msearch(const uint8_t ip[4], uint8_t *buf, size_t cap)
{
    if (ip == NULL || buf == NULL) return 0;
    const int n = snprintf((char *)buf, cap,
                           "M-SEARCH * HTTP/1.1\r\nHOST: %u.%u.%u.%u:1900\r\nMAN: \"ssdp:discover\"\r\n"
                           "ST: ssdp:all\r\n\r\n", ip[0], ip[1], ip[2], ip[3]);
    return (n > 0 && (size_t)n < cap) ? (size_t)n : 0;
}

bool lan_parse_ssdp(const uint8_t *p, size_t len, lan_ssdp_t *out)
{
    if (p == NULL || out == NULL) return false;
    memset(out, 0, sizeof(*out));
    if (!starts(p, len, "HTTP/1.1 200") && !starts(p, len, "HTTP/1.0 200")) return false;
    size_t i = 0;
    for (unsigned line = 0; line < SSDP_MAX_LINES && i < len; line++) {
        const uint8_t *s = p + i;
        const uint8_t *nl = memchr(s, '\n', len - i);
        size_t n = nl != NULL ? (size_t)(nl - s) : len - i;
        i += n + (nl != NULL);
        if (n > 0 && s[n - 1] == '\r') n--;
        if (line == 0 || n == 0) continue;
        const uint8_t *colon = memchr(s, ':', n);
        if (colon == NULL) continue;
        const size_t klen = (size_t)(colon - s);
        const uint8_t *v = colon + 1;
        size_t vl = n - klen - 1;
        while (vl > 0 && (*v == ' ' || *v == '\t')) {
            v++;
            vl--;
        }
        while (vl > 0 && (v[vl - 1] == ' ' || v[vl - 1] == '\t')) vl--;
        if (vl == 0) continue;
        if (key_is(s, klen, "server") && out->server[0] == '\0') {
            lan_text(out->server, sizeof(out->server), v, vl);
        } else if (key_is(s, klen, "st") && out->st[0] == '\0') {
            lan_text(out->st, sizeof(out->st), v, vl);
        } else if (key_is(s, klen, "location") && out->location[0] == '\0' && vl <= LAN_URL_MAX) {
            lan_text(out->location, sizeof(out->location), v, vl);
        }
    }
    return out->server[0] != '\0' || out->st[0] != '\0' || out->location[0] != '\0';
}

/* ---- NetBIOS node status ------------------------------------------------------------ */

size_t lan_nbstat_query(uint16_t id, uint8_t *buf, size_t cap)
{
    if (buf == NULL || cap < DNS_HDR + 34 + 4) return 0;
    memset(buf, 0, DNS_HDR);
    buf[0] = (uint8_t)(id >> 8);
    buf[1] = (uint8_t)id;
    buf[5] = 1;
    size_t w = DNS_HDR;
    buf[w++] = 32;
    /* "*" padded with NULs to 16 bytes, first-level encoded: 'C','K' then "AA" x 15 */
    buf[w++] = 'C';
    buf[w++] = 'K';
    for (int i = 0; i < 30; i++) buf[w++] = 'A';
    buf[w++] = 0;
    buf[w++] = 0; buf[w++] = 0x21;      /* NBSTAT */
    buf[w++] = 0; buf[w++] = 1;         /* IN */
    return w;
}

bool lan_parse_nbstat(const uint8_t *p, size_t len, uint16_t id, char *name, size_t cap)
{
    if (name == NULL || cap == 0) return false;
    name[0] = '\0';
    if (p == NULL || len < DNS_HDR || be16(p) != id || !(p[2] & 0x80) || be16(p + 6) == 0) return false;
    size_t pos = DNS_HDR, next = 0;
    char owner[256];
    for (unsigned q = 0; q < be16(p + 4) && q < 4; q++) {      /* answers usually carry none */
        if (!dns_name(p, len, pos, owner, sizeof(owner), &next) || next + 4 > len) return false;
        pos = next + 4;
    }
    if (!dns_name(p, len, pos, owner, sizeof(owner), &next) || next + 10 > len) return false;
    if (be16(p + next) != 0x21) return false;
    const size_t rdlen = be16(p + next + 8), rd = next + 10;
    if (rdlen < 1 || rdlen > len - rd) return false;
    const unsigned n = p[rd];
    for (unsigned i = 0; i < n; i++) {
        const size_t e = rd + 1 + (size_t)i * 18;
        if (e + 18 > rd + rdlen) break;
        const uint8_t suffix = p[e + 15];
        const bool group = (p[e + 16] & 0x80) != 0;
        if (suffix != 0x00 || group) continue;
        size_t l = 15;
        while (l > 0 && (p[e + l - 1] == ' ' || p[e + l - 1] == 0)) l--;
        if (l == 0) continue;
        lan_text(name, cap, p + e, l);
        return true;
    }
    return false;          /* the MAC after the names is never read */
}

/* ---- ICMP echo ---------------------------------------------------------------------- */

static uint16_t csum(const uint8_t *p, size_t n)
{
    uint32_t s = 0;
    for (size_t i = 0; i + 1 < n; i += 2) s += (uint32_t)(p[i] << 8 | p[i + 1]);
    if (n & 1) s += (uint32_t)p[n - 1] << 8;
    while (s >> 16) s = (s & 0xFFFF) + (s >> 16);
    return (uint16_t)~s;
}

size_t lan_icmp_echo(uint16_t id, uint16_t seq, uint8_t *buf, size_t cap)
{
    if (buf == NULL || cap < LAN_ICMP_ECHO_LEN) return 0;
    memset(buf, 0, LAN_ICMP_ECHO_LEN);
    buf[0] = 8;                          /* echo request */
    buf[4] = (uint8_t)(id >> 8);
    buf[5] = (uint8_t)id;
    buf[6] = (uint8_t)(seq >> 8);
    buf[7] = (uint8_t)seq;
    for (size_t i = 8; i < LAN_ICMP_ECHO_LEN; i++) buf[i] = (uint8_t)(0x10 + i);   /* like ping(8) */
    const uint16_t c = csum(buf, LAN_ICMP_ECHO_LEN);
    buf[2] = (uint8_t)(c >> 8);
    buf[3] = (uint8_t)c;
    return LAN_ICMP_ECHO_LEN;
}

bool lan_parse_icmp_reply(const uint8_t *p, size_t len, uint16_t id, const uint8_t src[4], uint16_t *seq,
                          uint8_t *ttl)
{
    if (p == NULL || src == NULL || len < 20 || (p[0] >> 4) != 4) return false;
    const size_t ihl = (size_t)(p[0] & 0x0F) * 4;
    if (ihl < 20 || len < ihl + 8 || p[9] != 1 || memcmp(p + 12, src, 4) != 0) return false;
    const uint8_t *icmp = p + ihl;
    if (icmp[0] != 0 || icmp[1] != 0 || be16(icmp + 4) != id) return false;
    if (seq != NULL) *seq = be16(icmp + 6);
    if (ttl != NULL) *ttl = p[8];
    return true;
}
