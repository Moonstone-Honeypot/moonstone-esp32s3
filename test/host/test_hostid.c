/*
 * Host tests for scan-back v2 (D-24): intel blob v2, the wire parsers the
 * suspect's answers go through (mDNS, SSDP, NetBIOS, ICMP, PTR, HTTP, XML,
 * JSON, LOCATION), the deterministic classifier and the suspects table.
 *
 *   test_hostid <intel.bin>
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "gateway_core.h"
#include "hostid_core.h"
#include "ident_core.h"
#include "intel.h"
#include "lanparse.h"
#include "tcpfp.h"
#include "webparse.h"

static int fails, checks;
#define CHECK(c) do { checks++; if (!(c)) { fails++; printf("  FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

static uint8_t *s_blob;
static size_t s_blob_len;
static intel_t s_intel;

static bool printable(const char *s, size_t cap)
{
    size_t n = 0;
    for (; n < cap && s[n]; n++) {
        if (s[n] < 0x20 || s[n] > 0x7E) return false;
    }
    return n < cap;     /* NUL inside the buffer */
}

static const uint8_t SUSPECT[4] = { 192, 168, 1, 71 };

/* ---- intel ------------------------------------------------------------------ */

static void test_intel(void)
{
    CHECK(intel_parse(s_blob, s_blob_len, &s_intel) == INTEL_OK);
    CHECK(s_intel.n_vendors > 80 && s_intel.n_oui > 10000 && s_intel.n_ports == 39 && s_intel.n_tcpsigs == 8);
    CHECK(s_intel.n_hints > 100 && s_intel.n_probes == 5 && s_intel.n_rules == 5 && s_intel.n_macpfx == 4);
    CHECK(s_intel.rtt_ps_min_ms == 100 && s_intel.rtt_ps_spread_ms == 40);

    const uint8_t board[6] = { 0xac, 0x27, 0x6e, 1, 2, 3 };               /* Espressif */
    const intel_vendor_t *v = intel_vendor_for(&s_intel, board);
    CHECK(v != NULL && strcmp(v->name, "Espressif") == 0 && v->cls == IDENT_CLASS_IOT);
    const uint8_t proxmox[6] = { 0xbc, 0x24, 0x11, 1, 2, 3 };
    v = intel_vendor_for(&s_intel, proxmox);
    CHECK(v != NULL && strcmp(v->name, "Proxmox") == 0 && v->cls == IDENT_CLASS_VM);
    const uint8_t qemu[6] = { 0x52, 0x54, 0x00, 1, 2, 3 };                /* locally administered */
    v = intel_vendor_for(&s_intel, qemu);
    CHECK(v != NULL && v->cls == IDENT_CLASS_VM && intel_mac_randomised(qemu));
    const uint8_t randomised[6] = { 0xb6, 0x29, 0x56, 1, 2, 3 };
    CHECK(intel_mac_randomised(randomised) && intel_vendor_for(&s_intel, randomised) == NULL);
    const uint8_t mcast[6] = { 0x01, 0x00, 0x5e, 0, 0, 1 };
    CHECK(intel_vendor_for(&s_intel, mcast) == NULL);
    CHECK(intel_vendor_for(NULL, board) == NULL && intel_vendor_for(&s_intel, NULL) == NULL);

    const intel_port_t *p = intel_port_for(&s_intel, 62078);
    CHECK(p != NULL && p->cls == IDENT_CLASS_PHONE_TABLET && p->os == IDENT_OS_IOS && p->strength == IDENT_CONF_MEDIUM);
    p = intel_port_for(&s_intel, 22);
    CHECK(p != NULL && (p->flags & INTEL_PORT_BANNER) && p->strength == 0);
    p = intel_port_for(&s_intel, 80);
    CHECK(p != NULL && (p->flags & INTEL_PORT_HTTP));
    CHECK(intel_port_for(&s_intel, 1) == NULL);

    const intel_hint_t *h = intel_hint_for(&s_intel, INTEL_SRC_MODEL, "iPhone14,2", 10);
    CHECK(h != NULL && h->cls == IDENT_CLASS_PHONE_TABLET && strcmp(h->vendor, "Apple") == 0);
    h = intel_hint_for(&s_intel, INTEL_SRC_NAME, "DESKTOP-AB12CD", 14);
    CHECK(h != NULL && h->os == IDENT_OS_WINDOWS);
    h = intel_hint_for(&s_intel, INTEL_SRC_MDNS_SERVICE, "_googlecast._tcp", 16);
    CHECK(h != NULL && h->cls == IDENT_CLASS_STREAMER);
    CHECK(intel_hint_for(&s_intel, INTEL_SRC_MDNS_SERVICE, "_googlecast._tcpx", 17) == NULL);   /* exact */
    h = intel_hint_for(&s_intel, INTEL_SRC_MANUFACTURER, "Samsung Electronics", 19);
    CHECK(h != NULL && strcmp(h->vendor, "Samsung") == 0);
    CHECK(intel_hint_for(&s_intel, INTEL_SRC_MODEL, "", 0) == NULL);
    CHECK(intel_hint_for(&s_intel, INTEL_SRC_MODEL, "zzzz", 4) == NULL);

    /* Truncations are rejected; mutations never crash and never yield a bad table. */
    for (size_t n = 0; n < s_blob_len; n += 1 + n / 7) {
        static intel_t tmp;
        CHECK(intel_parse(s_blob, n, &tmp) != INTEL_OK);
    }
    uint8_t *m = malloc(s_blob_len);
    srand(7);
    for (int k = 0; k < 3000; k++) {
        memcpy(m, s_blob, s_blob_len);
        for (int j = 0; j < 4; j++) m[(size_t)rand() % s_blob_len] = (uint8_t)rand();
        static intel_t tmp;
        if (intel_parse(m, s_blob_len, &tmp) == INTEL_OK) {
            const intel_vendor_t *x = intel_vendor_for(&tmp, board);
            if (x != NULL) CHECK(printable(x->name, sizeof(x->name)));
            for (uint8_t i = 0; i < tmp.n_hints; i++) CHECK(printable(tmp.hints[i].pattern, sizeof(tmp.hints[i].pattern)));
            for (uint8_t i = 0; i < tmp.n_probes; i++) CHECK(tmp.probes[i].path[0] == '/' && tmp.probes[i].n_fields <= 4);
        }
    }
    free(m);
    CHECK(intel_parse(NULL, 10, &s_intel) == INTEL_ERR_ARG);
    CHECK(intel_parse(s_blob, s_blob_len, &s_intel) == INTEL_OK);   /* restore */
}

/* ---- DNS / mDNS ------------------------------------------------------------------ */

typedef struct {
    uint8_t b[1500];
    size_t w;
} pkt_t;

static void p8(pkt_t *p, uint8_t v) { p->b[p->w++] = v; }
static void p16(pkt_t *p, uint16_t v) { p8(p, (uint8_t)(v >> 8)); p8(p, (uint8_t)v); }

static void pname(pkt_t *p, const char *name)
{
    while (*name) {
        const char *dot = strchr(name, '.');
        const size_t l = dot ? (size_t)(dot - name) : strlen(name);
        p8(p, (uint8_t)l);
        memcpy(p->b + p->w, name, l);
        p->w += l;
        name += l + (dot != NULL);
    }
    p8(p, 0);
}

static void dns_hdr(pkt_t *p, uint16_t id, uint16_t an)
{
    p->w = 0;
    p16(p, id);
    p16(p, 0x8400);
    p16(p, 0);
    p16(p, an);
    p16(p, 0);
    p16(p, 0);
}

static void rr(pkt_t *p, const char *name, uint16_t type, const uint8_t *rd, size_t rdlen)
{
    pname(p, name);
    p16(p, type);
    p16(p, 1);
    p16(p, 0);
    p16(p, 120);
    p16(p, (uint16_t)rdlen);
    memcpy(p->b + p->w, rd, rdlen);
    p->w += rdlen;
}

static size_t enc(const char *name, uint8_t *out)
{
    pkt_t t = { .w = 0 };
    pname(&t, name);
    memcpy(out, t.b, t.w);
    return t.w;
}

static void test_dns_query(void)
{
    uint8_t b[512];
    const char *names[] = { "71.1.168.192.in-addr.arpa", "_services._dns-sd._udp.local" };
    const uint16_t types[] = { LAN_TYPE_PTR, LAN_TYPE_PTR };
    const size_t n = lan_dns_query(0x1234, names, types, 2, b, sizeof(b));
    CHECK(n == 12 + 27 + 4 + 30 + 4);
    CHECK(b[0] == 0x12 && b[1] == 0x34 && b[2] == 0 && b[5] == 2);
    CHECK(lan_dns_query(1, names, types, 5, b, sizeof(b)) == 0);
    CHECK(lan_dns_query(1, names, types, 2, b, 40) == 0);
    char big[80];
    memset(big, 'a', 70);
    big[70] = '\0';
    const char *bad[] = { big };
    CHECK(lan_dns_query(1, bad, types, 1, b, sizeof(b)) == 0);           /* label > 63 */
    const char *empty[] = { "a..b" };
    CHECK(lan_dns_query(1, empty, types, 1, b, sizeof(b)) == 0);
}

static void test_mdns(void)
{
    pkt_t p;
    uint8_t rd[256];
    lan_mdns_t m;

    /* Round 1: reverse PTR -> host name, service list. */
    dns_hdr(&p, 0x4242, 3);
    size_t n = enc("Pixel-8.local", rd);
    rr(&p, "71.1.168.192.in-addr.arpa", LAN_TYPE_PTR, rd, n);
    n = enc("_googlecast._tcp.local", rd);
    rr(&p, "_services._dns-sd._udp.local", LAN_TYPE_PTR, rd, n);
    const uint8_t a_other[4] = { 192, 168, 1, 64 };
    rr(&p, "Pixel-8.local", LAN_TYPE_A, a_other, 4);
    lan_mdns_init(&m);
    CHECK(!lan_parse_mdns(p.b, p.w, 0x4243, SUSPECT, &m));            /* wrong id */
    CHECK(lan_parse_mdns(p.b, p.w, 0x4242, SUSPECT, &m));
    CHECK(strcmp(m.hostname, "Pixel-8.local") == 0);
    CHECK(m.n_services == 1 && strcmp(m.services[0], "_googlecast._tcp") == 0);
    CHECK(m.a_other && !m.a_own);

    /* Round 2: instance + TXT (fn, md), AAAA with an embedded MAC. */
    dns_hdr(&p, 7, 3);
    n = enc("Living Room._googlecast._tcp.local", rd);
    rr(&p, "_googlecast._tcp.local", LAN_TYPE_PTR, rd, n);
    const uint8_t txt[] = { 13, 'f', 'n', '=', '<', 's', 'c', 'r', 'i', 'p', 't', '>', 'x', 'y',
                            13, 'm', 'd', '=', 'C', 'h', 'r', 'o', 'm', 'e', 'c', 'a', 's', 't' };
    rr(&p, "Living Room._googlecast._tcp.local", LAN_TYPE_TXT, txt, sizeof(txt));
    const uint8_t aaaa[16] = { 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x02, 0x11, 0x22, 0xff, 0xfe, 0x33, 0x44, 0x55 };
    rr(&p, "Pixel-8.local", LAN_TYPE_AAAA, aaaa, 16);
    CHECK(lan_parse_mdns(p.b, p.w, 7, SUSPECT, &m));
    CHECK(m.n_instances == 1 && m.instance_txt[0]);
    CHECK(strcmp(m.friendly, "<script>xy") == 0 && strcmp(m.model, "Chromecast") == 0);
    CHECK(m.eui64 && m.eui64_mac[0] == 0x00 && m.eui64_mac[1] == 0x11 && m.eui64_mac[5] == 0x55);

    /* Own A record; compression loop (pointer to itself / forward) is rejected without hanging. */
    dns_hdr(&p, 9, 1);
    rr(&p, "tv.local", LAN_TYPE_A, SUSPECT, 4);
    lan_mdns_init(&m);
    CHECK(lan_parse_mdns(p.b, p.w, 9, SUSPECT, &m) && m.a_own && strcmp(m.hostname, "tv.local") == 0);
    dns_hdr(&p, 9, 2);
    p8(&p, 0xC0);
    p8(&p, 12);                                      /* points at itself */
    p16(&p, LAN_TYPE_A);
    lan_mdns_init(&m);
    CHECK(lan_parse_mdns(p.b, p.w, 9, SUSPECT, &m) && m.hostname[0] == '\0');
    dns_hdr(&p, 9, 1);
    p8(&p, 0xC0);
    p8(&p, 40);                                      /* forward */
    CHECK(lan_parse_mdns(p.b, p.w, 9, SUSPECT, &m) && m.hostname[0] == '\0');
    CHECK(!lan_parse_mdns(p.b, 5, 9, SUSPECT, &m));

    /* Many services: capped. */
    dns_hdr(&p, 1, 12);
    for (int i = 0; i < 12; i++) {
        char svc[40];
        snprintf(svc, sizeof(svc), "_s%d._tcp.local", i);
        n = enc(svc, rd);
        rr(&p, "_services._dns-sd._udp.local", LAN_TYPE_PTR, rd, n);
    }
    lan_mdns_init(&m);
    CHECK(lan_parse_mdns(p.b, p.w, 1, SUSPECT, &m) && m.n_services == LAN_MAX_SERVICES);
}

static void test_ptr(void)
{
    uint8_t q[128];
    const size_t ql = lan_ptr_query(SUSPECT, 0xBEEF, q, sizeof(q));
    CHECK(ql == 12 + 27 + 4 && q[2] == 0x01);
    CHECK(lan_ptr_query(SUSPECT, 1, q, 20) == 0);
    pkt_t p;
    p.w = 0;
    p16(&p, 0xBEEF);
    p16(&p, 0x8180);
    p16(&p, 1);
    p16(&p, 1);
    p16(&p, 0);
    p16(&p, 0);
    pname(&p, "71.1.168.192.in-addr.arpa");
    p16(&p, 12);
    p16(&p, 1);
    uint8_t rd[64];
    const size_t n = enc("pixel.lan", rd);
    rr(&p, "71.1.168.192.in-addr.arpa", 12, rd, n);
    char name[LAN_DNS_NAME_MAX + 1];
    CHECK(lan_parse_ptr(p.b, p.w, 0xBEEF, SUSPECT, name, sizeof(name)) && strcmp(name, "pixel.lan") == 0);
    CHECK(!lan_parse_ptr(p.b, p.w, 0xBEEE, SUSPECT, name, sizeof(name)));
    p.b[3] = 0x83;                                    /* NXDOMAIN */
    CHECK(!lan_parse_ptr(p.b, p.w, 0xBEEF, SUSPECT, name, sizeof(name)));
}

/* ---- SSDP / NetBIOS / ICMP ------------------------------------------------------- */

static void test_ssdp(void)
{
    uint8_t b[256];
    const size_t n = lan_ssdp_msearch(SUSPECT, b, sizeof(b));
    CHECK(n > 0 && memcmp(b, "M-SEARCH * HTTP/1.1\r\nHOST: 192.168.1.71:1900\r\n", 46) == 0);
    CHECK(lan_ssdp_msearch(SUSPECT, b, 20) == 0);
    const char *r = "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nLOCATION: http://192.168.1.64:9080 \r\n"
                    "SERVER: Linux/4.1, UPnP/1.0, Netflix\r\nST: urn:dial-multiscreen-org:service:dial:1\r\n\r\n";
    lan_ssdp_t s;
    CHECK(lan_parse_ssdp((const uint8_t *)r, strlen(r), &s));
    CHECK(strcmp(s.location, "http://192.168.1.64:9080") == 0);
    CHECK(strcmp(s.server, "Linux/4.1, UPnP/1.0, Netflix") == 0 && strncmp(s.st, "urn:dial", 8) == 0);
    CHECK(!lan_parse_ssdp((const uint8_t *)"NOTIFY * HTTP/1.1\r\n\r\n", 21, &s));
    CHECK(!lan_parse_ssdp((const uint8_t *)"HTTP/1.1 200 OK\r\n\r\n", 19, &s));
}

static void test_nbstat(void)
{
    uint8_t q[64];
    const size_t ql = lan_nbstat_query(0x0102, q, sizeof(q));
    CHECK(ql == 12 + 34 + 4 && q[12] == 32 && q[13] == 'C' && q[14] == 'K' && q[ql - 3] == 0x21);
    pkt_t p;
    p.w = 0;
    p16(&p, 0x0102);
    p16(&p, 0x8400);
    p16(&p, 0);
    p16(&p, 1);
    p16(&p, 0);
    p16(&p, 0);
    memcpy(p.b + p.w, q + 12, 34);
    p.w += 34;
    p16(&p, 0x21);
    p16(&p, 1);
    p16(&p, 0);
    p16(&p, 0);
    uint8_t rd[1 + 3 * 18 + 6];
    rd[0] = 3;
    const char *names[] = { "WORKGROUP      ", "DESKTOP-AB12CD ", "DESKTOP-AB12CD " };
    const uint8_t suffix[] = { 0x00, 0x00, 0x20 };
    const uint8_t flags[] = { 0x84, 0x04, 0x04 };     /* group, unique, unique */
    for (int i = 0; i < 3; i++) {
        memcpy(rd + 1 + i * 18, names[i], 15);
        rd[1 + i * 18 + 15] = suffix[i];
        rd[1 + i * 18 + 16] = flags[i];
        rd[1 + i * 18 + 17] = 0;
    }
    memset(rd + 1 + 54, 0xAA, 6);                    /* MAC: never read */
    p16(&p, sizeof(rd));
    memcpy(p.b + p.w, rd, sizeof(rd));
    p.w += sizeof(rd);
    char name[LAN_NETBIOS_MAX + 1];
    CHECK(lan_parse_nbstat(p.b, p.w, 0x0102, name, sizeof(name)) && strcmp(name, "DESKTOP-AB12CD") == 0);
    CHECK(!lan_parse_nbstat(p.b, p.w, 0x0103, name, sizeof(name)));
    CHECK(!lan_parse_nbstat(p.b, p.w - 40, 0x0102, name, sizeof(name)) || strcmp(name, "DESKTOP-AB12CD") == 0);
}

static void test_icmp(void)
{
    uint8_t e[LAN_ICMP_ECHO_LEN];
    CHECK(lan_icmp_echo(0x1111, 3, e, sizeof(e)) == LAN_ICMP_ECHO_LEN && e[0] == 8);
    uint32_t sum = 0;                                 /* checksum verifies to 0xFFFF */
    for (size_t i = 0; i < sizeof(e); i += 2) sum += (uint32_t)(e[i] << 8 | e[i + 1]);
    while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
    CHECK(sum == 0xFFFF);
    uint8_t r[20 + LAN_ICMP_ECHO_LEN] = { 0x45, 0, 0, 44, 0, 0, 0, 0, 64, 1 };
    memcpy(r + 12, SUSPECT, 4);
    memcpy(r + 20, e, sizeof(e));
    r[20] = 0;                                        /* echo reply */
    uint16_t seq = 0;
    uint8_t ttl = 0;
    CHECK(lan_parse_icmp_reply(r, sizeof(r), 0x1111, SUSPECT, &seq, &ttl) && seq == 3 && ttl == 64);
    CHECK(!lan_parse_icmp_reply(r, sizeof(r), 0x1112, SUSPECT, &seq, &ttl));
    const uint8_t other[4] = { 192, 168, 1, 72 };
    CHECK(!lan_parse_icmp_reply(r, sizeof(r), 0x1111, other, &seq, &ttl));
    CHECK(!lan_parse_icmp_reply(r, 27, 0x1111, SUSPECT, &seq, &ttl));
}

/* ---- web ------------------------------------------------------------------------ */

static void test_web(void)
{
    char out[64];
    web_resp_t r;
    char raw[] = "HTTP/1.1 200 OK\r\nServer: Microsoft-IIS/10.0\r\nContent-Length: 5\r\n\r\nhelloEXTRA";
    CHECK(web_parse_response((uint8_t *)raw, strlen(raw), &r) && r.status == 200 && r.body_len == 5);
    CHECK(strcmp(r.server, "Microsoft-IIS/10.0") == 0);
    char ch[] = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n<tit\r\n6;x=y\r\nle>A&a\r\n3\r\nmp;\r\n0\r\n\r\n";
    CHECK(web_parse_response((uint8_t *)ch, strlen(ch), &r) && r.body_len == 13);
    CHECK(memcmp(ch + r.body_off, "<title>A&amp;", 13) == 0);
    char cut[] = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nFFFF\r\nabc";
    CHECK(web_parse_response((uint8_t *)cut, strlen(cut), &r) && r.body_len == 3);
    char nohead[] = "HTTP/1.1 200 OK\r\nServer: x";
    CHECK(!web_parse_response((uint8_t *)nohead, strlen(nohead), &r));
    CHECK(!web_parse_response((uint8_t *)"SSH-2.0-OpenSSH", 15, &r));

    const char *html = "<html><head><TITLE lang=en>\n  Synology&nbsp;  DiskStation &amp; &#60;b&#x3e;\n</title>";
    CHECK(web_html_title((const uint8_t *)html, strlen(html), out, sizeof(out)));
    CHECK(strcmp(out, "Synology&nbsp; DiskStation & <b>") == 0);
    CHECK(!web_html_title((const uint8_t *)"<titlex>no</titlex>", 19, out, sizeof(out)));
    CHECK(!web_html_title((const uint8_t *)"<title>", 7, out, sizeof(out)));

    const char *xml = "<?xml version=\"1.0\"?><root><device><deviceType>urn:schemas-upnp-org:device:MediaRenderer:1"
                      "</deviceType><friendlyName>[TV] &lt;script&gt;alert(1)&lt;/script&gt;</friendlyName>"
                      "<manufacturer>Samsung Electronics</manufacturer><modelName><![CDATA[UN50NU6900]]></modelName>"
                      "<serialNumber>SECRET</serialNumber><dev:X_ver/></device>"
                      "<MediaContainer size=\"0\" machineIdentifier='abc' version=\"1.4\"/></root>";
    const size_t xl = strlen(xml);
    CHECK(web_xml_value((const uint8_t *)xml, xl, "friendlyName", out, sizeof(out)));
    CHECK(strcmp(out, "[TV] <script>alert(1)</script>") == 0);
    CHECK(web_xml_value((const uint8_t *)xml, xl, "modelName", out, sizeof(out)) && strcmp(out, "UN50NU6900") == 0);
    CHECK(web_xml_value((const uint8_t *)xml, xl, "MediaContainer@machineIdentifier", out, sizeof(out)) &&
          strcmp(out, "abc") == 0);
    CHECK(web_xml_value((const uint8_t *)xml, xl, "MediaContainer@version", out, sizeof(out)) && strcmp(out, "1.4") == 0);
    CHECK(!web_xml_value((const uint8_t *)xml, xl, "MediaContainer@nope", out, sizeof(out)));
    CHECK(!web_xml_value((const uint8_t *)xml, xl, "X_ver", out, sizeof(out)));
    CHECK(!web_xml_value((const uint8_t *)xml, xl, "missing", out, sizeof(out)));
    CHECK(!web_xml_value((const uint8_t *)xml, xl - 30, "MediaContainer@version", out, sizeof(out)));
    const char *nsx = "<ns:roomName>Den</ns:roomName>";
    CHECK(web_xml_value((const uint8_t *)nsx, strlen(nsx), "roomName", out, sizeof(out)) && strcmp(out, "Den") == 0);

    const char *json = "{\"id\":\"uuid:SECRET\",\"device\":{\"wifiMac\":\"aa:bb\",\"nested\":{\"a\":[1,{\"b\":2}]},"
                       "\"modelName\":\"UN50NU6900\",\"name\":\"[TV] Samsung \\u0036 Series\\n\",\"OS\":\"Tizen\","
                       "\"n\":42,\"t\":true,\"z\":null}}";
    const size_t jl = strlen(json);
    CHECK(web_json_value((const uint8_t *)json, jl, "device.modelName", out, sizeof(out)) && strcmp(out, "UN50NU6900") == 0);
    CHECK(web_json_value((const uint8_t *)json, jl, "device.name", out, sizeof(out)) &&
          strcmp(out, "[TV] Samsung 6 Series") == 0);
    CHECK(web_json_value((const uint8_t *)json, jl, "device.n", out, sizeof(out)) && strcmp(out, "42") == 0);
    CHECK(web_json_value((const uint8_t *)json, jl, "device.t", out, sizeof(out)) && strcmp(out, "true") == 0);
    CHECK(!web_json_value((const uint8_t *)json, jl, "device.z", out, sizeof(out)));
    CHECK(!web_json_value((const uint8_t *)json, jl, "device.nested", out, sizeof(out)));
    CHECK(!web_json_value((const uint8_t *)json, jl, "device.missing", out, sizeof(out)));
    CHECK(!web_json_value((const uint8_t *)json, jl, "device..x", out, sizeof(out)));
    CHECK(!web_json_value((const uint8_t *)json, jl / 2, "device.OS", out, sizeof(out)));
    /* Deep nesting: bounded, no stack blow-up. */
    static char deep[4096];
    size_t d = 0;
    deep[d++] = '{';
    memcpy(deep + d, "\"x\":", 4);
    d += 4;
    for (int i = 0; i < 1000; i++) deep[d++] = '[';
    deep[d] = '\0';
    CHECK(!web_json_value((const uint8_t *)deep, d, "y", out, sizeof(out)));

    uint16_t port = 0;
    char path[WEB_PATH_MAX + 1];
    CHECK(web_location_ok("http://192.168.1.71:9197/dmr", SUSPECT, &port, path, sizeof(path)) && port == 9197 &&
          strcmp(path, "/dmr") == 0);
    CHECK(web_location_ok("HTTP://192.168.1.71", SUSPECT, &port, path, sizeof(path)) && port == 80 && strcmp(path, "/") == 0);
    CHECK(!web_location_ok("http://192.168.1.64:9080", SUSPECT, &port, path, sizeof(path)));
    CHECK(!web_location_ok("https://192.168.1.71/x", SUSPECT, &port, path, sizeof(path)));
    CHECK(!web_location_ok("http://192.168.1.71:0/", SUSPECT, &port, path, sizeof(path)));
    CHECK(!web_location_ok("http://192.168.1.71:70000/", SUSPECT, &port, path, sizeof(path)));
    CHECK(!web_location_ok("http://192.168.001.0071/", SUSPECT, &port, path, sizeof(path)));
    CHECK(!web_location_ok("http://tv.local/", SUSPECT, &port, path, sizeof(path)));
    CHECK(!web_location_ok("http://192.168.1.71/a b", SUSPECT, &port, path, sizeof(path)));
    char longp[200] = "http://192.168.1.71/";
    memset(longp + 20, 'a', 130);
    longp[150] = '\0';
    CHECK(!web_location_ok(longp, SUSPECT, &port, path, sizeof(path)));
    CHECK(web_location_other_host("http://192.168.1.64:9080", SUSPECT));
    CHECK(web_location_other_host("http://evil.example/", SUSPECT));
    CHECK(!web_location_other_host("http://192.168.1.71:1/", SUSPECT));
    CHECK(!web_location_other_host("garbage", SUSPECT));
}

/* ---- classifier --------------------------------------------------------------------- */

static ident_obs_t s_o;
static detect_ident_t s_d;

static bool has_ev(int ev) { return (s_d.evidence & (1u << ev)) != 0; }
static bool has_fl(int fl) { return (s_d.flags & (1u << fl)) != 0; }

static void test_classify(void)
{
    /* Samsung TV: OUI (Samsung, class unknown), UPnP description, Samsung API. */
    ident_obs_init(&s_o);
    const uint8_t samsung_mac[6] = { 0x8c, 0x79, 0xf5, 1, 2, 3 };
    s_o.has_mac = true;
    memcpy(s_o.mac, samsung_mac, 6);
    s_o.ping_sent = s_o.ping_replies = 5;
    s_o.ttl = 64;
    s_o.rtt_min_ms = 3;
    s_o.rtt_max_ms = 9;
    ident_obs_port(&s_o, 8001, 1);
    ident_obs_port(&s_o, 9080, 1);
    ident_obs_port(&s_o, 22, 0);
    s_o.ssdp_answered = true;
    strcpy(s_o.ssdp_server, "SHP, UPnP/1.0, Samsung UPnP SDK/1.0");
    s_o.xml_ok = true;
    strcpy(s_o.xml_manufacturer, "Samsung Electronics");
    strcpy(s_o.xml_model, "UN50NU6900");
    strcpy(s_o.xml_friendly, "[TV] Samsung 6 Series (50)");
    strcpy(s_o.xml_type, "urn:schemas-upnp-org:device:MediaRenderer:1");
    for (uint8_t i = 0; i < s_intel.n_probes; i++) {
        if (strcmp(s_intel.probes[i].id, "samsung") == 0) s_o.api = &s_intel.probes[i];
    }
    CHECK(s_o.api != NULL);
    strcpy(s_o.api_model, "UN50NU6900");
    strcpy(s_o.api_friendly, "[TV] Samsung 6 Series (50)");
    (void)ident_obs_text(&s_o, &s_intel, INTEL_SRC_DEVICE_TYPE, "Samsung SmartTV", IDENT_G_API, IDENT_EV_COUNT_);
    (void)ident_obs_text(&s_o, &s_intel, INTEL_SRC_OS_TEXT, "Tizen", IDENT_G_API, IDENT_EV_COUNT_);
    ident_classify(&s_o, &s_intel, 100, &s_d);
    CHECK(s_d.state == IDENT_STATE_DONE && s_d.device_class == IDENT_CLASS_TV && s_d.confidence == IDENT_CONF_HIGH);
    CHECK(strcmp(s_d.vendor, "Samsung") == 0 && strcmp(s_d.model, "UN50NU6900") == 0);
    CHECK(strcmp(s_d.friendly, "[TV] Samsung 6 Series (50)") == 0 && s_d.os_class == IDENT_OS_TIZEN);
    CHECK(strcmp(s_d.api, "samsung") == 0 && has_ev(IDENT_EV_API) && has_ev(IDENT_EV_SSDP_XML) && has_ev(IDENT_EV_OUI));
    CHECK(s_d.n_open == 2 && s_d.n_refused == 1 && s_d.scanned_s == 100);

    /* Android phone with a private MAC, no names, no open ports, refused, TTL 64, power save. */
    ident_obs_init(&s_o);
    const uint8_t priv[6] = { 0xb6, 0x29, 0x56, 0x10, 0x20, 0x30 };
    s_o.has_mac = true;
    memcpy(s_o.mac, priv, 6);
    s_o.ping_sent = 5;
    s_o.ping_replies = 5;
    s_o.ttl = 64;
    s_o.rtt_min_ms = 185;
    s_o.rtt_max_ms = 420;
    for (uint8_t i = 0; i < s_intel.n_ports; i++) ident_obs_port(&s_o, s_intel.ports[i].port, 0);
    ident_classify(&s_o, &s_intel, 5, &s_d);
    CHECK(s_d.device_class == IDENT_CLASS_PHONE_TABLET && s_d.confidence == IDENT_CONF_MEDIUM);
    CHECK(s_d.os_class == IDENT_OS_ANDROID_OR_IOS);
    CHECK(has_fl(IDENT_FL_PRIVATE_MAC) && has_ev(IDENT_EV_PRIVATE_MAC) && has_ev(IDENT_EV_RTT_POWERSAVE));
    CHECK(has_ev(IDENT_EV_PORTS_NONE) && has_ev(IDENT_EV_PORTS_REFUSED) && has_ev(IDENT_EV_TTL64));
    CHECK(s_d.vendor[0] == '\0' && s_d.n_ports == 39 && s_d.n_open == 0);
    /* The awake phone: min 8 ms, wide spread; the SYN fingerprint upgrades the OS. */
    s_o.rtt_min_ms = 8;
    s_o.rtt_max_ms = 90;
    s_o.has_syn = true;
    s_o.syn_os = IDENT_OS_ANDROID_OR_LINUX;
    strcpy(s_o.syn_label, "Linux / Android");
    ident_classify(&s_o, &s_intel, 5, &s_d);
    CHECK(s_d.device_class == IDENT_CLASS_PHONE_TABLET && s_d.os_class == IDENT_OS_ANDROID_OR_IOS);
    CHECK(has_ev(IDENT_EV_SYN) && s_d.syn_os == IDENT_OS_ANDROID_OR_LINUX && strcmp(s_d.syn_label, "Linux / Android") == 0);
    /* No power save (a wired box with a private MAC): not called a phone. */
    s_o.rtt_min_ms = 1;
    s_o.rtt_max_ms = 3;
    ident_classify(&s_o, &s_intel, 5, &s_d);
    CHECK(s_d.device_class != IDENT_CLASS_PHONE_TABLET);

    /* Samsung phone: Samsung OUI (no class), nothing
     * listening, all refused, TTL 64, power save -> phone_tablet, low. */
    ident_obs_init(&s_o);
    s_o.has_mac = true;
    memcpy(s_o.mac, samsung_mac, 6);
    s_o.ping_sent = s_o.ping_replies = 5;
    s_o.ttl = 64;
    s_o.rtt_min_ms = 6;
    s_o.rtt_max_ms = 86;
    for (uint8_t i = 0; i < s_intel.n_ports; i++) ident_obs_port(&s_o, s_intel.ports[i].port, 0);
    ident_classify(&s_o, &s_intel, 5, &s_d);
    CHECK(s_d.device_class == IDENT_CLASS_PHONE_TABLET && s_d.confidence == IDENT_CONF_LOW);
    CHECK(strcmp(s_d.vendor, "Samsung") == 0 && !has_fl(IDENT_FL_PRIVATE_MAC));
    /* The same with one open service is not called a phone. */
    ident_obs_port(&s_o, 8001, 1);
    ident_classify(&s_o, &s_intel, 5, &s_d);
    CHECK(s_d.device_class != IDENT_CLASS_PHONE_TABLET);

    /* Proxmox VM. */
    ident_obs_init(&s_o);
    const uint8_t pve[6] = { 0xbc, 0x24, 0x11, 0xaa, 0xbb, 0xcc };
    s_o.has_mac = true;
    memcpy(s_o.mac, pve, 6);
    s_o.ping_sent = s_o.ping_replies = 5;
    s_o.ttl = 64;
    ident_obs_port(&s_o, 22, 1);
    (void)ident_obs_text(&s_o, &s_intel, INTEL_SRC_BANNER, "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3", IDENT_G_TEXT,
                         IDENT_EV_BANNER);
    ident_classify(&s_o, &s_intel, 5, &s_d);
    CHECK(s_d.device_class == IDENT_CLASS_VM && has_fl(IDENT_FL_VM) && has_ev(IDENT_EV_MAC_VM));
    CHECK(!has_fl(IDENT_FL_PRIVATE_MAC) && s_d.os_class == IDENT_OS_LINUX && has_ev(IDENT_EV_BANNER));
    CHECK(s_d.confidence == IDENT_CONF_HIGH && strcmp(s_d.vendor, "Proxmox") == 0);

    /* PlayStation: Sony Interactive OUI -> console, medium. */
    ident_obs_init(&s_o);
    int ps = -1;
    for (int i = 0; i < s_intel.n_vendors; i++) {
        if (strcmp(s_intel.vendors[i].name, "PlayStation") == 0) ps = i;
    }
    CHECK(ps >= 0);
    for (uint32_t i = 0; ps >= 0 && i < s_intel.n_oui; i++) {
        if (s_intel.oui[4 * i + 3] == ps) {
            memcpy(s_o.mac, s_intel.oui + 4 * i, 3);
            break;
        }
    }
    s_o.has_mac = true;
    ident_obs_port(&s_o, 9295, 1);
    ident_classify(&s_o, &s_intel, 5, &s_d);
    CHECK(s_d.device_class == IDENT_CLASS_CONSOLE && s_d.confidence >= IDENT_CONF_MEDIUM);
    CHECK(strcmp(s_d.vendor, "PlayStation") == 0 && has_ev(IDENT_EV_PORT_SIG));

    /* Linux PC: Intel OUI, TTL 64, ssh open with an Ubuntu banner. */
    ident_obs_init(&s_o);
    int intel_idx = -1;
    for (int i = 0; i < s_intel.n_vendors; i++) {
        if (strcmp(s_intel.vendors[i].name, "Intel") == 0) intel_idx = i;
    }
    for (uint32_t i = 0; intel_idx >= 0 && i < s_intel.n_oui; i++) {
        if (s_intel.oui[4 * i + 3] == intel_idx) {
            memcpy(s_o.mac, s_intel.oui + 4 * i, 3);
            break;
        }
    }
    s_o.has_mac = true;
    s_o.ping_sent = s_o.ping_replies = 5;
    s_o.ttl = 64;
    ident_obs_port(&s_o, 22, 1);
    (void)ident_obs_text(&s_o, &s_intel, INTEL_SRC_BANNER, "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5", IDENT_G_TEXT,
                         IDENT_EV_BANNER);
    s_o.mdns_answered = true;
    strcpy(s_o.mdns.hostname, "devbox.local");
    strcpy(s_o.mdns.services[0], "_workstation._tcp");
    s_o.mdns.n_services = 1;
    ident_classify(&s_o, &s_intel, 5, &s_d);
    CHECK(s_d.device_class == IDENT_CLASS_COMPUTER && s_d.os_class == IDENT_OS_LINUX && has_ev(IDENT_EV_TTL64));
    CHECK(strcmp(s_d.friendly, "devbox") == 0 && strcmp(s_d.vendor, "Intel") == 0);

    /* Claimed addresses and bridges: flags only, the MAC itself is not kept. */
    ident_obs_init(&s_o);
    s_o.has_mac = true;
    memcpy(s_o.mac, priv, 6);
    s_o.location_mismatch = true;
    s_o.mdns.eui64 = true;
    const uint8_t real[6] = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 };
    memcpy(s_o.mdns.eui64_mac, real, 6);
    ident_classify(&s_o, &s_intel, 5, &s_d);
    CHECK(has_fl(IDENT_FL_CLAIMED_ADDR_MISMATCH) && has_fl(IDENT_FL_BEHIND_BRIDGE) && has_ev(IDENT_EV_EUI64));
    memcpy(s_o.mdns.eui64_mac, priv, 6);
    ident_classify(&s_o, &s_intel, 5, &s_d);
    CHECK(!has_fl(IDENT_FL_BEHIND_BRIDGE));

    /* Device text is sanitised and capped; nothing at all -> unknown, none. */
    ident_obs_init(&s_o);
    memset(s_o.xml_friendly, 'A', IDENT_NAME_MAX);
    s_o.xml_friendly[3] = '\x01';
    s_o.xml_ok = true;
    s_o.budget_exhausted = true;
    ident_classify(&s_o, &s_intel, 5, &s_d);
    CHECK(printable(s_d.friendly, sizeof(s_d.friendly)) && strlen(s_d.friendly) == IDENT_NAME_MAX && s_d.friendly[3] == '?');
    CHECK(has_fl(IDENT_FL_BUDGET_EXHAUSTED));
    ident_obs_init(&s_o);
    ident_classify(&s_o, NULL, 5, &s_d);
    CHECK(s_d.state == IDENT_STATE_DONE && s_d.device_class == IDENT_CLASS_UNKNOWN && s_d.confidence == IDENT_CONF_NONE);
    /* Suggestions are capped. */
    ident_obs_init(&s_o);
    for (int i = 0; i < 200; i++) (void)ident_obs_text(&s_o, &s_intel, INTEL_SRC_NAME, "iphone", IDENT_G_NAME, IDENT_EV_NAME_HINT);
    CHECK(s_o.n_sugg == IDENT_MAX_SUGG);
}

/* ---- suspects table ------------------------------------------------------------------- */

static void test_suspects(void)
{
    static hostid_table_t t;
    hostid_core_init(&t);
    const uint8_t ip[4] = { 192, 168, 1, 71 }, ip2[4] = { 192, 168, 1, 72 };
    const uint8_t mac[6] = { 0xb6, 0x29, 0x56, 1, 2, 3 }, mac2[6] = { 0xb6, 0x29, 0x56, 9, 9, 9 };

    hostid_core_syn(&t, 10, ip, IDENT_OS_ANDROID_OR_LINUX, "Linux / Android");
    hostid_suspect_t *s = hostid_core_find(&t, ip, NULL);
    CHECK(s != NULL && s->has_syn && !s->watched && strcmp(s->syn_label, "Linux / Android") == 0);
    /* A SYN probe alarm (no handshake): watched, never scanned. */
    s = hostid_core_alert(&t, 11, ip, mac, 7, false);
    CHECK(s != NULL && s->watched && s->has_mac && !hostid_core_scan_due(s, 11, 1800));
    /* Handshake: scan once, then rate-limited for 30 min. */
    s = hostid_core_alert(&t, 12, ip, mac, 8, true);
    CHECK(hostid_core_scan_due(s, 12, 1800) && s->queued && s->waiting && !hostid_core_scan_due(s, 12, 1800));
    /* Wait for quiet: 30 s after the last activity, or 300 s of waiting at most. */
    size_t ready[4];
    CHECK(hostid_core_ready(&t, 41, 30, 300, ready, 4) == 0);
    hostid_core_syn(&t, 40, ip, 0, NULL);                 /* still probing */
    CHECK(hostid_core_ready(&t, 69, 30, 300, ready, 4) == 0);
    hostid_core_activity(&t, 69, ip);                     /* an open session */
    CHECK(hostid_core_ready(&t, 98, 30, 300, ready, 4) == 0);
    char pj[256];
    jw_t pw = { .buf = pj, .cap = sizeof(pj) };
    hostid_core_presence_json(&pw, &t, ip, mac, 98);
    pj[pw.len] = '\0';
    CHECK(!pw.overflow && strstr(pj, "\"scan_waiting_s\":86,\"quiet_s\":29}") != NULL);
    CHECK(hostid_core_ready(&t, 99, 30, 300, ready, 4) == 1 && &t.s[ready[0]] == s && !s->waiting && s->queued);
    CHECK(hostid_core_ready(&t, 99, 30, 300, ready, 4) == 0);   /* handed out once */
    /* A source that never stops: max wait. */
    {
        static hostid_table_t t2;
        hostid_core_init(&t2);
        hostid_suspect_t *k = hostid_core_alert(&t2, 0, ip2, NULL, 1, true);
        CHECK(hostid_core_scan_due(k, 0, 1800));
        for (uint32_t now = 1; now < 300; now += 5) {
            hostid_core_activity(&t2, now, ip2);
            CHECK(hostid_core_ready(&t2, now, 30, 300, ready, 4) == 0);
        }
        hostid_core_activity(&t2, 300, ip2);
        CHECK(hostid_core_ready(&t2, 300, 30, 300, ready, 4) == 1);
        /* quiet 0 = at once */
        hostid_core_init(&t2);
        k = hostid_core_alert(&t2, 5, ip2, NULL, 1, true);
        CHECK(hostid_core_scan_due(k, 5, 1800) && hostid_core_ready(&t2, 5, 0, 300, ready, 4) == 1);
        hostid_core_activity(NULL, 1, ip2);
        CHECK(hostid_core_ready(NULL, 1, 0, 0, ready, 4) == 0);
    }
    hostid_core_scan_started(s, 12, true);
    CHECK(!hostid_core_scan_due(s, 13, 1800) && !hostid_core_scan_due(s, 1811, 1800));
    CHECK(hostid_core_scan_due(s, 1812, 1800));
    hostid_core_scan_started(s, 1812, false);        /* dropped: not counted as a scan */
    CHECK(s->scan_s == 12 && hostid_core_scan_due(s, 1813, 1800));
    hostid_core_scan_started(s, 1813, true);
    hostid_core_reset_scans(&t);
    CHECK(hostid_core_scan_due(s, 1814, 1800));
    hostid_core_scan_started(s, 1814, true);

    /* Follow-ups: watched + online + rescan due. */
    size_t idx[4];
    CHECK(hostid_core_followups(&t, 1900, 1800, idx, 4) == 0);
    CHECK(hostid_core_arp(&t, 3600, mac, ip));
    CHECK(hostid_core_followups(&t, 3615, 1800, idx, 4) == 1 && &t.s[idx[0]] == s && s->queued);
    CHECK(s->waiting && s->wait_followup);                /* follow-ups wait for quiet too */
    CHECK(hostid_core_ready(&t, 3615, 30, 300, idx, 4) == 1);   /* quiet since 1814 */
    hostid_core_scan_started(s, 3615, true);

    /* ARP: another MAC at its IP is noted, not counted as presence. */
    CHECK(hostid_core_arp(&t, 3620, mac2, ip) && s->other_mac && s->last_seen_s == 3600);
    CHECK(!hostid_core_arp(&t, 3620, mac2, ip2));     /* not a suspect */
    size_t ch[8];
    CHECK(hostid_core_presence(&t, 3630, ch, 8) == 1 && !s->online);   /* 30 s without its own ARP */
    char buf[256];
    jw_t w = { .buf = buf, .cap = sizeof(buf) };
    hostid_core_presence_json(&w, &t, ip, mac, 3631);
    buf[w.len] = '\0';
    CHECK(!w.overflow && strstr(buf, "\"online\":false") && strstr(buf, "\"ip_now_other_mac\":true"));
    CHECK(hostid_core_arp(&t, 3640, mac, ip) && !s->other_mac);
    CHECK(hostid_core_presence(&t, 3641, ch, 8) == 1 && s->online);
    w = (jw_t){ .buf = buf, .cap = sizeof(buf) };
    hostid_core_presence_json(&w, &t, ip2, NULL, 3641);
    CHECK(w.len == 4 && memcmp(buf, "null", 4) == 0);
    /* Watch expires after 24 h. */
    CHECK(hostid_core_presence(&t, 12 + HOSTID_WATCH_S + 1, ch, 8) == 0 && !s->watched);

    /* Many sources: bounded, watched at most 8. */
    for (int i = 0; i < 100; i++) {
        const uint8_t a[4] = { 10, 0, (uint8_t)(i / 200), (uint8_t)(1 + i % 200) };
        (void)hostid_core_alert(&t, (uint32_t)(5000 + i), a, NULL, (uint32_t)i, true);
    }
    size_t watched = 0;
    for (size_t i = 0; i < HOSTID_MAX_SUSPECTS; i++) watched += t.s[i].used && t.s[i].watched;
    CHECK(watched == HOSTID_MAX_WATCHED);
    uint8_t ips[HOSTID_MAX_WATCHED][4];
    CHECK(hostid_core_watched_ips(&t, ips, HOSTID_MAX_WATCHED) == HOSTID_MAX_WATCHED);
    CHECK(hostid_core_alert(&t, 1, NULL, NULL, 1, true) == NULL);
    const uint8_t zero[4] = { 0 };
    CHECK(hostid_core_alert(&t, 1, zero, NULL, 1, true) == NULL);
}

/* Spoken identification update (D-19): once per result, rescans silent. */
static void test_ident_news(void)
{
    static hostid_table_t t;
    hostid_core_init(&t);
    const uint8_t ip[4] = { 192, 168, 1, 50 }, mac[6] = { 0x02, 1, 2, 3, 4, 5 };
    hostid_suspect_t *s = hostid_core_alert(&t, 10, ip, mac, 7, true);
    CHECK(s != NULL);
    detect_ident_t d = { .state = IDENT_STATE_DONE, .device_class = IDENT_CLASS_PHONE_TABLET,
                         .confidence = IDENT_CONF_LOW };
    snprintf(d.vendor, sizeof(d.vendor), "Samsung");
    CHECK(!hostid_core_ident_news(s, &d, IDENT_CONF_MEDIUM));          /* not sure enough */
    d.confidence = IDENT_CONF_MEDIUM;
    CHECK(hostid_core_ident_news(s, &d, IDENT_CONF_MEDIUM));
    CHECK(!hostid_core_ident_news(s, &d, IDENT_CONF_MEDIUM));          /* rescan, same result */
    d.confidence = IDENT_CONF_HIGH;
    CHECK(!hostid_core_ident_news(s, &d, IDENT_CONF_MEDIUM));          /* surer, same thing */
    snprintf(d.vendor, sizeof(d.vendor), "Google");
    CHECK(hostid_core_ident_news(s, &d, IDENT_CONF_MEDIUM));           /* vendor changed */
    d.device_class = IDENT_CLASS_COMPUTER;
    CHECK(hostid_core_ident_news(s, &d, IDENT_CONF_MEDIUM));           /* class changed */
    d.device_class = IDENT_CLASS_UNKNOWN;
    CHECK(!hostid_core_ident_news(s, &d, IDENT_CONF_MEDIUM));          /* nothing to say */
    d.device_class = 200;
    CHECK(!hostid_core_ident_news(s, &d, IDENT_CONF_MEDIUM));
    d.device_class = IDENT_CLASS_COMPUTER;
    d.state = IDENT_STATE_PASSIVE;
    CHECK(!hostid_core_ident_news(s, &d, IDENT_CONF_MEDIUM));          /* not a scan result */
    d.state = IDENT_STATE_DONE;
    hostid_core_reset_scans(&t);                                       /* /api/clear */
    CHECK(hostid_core_ident_news(s, &d, IDENT_CONF_MEDIUM));
    memset(d.vendor, 'A', sizeof(d.vendor));                           /* unterminated */
    CHECK(hostid_core_ident_news(s, &d, IDENT_CONF_MEDIUM) && strlen(s->said_vendor) == IDENT_VENDOR_MAX);
    CHECK(!hostid_core_ident_news(NULL, &d, IDENT_CONF_MEDIUM) && !hostid_core_ident_news(s, NULL, 0));
}

static void test_tcpfp(void)
{
    const uint8_t linux_opts[] = { 2, 4, 0x05, 0xb4, 4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 1, 3, 3, 7 };
    tcpfp_raw_t raw = { .ttl = 64, .df = true, .win = 64240, .optlen = sizeof(linux_opts) };
    memcpy(raw.opts, linux_opts, sizeof(linux_opts));
    tcpfp_t fp;
    tcpfp_describe(&raw, &fp);
    CHECK(strcmp(fp.layout, "M,S,T,N,W") == 0);
    const intel_tcpsig_t *r = tcpfp_classify(&fp, raw.win, &s_intel);
    CHECK(r != NULL && strcmp(r->label, "Linux / Android") == 0 && r->os == IDENT_OS_ANDROID_OR_LINUX);
    const uint8_t nmap_opts[] = { 2, 4, 0x05, 0xb4 };
    raw = (tcpfp_raw_t){ .ttl = 41, .win = 1024, .optlen = sizeof(nmap_opts) };
    memcpy(raw.opts, nmap_opts, sizeof(nmap_opts));
    tcpfp_describe(&raw, &fp);
    r = tcpfp_classify(&fp, raw.win, &s_intel);
    CHECK(r != NULL && strncmp(r->label, "nmap", 4) == 0 && r->os == IDENT_OS_UNKNOWN);
}

/* ---- gateway watch (S3.2) ------------------------------------------------------ */

static void test_gateway(void)
{
    gw_watch_t g;
    gw_init(&g);
    const uint8_t me[4] = { 192, 168, 1, 77 }, mask[4] = { 255, 255, 255, 0 }, gw[4] = { 192, 168, 1, 1 };
    const uint8_t zero[4] = { 0 };
    const uint8_t gwmac[6] = { 0xaa, 1, 2, 3, 4, 5 }, ev1[6] = { 0xee, 1, 1, 1, 1, 1 };
    const uint8_t pc[4] = { 192, 168, 1, 66 }, other[4] = { 192, 168, 1, 50 };
    size_t idx = 99;

    /* Not connected: nothing. */
    CHECK(gw_arp(&g, 1, ev1, gw, &idx) == GW_ARP_IGNORED);
    CHECK(gw_set_net(&g, me, mask, gw) && g.has_net && !g.has_baseline);
    CHECK(!gw_set_net(&g, me, mask, gw));                           /* same gateway: no change */
    CHECK(gw_arp(&g, 1, gwmac, gw, &idx) == GW_ARP_GATEWAY_UNKNOWN);   /* learning: no alarm */
    CHECK(gw_arp(&g, 1, ev1, gw, &idx) == GW_ARP_GATEWAY_UNKNOWN);
    gw_set_baseline(&g, gwmac);
    CHECK(g.has_baseline);
    CHECK(gw_arp(&g, 2, gwmac, gw, &idx) == GW_ARP_GATEWAY_OK);

    /* on_lan: not us, not the gateway, not network/broadcast, not another subnet. */
    CHECK(gw_on_lan(&g, pc) && !gw_on_lan(&g, me) && !gw_on_lan(&g, gw));
    const uint8_t net[4] = { 192, 168, 1, 0 }, bc[4] = { 192, 168, 1, 255 }, far[4] = { 10, 0, 0, 5 };
    CHECK(!gw_on_lan(&g, net) && !gw_on_lan(&g, bc) && !gw_on_lan(&g, far) && !gw_on_lan(NULL, pc));

    /* A spoofer: new, then again; its other ARP becomes a candidate once. */
    CHECK(gw_arp(&g, 10, ev1, gw, &idx) == GW_ARP_SPOOF_NEW && idx == 0);
    CHECK(gw_arp(&g, 11, ev1, gw, &idx) == GW_ARP_SPOOF && g.sp[0].packets == 2 && g.sp[0].last_s == 11);
    CHECK(gw_arp(&g, 12, gwmac, gw, &idx) == GW_ARP_GATEWAY_OK);        /* the real one still answers */
    CHECK(gw_arp(&g, 12, ev1, far, &idx) == GW_ARP_SPOOFER_SELF);        /* off-subnet: no candidate */
    CHECK(gw_arp(&g, 12, ev1, me, &idx) == GW_ARP_SPOOFER_SELF);         /* claims us: no candidate */
    CHECK(gw_arp(&g, 13, ev1, pc, &idx) == GW_ARP_SPOOFER_CAND && g.sp[0].has_cand);
    CHECK(gw_arp(&g, 14, ev1, pc, &idx) == GW_ARP_SPOOFER_SELF);
    const uint8_t anyone[6] = { 2, 2, 2, 2, 2, 2 };
    CHECK(gw_arp(&g, 14, anyone, pc, &idx) == GW_ARP_IGNORED);          /* not a spoofer: not looked at */

    /* Confirmation: due once, retried after GW_CONFIRM_RETRY_S, done once confirmed. */
    CHECK(gw_confirm_due(&g, 20, &idx) && idx == 0 && g.sp[0].confirming);
    CHECK(!gw_confirm_due(&g, 20, &idx));                               /* in progress */
    CHECK(!gw_confirm_done(&g, 0, pc, false) && !g.sp[0].has_ip && !g.sp[0].confirming);
    CHECK(!gw_confirm_due(&g, 20 + GW_CONFIRM_RETRY_S - 1, &idx));
    CHECK(gw_confirm_due(&g, 20 + GW_CONFIRM_RETRY_S, &idx));
    CHECK(gw_confirm_done(&g, 0, pc, true) && g.sp[0].has_ip && memcmp(g.sp[0].ip, pc, 4) == 0);
    CHECK(!gw_confirm_due(&g, 1000, &idx));                             /* nothing new */
    CHECK(gw_arp(&g, 1000, ev1, pc, &idx) == GW_ARP_SPOOFER_SELF);
    CHECK(gw_arp(&g, 1001, ev1, other, &idx) == GW_ARP_SPOOFER_CAND);   /* a new candidate */
    CHECK(gw_confirm_due(&g, 1001, &idx));
    CHECK(!gw_confirm_done(&g, 0, other, false) && memcmp(g.sp[0].ip, pc, 4) == 0);   /* keeps the old IP */
    CHECK(!gw_confirm_done(&g, GW_MAX_SPOOFERS, pc, true) && !gw_confirm_done(NULL, 0, pc, true));

    /* Rate limit on new MACs (ARP is forgeable); then eviction of the least recently active. */
    gw_forget(&g);
    gw_set_baseline(&g, gwmac);
    int news = 0, dropped = 0;
    for (int i = 0; i < 10; i++) {
        const uint8_t m[6] = { 0xee, 0, 0, 0, 0, (uint8_t)i };
        const gw_arp_t r = gw_arp(&g, 2000, m, gw, &idx);
        news += r == GW_ARP_SPOOF_NEW;
        dropped += r == GW_ARP_SPOOF_DROPPED;
    }
    CHECK(news == GW_NEW_PER_MIN && dropped == 10 - GW_NEW_PER_MIN && g.dropped == (uint32_t)dropped);
    const uint8_t keep[6] = { 0xee, 0, 0, 0, 0, 0 };
    CHECK(gw_arp(&g, 2030, keep, gw, &idx) == GW_ARP_SPOOF && idx == 0);   /* known: not rate-limited */
    const uint8_t late[6] = { 0xee, 0, 0, 0, 0, 0x40 };
    CHECK(gw_arp(&g, 2060, late, gw, &idx) == GW_ARP_SPOOF_NEW && idx == 1);   /* slot 1 was least recent */
    for (size_t i = 0; i < GW_MAX_SPOOFERS; i++) CHECK(g.sp[i].used);

    /* Bad MACs are never spoofers. */
    const uint8_t mc[6] = { 0x01, 0, 0x5e, 0, 0, 1 }, z6[6] = { 0 };
    CHECK(gw_arp(&g, 3000, mc, gw, &idx) == GW_ARP_IGNORED && gw_arp(&g, 3000, z6, gw, &idx) == GW_ARP_IGNORED);
    CHECK(gw_arp(&g, 3000, ev1, zero, &idx) == GW_ARP_IGNORED);
    gw_set_baseline(&g, mc);                                            /* refused */
    CHECK(memcmp(g.gw_mac, gwmac, 6) == 0);

    /* Link loss keeps the baseline; a new gateway forgets it and the spoofers. */
    CHECK(!gw_set_net(&g, zero, zero, zero) && !g.has_net && g.has_baseline);
    CHECK(gw_arp(&g, 3001, ev1, gw, &idx) == GW_ARP_IGNORED);
    CHECK(!gw_set_net(&g, me, mask, gw) && g.has_baseline && g.sp[0].used);
    const uint8_t gw2[4] = { 192, 168, 1, 254 };
    CHECK(gw_set_net(&g, me, mask, gw2) && !g.has_baseline && !g.sp[0].used);

    /* Probe verdicts. */
    gw_probe_t p;
    gw_probe_start(&p, pc);
    CHECK(gw_probe_verdict(&p, NULL, NULL) == GW_PROBE_NONE);
    gw_probe_add(&p, ev1, other);                                       /* another IP: ignored */
    gw_probe_add(&p, mc, pc);                                           /* bad MAC: ignored */
    CHECK(p.n == 0);
    gw_probe_add(&p, ev1, pc);
    gw_probe_add(&p, ev1, pc);
    uint8_t got[6] = { 0 };
    CHECK(gw_probe_verdict(&p, NULL, got) == GW_PROBE_UNIQUE && memcmp(got, ev1, 6) == 0);
    CHECK(gw_probe_verdict(&p, ev1, NULL) == GW_PROBE_UNIQUE);
    CHECK(gw_probe_verdict(&p, gwmac, NULL) == GW_PROBE_OTHER);
    gw_probe_add(&p, gwmac, pc);
    CHECK(gw_probe_verdict(&p, ev1, NULL) == GW_PROBE_CONFLICT && gw_probe_verdict(&p, NULL, NULL) == GW_PROBE_CONFLICT);
    for (int i = 0; i < 10; i++) {
        const uint8_t m[6] = { 2, 0, 0, 0, 0, (uint8_t)i };
        gw_probe_add(&p, m, pc);
    }
    CHECK(p.n == GW_PROBE_MAX_MACS && p.more && gw_probe_verdict(&p, NULL, NULL) == GW_PROBE_CONFLICT);
    gw_probe_start(&p, zero);                                           /* no target: nothing counts */
    gw_probe_add(&p, ev1, zero);
    CHECK(gw_probe_verdict(&p, NULL, NULL) == GW_PROBE_NONE);
    CHECK(strcmp(gw_verdict_name(GW_PROBE_CONFLICT), "several MACs") == 0);
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: %s <intel.bin>\n", argv[0]);
        return 2;
    }
    FILE *f = fopen(argv[1], "rb");
    if (f == NULL) return 2;
    fseek(f, 0, SEEK_END);
    s_blob_len = (size_t)ftell(f);
    fseek(f, 0, SEEK_SET);
    s_blob = malloc(s_blob_len);
    if (s_blob == NULL || fread(s_blob, 1, s_blob_len, f) != s_blob_len) return 2;
    fclose(f);

    test_intel();
    test_dns_query();
    test_mdns();
    test_ptr();
    test_ssdp();
    test_nbstat();
    test_icmp();
    test_web();
    test_classify();
    test_suspects();
    test_ident_news();
    test_tcpfp();
    test_gateway();
    free(s_blob);
    printf("test_hostid: %d/%d checks passed\n", checks - fails, checks);
    return fails ? 1 : 0;
}
