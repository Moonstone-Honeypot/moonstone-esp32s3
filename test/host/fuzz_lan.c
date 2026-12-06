/*
 * Fuzz everything a scan-back suspect can send us (D-24): mDNS, SSDP,
 * NetBIOS, ICMP and PTR answers, HTTP responses (head, chunked body,
 * <title>, XML fields, JSON paths), LOCATION URLs, SYN options, and the
 * classifier and suspects table they feed.
 *
 *   clang:  libFuzzer entry point (LLVMFuzzerTestOneInput)
 *   gcc:    make fuzz-smoke (FUZZ_STANDALONE: random + mutated seeds)
 *
 * Input: byte 0 selects the parser, the rest is the payload.
 * Invariants: every output string is NUL-terminated printable ASCII, every
 * offset stays inside the input, the JSON never overflows its buffer.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "gateway_core.h"
#include "hostid_core.h"
#include "ident_core.h"
#include "lanparse.h"
#include "tcpfp.h"
#include "webparse.h"

#define INVARIANT(c) do { if (!(c)) { fprintf(stderr, "INVARIANT FAILED %s:%d: %s\n", __FILE__, __LINE__, #c); abort(); } } while (0)

static hostid_table_t g_t;
static gw_watch_t g_gw;
static gw_probe_t g_probe;
static uint32_t g_now;
static ident_obs_t g_o;
static detect_ident_t g_d;
static char g_json[1024];

static void ok_str(const char *s, size_t cap)
{
    size_t n = 0;
    while (n < cap && s[n]) {
        INVARIANT(s[n] >= 0x20 && s[n] <= 0x7E);
        n++;
    }
    INVARIANT(n < cap);
}

static const uint8_t IP[4] = { 192, 168, 1, 71 };

static void fuzz_mdns(const uint8_t *d, size_t n)
{
    const uint16_t id = (uint16_t)(n >= 2 ? (d[0] << 8 | d[1]) : 0);
    lan_mdns_t m;
    lan_mdns_init(&m);
    (void)lan_parse_mdns(d, n, id, IP, &m);
    (void)lan_parse_mdns(d, n, id, IP, &m);           /* merging twice stays bounded */
    ok_str(m.hostname, sizeof(m.hostname));
    ok_str(m.model, sizeof(m.model));
    ok_str(m.friendly, sizeof(m.friendly));
    INVARIANT(m.n_services <= LAN_MAX_SERVICES && m.n_instances <= LAN_MAX_INSTANCES);
    for (uint8_t i = 0; i < m.n_services; i++) ok_str(m.services[i], sizeof(m.services[i]));
    for (uint8_t i = 0; i < m.n_instances; i++) ok_str(m.instances[i], sizeof(m.instances[i]));
    /* Our follow-up question built from the answer must be well-formed or refused. */
    const char *names[2] = { m.instances[0], m.hostname[0] ? m.hostname : "x.local" };
    const uint16_t types[2] = { LAN_TYPE_TXT, LAN_TYPE_A };
    uint8_t q[512];
    const size_t ql = lan_dns_query(1, names, types, m.n_instances ? 2 : 1, q, sizeof(q));
    INVARIANT(ql <= sizeof(q));
    g_o.mdns = m;
    g_o.mdns_answered = true;
}

static void fuzz_text(const uint8_t *d, size_t n, uint8_t ctl)
{
    char s[256];
    lan_text(s, sizeof(s), d, n);
    lan_ssdp_t ssdp;
    if (lan_parse_ssdp(d, n, &ssdp)) {
        ok_str(ssdp.server, sizeof(ssdp.server));
        ok_str(ssdp.st, sizeof(ssdp.st));
        ok_str(ssdp.location, sizeof(ssdp.location));
        uint16_t port = 0;
        char path[WEB_PATH_MAX + 1];
        if (web_location_ok(ssdp.location, IP, &port, path, sizeof(path))) {
            INVARIANT(port > 0 && path[0] == '/' && strlen(path) <= WEB_PATH_MAX);
            ok_str(path, sizeof(path));
        }
        g_o.location_mismatch |= web_location_other_host(ssdp.location, IP);
        memcpy(g_o.ssdp_server, ssdp.server, sizeof(g_o.ssdp_server));
    }
    uint16_t port = 0;
    char path[WEB_PATH_MAX + 1];
    if (web_location_ok(s, IP, &port, path, sizeof(path))) ok_str(path, sizeof(path));
    (void)ident_obs_text(&g_o, NULL, (uint8_t)(ctl % INTEL_SRC_COUNT_), s, IDENT_G_TEXT, IDENT_EV_BANNER);
}

static void fuzz_http(const uint8_t *d, size_t n)
{
    static uint8_t buf[8193];
    if (n > 8192) n = 8192;
    memcpy(buf, d, n);
    web_resp_t r;
    if (web_parse_response(buf, n, &r)) {
        INVARIANT(r.body_off <= n && r.body_len <= n - r.body_off);
        ok_str(r.server, sizeof(r.server));
        d = buf + r.body_off;
        n = r.body_len;
    }
    char out[64];
    if (web_html_title(d, n, out, sizeof(out))) ok_str(out, sizeof(out));
    static const char *const xml_keys[] = { "modelName", "friendlyName", "MediaContainer@machineIdentifier", "a@b", "x" };
    for (size_t i = 0; i < sizeof(xml_keys) / sizeof(xml_keys[0]); i++) {
        if (web_xml_value(d, n, xml_keys[i], out, sizeof(out))) ok_str(out, sizeof(out));
    }
    static const char *const json_keys[] = { "device.modelName", "name", "a.b.c.d.e", "x" };
    for (size_t i = 0; i < sizeof(json_keys) / sizeof(json_keys[0]); i++) {
        if (web_json_value(d, n, json_keys[i], out, sizeof(out))) ok_str(out, sizeof(out));
    }
}

static void fuzz_small(const uint8_t *d, size_t n, uint8_t ctl)
{
    const uint16_t id = (uint16_t)(n >= 2 ? (d[0] << 8 | d[1]) : 0);
    char name[LAN_DNS_NAME_MAX + 1];
    if (lan_parse_ptr(d, n, id, IP, name, sizeof(name))) ok_str(name, sizeof(name));
    char nb[LAN_NETBIOS_MAX + 1];
    if (lan_parse_nbstat(d, n, id, nb, sizeof(nb))) ok_str(nb, sizeof(nb));
    uint16_t seq = 0;
    uint8_t ttl = 0;
    if (lan_parse_icmp_reply(d, n, id, n >= 16 ? d + 12 : IP, &seq, &ttl)) {
        g_o.ttl = ttl;
        g_o.ping_replies++;
        g_o.ping_sent++;
        g_o.rtt_min_ms = (uint16_t)(ctl * 3);
        g_o.rtt_max_ms = (uint16_t)(ctl * 7);
    }
    tcpfp_raw_t raw = { .ttl = ctl, .win = (uint16_t)n, .optlen = (uint8_t)(n < TCPFP_OPTS_MAX ? n : TCPFP_OPTS_MAX) };
    memcpy(raw.opts, d, raw.optlen);
    tcpfp_t fp;
    tcpfp_describe(&raw, &fp);
    ok_str(fp.layout, sizeof(fp.layout));
    ok_str(fp.sig, sizeof(fp.sig));
    /* Suspects table: SYNs, alerts, ARP, presence. */
    g_now += 1 + (ctl >> 4);
    const uint8_t ip[4] = { 192, 168, 1, (uint8_t)(1 + (ctl & 0x1F)) };
    const uint8_t mac[6] = { 0x02, 0x11, 0x22, 0x33, 0x44, (uint8_t)(ctl & 0x07) };
    switch (ctl & 3) {
    case 0: hostid_core_syn(&g_t, g_now, ip, ctl, n ? (const char *)fp.sig : NULL); break;
    case 1: {
        hostid_suspect_t *s = hostid_core_alert(&g_t, g_now, ip, (ctl & 4) ? mac : NULL, id, ctl & 8);
        if (s != NULL && hostid_core_scan_due(s, g_now, 30)) hostid_core_scan_started(s, g_now, ctl & 16);
        break;
    }
    case 2: (void)hostid_core_arp(&g_t, g_now, mac, ip); break;
    default: {
        size_t idx[HOSTID_MAX_SUSPECTS], ch[HOSTID_MAX_WATCHED];
        const size_t k = hostid_core_followups(&g_t, g_now, 30, idx, HOSTID_MAX_SUSPECTS);
        hostid_core_activity(&g_t, g_now, ip);
        const size_t r = hostid_core_ready(&g_t, g_now, ctl & 0x20 ? 0 : 30, 300, idx, HOSTID_MAX_SUSPECTS);
        for (size_t i = 0; i < r; i++) INVARIANT(idx[i] < HOSTID_MAX_SUSPECTS && g_t.s[idx[i]].queued);
        for (size_t i = 0; i < r && (ctl & 0x40); i++) hostid_core_scan_started(&g_t.s[idx[i]], g_now, true);
        (void)k;
        (void)hostid_core_presence(&g_t, g_now, ch, HOSTID_MAX_WATCHED);
        break;
    }
    }
    jw_t w = { .buf = g_json, .cap = sizeof(g_json) };
    hostid_core_presence_json(&w, &g_t, ip, mac, g_now);
    INVARIANT(!w.overflow);

    /* Gateway watch (S3.2): ARP sender MAC + IP straight from the input. */
    if (n >= 10) {
        const uint8_t me[4] = { 192, 168, 1, 77 }, mask[4] = { 255, 255, 255, (uint8_t)(ctl & 0x80 ? 0 : 128) };
        const uint8_t gw[4] = { 192, 168, 1, (uint8_t)(ctl & 0x40 ? 1 : 254) };
        (void)gw_set_net(&g_gw, me, mask, gw);
        if (!g_gw.has_baseline && (ctl & 0x20)) gw_set_baseline(&g_gw, d + 4);
        size_t k = GW_MAX_SPOOFERS;
        const uint8_t *sip = (ctl & 8) ? gw : d;              /* often claims the gateway */
        const gw_arp_t r = gw_arp(&g_gw, g_now, d + 4, sip, &k);
        if (r >= GW_ARP_SPOOF_NEW && r != GW_ARP_SPOOF_DROPPED) INVARIANT(k < GW_MAX_SPOOFERS && g_gw.sp[k].used);
        if (r == GW_ARP_SPOOF_NEW || r == GW_ARP_SPOOF) INVARIANT(!g_gw.has_baseline || memcmp(g_gw.gw_mac, d + 4, 6) != 0);
        if (gw_confirm_due(&g_gw, g_now, &k)) {
            INVARIANT(k < GW_MAX_SPOOFERS && g_gw.sp[k].has_cand && gw_on_lan(&g_gw, g_gw.sp[k].cand_ip));
            (void)gw_confirm_done(&g_gw, k, g_gw.sp[k].cand_ip, ctl & 2);
        }
        if (ctl & 4) gw_probe_start(&g_probe, d);
        gw_probe_add(&g_probe, d + 4, sip);
        INVARIANT(g_probe.n <= GW_PROBE_MAX_MACS);
        const gw_verdict_t v = gw_probe_verdict(&g_probe, (ctl & 1) ? d + 4 : NULL, NULL);
        INVARIANT(v <= GW_PROBE_CONFLICT);
        if (ctl == 0xFF) gw_forget(&g_gw);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1) return 0;
    const uint8_t ctl = data[0];
    data++;
    size--;
    if (g_now == 0) {
        hostid_core_init(&g_t);
        gw_init(&g_gw);
        ident_obs_init(&g_o);
        g_now = 1;
    }
    switch (ctl & 3) {
    case 0: fuzz_mdns(data, size); break;
    case 1: fuzz_text(data, size, ctl); break;
    case 2: fuzz_http(data, size); break;
    default: fuzz_small(data, size, ctl); break;
    }
    /* Whatever arrived, classification stays bounded and printable. */
    if ((ctl & 0x1C) == 0) {
        for (size_t i = 0; i + 1 < size && i < 40; i += 2) ident_obs_port(&g_o, (uint16_t)(data[i] << 8 | data[i + 1]), (int)(data[i] % 3) - 1);
        g_o.has_mac = size >= 6;
        if (size >= 6) memcpy(g_o.mac, data, 6);
        ident_classify(&g_o, NULL, g_now, &g_d);
        ok_str(g_d.vendor, sizeof(g_d.vendor));
        ok_str(g_d.model, sizeof(g_d.model));
        ok_str(g_d.friendly, sizeof(g_d.friendly));
        INVARIANT(g_d.n_open <= IDENT_MAX_OPEN && g_d.device_class <= IDENT_CLASS_MAX_ && g_d.os_class <= IDENT_OS_MAX_);
        ident_obs_init(&g_o);
    }
    return 0;
}

#ifdef FUZZ_STANDALONE
static size_t seed(uint8_t *b, int which)
{
    switch (which) {
    case 0: {   /* mDNS answer: reverse PTR, services, TXT, compression */
        const uint8_t m[] = { 0, 0x12, 0x34, 0x84, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0,
                              2, '7', '1', 1, '1', 3, '1', '6', '8', 3, '1', '9', '2', 7, 'i', 'n', '-', 'a', 'd', 'd', 'r',
                              4, 'a', 'r', 'p', 'a', 0, 0, 12, 0, 1, 0, 0, 0, 120, 0, 8, 2, 't', 'v', 5, 'l', 'o', 'c', 'a',
                              'l', 0,
                              0xC0, 12, 0, 16, 0, 1, 0, 0, 0, 120, 0, 7, 6, 'm', 'd', '=', 'a', 'b', 'c',
                              0xC0, 54, 0, 28, 0, 1, 0, 0, 0, 120, 0, 16, 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 2, 1, 2, 0xff,
                              0xfe, 3, 4, 5 };
        memcpy(b, m, sizeof(m));
        return sizeof(m);
    }
    case 1: {   /* SSDP answer */
        const char *s = "\x01HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.71:9197/dmr\r\nSERVER: Tizen UPnP\r\n"
                        "ST: upnp:rootdevice\r\n\r\n";
        memcpy(b, s, strlen(s));
        return strlen(s);
    }
    case 2: {   /* HTTP: chunked XML + JSON */
        const char *s = "\x02HTTP/1.1 200 OK\r\nServer: x\r\nTransfer-Encoding: chunked\r\n\r\n"
                        "30\r\n<root><modelName>A&amp;B</modelName><title>t</title>\r\n"
                        "20\r\n{\"device\":{\"modelName\":\"x\\u0041\"}}\r\n0\r\n\r\n";
        memcpy(b, s, strlen(s));
        return strlen(s);
    }
    default: {  /* ICMP echo reply with IP header */
        const uint8_t r[] = { 3, 0x45, 0, 0, 44, 0, 0, 0, 0, 64, 1, 0, 0, 192, 168, 1, 71, 192, 168, 1, 2,
                              0, 0, 0, 0, 0x45, 0, 0, 1 };
        memcpy(b, r, sizeof(r));
        return sizeof(r);
    }
    }
}

int main(int argc, char **argv)
{
    const long iters = (argc > 1) ? strtol(argv[1], NULL, 10) : 1000000;
    static uint8_t buf[9000];
    srand(3);
    for (long it = 0; it < iters; it++) {
        size_t len;
        if (it % 4 == 0) {
            len = (size_t)rand() % 1600;
            for (size_t i = 0; i < len; i++) buf[i] = (uint8_t)rand();
        } else {
            len = seed(buf, (int)(it % 4));
            const int muts = 1 + rand() % 8;
            for (int k = 0; k < muts; k++) {
                const size_t at = (size_t)rand() % (len + 1);
                switch (rand() % 4) {
                case 0: if (at < len) buf[at] = (uint8_t)rand(); break;
                case 1: len = at; break;                                   /* truncate */
                case 2: if (at < len) buf[at] = (uint8_t)"<>&\"'{}[]:,.@\\\r\n0"[rand() % 18]; break;
                default: if (len < sizeof(buf)) buf[len++] = (uint8_t)rand(); break;
                }
            }
            if (len > 0 && rand() % 2) buf[0] = (uint8_t)((buf[0] & ~3u) | (unsigned)(it % 4));
        }
        LLVMFuzzerTestOneInput(buf, len);
    }
    printf("fuzz_lan (standalone): %ld inputs, no invariant failures\n", iters);
    return 0;
}
#endif
