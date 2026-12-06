#include "scanback.h"

#include <errno.h>
#include <inttypes.h>
#include <string.h>
#include "esp_attr.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "lanparse.h"
#include "lwip/sockets.h"
#include "webparse.h"

static const char *TAG = "scanback";

#define MAX_PAR          8
#define CONNECT_MS       1000
#define BANNER_MS        1500
#define BANNER_MAX       128
#define UDP_WINDOW_MS    1500     /* PTR, mDNS round 1, SSDP, NetBIOS answers */
#define MDNS_ROUND_MS    800      /* wait after an mDNS follow-up question */
#define PING_COUNT       5
#define PING_GAP_MS      200
#define PING_WAIT_MS     1000     /* after the last echo request */
#define HTTP_MS          3000
#define HTTP_MAX         8192
#define HTTP_RESERVE     8        /* packets set aside per HTTP request (SYN, ACK, GET, ACKs, RST) */
#define TCP_RESERVE      3        /* SYN, and ACK + RST if it is open */
#define POLL_MS          20

typedef struct {
    const scanback_cfg_t *cfg;
    const intel_t *in;
    ident_obs_t *o;
    int64_t t0, deadline;
    unsigned packets;
    uint8_t ip[4];
} ctx_t;

enum { SLOT_FREE = 0, SLOT_CONNECTING, SLOT_BANNER };

typedef struct {
    int fd;
    uint8_t state;
    uint16_t port;
    bool banner;
    int64_t until;
    size_t blen;
    uint8_t buf[BANNER_MAX];
} slot_t;

/* One scan at a time (scanback task only): big buffers live in PSRAM. */
EXT_RAM_BSS_ATTR static slot_t s_slots[MAX_PAR];
EXT_RAM_BSS_ATTR static uint8_t s_http[HTTP_MAX + 1];
EXT_RAM_BSS_ATTR static uint8_t s_udp[1500];

static int64_t now_us(void)
{
    return esp_timer_get_time();
}

static bool time_left(const ctx_t *c, int64_t ms)
{
    return now_us() + ms * 1000 <= c->deadline;
}

static bool can_spend(ctx_t *c, unsigned n)
{
    if (c->packets + n > c->cfg->max_packets) {
        c->o->budget_exhausted = true;
        return false;
    }
    return true;
}

static void spend(ctx_t *c, unsigned n)
{
    c->packets += n;
}

static void close_rst(int fd)
{
    const struct linger lg = { .l_onoff = 1, .l_linger = 0 };
    (void)setsockopt(fd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg));
    close(fd);
}

static bool nonblock(int fd)
{
    const int fl = fcntl(fd, F_GETFL, 0);
    return fl >= 0 && fcntl(fd, F_SETFL, fl | O_NONBLOCK) == 0;
}

static struct sockaddr_in addr(const uint8_t ip[4], uint16_t port)
{
    struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = htons(port) };
    memcpy(&sa.sin_addr.s_addr, ip, 4);
    return sa;
}

/* ---- TCP connect probes ------------------------------------------------------- */

/* lwIP reports an RST to our SYN as ERR_RST, i.e. ECONNRESET, not ECONNREFUSED. */
static int refused_or_timeout(int err)
{
    return (err == ECONNREFUSED || err == ECONNRESET) ? 0 : -1;
}

static void slot_close(ctx_t *c, slot_t *s, int state)
{
    if (s->banner && s->blen > 0) {
        /* First line only; matched against hints, then dropped (never stored). */
        size_t n = s->blen;
        const uint8_t *nl = memchr(s->buf, '\n', n);
        if (nl != NULL) n = (size_t)(nl - s->buf);
        if (n > 0 && s->buf[n - 1] == '\r') n--;
        char line[BANNER_MAX + 1];
        lan_text(line, sizeof(line), s->buf, n);
        (void)ident_obs_text(c->o, c->in, INTEL_SRC_BANNER, line, IDENT_G_TEXT, IDENT_EV_BANNER);
    }
    if (state != 2) ident_obs_port(c->o, s->port, state);   /* 2: already recorded as open */
    if (state > 0) spend(c, 2);                             /* our ACK and RST */
    close_rst(s->fd);
    memset(s, 0, sizeof(*s));
    s->fd = -1;
}

static bool slot_start(ctx_t *c, slot_t *s, const intel_port_t *p)
{
    const int fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (fd < 0) return false;
    if (!nonblock(fd)) {
        close(fd);
        return false;
    }
    struct sockaddr_in sa = addr(c->ip, p->port);
    spend(c, 1);
    const int rc = connect(fd, (struct sockaddr *)&sa, sizeof(sa));
    s->fd = fd;
    s->port = p->port;
    s->banner = (p->flags & INTEL_PORT_BANNER) != 0;
    s->blen = 0;
    s->state = SLOT_CONNECTING;
    s->until = now_us() + CONNECT_MS * 1000;
    if (rc == 0) {
        s->state = SLOT_BANNER;                      /* connected at once (unlikely) */
        ident_obs_port(c->o, s->port, 1);
        s->until = now_us() + BANNER_MS * 1000;
        if (!s->banner) slot_close(c, s, 2);
    } else if (errno != EINPROGRESS) {
        slot_close(c, s, refused_or_timeout(errno));
    }
    return true;
}

static void slot_writable(ctx_t *c, slot_t *s)
{
    int err = 0;
    socklen_t el = sizeof(err);
    if (getsockopt(s->fd, SOL_SOCKET, SO_ERROR, &err, &el) != 0) err = EIO;
    if (err != 0) {
        slot_close(c, s, refused_or_timeout(err));
        return;
    }
    ident_obs_port(c->o, s->port, 1);
    if (!s->banner) {
        slot_close(c, s, 2);
        return;
    }
    s->state = SLOT_BANNER;                          /* read what it volunteers; send nothing */
    s->until = now_us() + BANNER_MS * 1000;
}

static void slot_readable(ctx_t *c, slot_t *s)
{
    const ssize_t r = recv(s->fd, s->buf + s->blen, sizeof(s->buf) - s->blen, 0);
    if (r > 0) s->blen += (size_t)r;
    if (r <= 0 || s->blen >= sizeof(s->buf) || memchr(s->buf, '\n', s->blen) != NULL) slot_close(c, s, 2);
}

/* ---- UDP questions ---------------------------------------------------------------- */

typedef struct {
    int udp, raw;
    uint32_t dns[2];              /* gateway, DHCP DNS (network order; on our LAN) */
    size_t n_dns;
    uint16_t ptr_id, nb_id, mdns_id[3], ping_id;
    bool ptr_done;
    bool mdns_sent[3];
    bool mdns_answered[3];
    int64_t mdns_at[3];
    int64_t ping_sent_at[PING_COUNT];
    bool ping_got[PING_COUNT];
    int next_ping;
    int64_t ping_at;
    lan_ssdp_t ssdp;
} udp_t;

static bool send_udp(ctx_t *c, int fd, uint32_t to_ip, uint16_t port, const uint8_t *buf, size_t n)
{
    if (fd < 0 || n == 0 || !can_spend(c, 1)) return false;
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = to_ip };
    spend(c, 1);
    return sendto(fd, buf, n, 0, (struct sockaddr *)&to, sizeof(to)) == (ssize_t)n;
}

static uint32_t ip32(const uint8_t ip[4])
{
    uint32_t a;
    memcpy(&a, ip, 4);
    return a;
}

/* mDNS round r: 0 = reverse PTR + service list; 1 = instances of the services + device-info TXT;
 * 2 = TXT of instances still without one. */
static void mdns_round(ctx_t *c, udp_t *u, int r)
{
    lan_mdns_t *m = &c->o->mdns;
    const char *names[4];
    uint16_t types[4];
    size_t n = 0;
    char rev[32], devinfo[LAN_NAME_MAX + 32];
    if (r == 0) {
        if (lan_reverse_name(c->ip, rev, sizeof(rev)) == 0) return;
        names[n] = rev;
        types[n++] = LAN_TYPE_PTR;
        names[n] = "_services._dns-sd._udp.local";
        types[n++] = LAN_TYPE_PTR;
    } else if (r == 1) {
        static char svc[3][LAN_SERVICE_MAX + 8];
        for (uint8_t i = 0; i < m->n_services && n < 3; i++) {
            snprintf(svc[n], sizeof(svc[n]), "%s.local", m->services[i]);
            names[n] = svc[n];
            types[n] = LAN_TYPE_PTR;
            n++;
        }
        if (m->hostname[0] != '\0') {
            /* Apple devices: "<host>._device-info._tcp.local" TXT carries the model. */
            char host[LAN_NAME_MAX + 1];
            size_t hl = strlen(m->hostname);
            if (hl > 6 && strcmp(m->hostname + hl - 6, ".local") == 0) hl -= 6;
            memcpy(host, m->hostname, hl);
            host[hl] = '\0';
            snprintf(devinfo, sizeof(devinfo), "%s._device-info._tcp.local", host);
            names[n] = devinfo;
            types[n++] = LAN_TYPE_TXT;
        }
    } else {
        for (uint8_t i = 0; i < m->n_instances && n < 4; i++) {
            if (m->instance_txt[i]) continue;
            names[n] = m->instances[i];
            types[n++] = LAN_TYPE_TXT;
        }
    }
    u->mdns_sent[r] = true;                          /* once, even if there was nothing to ask */
    u->mdns_at[r] = now_us();
    if (n == 0) return;
    const size_t ql = lan_dns_query(u->mdns_id[r], names, types, n, s_udp, sizeof(s_udp));
    (void)send_udp(c, u->udp, ip32(c->ip), 5353, s_udp, ql);
}

static void on_udp(ctx_t *c, udp_t *u)
{
    for (int k = 0; k < 8; k++) {
        struct sockaddr_in from;
        socklen_t fl = sizeof(from);
        const ssize_t n = recvfrom(u->udp, s_udp, sizeof(s_udp), MSG_DONTWAIT, (struct sockaddr *)&from, &fl);
        if (n <= 0) return;
        const uint16_t sport = ntohs(from.sin_port);
        const uint32_t sip = from.sin_addr.s_addr;
        const size_t len = (size_t)n;
        if (sport == 53 && !u->ptr_done && (sip == u->dns[0] || sip == u->dns[1])) {
            char name[LAN_DNS_NAME_MAX + 1];
            if (lan_parse_ptr(s_udp, len, u->ptr_id, c->ip, name, sizeof(name))) {
                memcpy(c->o->ptr_name, name, sizeof(name));
                u->ptr_done = true;
            }
            continue;
        }
        if (sip != ip32(c->ip)) continue;           /* only the suspect itself */
        if (sport == 5353 && len >= 2) {
            const uint16_t id = (uint16_t)(s_udp[0] << 8 | s_udp[1]);
            for (int r = 0; r < 3; r++) {
                if (u->mdns_sent[r] && id == u->mdns_id[r] &&
                    lan_parse_mdns(s_udp, len, id, c->ip, &c->o->mdns)) {
                    u->mdns_answered[r] = true;
                    c->o->mdns_answered = true;
                }
            }
        } else if (sport == 1900) {
            lan_ssdp_t s;
            if (lan_parse_ssdp(s_udp, len, &s)) {
                c->o->ssdp_answered = true;
                if (u->ssdp.server[0] == '\0') memcpy(u->ssdp.server, s.server, sizeof(s.server));
                if (u->ssdp.location[0] == '\0') memcpy(u->ssdp.location, s.location, sizeof(s.location));
                if (s.location[0] != '\0' && web_location_other_host(s.location, c->ip)) {
                    c->o->location_mismatch = true;   /* recorded, never fetched */
                }
            }
        } else if (sport == 137) {
            char name[LAN_NETBIOS_MAX + 1];
            if (c->o->netbios[0] == '\0' && lan_parse_nbstat(s_udp, len, u->nb_id, name, sizeof(name))) {
                memcpy(c->o->netbios, name, sizeof(name));
            }
        }
    }
}

static void on_icmp(ctx_t *c, udp_t *u)
{
    for (int k = 0; k < 8; k++) {
        const ssize_t n = recv(u->raw, s_udp, sizeof(s_udp), MSG_DONTWAIT);
        if (n <= 0) return;
        uint16_t seq = 0;
        uint8_t ttl = 0;
        if (!lan_parse_icmp_reply(s_udp, (size_t)n, u->ping_id, c->ip, &seq, &ttl)) continue;
        if (seq >= PING_COUNT || seq >= (uint16_t)u->next_ping || u->ping_got[seq]) continue;
        u->ping_got[seq] = true;
        const int64_t rtt = (now_us() - u->ping_sent_at[seq]) / 1000;
        const uint16_t ms = (uint16_t)(rtt > 65535 ? 65535 : rtt < 0 ? 0 : rtt);
        ident_obs_t *o = c->o;
        if (o->ping_replies == 0 || ms < o->rtt_min_ms) o->rtt_min_ms = ms;
        if (o->ping_replies == 0 || ms > o->rtt_max_ms) o->rtt_max_ms = ms;
        o->ping_replies++;
        o->ttl = ttl;
    }
}

static void send_ping(ctx_t *c, udp_t *u)
{
    uint8_t pkt[LAN_ICMP_ECHO_LEN];
    const int seq = u->next_ping++;
    u->ping_at = now_us() + PING_GAP_MS * 1000;
    if (u->raw < 0 || !can_spend(c, 1)) {
        u->next_ping = PING_COUNT;
        return;
    }
    const size_t n = lan_icmp_echo(u->ping_id, (uint16_t)seq, pkt, sizeof(pkt));
    struct sockaddr_in to = addr(c->ip, 0);
    spend(c, 1);
    u->ping_sent_at[seq] = now_us();
    if (sendto(u->raw, pkt, n, 0, (struct sockaddr *)&to, sizeof(to)) == (ssize_t)n) c->o->ping_sent++;
}

/* Gateway, then the DHCP DNS server if it is a different host on our LAN (never outside it). */
static void dns_servers(udp_t *u)
{
    esp_netif_t *n = esp_netif_get_handle_from_ifkey("WIFI_STA_DEF");
    esp_netif_ip_info_t me;
    u->n_dns = 0;
    if (n == NULL || esp_netif_get_ip_info(n, &me) != ESP_OK || me.ip.addr == 0) return;
    const uint32_t mask = me.netmask.addr;
    if (me.gw.addr != 0 && (me.gw.addr & mask) == (me.ip.addr & mask)) u->dns[u->n_dns++] = me.gw.addr;
    esp_netif_dns_info_t d;
    if (esp_netif_get_dns_info(n, ESP_NETIF_DNS_MAIN, &d) == ESP_OK && d.ip.type == ESP_IPADDR_TYPE_V4) {
        const uint32_t a = d.ip.u_addr.ip4.addr;
        if (a != 0 && a != me.ip.addr && (a & mask) == (me.ip.addr & mask) && (u->n_dns == 0 || a != u->dns[0])) {
            u->dns[u->n_dns++] = a;
        }
    }
}

/* ---- phase 1: ping, UDP questions and port probes, all at once ----------------------- */

static void phase1(ctx_t *c, udp_t *u)
{
    uint8_t q[128];
    /* Reverse DNS at the gateway (not the suspect). */
    const size_t pl = lan_ptr_query(c->ip, u->ptr_id, q, sizeof(q));
    for (size_t i = 0; i < u->n_dns; i++) (void)send_udp(c, u->udp, u->dns[i], 53, q, pl);
    mdns_round(c, u, 0);
    const size_t sl = lan_ssdp_msearch(c->ip, s_udp, sizeof(s_udp));
    (void)send_udp(c, u->udp, ip32(c->ip), 1900, s_udp, sl);
    const size_t nl = lan_nbstat_query(u->nb_id, q, sizeof(q));
    (void)send_udp(c, u->udp, ip32(c->ip), 137, q, nl);
    u->ping_at = now_us();

    const unsigned par = c->cfg->parallel < 1 ? 1 : c->cfg->parallel > MAX_PAR ? MAX_PAR : c->cfg->parallel;
    for (size_t i = 0; i < MAX_PAR; i++) {
        memset(&s_slots[i], 0, sizeof(s_slots[i]));
        s_slots[i].fd = -1;
    }
    uint8_t next_port = 0;
    const uint8_t n_ports = c->in != NULL ? c->in->n_ports : 0;

    for (;;) {
        const int64_t t = now_us();
        if (t >= c->deadline) {
            c->o->budget_exhausted = true;
            break;
        }
        if (u->next_ping < PING_COUNT && t >= u->ping_at) send_ping(c, u);
        if (u->mdns_answered[0] && !u->mdns_sent[1]) mdns_round(c, u, 1);
        if (u->mdns_answered[1] && !u->mdns_sent[2]) mdns_round(c, u, 2);

        unsigned active = 0;
        for (size_t i = 0; i < MAX_PAR; i++) {
            slot_t *s = &s_slots[i];
            if (s->state != SLOT_FREE && t >= s->until) slot_close(c, s, s->state == SLOT_BANNER ? 2 : -1);
            if (s->state != SLOT_FREE) active++;
        }
        while (active < par && next_port < n_ports) {
            if (!can_spend(c, TCP_RESERVE) || !time_left(c, CONNECT_MS)) {
                next_port = n_ports;                 /* out of budget: the rest are not tried */
                break;
            }
            slot_t *s = NULL;
            for (size_t i = 0; i < MAX_PAR && s == NULL; i++) {
                if (s_slots[i].state == SLOT_FREE) s = &s_slots[i];
            }
            if (s == NULL || !slot_start(c, s, &c->in->ports[next_port])) break;   /* no socket: retry later */
            next_port++;
            if (s->state != SLOT_FREE) active++;
        }

        const bool ports_done = next_port >= n_ports && active == 0;
        const int64_t el = (t - c->t0) / 1000;
        bool udp_done = el >= UDP_WINDOW_MS;
        for (int r = 1; r < 3; r++) {
            if (u->mdns_sent[r] && (t - u->mdns_at[r]) / 1000 < MDNS_ROUND_MS) udp_done = false;
        }
        const bool all_pings = c->o->ping_replies >= c->o->ping_sent;
        const bool ping_done = u->next_ping >= PING_COUNT &&
                               (all_pings || (t - u->ping_at) / 1000 >= PING_WAIT_MS - PING_GAP_MS);
        if (ports_done && udp_done && ping_done) break;

        fd_set rd, wr;
        FD_ZERO(&rd);
        FD_ZERO(&wr);
        int maxfd = -1;
        if (u->udp >= 0) {
            FD_SET(u->udp, &rd);
            maxfd = u->udp;
        }
        if (u->raw >= 0) {
            FD_SET(u->raw, &rd);
            if (u->raw > maxfd) maxfd = u->raw;
        }
        for (size_t i = 0; i < MAX_PAR; i++) {
            const slot_t *s = &s_slots[i];
            if (s->state == SLOT_CONNECTING) FD_SET(s->fd, &wr);
            else if (s->state == SLOT_BANNER) FD_SET(s->fd, &rd);
            else continue;
            if (s->fd > maxfd) maxfd = s->fd;
        }
        struct timeval tv = { .tv_sec = 0, .tv_usec = POLL_MS * 1000 };
        const int n = maxfd >= 0 ? select(maxfd + 1, &rd, &wr, NULL, &tv) : 0;
        if (maxfd < 0) vTaskDelay(pdMS_TO_TICKS(POLL_MS));
        if (n <= 0) continue;
        if (u->udp >= 0 && FD_ISSET(u->udp, &rd)) on_udp(c, u);
        if (u->raw >= 0 && FD_ISSET(u->raw, &rd)) on_icmp(c, u);
        for (size_t i = 0; i < MAX_PAR; i++) {
            slot_t *s = &s_slots[i];
            if (s->state == SLOT_CONNECTING && FD_ISSET(s->fd, &wr)) slot_writable(c, s);
            else if (s->state == SLOT_BANNER && FD_ISSET(s->fd, &rd)) slot_readable(c, s);
        }
    }
    for (size_t i = 0; i < MAX_PAR; i++) {          /* deadline: close what is still open */
        slot_t *s = &s_slots[i];
        if (s->state != SLOT_FREE) slot_close(c, s, s->state == SLOT_BANNER ? 2 : -1);
    }
}

/* ---- phase 2: one read-only GET per open port ---------------------------------------- */

/* GET path from the suspect's port; returns bytes received (into s_http), -1 on failure. */
static int http_get(ctx_t *c, uint16_t port, const char *path)
{
    if (!can_spend(c, HTTP_RESERVE) || !time_left(c, 300)) return -1;
    const int fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (fd < 0) return -1;
    if (!nonblock(fd)) {
        close(fd);
        return -1;
    }
    struct sockaddr_in sa = addr(c->ip, port);
    spend(c, 1);
    int rc = connect(fd, (struct sockaddr *)&sa, sizeof(sa));
    if (rc != 0 && errno == EINPROGRESS) {
        fd_set wr;
        FD_ZERO(&wr);
        FD_SET(fd, &wr);
        int64_t left = (c->deadline - now_us()) / 1000;
        if (left > CONNECT_MS) left = CONNECT_MS;
        struct timeval tv = { .tv_sec = 0, .tv_usec = (suseconds_t)(left > 0 ? left * 1000 : 0) };
        rc = -1;
        if (select(fd + 1, NULL, &wr, NULL, &tv) == 1) {
            int err = 0;
            socklen_t el = sizeof(err);
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el) == 0 && err == 0) rc = 0;
        }
    }
    if (rc != 0) {
        close_rst(fd);
        return -1;
    }
    char req[WEB_PATH_MAX + 96];
    const int ql = snprintf(req, sizeof(req), "GET %s HTTP/1.1\r\nHost: %u.%u.%u.%u:%u\r\nAccept: */*\r\n"
                            "Connection: close\r\n\r\n", path, c->ip[0], c->ip[1], c->ip[2], c->ip[3], port);
    spend(c, 2);                                     /* handshake ACK + request */
    if (ql <= 0 || (size_t)ql >= sizeof(req) || send(fd, req, (size_t)ql, 0) != ql) {
        close_rst(fd);
        spend(c, 1);
        return -1;
    }
    size_t got = 0;
    int64_t until = now_us() + HTTP_MS * 1000;
    if (until > c->deadline) until = c->deadline;
    while (got < HTTP_MAX) {
        const int64_t left = until - now_us();
        if (left <= 0) break;
        fd_set rd;
        FD_ZERO(&rd);
        FD_SET(fd, &rd);
        struct timeval tv = { .tv_sec = (time_t)(left / 1000000), .tv_usec = (suseconds_t)(left % 1000000) };
        if (select(fd + 1, &rd, NULL, NULL, &tv) != 1) break;      /* timeout: keep what came (slow drip) */
        const ssize_t r = recv(fd, s_http + got, HTTP_MAX - got, 0);
        if (r <= 0) break;
        got += (size_t)r;
    }
    close_rst(fd);
    spend(c, 1 + (unsigned)(got / 2920));            /* our ACKs, RST */
    return (int)got;
}

static bool fetch(ctx_t *c, uint16_t port, const char *path, web_resp_t *resp)
{
    const int n = http_get(c, port, path);
    if (n <= 0) return false;
    return web_parse_response(s_http, (size_t)n, resp) && resp->status == 200;
}

static void upnp_description(ctx_t *c, const char *location)
{
    uint16_t port = 0;
    char path[WEB_PATH_MAX + 1];
    web_resp_t r;
    if (!web_location_ok(location, c->ip, &port, path, sizeof(path)) || !fetch(c, port, path, &r)) return;
    const uint8_t *b = s_http + r.body_off;
    ident_obs_t *o = c->o;
    /* Allow-listed fields only (never serialNumber, UDN, MACs). */
    bool any = web_xml_value(b, r.body_len, "manufacturer", o->xml_manufacturer, sizeof(o->xml_manufacturer));
    any |= web_xml_value(b, r.body_len, "modelName", o->xml_model, sizeof(o->xml_model));
    any |= web_xml_value(b, r.body_len, "friendlyName", o->xml_friendly, sizeof(o->xml_friendly));
    any |= web_xml_value(b, r.body_len, "deviceType", o->xml_type, sizeof(o->xml_type));
    o->xml_ok = any;
}

static void device_api(ctx_t *c, const intel_probe_t *p)
{
    web_resp_t r;
    if (!fetch(c, p->port, p->path, &r)) return;
    const uint8_t *b = s_http + r.body_off;
    ident_obs_t *o = c->o;
    char vendor[IDENT_VENDOR_MAX + 1] = "", model[IDENT_MODEL_MAX + 1] = "", friendly[IDENT_NAME_MAX + 1] = "";
    char text[IDENT_MODEL_MAX + 1];
    bool ok = true, any = false;
    for (uint8_t i = 0; i < p->n_fields; i++) {
        const intel_probe_field_t *f = &p->fields[i];
        const bool got = p->format == INTEL_FMT_JSON ? web_json_value(b, r.body_len, f->key, text, sizeof(text))
                                                     : web_xml_value(b, r.body_len, f->key, text, sizeof(text));
        if (!got) {
            if (f->target == INTEL_FIELD_REQUIRE) ok = false;
            continue;
        }
        any = true;
        switch (f->target) {
        case INTEL_FIELD_VENDOR: lan_text(vendor, sizeof(vendor), (const uint8_t *)text, strlen(text)); break;
        case INTEL_FIELD_MODEL: lan_text(model, sizeof(model), (const uint8_t *)text, strlen(text)); break;
        case INTEL_FIELD_FRIENDLY: lan_text(friendly, sizeof(friendly), (const uint8_t *)text, strlen(text)); break;
        case INTEL_FIELD_DEVICE_TYPE:
            (void)ident_obs_text(o, c->in, INTEL_SRC_DEVICE_TYPE, text, IDENT_G_API, IDENT_EV_COUNT_);
            break;
        case INTEL_FIELD_OS_TEXT:
            (void)ident_obs_text(o, c->in, INTEL_SRC_OS_TEXT, text, IDENT_G_API, IDENT_EV_COUNT_);
            break;
        default: break;                              /* REQUIRE: value discarded */
        }
    }
    if (!ok || !any) return;
    if (o->api == NULL) o->api = p;
    if (o->api_vendor[0] == '\0') memcpy(o->api_vendor, vendor, sizeof(vendor));
    if (o->api_model[0] == '\0') memcpy(o->api_model, model, sizeof(model));
    if (o->api_friendly[0] == '\0') memcpy(o->api_friendly, friendly, sizeof(friendly));
}

static void http_root(ctx_t *c, uint16_t port)
{
    web_resp_t r;
    const int n = http_get(c, port, "/");
    if (n <= 0 || !web_parse_response(s_http, (size_t)n, &r)) return;
    /* Server header and title: matched against hints, then dropped. */
    (void)ident_obs_text(c->o, c->in, INTEL_SRC_HTTP_SERVER, r.server, IDENT_G_TEXT, IDENT_EV_HTTP);
    char title[IDENT_NAME_MAX + 1];
    if (web_html_title(s_http + r.body_off, r.body_len, title, sizeof(title))) {
        (void)ident_obs_text(c->o, c->in, INTEL_SRC_HTTP_TITLE, title, IDENT_G_TEXT, IDENT_EV_HTTP);
    }
}

static bool is_open(const ident_obs_t *o, uint16_t port)
{
    for (uint8_t i = 0; i < o->n_open && i < INTEL_MAX_PORTS; i++) {
        if (o->open[i] == port) return true;
    }
    return false;
}

static void phase2(ctx_t *c, const char *location)
{
    ident_obs_t *o = c->o;
    if (location[0] != '\0') upnp_description(c, location);
    for (uint8_t i = 0; c->in != NULL && i < c->in->n_probes; i++) {
        if (is_open(o, c->in->probes[i].port)) device_api(c, &c->in->probes[i]);
    }
    for (uint8_t i = 0; c->in != NULL && i < c->in->n_ports; i++) {
        const intel_port_t *p = &c->in->ports[i];
        if ((p->flags & INTEL_PORT_HTTP) && is_open(o, p->port)) http_root(c, p->port);
    }
}

/* ---- public ---------------------------------------------------------------------------- */

void scanback_run(const scanback_cfg_t *cfg, const intel_t *in, ident_obs_t *obs)
{
    if (cfg == NULL || obs == NULL) return;
    ctx_t c = { .cfg = cfg, .in = in, .o = obs, .t0 = now_us() };
    c.deadline = c.t0 + (int64_t)cfg->max_ms * 1000;
    memcpy(c.ip, cfg->ip, 4);

    static udp_t u;
    memset(&u, 0, sizeof(u));
    u.ptr_id = (uint16_t)esp_random();
    u.nb_id = (uint16_t)esp_random();
    for (int r = 0; r < 3; r++) u.mdns_id[r] = (uint16_t)esp_random();
    u.ping_id = (uint16_t)esp_random();
    dns_servers(&u);

    u.udp = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    u.raw = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    if (u.udp >= 0) {
        struct sockaddr_in any = { .sin_family = AF_INET, .sin_port = 0, .sin_addr.s_addr = htonl(INADDR_ANY) };
        if (bind(u.udp, (struct sockaddr *)&any, sizeof(any)) != 0 || !nonblock(u.udp)) {
            close(u.udp);
            u.udp = -1;
        }
    }
    if (u.raw >= 0 && !nonblock(u.raw)) {
        close(u.raw);
        u.raw = -1;
    }
    if (u.udp < 0) ESP_LOGW(TAG, "no UDP socket: PTR, mDNS, SSDP and NetBIOS skipped");
    if (u.raw < 0) ESP_LOGW(TAG, "no raw ICMP socket: ping skipped");

    phase1(&c, &u);
    if (u.udp >= 0) close(u.udp);
    if (u.raw >= 0) close(u.raw);

    memcpy(obs->ssdp_server, u.ssdp.server, sizeof(obs->ssdp_server));
    phase2(&c, u.ssdp.location);

    const int64_t ms = (now_us() - c.t0) / 1000;
    obs->duration_ms = (uint16_t)(ms > 65535 ? 65535 : ms);
    obs->packets = (uint8_t)(c.packets > 255 ? 255 : c.packets);
}
