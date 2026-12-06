#include "ident_core.h"

#include <string.h>
#include "tcpfp.h"

void ident_obs_init(ident_obs_t *o)
{
    if (o == NULL) return;
    memset(o, 0, sizeof(*o));
    lan_mdns_init(&o->mdns);
}

static void add_sugg(ident_obs_t *o, uint8_t cls, uint8_t os, uint8_t strength, uint8_t group, const char *vendor)
{
    if (o->n_sugg >= IDENT_MAX_SUGG) return;
    if (strength == 0 && (vendor == NULL || vendor[0] == '\0')) return;
    o->sugg[o->n_sugg++] = (ident_sugg_t){ .cls = cls, .os = os, .strength = strength, .group = group,
                                           .vendor = (vendor != NULL && vendor[0] != '\0') ? vendor : NULL };
}

static void add_hint(ident_obs_t *o, const intel_hint_t *h, uint8_t group)
{
    if (h != NULL) add_sugg(o, h->cls, h->os, h->strength, group, h->vendor);
}

const intel_hint_t *ident_obs_text(ident_obs_t *o, const intel_t *in, uint8_t source, const char *text,
                                   uint8_t group, uint8_t ev)
{
    if (o == NULL || text == NULL || text[0] == '\0') return NULL;
    const intel_hint_t *h = intel_hint_for(in, source, text, strlen(text));
    if (h == NULL) return NULL;
    add_hint(o, h, group);
    if (ev < IDENT_EV_COUNT_) o->evidence |= 1u << ev;
    return h;
}

void ident_obs_port(ident_obs_t *o, uint16_t port, int state)
{
    if (o == NULL) return;
    if (o->n_ports < UINT8_MAX) o->n_ports++;
    if (state > 0) {
        if (o->n_open < INTEL_MAX_PORTS) o->open[o->n_open++] = port;
    } else if (state == 0) {
        if (o->n_refused < UINT8_MAX) o->n_refused++;
    } else {
        if (o->n_timeout < UINT8_MAX) o->n_timeout++;
    }
}

/* Copy a NUL-terminated string, sanitised and truncated to cap. */
static void cpy(char *dst, size_t cap, const char *src)
{
    if (src == NULL || cap == 0) return;
    size_t n = 0;
    while (n < cap && src[n] != '\0') n++;
    lan_text(dst, cap, (const uint8_t *)src, n);
}

/* "name.local" -> "name" (into a fresh buffer). */
static void strip_local(char *dst, size_t cap, const char *src)
{
    size_t n = strlen(src);
    if (n > 6 && strcmp(src + n - 6, ".local") == 0) n -= 6;
    if (n >= cap) n = cap - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

/* Best suggestion: highest strength, then lowest group, then first. pick: 0 class, 1 os, 2 vendor. */
static const ident_sugg_t *best(const ident_sugg_t *s, size_t n, int pick)
{
    const ident_sugg_t *b = NULL;
    for (size_t i = 0; i < n; i++) {
        const ident_sugg_t *x = &s[i];
        if (pick == 0 && x->cls == IDENT_CLASS_UNKNOWN) continue;
        if (pick == 1 && x->os == IDENT_OS_UNKNOWN) continue;
        if (pick == 2 && x->vendor == NULL) continue;
        const uint8_t st = pick == 2 && x->strength == 0 ? 2 : x->strength;   /* a bare vendor hint: medium */
        const uint8_t bst = b == NULL ? 0 : (pick == 2 && b->strength == 0 ? 2 : b->strength);
        if (b == NULL || st > bst || (st == bst && x->group < b->group)) b = x;
    }
    return b;
}

void ident_classify(const ident_obs_t *obs, const intel_t *in, uint32_t now_s, detect_ident_t *out)
{
    if (obs == NULL || out == NULL) return;
    memset(out, 0, sizeof(*out));
    /* Work on a copy: suggestions are added while classifying. */
    static ident_obs_t o;           /* ~2 KB: not on a task stack; one scan at a time */
    o = *obs;
    uint32_t ev = o.evidence;
    uint16_t fl = 0;

    /* 1. MAC: vendor, VM prefix, private (locally administered) address. */
    const intel_vendor_t *v = o.has_mac ? intel_vendor_for(in, o.mac) : NULL;
    if (v != NULL) {
        ev |= 1u << IDENT_EV_OUI;
        add_sugg(&o, v->cls, IDENT_OS_UNKNOWN, v->cls != IDENT_CLASS_UNKNOWN ? IDENT_CONF_MEDIUM : 0,
                 IDENT_G_MAC, v->name);
        if (v->cls == IDENT_CLASS_VM) {
            ev |= 1u << IDENT_EV_MAC_VM;
            fl |= 1u << IDENT_FL_VM;
        }
    }
    if (o.has_mac && intel_mac_randomised(o.mac) && !(ev & (1u << IDENT_EV_MAC_VM))) {
        ev |= 1u << IDENT_EV_PRIVATE_MAC;
        fl |= 1u << IDENT_FL_PRIVATE_MAC;
    }

    /* 2. SYN fingerprint of the attack. */
    if (o.has_syn) {
        ev |= 1u << IDENT_EV_SYN;
        out->syn_os = o.syn_os;
        cpy(out->syn_label, sizeof(out->syn_label), o.syn_label);
        add_sugg(&o, IDENT_CLASS_UNKNOWN, o.syn_os, o.syn_os ? IDENT_CONF_MEDIUM : 0, IDENT_G_SYN, NULL);
    }

    /* 3. Ping: TTL class, Wi-Fi power save. */
    out->ping_sent = o.ping_sent;
    out->ping_replies = o.ping_replies;
    if (o.ping_replies > 0) {
        out->ttl = o.ttl;
        out->rtt_min_ms = o.rtt_min_ms;
        out->rtt_max_ms = o.rtt_max_ms;
        switch (tcpfp_ittl(o.ttl)) {
        case 64:
            ev |= 1u << IDENT_EV_TTL64;
            add_sugg(&o, 0, IDENT_OS_UNIX_LIKE, IDENT_CONF_LOW, IDENT_G_TTL, NULL);
            break;
        case 128:
            ev |= 1u << IDENT_EV_TTL128;
            add_sugg(&o, 0, IDENT_OS_WINDOWS, IDENT_CONF_LOW, IDENT_G_TTL, NULL);
            break;
        case 255:
            ev |= 1u << IDENT_EV_TTL255;
            add_sugg(&o, 0, IDENT_OS_EMBEDDED, IDENT_CONF_LOW, IDENT_G_TTL, NULL);
            break;
        default:
            break;
        }
        const bool slow = in != NULL && in->rtt_ps_min_ms > 0 && o.rtt_min_ms >= in->rtt_ps_min_ms;
        const bool jitter = in != NULL && in->rtt_ps_spread_ms > 0 && o.ping_replies >= 2 &&
                            o.rtt_max_ms >= o.rtt_min_ms && o.rtt_max_ms - o.rtt_min_ms >= in->rtt_ps_spread_ms;
        if (slow || jitter) ev |= 1u << IDENT_EV_RTT_POWERSAVE;
    } else if (o.ping_sent > 0) {
        ev |= 1u << IDENT_EV_PING_NONE;
    }

    /* 4. Ports. */
    out->n_ports = o.n_ports;
    out->n_refused = o.n_refused;
    out->n_timeout = o.n_timeout;
    for (uint8_t i = 0; i < o.n_open && i < INTEL_MAX_PORTS; i++) {
        if (out->n_open < IDENT_MAX_OPEN) out->open[out->n_open++] = o.open[i];
        const intel_port_t *p = intel_port_for(in, o.open[i]);
        if (p != NULL && p->strength > 0) {
            ev |= 1u << IDENT_EV_PORT_SIG;
            add_sugg(&o, p->cls, p->os, p->strength, IDENT_G_PORT, NULL);
        }
    }
    if (o.n_ports > 0 && o.n_open == 0) ev |= 1u << IDENT_EV_PORTS_NONE;
    if (o.n_refused > 0) ev |= 1u << IDENT_EV_PORTS_REFUSED;

    /* 5. Device API (strongest: it answered on its own documented port). */
    const char *api_vendor_raw = NULL;
    if (o.api != NULL) {
        ev |= 1u << IDENT_EV_API;
        cpy(out->api, sizeof(out->api), o.api->id);
        add_sugg(&o, o.api->cls, o.api->os, o.api->strength, IDENT_G_API, o.api->vendor);
        (void)ident_obs_text(&o, in, INTEL_SRC_MODEL, o.api_model, IDENT_G_API, IDENT_EV_MODEL_HINT);
        if (o.api_vendor[0]) {
            if (ident_obs_text(&o, in, INTEL_SRC_MANUFACTURER, o.api_vendor, IDENT_G_API, IDENT_EV_COUNT_) == NULL) {
                api_vendor_raw = o.api_vendor;
            }
        }
    }

    /* 6. UPnP device description (via SSDP LOCATION on its own address). */
    const char *xml_vendor_raw = NULL;
    if (o.ssdp_answered) ev |= 1u << IDENT_EV_SSDP;
    if (o.ssdp_server[0]) (void)ident_obs_text(&o, in, INTEL_SRC_SSDP_SERVER, o.ssdp_server, IDENT_G_TEXT, IDENT_EV_COUNT_);
    if (o.location_mismatch) fl |= 1u << IDENT_FL_CLAIMED_ADDR_MISMATCH;
    if (o.xml_ok) {
        ev |= 1u << IDENT_EV_SSDP_XML;
        (void)ident_obs_text(&o, in, INTEL_SRC_MODEL, o.xml_model, IDENT_G_UPNP, IDENT_EV_MODEL_HINT);
        (void)ident_obs_text(&o, in, INTEL_SRC_DEVICE_TYPE, o.xml_type, IDENT_G_UPNP, IDENT_EV_COUNT_);
        if (o.xml_manufacturer[0] &&
            ident_obs_text(&o, in, INTEL_SRC_MANUFACTURER, o.xml_manufacturer, IDENT_G_UPNP, IDENT_EV_COUNT_) == NULL) {
            xml_vendor_raw = o.xml_manufacturer;
        }
    }

    /* 7. mDNS. */
    if (o.mdns_answered) ev |= 1u << IDENT_EV_MDNS;
    if (o.mdns.model[0] || o.mdns.friendly[0]) ev |= 1u << IDENT_EV_MDNS_TXT;
    (void)ident_obs_text(&o, in, INTEL_SRC_MODEL, o.mdns.model, IDENT_G_MDNS, IDENT_EV_MODEL_HINT);
    for (uint8_t i = 0; i < o.mdns.n_services && i < LAN_MAX_SERVICES; i++) {
        (void)ident_obs_text(&o, in, INTEL_SRC_MDNS_SERVICE, o.mdns.services[i], IDENT_G_MDNS, IDENT_EV_COUNT_);
    }
    if (o.mdns.a_other) fl |= 1u << IDENT_FL_CLAIMED_ADDR_MISMATCH;
    if (o.mdns.eui64) {
        ev |= 1u << IDENT_EV_EUI64;
        if (o.has_mac && memcmp(o.mdns.eui64_mac, o.mac, 6) != 0) fl |= 1u << IDENT_FL_BEHIND_BRIDGE;
    }

    /* 8. Names: friendly (API, UPnP, mDNS), NetBIOS, mDNS host, PTR. */
    if (o.netbios[0]) ev |= 1u << IDENT_EV_NETBIOS;
    if (o.ptr_name[0]) ev |= 1u << IDENT_EV_PTR;
    const char *names[6] = { o.api_friendly, o.xml_friendly, o.mdns.friendly, o.netbios, NULL, o.ptr_name };
    char host[LAN_NAME_MAX + 1] = "";
    strip_local(host, sizeof(host), o.mdns.hostname);
    names[4] = host;
    for (size_t i = 0; i < 6; i++) {
        if (names[i][0] == '\0') continue;
        if (out->friendly[0] == '\0') cpy(out->friendly, sizeof(out->friendly), names[i]);
        (void)ident_obs_text(&o, in, INTEL_SRC_NAME, names[i], IDENT_G_NAME, IDENT_EV_NAME_HINT);
    }

    /* 9. Rules over the evidence so far. */
    for (uint8_t i = 0; in != NULL && i < in->n_rules; i++) {
        const intel_rule_t *r = &in->rules[i];
        if ((ev & r->all) == r->all && (ev & r->none) == 0) add_sugg(&o, r->cls, r->os, r->strength, IDENT_G_RULE, NULL);
    }
    ev |= o.evidence;               /* BANNER / HTTP / MODEL_HINT / NAME_HINT set by matches */

    /* 10. Pick. */
    const ident_sugg_t *bc = best(o.sugg, o.n_sugg, 0);
    const ident_sugg_t *bo = best(o.sugg, o.n_sugg, 1);
    const ident_sugg_t *bv = best(o.sugg, o.n_sugg, 2);
    out->device_class = bc != NULL ? bc->cls : IDENT_CLASS_UNKNOWN;
    out->os_class = bo != NULL ? bo->os : IDENT_OS_UNKNOWN;

    /* Model: API, UPnP, mDNS TXT. Vendor: ours (hints, API, MAC) unless only the device names one. */
    const char *model = o.api_model[0] ? o.api_model : o.xml_model[0] ? o.xml_model : o.mdns.model;
    cpy(out->model, sizeof(out->model), model);
    if (bv != NULL && (bv->group <= IDENT_G_MDNS || (api_vendor_raw == NULL && xml_vendor_raw == NULL))) {
        cpy(out->vendor, sizeof(out->vendor), bv->vendor);
    } else if (api_vendor_raw != NULL || xml_vendor_raw != NULL) {
        cpy(out->vendor, sizeof(out->vendor), api_vendor_raw != NULL ? api_vendor_raw : xml_vendor_raw);
    }

    if (bc != NULL) {
        out->confidence = bc->strength;
        /* A model from the device's own API or UPnP description, with a class: high. */
        if ((o.api_model[0] || o.xml_model[0]) && (ev & ((1u << IDENT_EV_API) | (1u << IDENT_EV_SSDP_XML)))) {
            out->confidence = IDENT_CONF_HIGH;
        }
    } else {
        out->confidence = (out->vendor[0] || out->os_class != IDENT_OS_UNKNOWN) ? IDENT_CONF_LOW : IDENT_CONF_NONE;
    }

    if (o.budget_exhausted) fl |= 1u << IDENT_FL_BUDGET_EXHAUSTED;
    out->evidence = ev;
    out->flags = fl;
    out->state = IDENT_STATE_DONE;
    out->scanned_s = now_s;
    out->duration_ms = o.duration_ms;
    out->packets = o.packets;
    out->scans = 1;
}
