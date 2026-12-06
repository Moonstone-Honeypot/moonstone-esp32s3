#include "gateway_core.h"

#include <string.h>

static const uint8_t ZERO4[4];

static bool mac_ok(const uint8_t *mac)
{
    static const uint8_t zero[6];
    /* unicast and not all-zero: a multicast/broadcast sender MAC is forged */
    return mac != NULL && !(mac[0] & 1) && memcmp(mac, zero, 6) != 0;
}

static bool ip_set(const uint8_t *ip)
{
    return ip != NULL && memcmp(ip, ZERO4, 4) != 0;
}

void gw_init(gw_watch_t *g)
{
    if (g != NULL) memset(g, 0, sizeof(*g));
}

static void forget_spoofers(gw_watch_t *g)
{
    memset(g->sp, 0, sizeof(g->sp));
    g->rate_start_s = 0;
    g->rate_n = 0;
}

bool gw_set_net(gw_watch_t *g, const uint8_t my_ip[4], const uint8_t mask[4], const uint8_t gw_ip[4])
{
    if (g == NULL || my_ip == NULL || mask == NULL || gw_ip == NULL) return false;
    const bool up = ip_set(my_ip) && ip_set(gw_ip);
    if (!up) {
        g->has_net = false;         /* keep the baseline: the same network usually comes back */
        return false;
    }
    const bool changed = !g->known_gw || memcmp(g->gw_ip, gw_ip, 4) != 0;
    if (changed) {
        g->has_baseline = false;
        forget_spoofers(g);
    }
    memcpy(g->my_ip, my_ip, 4);
    memcpy(g->mask, mask, 4);
    memcpy(g->gw_ip, gw_ip, 4);
    g->has_net = true;
    g->known_gw = true;
    return changed;
}

void gw_set_baseline(gw_watch_t *g, const uint8_t mac[6])
{
    if (g == NULL || !mac_ok(mac)) return;
    memcpy(g->gw_mac, mac, 6);
    g->has_baseline = true;
}

void gw_forget(gw_watch_t *g)
{
    if (g == NULL) return;
    g->has_baseline = false;
    forget_spoofers(g);
}

bool gw_on_lan(const gw_watch_t *g, const uint8_t ip[4])
{
    if (g == NULL || !g->has_net || ip == NULL) return false;
    bool same = true, host0 = true, host1 = true;
    for (int i = 0; i < 4; i++) {
        same = same && (ip[i] & g->mask[i]) == (g->my_ip[i] & g->mask[i]);
        host0 = host0 && (ip[i] & (uint8_t)~g->mask[i]) == 0;
        host1 = host1 && (ip[i] & (uint8_t)~g->mask[i]) == (uint8_t)~g->mask[i];
    }
    return same && !host0 && !host1 && memcmp(ip, g->my_ip, 4) != 0 && memcmp(ip, g->gw_ip, 4) != 0;
}

static gw_spoofer_t *find(gw_watch_t *g, const uint8_t mac[6], size_t *idx)
{
    for (size_t i = 0; i < GW_MAX_SPOOFERS; i++) {
        if (g->sp[i].used && memcmp(g->sp[i].mac, mac, 6) == 0) {
            if (idx != NULL) *idx = i;
            return &g->sp[i];
        }
    }
    return NULL;
}

gw_arp_t gw_arp(gw_watch_t *g, uint32_t now_s, const uint8_t mac[6], const uint8_t ip[4], size_t *idx)
{
    if (g == NULL || !g->has_net || !mac_ok(mac) || !ip_set(ip)) return GW_ARP_IGNORED;
    size_t i = 0;
    gw_spoofer_t *s = find(g, mac, &i);

    if (memcmp(ip, g->gw_ip, 4) == 0) {
        if (!g->has_baseline) return GW_ARP_GATEWAY_UNKNOWN;
        if (memcmp(mac, g->gw_mac, 6) == 0) return GW_ARP_GATEWAY_OK;
        if (s != NULL) {
            s->last_s = now_s;
            if (s->packets < UINT32_MAX) s->packets++;
            if (idx != NULL) *idx = i;
            return GW_ARP_SPOOF;
        }
        if (g->rate_n == 0 || now_s - g->rate_start_s >= 60) {
            g->rate_start_s = now_s;
            g->rate_n = 0;
        }
        if (g->rate_n >= GW_NEW_PER_MIN) {
            if (g->dropped < UINT32_MAX) g->dropped++;
            return GW_ARP_SPOOF_DROPPED;
        }
        g->rate_n++;
        size_t slot = 0;
        for (size_t k = 0; k < GW_MAX_SPOOFERS; k++) {
            if (!g->sp[k].used) {
                slot = k;
                break;
            }
            if (g->sp[k].last_s < g->sp[slot].last_s) slot = k;
        }
        s = &g->sp[slot];
        memset(s, 0, sizeof(*s));
        s->used = true;
        memcpy(s->mac, mac, 6);
        s->first_s = s->last_s = now_s;
        s->packets = 1;
        if (idx != NULL) *idx = slot;
        return GW_ARP_SPOOF_NEW;
    }

    if (s == NULL) return GW_ARP_IGNORED;
    if (idx != NULL) *idx = i;
    /* Its own ARP: a candidate for its real IP (not ours, on our subnet). */
    if (!gw_on_lan(g, ip)) return GW_ARP_SPOOFER_SELF;
    if (s->has_ip && memcmp(s->ip, ip, 4) == 0) return GW_ARP_SPOOFER_SELF;
    if (s->has_cand && memcmp(s->cand_ip, ip, 4) == 0) return GW_ARP_SPOOFER_SELF;
    memcpy(s->cand_ip, ip, 4);
    s->has_cand = true;
    return GW_ARP_SPOOFER_CAND;
}

bool gw_confirm_due(gw_watch_t *g, uint32_t now_s, size_t *idx)
{
    if (g == NULL) return false;
    for (size_t i = 0; i < GW_MAX_SPOOFERS; i++) {
        gw_spoofer_t *s = &g->sp[i];
        if (!s->used || !s->has_cand || s->confirming) continue;
        if (s->has_ip && memcmp(s->ip, s->cand_ip, 4) == 0) continue;
        if (s->tried && now_s - s->confirm_s < GW_CONFIRM_RETRY_S) continue;
        s->confirming = true;
        s->tried = true;
        s->confirm_s = now_s;
        if (idx != NULL) *idx = i;
        return true;
    }
    return false;
}

bool gw_confirm_done(gw_watch_t *g, size_t idx, const uint8_t ip[4], bool ok)
{
    if (g == NULL || idx >= GW_MAX_SPOOFERS || ip == NULL) return false;
    gw_spoofer_t *s = &g->sp[idx];
    if (!s->used) return false;
    s->confirming = false;
    if (!ok) return false;
    memcpy(s->ip, ip, 4);
    s->has_ip = true;
    return true;
}

/* ---- probe ------------------------------------------------------------------ */

void gw_probe_start(gw_probe_t *p, const uint8_t ip[4])
{
    if (p == NULL) return;
    memset(p, 0, sizeof(*p));
    if (ip != NULL) memcpy(p->ip, ip, 4);
}

void gw_probe_add(gw_probe_t *p, const uint8_t mac[6], const uint8_t ip[4])
{
    if (p == NULL || !mac_ok(mac) || ip == NULL || !ip_set(p->ip) || memcmp(ip, p->ip, 4) != 0) return;
    for (uint8_t i = 0; i < p->n && i < GW_PROBE_MAX_MACS; i++) {
        if (memcmp(p->mac[i], mac, 6) == 0) return;
    }
    if (p->n >= GW_PROBE_MAX_MACS) {
        p->more = true;
        return;
    }
    memcpy(p->mac[p->n++], mac, 6);
}

gw_verdict_t gw_probe_verdict(const gw_probe_t *p, const uint8_t *expect, uint8_t mac_out[6])
{
    if (p == NULL || p->n == 0) return GW_PROBE_NONE;
    if (p->n > 1 || p->more) return GW_PROBE_CONFLICT;
    if (mac_out != NULL) memcpy(mac_out, p->mac[0], 6);
    if (expect != NULL && memcmp(expect, p->mac[0], 6) != 0) return GW_PROBE_OTHER;
    return GW_PROBE_UNIQUE;
}

const char *gw_verdict_name(gw_verdict_t v)
{
    switch (v) {
    case GW_PROBE_NONE:     return "no answer";
    case GW_PROBE_UNIQUE:   return "unique";
    case GW_PROBE_OTHER:    return "another MAC";
    case GW_PROBE_CONFLICT: return "several MACs";
    }
    return "?";
}
