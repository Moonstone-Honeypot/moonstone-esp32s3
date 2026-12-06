#include "hostid_core.h"

#include <inttypes.h>
#include <string.h>

void hostid_core_init(hostid_table_t *t)
{
    if (t != NULL) memset(t, 0, sizeof(*t));
}

static bool ip_valid(const uint8_t *ip)
{
    return ip != NULL && (ip[0] | ip[1] | ip[2] | ip[3]) != 0 && ip[0] != 255;
}

static bool mac_valid(const uint8_t *mac)
{
    static const uint8_t zero[6];
    return mac != NULL && memcmp(mac, zero, 6) != 0 && !(mac[0] & 0x01);   /* not multicast */
}

hostid_suspect_t *hostid_core_find(hostid_table_t *t, const uint8_t ip[4], const uint8_t *mac)
{
    if (t == NULL || !ip_valid(ip)) return NULL;
    if (!mac_valid(mac)) mac = NULL;
    hostid_suspect_t *by_ip = NULL;
    for (size_t i = 0; i < HOSTID_MAX_SUSPECTS; i++) {
        hostid_suspect_t *s = &t->s[i];
        if (!s->used) continue;
        if (mac != NULL && s->has_mac && memcmp(s->mac, mac, 6) == 0 && memcmp(s->ip, ip, 4) == 0) return s;
        if (memcmp(s->ip, ip, 4) == 0 && !(mac != NULL && s->has_mac && memcmp(s->mac, mac, 6) != 0)) {
            if (by_ip == NULL || s->last_s > by_ip->last_s) by_ip = s;
        }
    }
    return by_ip;
}

/* A free slot, else the least recently active unwatched entry. */
static hostid_suspect_t *alloc(hostid_table_t *t, uint32_t now_s)
{
    hostid_suspect_t *victim = NULL;
    for (size_t i = 0; i < HOSTID_MAX_SUSPECTS; i++) {
        hostid_suspect_t *s = &t->s[i];
        if (!s->used) {
            victim = s;
            break;
        }
        if (s->watched || s->queued) continue;
        if (victim == NULL || s->last_s < victim->last_s) victim = s;
    }
    if (victim == NULL) {           /* all watched or queued (cannot happen: 8 + 2 < 16) */
        victim = &t->s[0];
        for (size_t i = 1; i < HOSTID_MAX_SUSPECTS; i++) {
            if (t->s[i].last_s < victim->last_s) victim = &t->s[i];
        }
    }
    memset(victim, 0, sizeof(*victim));
    victim->used = true;
    victim->last_s = now_s;
    return victim;
}

static hostid_suspect_t *get(hostid_table_t *t, uint32_t now_s, const uint8_t ip[4], const uint8_t *mac)
{
    if (!ip_valid(ip)) return NULL;
    if (!mac_valid(mac)) mac = NULL;
    hostid_suspect_t *s = hostid_core_find(t, ip, mac);
    if (s == NULL) {
        s = alloc(t, now_s);
        memcpy(s->ip, ip, 4);
    }
    if (mac != NULL && !s->has_mac) {
        memcpy(s->mac, mac, 6);
        s->has_mac = true;
    }
    s->last_s = now_s;
    return s;
}

void hostid_core_syn(hostid_table_t *t, uint32_t now_s, const uint8_t ip[4], uint8_t os, const char *label)
{
    if (t == NULL) return;
    hostid_suspect_t *s = get(t, now_s, ip, NULL);
    if (s == NULL) return;
    s->active_s = now_s;
    s->has_syn = true;
    s->syn_os = os <= IDENT_OS_MAX_ ? os : 0;
    s->syn_label[0] = '\0';
    for (size_t i = 0; label != NULL && i < IDENT_LABEL_MAX && label[i]; i++) {
        const char c = label[i];
        s->syn_label[i] = (c >= 0x20 && c <= 0x7E) ? c : '?';
        s->syn_label[i + 1] = '\0';
    }
}

hostid_suspect_t *hostid_core_alert(hostid_table_t *t, uint32_t now_s, const uint8_t ip[4], const uint8_t *mac,
                                    uint32_t event_id, bool handshake)
{
    if (t == NULL) return NULL;
    hostid_suspect_t *s = get(t, now_s, ip, mac);
    if (s == NULL) return NULL;
    s->active_s = now_s;
    if (handshake) s->handshake = true;
    s->event_id = event_id;
    if (!s->watched) {
        size_t n = 0;
        hostid_suspect_t *oldest = NULL;
        for (size_t i = 0; i < HOSTID_MAX_SUSPECTS; i++) {
            hostid_suspect_t *o = &t->s[i];
            if (!o->used || !o->watched) continue;
            n++;
            if (oldest == NULL || o->watch_until_s < oldest->watch_until_s) oldest = o;
        }
        if (n >= HOSTID_MAX_WATCHED && oldest != NULL) oldest->watched = false;
        s->watched = true;
        s->seen = false;
        s->online = true;           /* it just attacked us: online until ARP says otherwise */
        s->last_seen_s = now_s;
        s->changed_s = now_s;
        s->other_mac = false;
    }
    s->watch_until_s = now_s + HOSTID_WATCH_S;
    return s;
}

bool hostid_core_scan_due(hostid_suspect_t *s, uint32_t now_s, uint32_t rescan_s)
{
    if (s == NULL || !s->handshake || s->queued) return false;
    if (s->scanned && now_s - s->scan_s < rescan_s) return false;
    s->queued = true;
    s->waiting = true;
    s->wait_followup = false;
    s->wait_since_s = now_s;
    return true;
}

void hostid_core_activity(hostid_table_t *t, uint32_t now_s, const uint8_t ip[4])
{
    if (t == NULL || ip == NULL) return;
    for (size_t i = 0; i < HOSTID_MAX_SUSPECTS; i++) {
        hostid_suspect_t *s = &t->s[i];
        if (s->used && memcmp(s->ip, ip, 4) == 0) s->active_s = now_s;
    }
}

size_t hostid_core_ready(hostid_table_t *t, uint32_t now_s, uint32_t quiet_s, uint32_t max_wait_s, size_t *idx,
                         size_t cap)
{
    if (t == NULL) return 0;
    size_t n = 0;
    for (size_t i = 0; i < HOSTID_MAX_SUSPECTS && n < cap; i++) {
        hostid_suspect_t *s = &t->s[i];
        if (!s->used || !s->waiting) continue;
        if (now_s - s->active_s < quiet_s && now_s - s->wait_since_s < max_wait_s) continue;
        s->waiting = false;
        if (idx != NULL) idx[n] = i;
        n++;
    }
    return n;
}

void hostid_core_scan_started(hostid_suspect_t *s, uint32_t now_s, bool started)
{
    if (s == NULL) return;
    s->queued = false;
    s->waiting = false;
    if (started) {
        s->scanned = true;
        s->scan_s = now_s;
    }
}

size_t hostid_core_followups(hostid_table_t *t, uint32_t now_s, uint32_t rescan_s, size_t *idx, size_t cap)
{
    if (t == NULL) return 0;
    size_t n = 0;
    for (size_t i = 0; i < HOSTID_MAX_SUSPECTS && n < cap; i++) {
        hostid_suspect_t *s = &t->s[i];
        if (!s->used || !s->watched || !s->online || !s->scanned) continue;
        if (!hostid_core_scan_due(s, now_s, rescan_s)) continue;
        s->wait_followup = true;
        if (idx != NULL) idx[n] = i;
        n++;
    }
    return n;
}

void hostid_core_reset_scans(hostid_table_t *t)
{
    for (size_t i = 0; t != NULL && i < HOSTID_MAX_SUSPECTS; i++) {
        t->s[i].scanned = false;
        t->s[i].said = false;           /* testing: the next result is announced again */
    }
}

bool hostid_core_ident_news(hostid_suspect_t *s, const detect_ident_t *d, uint8_t min_conf)
{
    if (s == NULL || d == NULL || d->state != IDENT_STATE_DONE || d->confidence < min_conf ||
        d->device_class == IDENT_CLASS_UNKNOWN || d->device_class > IDENT_CLASS_MAX_) {
        return false;
    }
    char vendor[IDENT_VENDOR_MAX + 1];
    memcpy(vendor, d->vendor, sizeof(vendor));
    vendor[IDENT_VENDOR_MAX] = '\0';
    if (s->said && s->said_class == d->device_class && strcmp(s->said_vendor, vendor) == 0) return false;
    s->said = true;
    s->said_class = d->device_class;
    memcpy(s->said_vendor, vendor, sizeof(vendor));
    return true;
}

bool hostid_core_arp(hostid_table_t *t, uint32_t now_s, const uint8_t mac[6], const uint8_t ip[4])
{
    if (t == NULL || !mac_valid(mac) || !ip_valid(ip)) return false;
    bool hit = false;
    for (size_t i = 0; i < HOSTID_MAX_SUSPECTS; i++) {
        hostid_suspect_t *s = &t->s[i];
        if (!s->used || !s->watched || memcmp(s->ip, ip, 4) != 0) continue;
        hit = true;
        if (!s->has_mac) {
            memcpy(s->mac, mac, 6);
            s->has_mac = true;
        }
        if (memcmp(s->mac, mac, 6) != 0) {
            s->other_mac = true;        /* its address now answers from another device */
            continue;
        }
        s->other_mac = false;
        s->last_seen_s = now_s;
        s->seen = true;
    }
    return hit;
}

size_t hostid_core_watched_ips(const hostid_table_t *t, uint8_t ips[][4], size_t cap)
{
    size_t n = 0;
    for (size_t i = 0; t != NULL && i < HOSTID_MAX_SUSPECTS && n < cap; i++) {
        if (t->s[i].used && t->s[i].watched) memcpy(ips[n++], t->s[i].ip, 4);
    }
    return n;
}

size_t hostid_core_presence(hostid_table_t *t, uint32_t now_s, size_t *changed, size_t cap)
{
    if (t == NULL) return 0;
    size_t n = 0;
    for (size_t i = 0; i < HOSTID_MAX_SUSPECTS; i++) {
        hostid_suspect_t *s = &t->s[i];
        if (!s->used || !s->watched) continue;
        if ((int32_t)(now_s - s->watch_until_s) > 0) {
            s->watched = false;
            continue;
        }
        const bool online = now_s - s->last_seen_s <= HOSTID_OFFLINE_S;
        if (online != s->online) {
            s->online = online;
            s->changed_s = now_s;
            if (changed != NULL && n < cap) changed[n] = i;
            n++;
        }
    }
    return n;
}

void hostid_core_presence_json(jw_t *w, const hostid_table_t *t, const uint8_t ip[4], const uint8_t *mac,
                               uint32_t now_s)
{
    if (w == NULL) return;
    const hostid_suspect_t *s = hostid_core_find((hostid_table_t *)t, ip, mac);
    if (s == NULL || !s->watched) {
        JW_LIT(w, "null");
        return;
    }
    jw_fmt(w, "{\"online\":%s,\"answered_arp\":%s,\"last_seen_ago_s\":%" PRIu32 ",\"since_ago_s\":%" PRIu32
              ",\"ip_now_other_mac\":%s",
           s->online ? "true" : "false", s->seen ? "true" : "false", now_s - s->last_seen_s, now_s - s->changed_s,
           s->other_mac ? "true" : "false");
    if (s->waiting) {
        jw_fmt(w, ",\"scan_waiting_s\":%" PRIu32 ",\"quiet_s\":%" PRIu32 "}", now_s - s->wait_since_s,
               now_s - s->active_s);
    } else {
        JW_LIT(w, ",\"scan_waiting_s\":null}");
    }
}
