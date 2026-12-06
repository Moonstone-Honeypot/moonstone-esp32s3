#include "detect_core.h"

#include <stdio.h>
#include <string.h>

size_t detect_sanitize(char *dst, size_t cap, const char *src, size_t len)
{
    if (dst == NULL || cap == 0) return 0;
    size_t w = 0;
    for (size_t i = 0; src != NULL && i < len && w + 1 < cap; i++) {
        const unsigned char c = (unsigned char)src[i];
        dst[w++] = (c >= 0x20 && c <= 0x7E) ? (char)c : '?';
    }
    dst[w] = '\0';
    return w;
}

/* strnlen() is POSIX, not C99: keep this module portable. */
static size_t bounded_len(const char *s, size_t max)
{
    size_t n = 0;
    while (s != NULL && n < max && s[n] != '\0') n++;
    return n;
}

void detect_ring_init(detect_ring_t *r)
{
    if (r == NULL) return;
    memset(r, 0, sizeof(*r));
    r->next_id = 1;
}

void detect_ring_clear(detect_ring_t *r)
{
    if (r == NULL) return;
    const uint32_t next_id = r->next_id;
    memset(r, 0, sizeof(*r));
    r->next_id = next_id ? next_id : 1;
}

bool moonstone_addr_equal(const moonstone_addr_t *a, const moonstone_addr_t *b)
{
    if (a == NULL || b == NULL || a->family != b->family) return false;
    if (a->family != 4 && a->family != 6) return false;
    return memcmp(a->addr, b->addr, a->family == 4 ? 4 : 16) == 0;
}

bool moonstone_addr_format(const moonstone_addr_t *a, char *buf, size_t cap)
{
    if (buf == NULL || cap == 0) return false;
    buf[0] = '\0';
    if (a == NULL || cap < MOONSTONE_ADDR_STR_MAX) return false;
    if (a->family == 4) {
        snprintf(buf, cap, "%u.%u.%u.%u", a->addr[0], a->addr[1], a->addr[2], a->addr[3]);
        return true;
    }
    if (a->family == 6) {
        snprintf(buf, cap, "ipv6");
        return true;
    }
    return false;
}

/* Most recent event of this kind from src, if still inside the dedupe window. */
static detect_event_t *find_open(detect_ring_t *r, uint32_t now_s, const moonstone_addr_t *src,
                                 detect_kind_t kind)
{
    for (size_t i = 0; i < r->count; i++) {
        detect_event_t *e = (detect_event_t *)detect_ring_newest(r, i);
        if (e == NULL) break;
        if (e->kind != kind || !moonstone_addr_equal(&e->src, src)) continue;
        /* uint32 subtraction; clock never goes backwards (uptime). */
        return (now_s - e->last_s <= DETECT_DEDUPE_WINDOW_S) ? e : NULL;
    }
    return NULL;
}

/* Remove one event, keeping the others in newest-first order. */
static void remove_event(detect_ring_t *r, const detect_event_t *victim)
{
    size_t k = 0;   /* victim's newest-first index */
    while (k < r->count && detect_ring_newest(r, k) != victim) k++;
    if (k == r->count) return;
    /* Shift every newer event one step older, into the hole. */
    for (size_t i = k; i > 0; i--) {
        detect_event_t *dst = (detect_event_t *)detect_ring_newest(r, i);
        *dst = *detect_ring_newest(r, i - 1);
    }
    r->next_slot = (r->next_slot + DETECT_MAX_EVENTS - 1) % DETECT_MAX_EVENTS;
    memset(&r->ev[r->next_slot], 0, sizeof(r->ev[0]));
    r->count--;
}

static detect_event_t *new_event(detect_ring_t *r, uint32_t now_s, const moonstone_addr_t *src,
                                 detect_kind_t kind)
{
    detect_event_t *e = &r->ev[r->next_slot];
    memset(e, 0, sizeof(*e));
    e->id = r->next_id++;
    if (r->next_id == 0) r->next_id = 1;            /* 0 means empty */
    e->first_s = e->last_s = now_s;
    e->src = *src;
    e->kind = (uint8_t)kind;
    r->next_slot = (r->next_slot + 1) % DETECT_MAX_EVENTS;
    if (r->count < DETECT_MAX_EVENTS) r->count++;
    return e;
}

static void add_target(detect_event_t *e, const detect_hit_t *hit)
{
    if (hit->severity > e->severity) e->severity = hit->severity;
    for (uint8_t i = 0; i < e->n_targets; i++) {
        if (e->targets[i].port == hit->port) {
            if (hit->severity > e->targets[i].severity) e->targets[i].severity = hit->severity;
            return;
        }
    }
    if (e->n_targets >= DETECT_MAX_PORTS) return;   /* remember the first few only */
    detect_target_t *t = &e->targets[e->n_targets++];
    t->port = hit->port;
    t->severity = hit->severity;
    detect_sanitize(t->service, sizeof(t->service), hit->service,
                    bounded_len(hit->service, DETECT_SERVICE_MAX));
    detect_sanitize(t->trap, sizeof(t->trap), hit->trap, bounded_len(hit->trap, DETECT_TRAP_MAX));
}

/* Count a password classification; remember the first distinct known ids. */
static void record_cred(detect_event_t *e, uint16_t cred)
{
    if (cred == DETECT_CRED_UNCLASSIFIED) return;
    if (cred == DETECT_CRED_UNKNOWN) {
        if (e->creds_unknown < UINT32_MAX) e->creds_unknown++;
        return;
    }
    if (e->creds_known < UINT32_MAX) e->creds_known++;
    for (uint8_t i = 0; i < e->n_known; i++) {
        if (e->known_ids[i] == cred) return;
    }
    if (e->n_known < DETECT_MAX_KNOWN) e->known_ids[e->n_known++] = cred;
}

/* e has a target on this service (compared as stored: sanitised, truncated). */
static bool has_service(const detect_event_t *e, const char *service)
{
    char s[DETECT_SERVICE_MAX + 1];
    detect_sanitize(s, sizeof(s), service, bounded_len(service, DETECT_SERVICE_MAX));
    for (uint8_t i = 0; i < e->n_targets; i++) {
        if (strcmp(e->targets[i].service, s) == 0) return true;
    }
    return false;
}

static bool has_alarmed(const detect_event_t *e, const char *service)
{
    for (uint8_t i = 0; i < e->n_alarmed && i < DETECT_MAX_ALARMED; i++) {
        if (strcmp(e->alarmed[i], service) == 0) return true;
    }
    return false;
}

static void note_alarmed(detect_event_t *e, const char *service)
{
    if (has_alarmed(e, service) || e->n_alarmed >= DETECT_MAX_ALARMED) return;
    memcpy(e->alarmed[e->n_alarmed++], service, DETECT_SERVICE_MAX + 1);
}

bool detect_event_alarm(detect_event_t *e, const detect_hit_t *hit, uint8_t threshold, bool first,
                        char out[DETECT_SERVICE_MAX + 1])
{
    if (out == NULL) return false;
    out[0] = '\0';
    if (e == NULL) return false;
    char svc[DETECT_SERVICE_MAX + 1] = "";
    bool named = false;
    if (hit != NULL && hit->severity >= threshold) {
        detect_sanitize(svc, sizeof(svc), hit->service, bounded_len(hit->service, DETECT_SERVICE_MAX));
        named = true;
    } else if (first) {
        /* Released by a low hit: name the newest target that is at alarm severity. */
        for (uint8_t i = e->n_targets; i > 0 && !named; i--) {
            if (e->targets[i - 1].severity >= threshold) {
                memcpy(svc, e->targets[i - 1].service, sizeof(svc));
                named = true;
            }
        }
        if (!named && e->n_targets > 0) memcpy(svc, e->targets[0].service, sizeof(svc));
    }
    if (!first) {
        if (!named || has_alarmed(e, svc) || e->n_alarmed >= DETECT_MAX_ALARMED) return false;
    }
    note_alarmed(e, svc);
    memcpy(out, svc, sizeof(svc));
    return true;
}

static bool valid_src(const moonstone_addr_t *src)
{
    return src != NULL && (src->family == 4 || src->family == 6);
}

static detect_event_t *touch(detect_ring_t *r, uint32_t now_s, const moonstone_addr_t *src,
                             uint16_t src_port, const detect_hit_t *hit, detect_kind_t kind,
                             bool *is_new)
{
    detect_event_t *e = find_open(r, now_s, src, kind);
    const bool fresh = (e == NULL);
    if (fresh) e = new_event(r, now_s, src, kind);
    e->last_s = now_s;
    e->last_src_port = src_port;
    add_target(e, hit);
    if (is_new) *is_new = fresh;
    return e;
}

detect_event_t *detect_ring_connection(detect_ring_t *r, uint32_t now_s, const moonstone_addr_t *src,
                                       uint16_t src_port, const detect_hit_t *hit, bool *is_new)
{
    if (r == NULL || !valid_src(src) || hit == NULL) return NULL;
    const detect_event_t *login = find_open(r, now_s, src, DETECT_KIND_LOGIN);
    const bool login_open = login != NULL && has_service(login, hit->service);
    bool fresh = false;
    detect_event_t *e = touch(r, now_s, src, src_port, hit, DETECT_KIND_SCAN, &fresh);
    if (e->connections < UINT32_MAX) e->connections++;
    bool alert = fresh;
    if (fresh && login_open) {
        e->pending = true;          /* likely the next login session: hold the alert */
        alert = false;
    } else if (!fresh && e->pending && e->connections >= 2) {
        e->pending = false;         /* more than one connection: a real scan */
        alert = true;
    }
    if (is_new) *is_new = alert;
    return e;
}

detect_event_t *detect_ring_probe(detect_ring_t *r, uint32_t now_s, const moonstone_addr_t *src,
                                  const detect_hit_t *hit, bool *is_new)
{
    if (r == NULL || !valid_src(src) || hit == NULL) return NULL;
    detect_hit_t capped = *hit;
    if (capped.severity > DETECT_PROBE_SEV_MAX) capped.severity = DETECT_PROBE_SEV_MAX;
    detect_event_t *e = find_open(r, now_s, src, DETECT_KIND_SCAN);
    const bool fresh = (e == NULL);
    if (fresh) e = new_event(r, now_s, src, DETECT_KIND_SCAN);
    e->last_s = now_s;              /* last_src_port untouched: see header */
    add_target(e, &capped);
    if (e->probes < UINT32_MAX) e->probes++;
    const bool released = e->pending;
    e->pending = false;
    if (is_new) *is_new = fresh || released;
    return e;
}

detect_event_t *detect_ring_login(detect_ring_t *r, uint32_t now_s, const moonstone_addr_t *src,
                                  uint16_t src_port, const detect_hit_t *hit,
                                  const char *username, size_t username_len, uint16_t cred,
                                  bool *is_new)
{
    if (r == NULL || !valid_src(src) || hit == NULL) return NULL;

    detect_event_t *scan = find_open(r, now_s, src, DETECT_KIND_SCAN);
    detect_event_t *login = find_open(r, now_s, src, DETECT_KIND_LOGIN);
    /* This session's handshake is in the SCAN event if it was the last thing
     * recorded there. last_src_port is cleared once claimed, so later
     * attempts in the same session don't claim again. */
    const bool claim = scan != NULL && src_port != 0 && scan->last_src_port == src_port &&
                       scan->connections > 0;

    detect_event_t *e;
    bool alert;
    if (claim && scan->connections == 1 && scan->probes == 0 && login == NULL) {
        /* The SCAN event is just this session: it becomes the LOGIN event. */
        e = scan;
        alert = e->pending;         /* alerted at the handshake unless it was held */
        e->kind = DETECT_KIND_LOGIN;
        e->pending = false;
        e->last_s = now_s;
        add_target(e, hit);
    } else {
        bool moved = false, alerted = false;
        /* What the session's own SCAN event alarmed for (its connection) moves with it. */
        uint8_t n_carried = 0;
        char carried[DETECT_MAX_ALARMED][DETECT_SERVICE_MAX + 1];
        if (claim) {
            moved = true;
            scan->connections--;
            scan->last_src_port = 0;
            if (scan->connections == 0 && scan->probes == 0) {
                alerted = !scan->pending;
                n_carried = scan->n_alarmed <= DETECT_MAX_ALARMED ? scan->n_alarmed : DETECT_MAX_ALARMED;
                memcpy(carried, scan->alarmed, sizeof(carried));
                remove_event(r, scan);      /* invalidates scan; login is found again below */
            }
        }
        bool fresh = false;
        e = touch(r, now_s, src, src_port, hit, DETECT_KIND_LOGIN, &fresh);
        alert = fresh && !alerted;
        if (moved && e->connections < UINT32_MAX) e->connections++;
        for (uint8_t i = 0; i < n_carried; i++) note_alarmed(e, carried[i]);
    }
    e->last_src_port = src_port;
    if (is_new) *is_new = alert;
    if (e->login_attempts < UINT32_MAX) e->login_attempts++;
    record_cred(e, cred);

    char name[DETECT_USERNAME_MAX + 1];
    detect_sanitize(name, sizeof(name), username, username ? username_len : 0);

    for (uint8_t i = 0; i < e->n_usernames; i++) {
        if (strcmp(e->usernames[i], name) == 0) return e;   /* already listed */
    }
    if (e->n_usernames < DETECT_MAX_USERNAMES) {
        memcpy(e->usernames[e->n_usernames++], name, sizeof(name));
    } else if (e->usernames_more < UINT32_MAX) {
        e->usernames_more++;    /* keep the first names: later junk can't push them out */
    }
    return e;
}

detect_event_t *detect_ring_client(detect_ring_t *r, uint32_t now_s, const moonstone_addr_t *src,
                                   uint16_t src_port, const detect_hit_t *hit,
                                   const char *hello, size_t hello_len, bool *is_new)
{
    if (r == NULL || !valid_src(src) || hit == NULL) return NULL;
    bool fresh = false;
    detect_event_t *e = touch(r, now_s, src, src_port, hit, DETECT_KIND_SCAN, &fresh);
    if (fresh && e->connections < UINT32_MAX) e->connections++;   /* handshake report was lost */
    if (hello != NULL && hello_len > 0) {
        char line[DETECT_CLIENT_MAX + 1];
        detect_sanitize(line, sizeof(line), hello, hello_len);
        bool seen = false;
        for (uint8_t i = 0; i < e->n_clients && !seen; i++) seen = strcmp(e->clients[i], line) == 0;
        if (!seen && e->n_clients < DETECT_MAX_CLIENTS) {
            memcpy(e->clients[e->n_clients++], line, sizeof(line));
        } else if (!seen) {
            /* Full: keep slot 0 (first contact), drop the oldest of the rest. */
            memmove(e->clients[1], e->clients[2], sizeof(e->clients[0]) * (DETECT_MAX_CLIENTS - 2));
            memcpy(e->clients[DETECT_MAX_CLIENTS - 1], line, sizeof(line));
            if (e->clients_more < UINT32_MAX) e->clients_more++;
        }
    }
    /* A client hello proves this isn't the next login session: alert now. */
    const bool released = e->pending;
    e->pending = false;
    if (is_new) *is_new = fresh || released;
    return e;
}

/* Same source, and not provably another device (both MACs known and different). */
static bool same_device(const detect_event_t *e, const moonstone_addr_t *src, const uint8_t *mac)
{
    if (!moonstone_addr_equal(&e->src, src)) return false;
    return mac == NULL || !e->has_mac || memcmp(e->mac, mac, 6) == 0;
}

static void terminate_ident(detect_ident_t *d)
{
    d->vendor[IDENT_VENDOR_MAX] = d->model[IDENT_MODEL_MAX] = d->friendly[IDENT_NAME_MAX] = '\0';
    d->api[IDENT_API_MAX] = d->syn_label[IDENT_LABEL_MAX] = '\0';
    if (d->n_open > IDENT_MAX_OPEN) d->n_open = IDENT_MAX_OPEN;
}

static void apply_ident(detect_ident_t *dst, const detect_ident_t *in)
{
    if (in->state == IDENT_STATE_PASSIVE || in->state == IDENT_STATE_WAITING ||
        in->state == IDENT_STATE_NO_IP) {          /* MAC + SYN only: never hides a scan result */
        if (dst->state == IDENT_STATE_DONE) return;
        *dst = *in;
        dst->scans = 0;
        terminate_ident(dst);
        return;
    }
    if (in->state != IDENT_STATE_DONE) {
        if (dst->state != IDENT_STATE_DONE) dst->state = in->state;
        return;
    }
    const uint8_t scans = dst->state == IDENT_STATE_DONE ? dst->scans : 0;
    if (dst->state == IDENT_STATE_DONE && in->confidence < dst->confidence) {
        if (dst->scans < UINT8_MAX) dst->scans++;
        return;
    }
    *dst = *in;
    terminate_ident(dst);
    dst->scans = (uint8_t)(scans < UINT8_MAX ? scans + 1 : UINT8_MAX);
}

detect_event_t *detect_ring_arp(detect_ring_t *r, uint32_t now_s, const uint8_t mac[6], const uint8_t claimed_ip[4],
                                const uint8_t expected_mac[6], uint8_t target, bool *is_new)
{
    if (r == NULL || mac == NULL || claimed_ip == NULL || expected_mac == NULL || target > DETECT_ARP_SESSION) return NULL;
    detect_event_t *e = NULL;
    for (size_t i = 0; i < r->count; i++) {
        detect_event_t *o = (detect_event_t *)detect_ring_newest(r, i);
        if (o == NULL) break;
        if (o->kind != DETECT_KIND_ARP || !o->has_mac || memcmp(o->mac, mac, 6) != 0 || o->arp_target != target) continue;
        if (now_s - o->last_s <= DETECT_DEDUPE_WINDOW_S) e = o;
        break;
    }
    const bool fresh = (e == NULL);
    if (fresh) {
        const moonstone_addr_t none = { 0 };
        e = new_event(r, now_s, &none, DETECT_KIND_ARP);
        e->has_mac = true;
        memcpy(e->mac, mac, 6);
        e->severity = DETECT_SEV_HIGH;      /* gateway or the owner's session impersonated */
        e->arp_target = target;
    }
    e->last_s = now_s;
    memcpy(e->arp_claimed_ip, claimed_ip, 4);
    memcpy(e->arp_expected_mac, expected_mac, 6);
    if (e->arp_packets < UINT32_MAX) e->arp_packets++;
    if (is_new) *is_new = fresh;
    return e;
}

bool detect_ring_set_src(detect_ring_t *r, uint32_t id, const moonstone_addr_t *src)
{
    if (r == NULL || !valid_src(src)) return false;
    for (size_t i = 0; i < r->count; i++) {
        detect_event_t *e = (detect_event_t *)detect_ring_newest(r, i);
        if (e == NULL) break;
        if (e->id != id || e->kind != DETECT_KIND_ARP) continue;
        e->src = *src;
        return true;
    }
    return false;
}

size_t detect_ring_set_ident(detect_ring_t *r, uint32_t id, const moonstone_addr_t *src, const uint8_t *mac,
                             const detect_ident_t *ident)
{
    if (r == NULL || ident == NULL) return 0;
    if (!valid_src(src)) {          /* ARP event, spoofer's IP not known yet: that event only */
        for (size_t i = 0; i < r->count; i++) {
            detect_event_t *e = (detect_event_t *)detect_ring_newest(r, i);
            if (e == NULL) break;
            if (e->id != id) continue;
            if (mac == NULL || !e->has_mac || memcmp(e->mac, mac, 6) != 0) return 0;
            apply_ident(&e->ident, ident);
            return 1;
        }
        return 0;
    }
    size_t n = 0;
    for (size_t i = 0; i < r->count; i++) {
        detect_event_t *e = (detect_event_t *)detect_ring_newest(r, i);
        if (e == NULL) break;
        if (!same_device(e, src, mac)) continue;
        if (e->id != id && e->ident.state == IDENT_STATE_DONE) continue;
        apply_ident(&e->ident, ident);
        n++;
    }
    return n;
}

void detect_ring_inherit_ident(detect_ring_t *r, detect_event_t *e)
{
    if (r == NULL || e == NULL || e->ident.state == IDENT_STATE_DONE) return;
    for (size_t i = 0; i < r->count; i++) {
        const detect_event_t *o = detect_ring_newest(r, i);
        if (o == NULL) break;
        if (o == e || o->ident.state != IDENT_STATE_DONE) continue;
        if (!same_device(o, &e->src, e->has_mac ? e->mac : NULL)) continue;
        e->ident = o->ident;
        return;
    }
}

const detect_event_t *detect_ring_newest(const detect_ring_t *r, size_t i)
{
    if (r == NULL || i >= r->count) return NULL;
    const size_t slot = (r->next_slot + DETECT_MAX_EVENTS - 1 - i) % DETECT_MAX_EVENTS;
    return &r->ev[slot];
}
