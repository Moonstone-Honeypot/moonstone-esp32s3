#include "event_schema.h"

#include <inttypes.h>
#include <stddef.h>
#include <string.h>

/* ---- field writers (value only; the key is written by event_to_json) ---- */

static uint32_t ago(uint32_t now_s, uint32_t t)
{
    return now_s >= t ? now_s - t : 0;
}

static void w_id(jw_t *w, const detect_event_t *e, const event_ctx_t *ctx)
{
    (void)ctx;
    jw_fmt(w, "%" PRIu32, e->id);
}

static void w_kind(jw_t *w, const detect_event_t *e, const event_ctx_t *ctx)
{
    (void)ctx;
    JW_LIT(w, "\"");
    if (e->kind == DETECT_KIND_LOGIN) JW_LIT(w, "login");
    else if (e->kind == DETECT_KIND_ARP) JW_LIT(w, "arp_spoof");
    else JW_LIT(w, "scan");
    JW_LIT(w, "\"");
}

static void w_usernames_more(jw_t *w, const detect_event_t *e, const event_ctx_t *ctx)
{
    (void)ctx;
    jw_fmt(w, "%" PRIu32, e->usernames_more);
}

static void w_first_ago(jw_t *w, const detect_event_t *e, const event_ctx_t *ctx)
{
    jw_fmt(w, "%" PRIu32, ago(ctx->now_s, e->first_s));
}

static void w_last_ago(jw_t *w, const detect_event_t *e, const event_ctx_t *ctx)
{
    jw_fmt(w, "%" PRIu32, ago(ctx->now_s, e->last_s));
}

/* Uptime t as wall time: now_epoch - (now_s - t). null without a wall clock. */
static void w_time(jw_t *w, uint32_t t, const event_ctx_t *ctx)
{
    jw_time(w, ctx->now_epoch >= JW_EPOCH_MIN ? (long long)ctx->now_epoch - (long long)ago(ctx->now_s, t) : 0);
}

static void w_first_time(jw_t *w, const detect_event_t *e, const event_ctx_t *ctx)
{
    w_time(w, e->first_s, ctx);
}

static void w_last_time(jw_t *w, const detect_event_t *e, const event_ctx_t *ctx)
{
    w_time(w, e->last_s, ctx);
}

static void w_src(jw_t *w, const detect_event_t *e, const event_ctx_t *ctx)
{
    (void)ctx;
    char ip[MOONSTONE_ADDR_STR_MAX];
    if (moonstone_addr_format(&e->src, ip, sizeof(ip))) {
        jw_str(w, ip);
    } else {
        JW_LIT(w, "null");
    }
}

static void w_src_port(jw_t *w, const detect_event_t *e, const event_ctx_t *ctx)
{
    (void)ctx;
    jw_fmt(w, "%u", e->last_src_port);
}

static void w_mac(jw_t *w, const detect_event_t *e, const event_ctx_t *ctx)
{
    (void)ctx;
    if (!e->has_mac) {
        JW_LIT(w, "null");
        return;
    }
    jw_fmt(w, "\"%02x:%02x:%02x:%02x:%02x:%02x\"",
           e->mac[0], e->mac[1], e->mac[2], e->mac[3], e->mac[4], e->mac[5]);
}

static void w_targets(jw_t *w, const detect_event_t *e, const event_ctx_t *ctx)
{
    (void)ctx;
    JW_LIT(w, "[");
    for (uint8_t i = 0; i < e->n_targets && i < DETECT_MAX_PORTS; i++) {
        jw_fmt(w, "%s{\"port\":%u,\"service\":", i ? "," : "", e->targets[i].port);
        jw_str(w, e->targets[i].service);
        JW_LIT(w, ",\"trap\":");
        if (e->targets[i].trap[0] != '\0') jw_str(w, e->targets[i].trap); else JW_LIT(w, "null");
        JW_LIT(w, "}");
    }
    JW_LIT(w, "]");
}

static void w_connections(jw_t *w, const detect_event_t *e, const event_ctx_t *ctx)
{
    (void)ctx;
    jw_fmt(w, "%" PRIu32, e->connections);
}

static void w_probes(jw_t *w, const detect_event_t *e, const event_ctx_t *ctx)
{
    (void)ctx;
    jw_fmt(w, "%" PRIu32, e->probes);
}

static void w_login_attempts(jw_t *w, const detect_event_t *e, const event_ctx_t *ctx)
{
    (void)ctx;
    jw_fmt(w, "%" PRIu32, e->login_attempts);
}

/* Attacker-chosen usernames: credentials, so private (rule 7). */
static void w_usernames(jw_t *w, const detect_event_t *e, const event_ctx_t *ctx)
{
    (void)ctx;
    JW_LIT(w, "[");
    for (uint8_t i = 0; i < e->n_usernames && i < DETECT_MAX_USERNAMES; i++) {
        if (i) JW_LIT(w, ",");
        jw_str(w, e->usernames[i]);
    }
    JW_LIT(w, "]");
}

static void w_persona(jw_t *w, const detect_event_t *e, const event_ctx_t *ctx)
{
    (void)e;
    if (ctx->persona != NULL) jw_str(w, ctx->persona); else JW_LIT(w, "null");
}

static void w_severity(jw_t *w, const detect_event_t *e, const event_ctx_t *ctx)
{
    (void)ctx;
    switch (e->severity) {
    case DETECT_SEV_LOW:    JW_LIT(w, "\"low\""); break;
    case DETECT_SEV_MEDIUM: JW_LIT(w, "\"medium\""); break;
    case DETECT_SEV_HIGH:   JW_LIT(w, "\"high\""); break;
    default:                JW_LIT(w, "null"); break;
    }
}

/* Password classifications only (D-08): counts and known-default ids. */
static void w_credentials(jw_t *w, const detect_event_t *e, const event_ctx_t *ctx)
{
    (void)ctx;
    jw_fmt(w, "{\"known\":%" PRIu32 ",\"unknown\":%" PRIu32 ",\"known_ids\":[",
           e->creds_known, e->creds_unknown);
    for (uint8_t i = 0; i < e->n_known && i < DETECT_MAX_KNOWN; i++) {
        jw_fmt(w, "%s\"KD-%04u\"", i ? "," : "", (unsigned)(e->known_ids[i] % 10000u));
    }
    JW_LIT(w, "]}");
}

/* What clients sent (request lines, banner replies; attacker text): private. */
static void w_clients(jw_t *w, const detect_event_t *e, const event_ctx_t *ctx)
{
    (void)ctx;
    JW_LIT(w, "[");
    for (uint8_t i = 0; i < e->n_clients && i < DETECT_MAX_CLIENTS; i++) {
        if (i) JW_LIT(w, ",");
        jw_str(w, e->clients[i]);
    }
    JW_LIT(w, "]");
}

static void w_clients_more(jw_t *w, const detect_event_t *e, const event_ctx_t *ctx)
{
    (void)ctx;
    jw_fmt(w, "%" PRIu32, e->clients_more);
}

/* Who the source is: scan-back result stored in the event (D-24). Private:
 * vendor / model / friendly name may be the device's own (untrusted) text. */
static void w_ident(jw_t *w, const detect_event_t *e, const event_ctx_t *ctx)
{
    const detect_ident_t *d = &e->ident;
    jw_fmt(w, "{\"state\":\"%s\"", ident_state_name(d->state));
    /* A MAC + SYN result is kept while the scan waits and runs (pending). */
    const bool result = d->state == IDENT_STATE_DONE || d->state == IDENT_STATE_PASSIVE ||
                        d->state == IDENT_STATE_WAITING || (d->state == IDENT_STATE_PENDING && d->evidence != 0);
    if (!result) {
        JW_LIT(w, "}");
        return;
    }
    jw_fmt(w, ",\"device_class\":\"%s\",\"os_class\":\"%s\",\"confidence\":\"%s\"",
           ident_class_name(d->device_class), ident_os_name(d->os_class), ident_conf_name(d->confidence));
    static const struct { const char *key; size_t off; size_t cap; } strs[] = {
        { "vendor", offsetof(detect_ident_t, vendor), IDENT_VENDOR_MAX },
        { "model", offsetof(detect_ident_t, model), IDENT_MODEL_MAX },
        { "friendly_name", offsetof(detect_ident_t, friendly), IDENT_NAME_MAX },
        { "syn_label", offsetof(detect_ident_t, syn_label), IDENT_LABEL_MAX },
    };
    for (size_t i = 0; i < sizeof(strs) / sizeof(strs[0]); i++) {
        char v[IDENT_MODEL_MAX + 1];      /* the largest of them */
        const size_t cap = strs[i].cap < IDENT_MODEL_MAX ? strs[i].cap : IDENT_MODEL_MAX;
        memcpy(v, (const char *)d + strs[i].off, cap);
        v[cap] = '\0';
        jw_fmt(w, ",\"%s\":", strs[i].key);
        if (v[0] != '\0') jw_str(w, v); else JW_LIT(w, "null");
    }
    JW_LIT(w, ",\"evidence\":[");
    bool first = true;
    for (uint8_t b = 0; b < IDENT_EV_COUNT_; b++) {
        if (!(d->evidence & (1u << b))) continue;
        if (!first) JW_LIT(w, ",");
        first = false;
        if (b == IDENT_EV_SYN) {
            JW_LIT(w, "\"SYN_");
            for (const char *c = ident_os_name(d->syn_os); *c; c++) jw_fmt(w, "%c", *c >= 'a' && *c <= 'z' ? *c - 32 : *c);
            JW_LIT(w, "\"");
        } else if (b == IDENT_EV_API && d->api[0] != '\0') {
            /* api is our pack id (validated: [a-z0-9_]) */
            JW_LIT(w, "\"API_");
            for (size_t k = 0; k < IDENT_API_MAX && d->api[k]; k++) {
                const char c = d->api[k];
                jw_fmt(w, "%c", c >= 'a' && c <= 'z' ? c - 32 : (c >= '0' && c <= '9') || c == '_' ? c : '_');
            }
            JW_LIT(w, "\"");
        } else {
            jw_fmt(w, "\"%s\"", ident_ev_name(b));
        }
    }
    JW_LIT(w, "],\"flags\":[");
    first = true;
    for (uint8_t b = 0; b < IDENT_FL_COUNT_; b++) {
        if (!(d->flags & (1u << b))) continue;
        jw_fmt(w, "%s\"%s\"", first ? "" : ",", ident_flag_name(b));
        first = false;
    }
    jw_fmt(w, "],\"ports\":{\"tried\":%u,\"open\":[", d->n_ports);
    for (uint8_t i = 0; i < d->n_open && i < IDENT_MAX_OPEN; i++) jw_fmt(w, "%s%u", i ? "," : "", d->open[i]);
    jw_fmt(w, "],\"refused\":%u,\"timeout\":%u}", d->n_refused, d->n_timeout);
    jw_fmt(w, ",\"ping\":{\"sent\":%u,\"replies\":%u", d->ping_sent, d->ping_replies);
    if (d->ping_replies > 0) jw_fmt(w, ",\"ttl\":%u,\"rtt_min_ms\":%u,\"rtt_max_ms\":%u", d->ttl, d->rtt_min_ms, d->rtt_max_ms);
    jw_fmt(w, "},\"scan\":{\"ago_s\":%" PRIu32 ",\"duration_ms\":%u,\"packets\":%u,\"scans\":%u}}",
           ctx->now_s - d->scanned_s, d->duration_ms, d->packets, d->scans);
}

/* ARP spoof (S3.2): the gateway IP claimed and its real MAC. Private (an IP and a MAC). */
static void w_arp(jw_t *w, const detect_event_t *e, const event_ctx_t *ctx)
{
    (void)ctx;
    if (e->kind != DETECT_KIND_ARP) {
        JW_LIT(w, "null");
        return;
    }
    const uint8_t *a = e->arp_claimed_ip, *m = e->arp_expected_mac;
    jw_fmt(w, "{\"target\":\"%s\",\"claimed_ip\":\"%u.%u.%u.%u\",\"expected_mac\":\"%02x:%02x:%02x:%02x:%02x:%02x\","
              "\"packets\":%" PRIu32 "}", e->arp_target == DETECT_ARP_SESSION ? "session" : "gateway", a[0], a[1], a[2], a[3], m[0], m[1], m[2], m[3], m[4], m[5], e->arp_packets);
}

/* Live presence of the source (ARP polling): private. */
static void w_presence(jw_t *w, const detect_event_t *e, const event_ctx_t *ctx)
{
    if (ctx->presence != NULL) ctx->presence(w, e, ctx->presence_arg); else JW_LIT(w, "null");
}

/* ---- the schema --------------------------------------------------------- */

const event_field_t event_fields[] = {
    { "id",             EVENT_SHAREABLE, w_id },             /* local counter, no identity */
    { "kind",           EVENT_SHAREABLE, w_kind },           /* "scan" | "login" | "arp_spoof" (attack type) */
    { "persona",        EVENT_SHAREABLE, w_persona },
    { "severity",       EVENT_SHAREABLE, w_severity },
    { "first_ago_s",    EVENT_SHAREABLE, w_first_ago },
    { "last_ago_s",     EVENT_SHAREABLE, w_last_ago },
    { "first_time",     EVENT_SHAREABLE, w_first_time },     /* UTC ISO 8601 or null (no wall clock) */
    { "last_time",      EVENT_SHAREABLE, w_last_time },
    { "src",            EVENT_PRIVATE,   w_src },
    { "src_port",       EVENT_PRIVATE,   w_src_port },
    { "mac",            EVENT_PRIVATE,   w_mac },
    { "targets",        EVENT_SHAREABLE, w_targets },        /* our own decoy ports/services/traps */
    { "connections",    EVENT_SHAREABLE, w_connections },
    { "probes",         EVENT_SHAREABLE, w_probes },         /* half-open SYN probes */
    { "login_attempts", EVENT_SHAREABLE, w_login_attempts },
    { "usernames",      EVENT_PRIVATE,   w_usernames },
    { "usernames_more", EVENT_SHAREABLE, w_usernames_more }, /* a count, no names */
    { "credentials",    EVENT_SHAREABLE, w_credentials },    /* counts + public KD ids, no secrets */
    { "clients",        EVENT_PRIVATE,   w_clients },        /* request lines, banner replies */
    { "clients_more",   EVENT_SHAREABLE, w_clients_more },   /* a count, no text */
    { "ident",          EVENT_PRIVATE,   w_ident },          /* scan-back: class, vendor, model, evidence */
    { "presence",       EVENT_PRIVATE,   w_presence },       /* live ARP presence of the source */
    { "arp",            EVENT_PRIVATE,   w_arp },            /* ARP spoof: target (gateway|session), claimed IP, its real MAC */
};
const size_t event_n_fields = sizeof(event_fields) / sizeof(event_fields[0]);

const char *event_privacy_name(event_privacy_t p)
{
    switch (p) {
    case EVENT_PRIVATE:   return "private";
    case EVENT_SHAREABLE: return "shareable";
    }
    return "?";
}

void event_to_json(jw_t *w, const detect_event_t *e, const event_ctx_t *ctx, event_view_t view)
{
    if (e == NULL || ctx == NULL) {
        w->overflow = true;     /* nothing sensible to write; make the caller drop it */
        return;
    }
    jw_fmt(w, "{\"schema\":%d,\"view\":\"%s\"", EVENT_SCHEMA_VERSION,
           view == EVENT_VIEW_ALL ? "all" : "shareable");
    for (size_t i = 0; i < event_n_fields; i++) {
        const event_field_t *f = &event_fields[i];
        if (((unsigned)view & (unsigned)f->privacy) == 0) continue;
        JW_LIT(w, ",");
        jw_str(w, f->name);
        JW_LIT(w, ":");
        f->write(w, e, ctx);
    }
    JW_LIT(w, "}");
}
