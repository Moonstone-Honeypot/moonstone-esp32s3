#pragma once

/*
 * Deterministic classification of a scan-back target (D-24, rule 9): what
 * the scan observed goes in, Moonstone's own device class / OS class /
 * confidence / evidence comes out, driven by packs/intel (vendors, ports,
 * hints, probes, rules). Pure C, no ESP-IDF, host-tested.
 *
 * Device text (banners, titles, names, models) is attacker-controlled. Only
 * model, friendly name and manufacturer are kept (sanitised, capped);
 * everything else is matched against hints and dropped. MACs found in
 * payloads are compared and dropped.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "ident.h"
#include "intel.h"
#include "lanparse.h"

#ifdef __cplusplus
extern "C" {
#endif

#define IDENT_MAX_SUGG  48

/* Where a suggestion came from; on equal strength the lower one wins. */
typedef enum {
    IDENT_G_API = 0, IDENT_G_UPNP, IDENT_G_RULE, IDENT_G_MDNS, IDENT_G_NAME, IDENT_G_MAC,
    IDENT_G_PORT, IDENT_G_TEXT, IDENT_G_SYN, IDENT_G_TTL,
} ident_group_t;

typedef struct {
    uint8_t cls, os, strength, group;
    const char *vendor;           /* our text (intel), or NULL */
} ident_sugg_t;

/** Everything one scan observed. Zero it (ident_obs_init), fill it, classify it. */
typedef struct {
    bool has_mac;
    uint8_t mac[6];
    /* SYN fingerprint of the attack itself (passive) */
    bool has_syn;
    uint8_t syn_os;
    char syn_label[IDENT_LABEL_MAX + 1];
    /* ping */
    uint8_t ping_sent, ping_replies, ttl;
    uint16_t rtt_min_ms, rtt_max_ms;
    /* reverse DNS at the gateway */
    char ptr_name[LAN_DNS_NAME_MAX + 1];
    /* mDNS */
    bool mdns_answered;
    lan_mdns_t mdns;
    /* SSDP + UPnP description */
    bool ssdp_answered;
    char ssdp_server[LAN_SSDP_MAX + 1];
    bool location_mismatch;
    bool xml_ok;
    char xml_manufacturer[IDENT_VENDOR_MAX + 1], xml_model[IDENT_MODEL_MAX + 1];
    char xml_friendly[IDENT_NAME_MAX + 1], xml_type[IDENT_MODEL_MAX + 1];
    /* NetBIOS */
    char netbios[LAN_NETBIOS_MAX + 1];
    /* ports */
    uint8_t n_ports, n_refused, n_timeout, n_open;
    uint16_t open[INTEL_MAX_PORTS];
    /* device API (first probe that answered) */
    const intel_probe_t *api;
    char api_vendor[IDENT_VENDOR_MAX + 1], api_model[IDENT_MODEL_MAX + 1];
    char api_friendly[IDENT_NAME_MAX + 1];
    /* suggestions from text seen in passing (banners, HTTP headers/titles, API type/OS) */
    uint8_t n_sugg;
    ident_sugg_t sugg[IDENT_MAX_SUGG];
    uint32_t evidence;            /* evidence set in passing (BANNER, HTTP) */
    bool budget_exhausted;
    uint16_t duration_ms;
    uint8_t packets;
} ident_obs_t;

void ident_obs_init(ident_obs_t *o);

/**
 * Match untrusted text against the hints of `source` and keep only the
 * suggestion (the text itself is not kept). group: where it came from.
 * ev: evidence bit to set on a match (IDENT_EV_COUNT_ for none). Returns
 * the hint that matched, or NULL.
 */
const intel_hint_t *ident_obs_text(ident_obs_t *o, const intel_t *in, uint8_t source, const char *text,
                                   uint8_t group, uint8_t ev);

/** Record one probed port: open (1), refused (0) or timeout (-1). */
void ident_obs_port(ident_obs_t *o, uint16_t port, int state);

/** Turn the observations into the event's ident (state DONE). in may be NULL (no data: little to say). */
void ident_classify(const ident_obs_t *o, const intel_t *in, uint32_t now_s, detect_ident_t *out);

#ifdef __cplusplus
}
#endif
