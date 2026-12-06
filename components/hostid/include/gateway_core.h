#pragma once

/*
 * Gateway watch (S3.2): ARP spoofing of the default gateway.
 *
 * Moonstone learns the gateway's MAC once per network (exactly one MAC must
 * answer our ARP request), keeps it (NVS, pinned as a static lwIP ARP entry)
 * and raises a high alarm when another MAC claims the gateway's IP. No
 * promiscuous mode: only ARP that reaches Moonstone (broadcast, or sent to
 * it) is seen, so a spoof aimed at one victim only stays invisible; a spoof
 * of the whole subnet, or gratuitous ARP, is caught.
 *
 * The spoofer's ARP only carries its MAC. Its real IP is learned from its
 * own ARP (sender IP other than the gateway's) and is only trusted after an
 * ARP request to that IP is answered by the spoofer's MAC and no other
 * (gw_probe_*): a spoofer can claim anyone's IP, and an innocent host must
 * never be scanned or named in its place.
 *
 * Pure C, no ESP-IDF: compiled unchanged into the firmware and the host
 * tests. Not thread-safe; hostid.c locks it.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define GW_MAX_SPOOFERS      4      /* least recently active is evicted */
#define GW_NEW_PER_MIN       4      /* new spoofer MACs reported per minute; ARP is forgeable */
#define GW_CONFIRM_RETRY_S   30     /* per spoofer: at most one IP confirmation per 30 s */
#define GW_PROBE_MAX_MACS    4      /* distinct MACs remembered per ARP probe */

typedef struct {
    bool used;
    uint8_t mac[6];
    uint32_t first_s, last_s;       /* spoofed ARP (claiming the gateway) */
    uint32_t packets;
    uint32_t event_id;              /* latest detection event (set by the caller) */

    bool has_cand;                  /* an IP it used in its own ARP (unconfirmed) */
    uint8_t cand_ip[4];
    bool has_ip;                    /* confirmed: answered for it, and nobody else did */
    uint8_t ip[4];
    bool confirming;
    bool tried;
    uint32_t confirm_s;             /* last confirmation attempt */
} gw_spoofer_t;

typedef struct {
    bool has_net;                   /* connected: our address, mask and gateway are known */
    bool known_gw;                  /* gw_ip holds the last gateway (kept across reconnects) */
    uint8_t my_ip[4], mask[4], gw_ip[4];
    bool has_baseline;
    uint8_t gw_mac[6];
    gw_spoofer_t sp[GW_MAX_SPOOFERS];
    uint32_t rate_start_s;
    uint8_t rate_n;
    uint32_t dropped;               /* spoofer MACs over the rate limit (not reported) */
} gw_watch_t;

typedef enum {
    GW_ARP_IGNORED = 0,             /* not about the gateway or a known spoofer */
    GW_ARP_GATEWAY_UNKNOWN,         /* claims the gateway, but no baseline yet */
    GW_ARP_GATEWAY_OK,              /* the gateway itself */
    GW_ARP_SPOOF_NEW,               /* a new MAC claims the gateway's IP: alarm */
    GW_ARP_SPOOF,                   /* a known spoofer again */
    GW_ARP_SPOOF_DROPPED,           /* a new MAC, over GW_NEW_PER_MIN: counted only */
    GW_ARP_SPOOFER_CAND,            /* a spoofer used a new IP of its own: confirm it */
    GW_ARP_SPOOFER_SELF,            /* a spoofer's ordinary ARP (no change) */
} gw_arp_t;

void gw_init(gw_watch_t *g);

/**
 * Our address, mask and gateway (network order). A different gateway (or
 * network) forgets the baseline and the spoofers; returns true then. All
 * zero = not connected.
 */
bool gw_set_net(gw_watch_t *g, const uint8_t my_ip[4], const uint8_t mask[4], const uint8_t gw_ip[4]);

void gw_set_baseline(gw_watch_t *g, const uint8_t mac[6]);

/** Forget the baseline and the spoofers (re-learn; /api/clear while testing). */
void gw_forget(gw_watch_t *g);

/** On our subnet, and not us, the gateway, the network or the broadcast address. */
bool gw_on_lan(const gw_watch_t *g, const uint8_t ip[4]);

/**
 * One ARP packet: its sender MAC and sender IP. *idx (may be NULL) is the
 * spoofer's index for the SPOOF* and SPOOFER* results.
 */
gw_arp_t gw_arp(gw_watch_t *g, uint32_t now_s, const uint8_t mac[6], const uint8_t ip[4], size_t *idx);

/**
 * A spoofer whose candidate IP should be confirmed now (never confirmed, or a
 * new candidate, and GW_CONFIRM_RETRY_S since its last try). Marks it
 * confirming. Returns false if none.
 */
bool gw_confirm_due(gw_watch_t *g, uint32_t now_s, size_t *idx);

/** Result of confirming spoofer idx's candidate ip. Returns true if ip is now its confirmed IP. */
bool gw_confirm_done(gw_watch_t *g, size_t idx, const uint8_t ip[4], bool ok);

/* ---- ARP probe: who answers for one IP ----------------------------------- */

typedef struct {
    uint8_t ip[4];
    uint8_t n;                      /* distinct MACs, at most GW_PROBE_MAX_MACS */
    uint8_t mac[GW_PROBE_MAX_MACS][6];
    bool more;                      /* more distinct MACs than kept */
} gw_probe_t;

typedef enum {
    GW_PROBE_NONE = 0,              /* nobody answered */
    GW_PROBE_UNIQUE,                /* exactly one MAC (and it is the expected one, if given) */
    GW_PROBE_OTHER,                 /* exactly one MAC, not the expected one */
    GW_PROBE_CONFLICT,              /* more than one MAC answered */
} gw_verdict_t;

void gw_probe_start(gw_probe_t *p, const uint8_t ip[4]);

/** An ARP packet with this sender MAC and IP arrived while probing. */
void gw_probe_add(gw_probe_t *p, const uint8_t mac[6], const uint8_t ip[4]);

/** expect may be NULL (learning the gateway: any single MAC). The MAC goes to mac_out (may be NULL). */
gw_verdict_t gw_probe_verdict(const gw_probe_t *p, const uint8_t *expect, uint8_t mac_out[6]);

const char *gw_verdict_name(gw_verdict_t v);

#ifdef __cplusplus
}
#endif
