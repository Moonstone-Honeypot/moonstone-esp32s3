#pragma once

/*
 * Suspects: the sources that sent a SYN to a decoy or set off an alarm, and
 * nothing else (D-24: no network inventory). Per suspect: its latest SYN
 * fingerprint (our label), scan-back bookkeeping (rule 10: completed
 * handshake, rate limit) and ARP presence for the unplug test. Scan-back
 * RESULTS are not kept here: they live in the detection events (ident).
 * Pure C, no ESP-IDF: compiled unchanged into the firmware and the host
 * tests. Not thread-safe; hostid.c locks it.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "ident.h"
#include "json_writer.h"

#ifdef __cplusplus
extern "C" {
#endif

#define HOSTID_MAX_SUSPECTS  16     /* least recently active unwatched entry is evicted */
#define HOSTID_MAX_WATCHED   8      /* hosts polled for presence at once */
#define HOSTID_WATCH_S       (24u * 3600u)   /* watch this long after the last alarm */
#define HOSTID_OFFLINE_S     20     /* no ARP answer for this long = offline */

typedef struct {
    bool used;
    uint8_t ip[4];                  /* network order */
    bool has_mac;
    uint8_t mac[6];
    uint32_t last_s;                /* last activity (eviction order) */
    uint32_t active_s;              /* last time it was seen attacking us: SYN, alert, open session */

    /* SYN fingerprint of its latest SYN to a decoy (our label, informational) */
    bool has_syn;
    uint8_t syn_os;
    char syn_label[IDENT_LABEL_MAX + 1];

    /* scan-back bookkeeping */
    bool handshake;                 /* a completed handshake was seen, or it spoofed the gateway
                                       from a confirmed IP (rule 10) */
    bool spoofer;                   /* ARP spoofer: re-confirm its IP (its MAC alone) before a scan */
    uint32_t event_id;              /* latest alarm event from it */
    bool queued;                    /* a scan is pending: waiting for quiet, or in the scan queue */
    bool waiting;                   /* pending and waiting for the source to go quiet (D-24) */
    bool wait_followup;             /* the pending scan is a follow-up */
    uint32_t wait_since_s;
    bool scanned;
    uint32_t scan_s;                /* last scan start */

    /* presence (watched only) */
    bool watched;
    uint32_t watch_until_s;
    bool seen;                      /* answered ARP since watching started */
    bool online;                    /* as last reported by hostid_core_presence() */
    uint32_t last_seen_s;           /* last ARP from it */
    uint32_t changed_s;             /* last online/offline transition */
    bool other_mac;                 /* its IP last answered from a different MAC */

    /* spoken identification update (D-19): what was last announced */
    bool said;
    uint8_t said_class;             /* ident_class_t */
    char said_vendor[IDENT_VENDOR_MAX + 1];
} hostid_suspect_t;

typedef struct {
    hostid_suspect_t s[HOSTID_MAX_SUSPECTS];
} hostid_table_t;

void hostid_core_init(hostid_table_t *t);

/** By MAC when both sides know it, else by IP (an entry with another MAC never matches). mac may be NULL. */
hostid_suspect_t *hostid_core_find(hostid_table_t *t, const uint8_t ip[4], const uint8_t *mac);

/** A SYN from ip reached a decoy: remember its fingerprint label and OS (os may be 0, label NULL). */
void hostid_core_syn(hostid_table_t *t, uint32_t now_s, const uint8_t ip[4], uint8_t os, const char *label);

/**
 * An event from (ip, mac) reached alarm severity: watch it for presence for
 * HOSTID_WATCH_S and remember the event. handshake: the event holds a
 * completed handshake. Returns the entry (NULL only for bad arguments).
 */
hostid_suspect_t *hostid_core_alert(hostid_table_t *t, uint32_t now_s, const uint8_t ip[4], const uint8_t *mac,
                                    uint32_t event_id, bool handshake);

/**
 * Should a scan be pending? Needs a handshake, nothing pending, and rescan_s
 * since the last scan. If so it becomes pending and waits for quiet
 * (hostid_core_ready); returns true.
 */
bool hostid_core_scan_due(hostid_suspect_t *s, uint32_t now_s, uint32_t rescan_s);

/** ip did something to a decoy (e.g. a session is still open): restarts its quiet time. */
void hostid_core_activity(hostid_table_t *t, uint32_t now_s, const uint8_t ip[4]);

/**
 * Wait for quiet (D-24): a pending scan starts once the
 * source has been quiet for quiet_s, or after max_wait_s of waiting at the
 * latest. Returns how many are ready (indices in idx, at most cap); they
 * stay queued until hostid_core_scan_started().
 */
size_t hostid_core_ready(hostid_table_t *t, uint32_t now_s, uint32_t quiet_s, uint32_t max_wait_s, size_t *idx,
                         size_t cap);

/** The queued scan started (now_s) or was dropped (started = false). */
void hostid_core_scan_started(hostid_suspect_t *s, uint32_t now_s, bool started);

/**
 * A scan of s finished with result d. True when it is worth a spoken update
 * (D-19): finished, confidence >= min_conf, a known device class, and class
 * or vendor differ from what was last announced for s (rescans that find
 * the same thing stay silent). Records it as announced. s may be NULL.
 */
bool hostid_core_ident_news(hostid_suspect_t *s, const detect_ident_t *d, uint8_t min_conf);

/**
 * Continued scanning (D-24): watched, online suspects with a handshake whose
 * last scan is rescan_s old become pending (they wait for quiet like any
 * other scan); returns how many (indices in idx, at most cap).
 */
size_t hostid_core_followups(hostid_table_t *t, uint32_t now_s, uint32_t rescan_s, size_t *idx, size_t cap);

/** Forget scan times (testing aid: /api/clear). */
void hostid_core_reset_scans(hostid_table_t *t);

/**
 * An ARP packet from (mac, ip). Only watched suspects use it: refreshes
 * presence if the MAC is theirs, notes another MAC otherwise. Returns true
 * if it concerned a watched suspect.
 */
bool hostid_core_arp(hostid_table_t *t, uint32_t now_s, const uint8_t mac[6], const uint8_t ip[4]);

/** IPs of watched suspects (network order) for the ARP filter and polling. Returns the count. */
size_t hostid_core_watched_ips(const hostid_table_t *t, uint8_t ips[][4], size_t cap);

/**
 * Presence step: expires old watches and returns how many hosts changed
 * online state since the last call; their indices go to changed[] (cap
 * entries). Online = an ARP from its MAC within HOSTID_OFFLINE_S.
 */
size_t hostid_core_presence(hostid_table_t *t, uint32_t now_s, size_t *changed, size_t cap);

/** The event's live "presence" value for (ip, mac): object, or null if not watched. */
void hostid_core_presence_json(jw_t *w, const hostid_table_t *t, const uint8_t ip[4], const uint8_t *mac,
                               uint32_t now_s);

#ifdef __cplusplus
}
#endif
