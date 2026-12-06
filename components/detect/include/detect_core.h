#pragma once

/*
 * Detection ring buffer with per-source dedupe. Pure C99, no ESP-IDF
 * dependencies: compiled unchanged into the firmware and the host tests.
 * Not thread-safe; the IDF wrapper (detect.h) adds locking.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "ident.h"

#ifdef __cplusplus
extern "C" {
#endif

#define DETECT_MAX_EVENTS      32   /* ring size; oldest is overwritten */
#define DETECT_DEDUPE_WINDOW_S 60   /* same source within this -> update, no new alert */
#define DETECT_MAX_PORTS       4    /* distinct target ports remembered per event */
#define DETECT_MAX_USERNAMES   3    /* distinct usernames remembered per event */
#define DETECT_USERNAME_MAX    32   /* bytes kept per username (excl. NUL) */
#define DETECT_SERVICE_MAX     11
#define DETECT_TRAP_MAX        32   /* trap id from the pack */
#define DETECT_MAX_KNOWN       4    /* distinct known-default ids remembered per event */
#define DETECT_CLIENT_MAX      128  /* bytes kept per client line: request lines, bot commands
                                       with their download URL (adb "shell:... wget http://...") */
#define DETECT_MAX_CLIENTS     3    /* distinct client lines kept: the first + the latest */
#define DETECT_MAX_ALARMED     6    /* distinct services one event can alarm for */

/* Severity (pack: detection.handshake / login_attempt). 0 = unset. */
enum { DETECT_SEV_LOW = 1, DETECT_SEV_MEDIUM = 2, DETECT_SEV_HIGH = 3 };
#define DETECT_PROBE_SEV_MAX DETECT_SEV_MEDIUM   /* a SYN probe's severity is capped here (D-06) */

/* Password classification passed with a login attempt (D-08). The password
 * itself never reaches detect: only this result. */
#define DETECT_CRED_UNCLASSIFIED 0xFFFFu   /* no password seen / trap doesn't classify */
#define DETECT_CRED_UNKNOWN      0u        /* not in the known-default list */
/* 1..9999 = known-default id (KD-0001 ...) */

/** What was hit: one decoy port of one trap. Strings are copied. */
typedef struct {
    uint16_t port;
    const char *service;            /* short protocol name, e.g. "telnet" */
    const char *trap;               /* pack trap id, e.g. "telnet-busybox"; may be NULL */
    uint8_t severity;               /* DETECT_SEV_*; 0 = unset */
} detect_hit_t;

/** Source address. Only IPv4 is produced today; v6 fits without API changes. */
typedef struct {
    uint8_t family;                 /* 4 or 6; 0 = unset */
    uint8_t addr[16];               /* v4: first 4 bytes, network order */
} moonstone_addr_t;

/** True if both are set and equal (family and address). */
bool moonstone_addr_equal(const moonstone_addr_t *a, const moonstone_addr_t *b);

/**
 * Write the address as text ("192.168.1.5"; IPv6 as "ipv6" until IPv6
 * listeners exist). Returns false, writing "", for an unset address or a
 * buffer under MOONSTONE_ADDR_STR_MAX bytes.
 */
#define MOONSTONE_ADDR_STR_MAX 16
bool moonstone_addr_format(const moonstone_addr_t *a, char *buf, size_t cap);

typedef struct {
    uint16_t port;
    uint8_t severity;               /* highest DETECT_SEV_* seen on this port */
    char service[DETECT_SERVICE_MAX + 1];
    char trap[DETECT_TRAP_MAX + 1];
} detect_target_t;

/*
 * What an event records. Activity from one source is grouped per kind, so a
 * port scan and a login attempt from the same host are separate events:
 *   SCAN:  completed handshakes with no login (nmap -sT, -sV connects, ...)
 *          and half-open SYN probes (nmap -sS: SYN, our SYN-ACK, then RST or
 *          silence; counted in `probes`, never in `connections`)
 *   LOGIN: login attempts; also owns the handshake of each login session
 */
typedef enum {
    DETECT_KIND_SCAN  = 1,
    DETECT_KIND_LOGIN = 2,
    DETECT_KIND_ARP   = 3,          /* ARP spoof: another MAC claims the gateway's IP (S3.2).
                                       Grouped by the spoofer's MAC; src stays unset until its
                                       own IP is confirmed (detect_ring_set_src) */
} detect_kind_t;

typedef struct {
    uint32_t id;                    /* unique, increasing; 0 = empty slot */
    uint8_t kind;                   /* detect_kind_t */
    bool pending;                   /* SCAN started while the source had an open LOGIN
                                       event: not yet alerted/counted (see below) */
    bool alerted;                   /* has reached alarm severity (set by detect.c) */
    uint32_t first_s;               /* device uptime seconds */
    uint32_t last_s;
    moonstone_addr_t src;
    uint16_t last_src_port;
    bool has_mac;
    uint8_t mac[6];
    uint8_t n_targets;
    detect_target_t targets[DETECT_MAX_PORTS];
    uint32_t connections;
    uint32_t probes;                /* half-open SYN probes (no handshake completed) */
    uint32_t login_attempts;
    uint8_t n_usernames;            /* the FIRST distinct ones, in order */
    char usernames[DETECT_MAX_USERNAMES][DETECT_USERNAME_MAX + 1];
    uint32_t usernames_more;        /* attempts with a name not in the (full) list */
    uint8_t severity;               /* highest DETECT_SEV_* seen */
    uint8_t n_known;
    uint16_t known_ids[DETECT_MAX_KNOWN];   /* distinct known-default ids, first ones kept */
    uint32_t creds_known;           /* attempts whose password was a known default */
    uint32_t creds_unknown;         /* attempts whose password was not */
    uint8_t n_clients;
    char clients[DETECT_MAX_CLIENTS][DETECT_CLIENT_MAX + 1];   /* distinct, sanitised, in order */
    uint32_t clients_more;          /* distinct lines seen but no longer kept */
    uint8_t n_alarmed;              /* services this event has alarmed for (D-19); internal */
    char alarmed[DETECT_MAX_ALARMED][DETECT_SERVICE_MAX + 1];
    detect_ident_t ident;           /* scan-back result for the source (D-24); private */
    /* DETECT_KIND_ARP only: the spoofer's MAC is `mac` */
    uint8_t arp_target;             /* detect_arp_target_t: what it claimed to be */
    uint8_t arp_claimed_ip[4];      /* the IP it claimed (gateway, or the dashboard session's device) */
    uint8_t arp_expected_mac[6];    /* that IP's real MAC (gateway baseline, or the session's MAC) */
    uint32_t arp_packets;           /* spoofed ARP packets seen */
} detect_event_t;

typedef struct {
    detect_event_t ev[DETECT_MAX_EVENTS];
    uint32_t next_slot;             /* where the next new event goes */
    uint32_t next_id;
    uint32_t count;                 /* populated slots, <= DETECT_MAX_EVENTS */
} detect_ring_t;

void detect_ring_init(detect_ring_t *r);

/**
 * Record a completed TCP handshake in the source's open SCAN event (same
 * source, last activity within DETECT_DEDUPE_WINDOW_S). Returns the event
 * updated or created; *is_new tells whether it is a new alert.
 *
 * If the source already has an open LOGIN event on the same service, a new
 * SCAN event starts `pending`: the handshake is probably the next login
 * session, so no new alert yet. A connection to another service is a new
 * attack and alerts at once. A second connection proves a scan and raises it then (is_new);
 * a login from that session claims it instead (see detect_ring_login). Never fails for valid arguments
 * (evicts the oldest event when full); returns NULL only on bad arguments.
 */
detect_event_t *detect_ring_connection(detect_ring_t *r, uint32_t now_s, const moonstone_addr_t *src,
                                       uint16_t src_port, const detect_hit_t *hit, bool *is_new);

/**
 * Record a half-open SYN probe: a SYN to a decoy port whose handshake was
 * never completed (the scanner reset it, or never answered our SYN-ACK).
 * Goes to the source's open SCAN event like a connection, but counts in
 * `probes`. Severity is the trap's handshake severity capped at MEDIUM
 * (D-06): a lone SYN proves less than a handshake, and on the LAN its source
 * address can be forged. last_src_port is left alone, so a probe never
 * stands in for a login session's handshake. A probe proves a scan, so it
 * releases a `pending` event (*is_new). Returns NULL only on bad arguments.
 */
detect_event_t *detect_ring_probe(detect_ring_t *r, uint32_t now_s, const moonstone_addr_t *src,
                                  const detect_hit_t *hit, bool *is_new);

/**
 * Record a login attempt with the given (untrusted, possibly binary) username
 * in the source's open LOGIN event, creating one if needed. The session's own
 * handshake (same src_port, the last thing recorded in the open SCAN event)
 * belongs to the login:
 *   - SCAN event holds only that handshake, no LOGIN event open: the SCAN
 *     event becomes the LOGIN event in place (same id, same position);
 *   - otherwise the handshake moves into the LOGIN event and the SCAN event
 *     is dropped if that was all it held.
 * So a login session is one event, and every event id that was ever logged
 * as new stays visible. *is_new is false when the handshake already alerted.
 */
detect_event_t *detect_ring_login(detect_ring_t *r, uint32_t now_s, const moonstone_addr_t *src,
                                  uint16_t src_port, const detect_hit_t *hit,
                                  const char *username, size_t username_len, uint16_t cred,
                                  bool *is_new);

/**
 * Record what a client sent first (an HTTP request line, a banner reply).
 * Goes to the source's open SCAN event (the session's handshake), created if
 * needed. Kept (sanitised, truncated): the FIRST distinct line (first
 * contact, e.g. the tool's banner) and the most RECENT ones (a bot's payload
 * command comes after its reconnaissance); lines pushed out are counted.
 */
detect_event_t *detect_ring_client(detect_ring_t *r, uint32_t now_s, const moonstone_addr_t *src,
                                   uint16_t src_port, const detect_hit_t *hit,
                                   const char *hello, size_t hello_len, bool *is_new);

/* What a spoofed ARP (or relayed frame) claimed to be. */
typedef enum {
    DETECT_ARP_GATEWAY = 0,   /* the gateway (S3.2) */
    DETECT_ARP_SESSION = 1,   /* the device logged in to the dashboard (D-11) */
} detect_arp_target_t;

/**
 * Record a spoofed ARP packet: `mac` claims `claimed_ip` (the gateway, or
 * the dashboard session's device: target), whose real MAC is
 * `expected_mac`. Grouped by MAC and target in the dedupe window; severity
 * HIGH. src stays unset until detect_ring_set_src. *is_new: a new event.
 * Returns NULL only on bad arguments.
 */
detect_event_t *detect_ring_arp(detect_ring_t *r, uint32_t now_s, const uint8_t mac[6], const uint8_t claimed_ip[4],
                                const uint8_t expected_mac[6], uint8_t target, bool *is_new);

/**
 * Give an ARP event its spoofer's confirmed IP (once known). Returns false if
 * there is no such event or src is invalid.
 */
bool detect_ring_set_src(detect_ring_t *r, uint32_t id, const moonstone_addr_t *src);

/**
 * Store a scan-back result (or state) for event `id` and for the other events
 * of the same source that have no finished result yet. `mac` (may be NULL)
 * is the MAC the scan was made for: events recorded with a different MAC are
 * another device that had this IP and are left alone. A finished result
 * replaces an earlier one unless its confidence is lower (then only the scan
 * count goes up); a non-finished state never replaces a finished result.
 * With no valid src (an ARP event whose spoofer's IP is not known yet) only
 * event `id` is updated, and only if its MAC matches. Returns how many events
 * were updated.
 */
size_t detect_ring_set_ident(detect_ring_t *r, uint32_t id, const moonstone_addr_t *src, const uint8_t *mac,
                             const detect_ident_t *ident);

/**
 * Give e the newest finished scan-back result of another event from the same
 * source and a compatible MAC, if e has none yet. Called after the MAC is
 * known (detect.c), so results follow the device, not just the IP.
 */
void detect_ring_inherit_ident(detect_ring_t *r, detect_event_t *e);

/**
 * Decide whether this hit on e raises an alarm, and which service it names
 * (D-19: announce the most recent new attack). Call only
 * while e is at alarm severity. An alarm is raised
 *   - when `first` (e has just reached alarm severity): naming the hit's
 *     service if the hit itself is at `threshold` or above, else the newest
 *     target that is (an event released from pending by a low hit);
 *   - later, for each hit at `threshold` or above on a service e has not
 *     alarmed for yet (at most DETECT_MAX_ALARMED services per event).
 * The service is recorded in e and copied (sanitised) to out. hit may be
 * NULL (out is then the best target, or ""). Returns false when this hit
 * raises no alarm (out is then "").
 */
bool detect_event_alarm(detect_event_t *e, const detect_hit_t *hit, uint8_t threshold, bool first,
                        char out[DETECT_SERVICE_MAX + 1]);

/** Remove all events. Event ids keep increasing across clears. */
void detect_ring_clear(detect_ring_t *r);

/** i-th event counting from the newest (0 = newest). NULL past the end. */
const detect_event_t *detect_ring_newest(const detect_ring_t *r, size_t i);

/**
 * Copy `len` untrusted bytes into dst (size cap) keeping only printable ASCII
 * 0x20..0x7E; others become '?'. Always NUL-terminates. Returns bytes written.
 */
size_t detect_sanitize(char *dst, size_t cap, const char *src, size_t len);

#ifdef __cplusplus
}
#endif
