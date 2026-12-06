#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "detect_core.h"
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Severity at which activity is an alarm (D-06): a knock is logged, a doorknob alarms. */
#define DETECT_ALARM_SEVERITY DETECT_SEV_MEDIUM

/**
 * Called for every reported attempt on an event at alarm severity
 * (>= DETECT_ALARM_SEVERITY, not held pending), outside the detect lock,
 * from the reporting task. Low-severity activity (e.g. an HTTP page visit)
 * is recorded but never calls this. is_new is true once per event: the
 * first time it reaches alarm severity (so a visit that escalates to a
 * login or SSH connection is counted once). alarm_service is non-NULL when
 * this attempt raises an alarm: on is_new, and again for each later attempt
 * at alarm severity on a service the event hasn't alarmed for (Telnet, then
 * SSH; see detect_event_alarm). It names the pack service id of that
 * attempt ("" for an ARP spoof). Must not block for long.
 */
typedef void (*detect_alert_cb_t)(const detect_event_t *ev, bool is_new, const char *alarm_service,
                                  void *ctx);

/** MAC lookup hook (e.g. netmgr_lookup_mac); may be NULL. */
typedef bool (*detect_mac_lookup_t)(uint32_t ipv4, uint8_t mac[6]);

esp_err_t detect_init(detect_alert_cb_t alert_cb, void *ctx, detect_mac_lookup_t mac_lookup);

/** A TCP handshake completed on a decoy port. Thread-safe. */
void detect_report_connection(const moonstone_addr_t *src, uint16_t src_port, const detect_hit_t *hit);

/**
 * A half-open SYN probe on a decoy port (handshake never completed; see
 * detect_ring_probe). Severity is capped at MEDIUM. Thread-safe.
 */
void detect_report_probe(const moonstone_addr_t *src, const detect_hit_t *hit);

/**
 * A decoy received a login attempt. Username bytes are untrusted. `cred` is
 * the password's classification (DETECT_CRED_*), never the password.
 * Thread-safe.
 */
void detect_report_login(const moonstone_addr_t *src, uint16_t src_port, const detect_hit_t *hit,
                         const char *username, size_t username_len, uint16_t cred);

/** A banner trap's client announced itself (untrusted bytes). Thread-safe. */
void detect_report_client(const moonstone_addr_t *src, uint16_t src_port, const detect_hit_t *hit,
                          const char *hello, size_t hello_len);

/**
 * A spoofed ARP packet: `mac` claims `ip` (the gateway's, S3.2, or the
 * dashboard session's device, D-11: target), whose real MAC is `real_mac`. Severity HIGH;
 * the alert callback runs once per event (new_alert), not for every packet
 * of a running spoof. Returns the event id (0 on bad arguments). Thread-safe.
 */
uint32_t detect_report_arp(const uint8_t mac[6], const uint8_t ip[4], const uint8_t real_mac[6], uint8_t target);

/** Give ARP event `id` its spoofer's confirmed IP. Thread-safe. */
bool detect_set_src(uint32_t id, const moonstone_addr_t *src);

/** Forget all events (the next activity from any source is a new event). Thread-safe. */
void detect_clear(void);

/** Store a scan-back result or state (see detect_ring_set_ident). Thread-safe. */
size_t detect_set_ident(uint32_t id, const moonstone_addr_t *src, const uint8_t *mac, const detect_ident_t *ident);

/** Copy the i-th newest event. False past the end. Thread-safe. */
bool detect_get_newest(size_t i, detect_event_t *out);

/**
 * Uptime (s) when the newest event that alarmed first did so (its first_s);
 * false if no event in the ring has alarmed (none yet, or /api/clear).
 */
bool detect_last_alarm(uint32_t *uptime_s);

/** Uptime (s) of the most recent activity; false if none since boot. */
bool detect_last_activity(uint32_t *uptime_s);

/** Device uptime in seconds (the time base of detect_event_t). */
uint32_t detect_now_s(void);

#ifdef __cplusplus
}
#endif
