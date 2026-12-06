#pragma once

/*
 * hostid: who did it (S3, D-24). For the source of an alarm only: scan-back
 * (rule 10: targeted, read-only, budgeted; results go into the detection
 * event's ident) and presence polling (ARP every few seconds: the "unplug
 * it" test). Gateway watch (S3.2): ARP spoofing of the default gateway.
 * No passive listening beyond ARP from watched suspects, ARP claiming the
 * gateway's IP and ARP from a spoofer's MAC; no multicast, no network
 * inventory.
 */

#include <stdbool.h>
#include "detect_core.h"
#include "esp_err.h"
#include "intel.h"
#include "json_writer.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Scan-back identified an alarm's source well enough to say so (D-19):
 * confidence medium or high, a known device class, and not what was last
 * announced for it. Called from the scan task; must not block for long.
 * Our labels only: d->vendor may hold device text (match it, never speak it).
 */
typedef void (*hostid_identified_cb_t)(const uint8_t ip[4], const detect_ident_t *d);

/**
 * Start the tap and tasks. intel may be NULL (no classification data;
 * scan-back still records ports). on_identified may be NULL.
 */
esp_err_t hostid_start(const intel_t *intel, hostid_identified_cb_t on_identified);

/**
 * An event reached alarm severity (detect alert callback, any task). Watches
 * the source; queues a scan-back if the event holds a completed handshake
 * and the rate limit allows. is_new: first alarm of this event.
 */
void hostid_on_alert(const detect_event_t *ev, bool is_new);

/** event_ctx_t.presence callback: the source's live presence, or null. */
void hostid_event_presence(jw_t *w, const detect_event_t *e, void *arg);

/** Testing aid (/api/clear): forget scan times so the next alarm scans again. */
void hostid_reset_scans(void);

/**
 * Forget the gateway's MAC (NVS too) and learn it again; unpins it meanwhile.
 * Testing aid (/api/clear) until S4 adds an authenticated "accept new gateway".
 */
void hostid_relearn_gateway(void);

/** /api/status "gateway": state, IP, MAC, remembered, pinned, spoofers; null if off. */
void hostid_gateway_json(jw_t *w);

/** Owner settings (S4): scan-back and gateway watch on/off at runtime. */
void hostid_set_scanback(bool on);
void hostid_set_arpwatch(bool on);

#ifdef __cplusplus
}
#endif
