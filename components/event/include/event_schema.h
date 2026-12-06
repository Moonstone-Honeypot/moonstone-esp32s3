#pragma once

/*
 * Moonstone event schema (design constraint). One definition
 * shared by every output: web UI, and later SIEM, heartbeat, email and the AI
 * summary. Pure C (host-tested).
 *
 * Every field carries a privacy class:
 *   - private:   IPs, MACs, hostnames, credentials, anything that identifies
 *                a device or person on the owner's network
 *   - shareable: trap, persona, attack type, counts, firmware version
 * Telemetry may only ever use EVENT_VIEW_SHAREABLE.
 *
 * Version 0 is unstable: fields may still change before S2. Bump
 * EVENT_SCHEMA_VERSION whenever a field is added, removed, renamed or
 * reclassified.
 */

#include <stddef.h>
#include <stdint.h>
#include "detect_core.h"
#include "json_writer.h"

#ifdef __cplusplus
extern "C" {
#endif

#define EVENT_SCHEMA_VERSION 11  /* 1: + kind, usernames_more; 2: + persona, severity,
                                    credentials, targets[].trap; 3: + client;
                                    4: client -> clients[] + clients_more;
                                    5: + probes (half-open SYN probes);
                                    6: + host (who the source is: S3);
                                    7: host -> ident (scan-back result, stored in the
                                       event, D-24) + presence (live);
                                    8: ident.state + passive / waiting (MAC + SYN
                                       result), presence.scan_waiting_s / quiet_s;
                                    9: kind "arp_spoof" + arp (claimed gateway IP,
                                       expected MAC, packets); src null until the
                                       spoofer's IP is confirmed; ident.state
                                       no_ip / ip_conflict (S3.2);
                                    10: + first_time / last_time (UTC, ISO 8601,
                                       null until the wall clock is set: S4)
                                    11: + arp.target (gateway | session) */

typedef enum {
    EVENT_PRIVATE   = 1u << 0,
    EVENT_SHAREABLE = 1u << 1,
} event_privacy_t;

/** Buffer that always holds one event's JSON (worst case is checked by
 * test_event: every field full, every byte \u-escaped). */
#define EVENT_JSON_MAX 16384

/** Which fields an output may contain: a mask of event_privacy_t. */
typedef enum {
    EVENT_VIEW_SHAREABLE = EVENT_SHAREABLE,
    EVENT_VIEW_ALL       = EVENT_SHAREABLE | EVENT_PRIVATE,
} event_view_t;

/** Per-output context: values that belong to the unit, not to one event. */
typedef struct {
    uint32_t now_s;                 /* same clock as e->first_s (uptime seconds) */
    int64_t now_epoch;              /* wall clock (UTC epoch s) at now_s; 0 = not set */
    const char *persona;            /* active persona id; NULL -> null */
    /* Writes the source's live presence (ARP polling) as one JSON value
     * (object or null). NULL -> "presence": null. Private class. */
    void (*presence)(jw_t *w, const detect_event_t *e, void *arg);
    void *presence_arg;
} event_ctx_t;

typedef void (*event_field_writer_t)(jw_t *w, const detect_event_t *e, const event_ctx_t *ctx);

typedef struct {
    const char *name;               /* JSON key */
    event_privacy_t privacy;
    event_field_writer_t write;     /* writes the value only */
} event_field_t;

/** The schema: every event field, in output order. */
extern const event_field_t event_fields[];
extern const size_t event_n_fields;

/**
 * Append one event as a JSON object, keeping only the fields `view` allows.
 * Always starts with "schema" (the version) and "view" ("all" or
 * "shareable"). Check w->overflow afterwards.
 */
void event_to_json(jw_t *w, const detect_event_t *e, const event_ctx_t *ctx, event_view_t view);

/** "private" / "shareable" (for schema listings and tests). */
const char *event_privacy_name(event_privacy_t p);

#ifdef __cplusplus
}
#endif
