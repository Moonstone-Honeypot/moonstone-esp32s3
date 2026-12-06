#pragma once
/*
 * Wall clock (S4): SNTP from the gateway first, then the persona's own NTP
 * host at the persona's interval (looks like the device it poses as; never
 * DHCP option 42, which would change the DHCP fingerprint). Until the first
 * sync there is no wall time: callers fall back to uptime.
 *
 * SNTP is unauthenticated: someone on the LAN could feed a wrong time. That
 * only changes timestamps, never detection (rule 9 spirit); times before
 * JW_EPOCH_MIN are refused as "not set".
 */
#include <stdbool.h>
#include <stdint.h>
#include "json_writer.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Configure SNTP: the persona's NTP host (may be NULL/"": gateway only) and
 * its interval range in minutes (a random interval inside it is used).
 * Call once at boot; SNTP starts with clock_network_up().
 */
void clock_init(const char *ntp_host, uint16_t every_min_lo, uint16_t every_min_hi);

/** An IP was (re)acquired: point server 0 at the current gateway and (re)start SNTP. */
void clock_network_up(void);

/** Current UTC epoch seconds; false until the clock has been synchronised. */
bool clock_now(int64_t *epoch);

/** {"synced":..,"utc":..,"local":..,"tz":..,"last_sync_ago_s":..,"servers":[..]} for /api/status. */
void clock_status_json(jw_t *w);

/** The POSIX TZ string for local time (owner setting; Kconfig until set). */
void clock_set_tz(const char *posix);

#ifdef __cplusplus
}
#endif
