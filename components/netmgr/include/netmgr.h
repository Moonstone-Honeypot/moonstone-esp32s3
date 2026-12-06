#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"
#include "esp_netif.h"
#include "esp_netif_ip_addr.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Called when the station obtains an address that differs from the last one
 * reported (first lease included). Runs in the default event-loop task: it
 * must not block — hand the address off to your own task.
 */
typedef void (*netmgr_ip_changed_cb_t)(esp_ip4_addr_t ip, void *ctx);

/**
 * Join the Wi-Fi network configured in menuconfig ("Moonstone Wi-Fi").
 * Requires esp_netif_init() and esp_event_loop_create_default() first.
 * Power save is disabled (lowest latency for decoy services). Reconnects
 * with exponential back-off. `cb` may be NULL.
 *
 * `hostname` is sent in DHCP (option 12): 1..32 chars of [a-z0-9-], not
 * starting or ending with '-'. NULL or an invalid name keeps the lwIP
 * default (CONFIG_LWIP_LOCAL_HOSTNAME). The string is copied.
 *
 * `dhcp_vendor_class` is sent as DHCP option 60 (e.g. "android-dhcp-11", what
 * Android devices send): 1..64 printable ASCII, or NULL for none.
 */
esp_err_t netmgr_start(const char *hostname, const char *dhcp_vendor_class,
                       netmgr_ip_changed_cb_t cb, void *ctx);

/** True if `h` is a hostname netmgr_start() will use (rules above). */
bool netmgr_hostname_valid(const char *h);

/** Hostname netmgr_start() applied ("" before that or if it fell back to lwIP's). */
const char *netmgr_hostname(void);

/** Current IPv4 address; false if not connected. */
bool netmgr_get_ip(esp_ip4_addr_t *out);

/**
 * MAC address of an on-link IPv4 host from the lwIP ARP cache.
 * `ip` is in network byte order. False if unknown or off-subnet.
 */
bool netmgr_lookup_mac(uint32_t ip, uint8_t mac[6]);

#ifdef __cplusplus
}
#endif
