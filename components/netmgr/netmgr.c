#include "netmgr.h"

#include <stdatomic.h>
#include <string.h>
#include "esp_check.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_netif_net_stack.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "lwip/etharp.h"
#include "lwip_default_hooks.h"   /* dhcp_set_vendor_class_identifier */
#include "sdkconfig.h"

static const char *TAG = "netmgr";

#define BACKOFF_MIN_MS 1000u
#define BACKOFF_MAX_MS ((uint32_t)CONFIG_MOONSTONE_WIFI_BACKOFF_MAX_MS)

static esp_netif_t *s_netif;
static esp_timer_handle_t s_retry_timer;
static uint32_t s_backoff_ms = BACKOFF_MIN_MS;   /* event task only */
static _Atomic uint32_t s_ip_addr;               /* 0 = no address */
static uint32_t s_last_reported_ip;              /* event task only */
static netmgr_ip_changed_cb_t s_cb;
static void *s_cb_ctx;

#define HOSTNAME_MAX 32
static char s_hostname[HOSTNAME_MAX + 1];      /* must outlive the netif */

static void retry_timer_cb(void *arg)
{
    (void)arg;
    esp_err_t err = esp_wifi_connect();
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "esp_wifi_connect: %s", esp_err_to_name(err));
    }
}

static void schedule_reconnect(void)
{
    ESP_LOGI(TAG, "reconnecting in %" PRIu32 " ms", s_backoff_ms);
    esp_err_t err = esp_timer_start_once(s_retry_timer, (uint64_t)s_backoff_ms * 1000u);
    if (err == ESP_ERR_INVALID_STATE) {
        return; /* a retry is already pending */
    }
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "retry timer: %s", esp_err_to_name(err));
        return;
    }
    s_backoff_ms = (s_backoff_ms >= BACKOFF_MAX_MS / 2u) ? BACKOFF_MAX_MS : s_backoff_ms * 2u;
}

static void on_wifi_event(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    (void)arg;
    (void)base;

    switch (id) {
    case WIFI_EVENT_STA_START: {
        /* Disable modem sleep: the decoys must answer SYNs promptly. */
        esp_err_t err = esp_wifi_set_ps(WIFI_PS_NONE);
        if (err != ESP_OK) {
            ESP_LOGW(TAG, "esp_wifi_set_ps: %s", esp_err_to_name(err));
        }
        ESP_LOGI(TAG, "station started, connecting to \"%s\"", CONFIG_MOONSTONE_WIFI_SSID);
        retry_timer_cb(NULL);
        break;
    }

    case WIFI_EVENT_STA_CONNECTED:
        ESP_LOGI(TAG, "associated with AP, waiting for DHCP");
        break;

    case WIFI_EVENT_STA_DISCONNECTED: {
        const wifi_event_sta_disconnected_t *ev = data;
        atomic_store(&s_ip_addr, 0);
        ESP_LOGW(TAG, "disconnected (reason %u, rssi %d)",
                 ev ? (unsigned)ev->reason : 0u, ev ? ev->rssi : 0);
        schedule_reconnect();
        break;
    }

    default:
        break;
    }
}

static void on_ip_event(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    (void)arg;
    (void)base;

    if (id == IP_EVENT_STA_GOT_IP && data != NULL) {
        const ip_event_got_ip_t *ev = data;
        atomic_store(&s_ip_addr, ev->ip_info.ip.addr);
        s_backoff_ms = BACKOFF_MIN_MS;
        ESP_LOGI(TAG, "got IP: " IPSTR "  (gw " IPSTR ")",
                 IP2STR(&ev->ip_info.ip), IP2STR(&ev->ip_info.gw));
        if (ev->ip_info.ip.addr != s_last_reported_ip) {
            s_last_reported_ip = ev->ip_info.ip.addr;
            if (s_cb != NULL) {
                s_cb(ev->ip_info.ip, s_cb_ctx);
            }
        }
    } else if (id == IP_EVENT_STA_LOST_IP) {
        atomic_store(&s_ip_addr, 0);
        ESP_LOGW(TAG, "lost IP");
    }
}

/* Copy a NUL-terminated config string into a fixed, not-necessarily-terminated
 * driver field. Fails rather than truncating. */
static esp_err_t copy_field(uint8_t *dst, size_t dst_len, const char *src, size_t min_len)
{
    size_t n = strnlen(src, dst_len + 1);
    if (n > dst_len || n < min_len) {
        return ESP_ERR_INVALID_ARG;
    }
    memset(dst, 0, dst_len);
    memcpy(dst, src, n);
    return ESP_OK;
}

/* RFC 952/1123 label, lowercase only: 1..HOSTNAME_MAX of [a-z0-9-], no leading/trailing '-'. */
bool netmgr_hostname_valid(const char *h)
{
    if (h == NULL) return false;
    const size_t n = strnlen(h, HOSTNAME_MAX + 1);
    if (n == 0 || n > HOSTNAME_MAX || h[0] == '-' || h[n - 1] == '-') return false;
    for (size_t i = 0; i < n; i++) {
        const char c = h[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')) return false;
    }
    return true;
}

static esp_err_t set_vendor_class_in_tcpip(void *arg)
{
    const char *v = arg;
    return dhcp_set_vendor_class_identifier((uint8_t)strlen(v), v) == 0 ? ESP_OK : ESP_ERR_NO_MEM;
}

static bool vendor_class_valid(const char *v)
{
    const size_t n = strnlen(v, 65);
    if (n == 0 || n > 64) return false;
    for (size_t i = 0; i < n; i++) {
        if (v[i] < 0x20 || v[i] > 0x7E) return false;
    }
    return true;
}

esp_err_t netmgr_start(const char *hostname, const char *dhcp_vendor_class,
                       netmgr_ip_changed_cb_t cb, void *ctx)
{
    ESP_RETURN_ON_FALSE(s_netif == NULL, ESP_ERR_INVALID_STATE, TAG, "already started");
    /* A bad hostname must not keep the decoy off the network: fall back to the default. */
    if (netmgr_hostname_valid(hostname)) {
        memcpy(s_hostname, hostname, strnlen(hostname, HOSTNAME_MAX) + 1);
    } else if (hostname != NULL) {
        ESP_LOGE(TAG, "invalid hostname, using CONFIG_LWIP_LOCAL_HOSTNAME");
    }

    wifi_config_t cfg = { 0 };
    const char *ssid = CONFIG_MOONSTONE_WIFI_SSID;
    const char *pass = CONFIG_MOONSTONE_WIFI_PASSWORD;

    if (ssid[0] == '\0') {
        ESP_LOGE(TAG, "no SSID configured: run `idf.py menuconfig` -> Moonstone Wi-Fi");
        return ESP_ERR_INVALID_ARG;
    }
    ESP_RETURN_ON_ERROR(copy_field(cfg.sta.ssid, sizeof(cfg.sta.ssid), ssid, 1),
                        TAG, "SSID must be 1..32 bytes");
    if (pass[0] != '\0') {
        ESP_RETURN_ON_ERROR(copy_field(cfg.sta.password, sizeof(cfg.sta.password) - 1, pass, 8),
                            TAG, "password must be 8..63 characters");
        cfg.sta.threshold.authmode = WIFI_AUTH_WPA2_PSK;   /* refuse WEP/WPA1/open */
    } else {
        ESP_LOGW(TAG, "empty password: will join an OPEN network");
        cfg.sta.threshold.authmode = WIFI_AUTH_OPEN;
    }
    cfg.sta.pmf_cfg.capable = true;
    cfg.sta.sae_pwe_h2e = WPA3_SAE_PWE_BOTH;

    s_cb = cb;
    s_cb_ctx = ctx;

    const esp_timer_create_args_t targs = {
        .callback = retry_timer_cb,
        .dispatch_method = ESP_TIMER_TASK,
        .name = "wifi_retry",
    };
    ESP_RETURN_ON_ERROR(esp_timer_create(&targs, &s_retry_timer), TAG, "timer");

    s_netif = esp_netif_create_default_wifi_sta();
    ESP_RETURN_ON_FALSE(s_netif != NULL, ESP_FAIL, TAG, "netif create");
    if (s_hostname[0] != '\0') {
        /* Before esp_wifi_start(), so the first DHCP DISCOVER already carries it. */
        ESP_RETURN_ON_ERROR(esp_netif_set_hostname(s_netif, s_hostname), TAG, "set hostname");
        ESP_LOGI(TAG, "DHCP hostname %s", s_hostname);
    }
    if (dhcp_vendor_class != NULL && vendor_class_valid(dhcp_vendor_class)) {
        /* Option 60, like the device the persona imitates. esp_netif_dhcpc_option()
         * can't do this: it needs the DHCP client to exist, but refuses once it
         * runs. The underlying lwIP hook is global and keeps its own copy; set
         * it in the lwIP thread before Wi-Fi (and so DHCP) starts. */
        esp_err_t err = esp_netif_tcpip_exec(set_vendor_class_in_tcpip, (void *)dhcp_vendor_class);
        if (err == ESP_OK) ESP_LOGI(TAG, "DHCP vendor class %s", dhcp_vendor_class);
        else ESP_LOGW(TAG, "DHCP vendor class not set: %s", esp_err_to_name(err));
    }

    const wifi_init_config_t init = WIFI_INIT_CONFIG_DEFAULT();
    ESP_RETURN_ON_ERROR(esp_wifi_init(&init), TAG, "esp_wifi_init");
    /* Keep credentials out of NVS: they are compiled in, no need for a second copy. */
    ESP_RETURN_ON_ERROR(esp_wifi_set_storage(WIFI_STORAGE_RAM), TAG, "set_storage");

    ESP_RETURN_ON_ERROR(esp_event_handler_instance_register(WIFI_EVENT, ESP_EVENT_ANY_ID,
                                                            on_wifi_event, NULL, NULL),
                        TAG, "wifi handler");
    ESP_RETURN_ON_ERROR(esp_event_handler_instance_register(IP_EVENT, IP_EVENT_STA_GOT_IP,
                                                            on_ip_event, NULL, NULL),
                        TAG, "got_ip handler");
    ESP_RETURN_ON_ERROR(esp_event_handler_instance_register(IP_EVENT, IP_EVENT_STA_LOST_IP,
                                                            on_ip_event, NULL, NULL),
                        TAG, "lost_ip handler");

    ESP_RETURN_ON_ERROR(esp_wifi_set_mode(WIFI_MODE_STA), TAG, "set_mode");
    ESP_RETURN_ON_ERROR(esp_wifi_set_config(WIFI_IF_STA, &cfg), TAG, "set_config");
    memset(&cfg, 0, sizeof(cfg));   /* don't leave the passphrase on the stack */
    ESP_RETURN_ON_ERROR(esp_wifi_start(), TAG, "esp_wifi_start");
    return ESP_OK;
}

const char *netmgr_hostname(void)
{
    return s_hostname;
}

bool netmgr_get_ip(esp_ip4_addr_t *out)
{
    uint32_t ip = atomic_load(&s_ip_addr);
    if (ip == 0 || out == NULL) {
        return false;
    }
    out->addr = ip;
    return true;
}

/* ---- ARP lookup ---------------------------------------------------------- */

typedef struct {
    struct netif *nif;
    ip4_addr_t ip;
    bool found;
    uint8_t mac[6];
} arp_ctx_t;

/* Runs inside the lwIP thread (esp_netif_tcpip_exec), where the ARP table may be read. */
static esp_err_t arp_lookup_in_tcpip(void *arg)
{
    arp_ctx_t *c = arg;
    struct eth_addr *eth = NULL;
    const ip4_addr_t *ip_ret = NULL;
    if (etharp_find_addr(c->nif, &c->ip, &eth, &ip_ret) >= 0 && eth != NULL) {
        memcpy(c->mac, eth->addr, 6);
        c->found = true;
    }
    return ESP_OK;
}

bool netmgr_lookup_mac(uint32_t ip, uint8_t mac[6])
{
    if (s_netif == NULL || mac == NULL || ip == 0) return false;

    esp_netif_ip_info_t me;
    if (esp_netif_get_ip_info(s_netif, &me) != ESP_OK || me.ip.addr == 0 ||
        (ip & me.netmask.addr) != (me.ip.addr & me.netmask.addr)) {
        return false;   /* off-subnet: the ARP entry would be the router's */
    }
    arp_ctx_t c = { .nif = esp_netif_get_netif_impl(s_netif), .ip = { .addr = ip } };
    if (c.nif == NULL || esp_netif_tcpip_exec(arp_lookup_in_tcpip, &c) != ESP_OK || !c.found) {
        return false;
    }
    memcpy(mac, c.mac, 6);
    return true;
}
