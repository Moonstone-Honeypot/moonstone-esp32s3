#include "clock.h"

#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_random.h"
#include "esp_sntp.h"
#include "esp_timer.h"
#include "lwip/ip_addr.h"
#include "sdkconfig.h"

static const char *TAG = "clock";

_Static_assert(CONFIG_LWIP_SNTP_MAX_SERVERS >= 2, "clock: needs CONFIG_LWIP_SNTP_MAX_SERVERS >= 2");
/* Never DHCP option 42: Android doesn't request it, so it would change the persona's DHCP fingerprint. */
#if CONFIG_LWIP_DHCP_GET_NTP_SRV
#error "clock: CONFIG_LWIP_DHCP_GET_NTP_SRV must stay off (persona DHCP fingerprint)"
#endif

/* Fixed server slots: 0 = the gateway (0.0.0.0 = skipped by lwIP), 1 = the
 * persona's NTP host. */
enum { SLOT_GATEWAY = 0, SLOT_PERSONA = 1 };

static char s_host[65];                  /* lwIP keeps the pointer: static */
static uint32_t s_interval_min;
static bool s_started;                   /* netmgr's callback task only */
static atomic_bool s_synced;
static atomic_llong s_sync_up_us;        /* esp_timer time of the last sync */

static void on_sync(struct timeval *tv)
{
    atomic_store(&s_sync_up_us, (long long)esp_timer_get_time());
    const bool first = !atomic_exchange(&s_synced, true);
    char utc[24];
    if (jw_time_str((long long)tv->tv_sec, utc, sizeof(utc))) {
        ESP_LOGI(TAG, "%s %s", first ? "time set:" : "time synced:", utc);
    } else {
        ESP_LOGW(TAG, "time from NTP is before 2026: not used for timestamps");
    }
}

void clock_set_tz(const char *posix);

void clock_init(const char *ntp_host, uint16_t lo, uint16_t hi)
{
    snprintf(s_host, sizeof(s_host), "%s", ntp_host != NULL ? ntp_host : "");
    if (lo < 15) lo = 15;
    if (hi < lo) hi = lo;
    /* A random interval inside the persona's range, fixed for this boot. */
    s_interval_min = lo + (hi > lo ? esp_random() % (uint32_t)(hi - lo + 1) : 0);
    clock_set_tz(CONFIG_MOONSTONE_TZ);
}

static char s_tz[48] = CONFIG_MOONSTONE_TZ;

void clock_set_tz(const char *posix)
{
    if (posix == NULL || posix[0] == '\0') return;
    snprintf(s_tz, sizeof(s_tz), "%s", posix);
    setenv("TZ", s_tz, 1);
    tzset();
}

static ip_addr_t gateway_addr(void)
{
    ip_addr_t a = IPADDR4_INIT(0);
#if CONFIG_MOONSTONE_CLOCK_GATEWAY_NTP
    esp_netif_ip_info_t info;
    esp_netif_t *n = esp_netif_get_default_netif();
    if (n != NULL && esp_netif_get_ip_info(n, &info) == ESP_OK) a = (ip_addr_t)IPADDR4_INIT(info.gw.addr);
#endif
    return a;
}

void clock_network_up(void)
{
    const ip_addr_t gw = gateway_addr();
    if (!s_started) {
        esp_sntp_setoperatingmode(ESP_SNTP_OPMODE_POLL);
        esp_sntp_setserver(SLOT_GATEWAY, &gw);
        if (s_host[0] != '\0') esp_sntp_setservername(SLOT_PERSONA, s_host);
        sntp_set_sync_interval(s_interval_min * 60u * 1000u);
        sntp_set_time_sync_notification_cb(on_sync);
        esp_sntp_init();
        s_started = true;
        ESP_LOGI(TAG, "SNTP: %s, then %s; every %u min, TZ %s",
                 ip_addr_isany(&gw) ? "no gateway" : "gateway", s_host[0] ? s_host : "nothing",
                 (unsigned)s_interval_min, s_tz);
        return;
    }
    esp_sntp_setserver(SLOT_GATEWAY, &gw);      /* a new network may have a new gateway */
    if (!sntp_restart()) ESP_LOGW(TAG, "SNTP restart failed");
}

bool clock_now(int64_t *epoch)
{
    if (!atomic_load(&s_synced)) return false;
    struct timeval tv;
    if (gettimeofday(&tv, NULL) != 0 || tv.tv_sec < JW_EPOCH_MIN) return false;
    if (epoch != NULL) *epoch = (int64_t)tv.tv_sec;
    return true;
}

void clock_status_json(jw_t *w)
{
    int64_t now = 0;
    const bool ok = clock_now(&now);
    jw_fmt(w, "{\"synced\":%s,\"utc\":", ok ? "true" : "false");
    jw_time(w, ok ? (long long)now : 0);
    JW_LIT(w, ",\"local\":");
    char local[32] = "";
    if (ok) {
        const time_t t = (time_t)now;
        struct tm tm;
        if (localtime_r(&t, &tm) == NULL || strftime(local, sizeof(local), "%b %d %H:%M", &tm) == 0) local[0] = '\0';
    }
    if (local[0]) jw_str(w, local); else JW_LIT(w, "null");
    JW_LIT(w, ",\"tz\":");
    jw_str(w, s_tz);
    if (ok) {
        const long long ago = ((long long)esp_timer_get_time() - atomic_load(&s_sync_up_us)) / 1000000;
        jw_fmt(w, ",\"last_sync_ago_s\":%lld", ago);
    } else {
        JW_LIT(w, ",\"last_sync_ago_s\":null");
    }
    jw_fmt(w, ",\"interval_min\":%u,\"servers\":[", (unsigned)s_interval_min);
    jw_fmt(w, "{\"name\":\"gateway\",\"reachable\":%s}",
           s_started && esp_sntp_getreachability(SLOT_GATEWAY) ? "true" : "false");
    if (s_host[0] != '\0') {
        JW_LIT(w, ",{\"name\":");
        jw_str(w, s_host);
        jw_fmt(w, ",\"reachable\":%s}", s_started && esp_sntp_getreachability(SLOT_PERSONA) ? "true" : "false");
    }
    JW_LIT(w, "]}");
}
