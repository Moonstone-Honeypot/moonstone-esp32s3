#include "detect.h"

#include <string.h>
#include "esp_check.h"
#include "esp_log.h"
#include "esp_attr.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"

static const char *TAG = "detect";

/* ~24 KB, static (no allocation under attack), in PSRAM to spare internal
 * RAM. Only touched under s_lock from ordinary tasks, never with the flash
 * cache disabled. */
EXT_RAM_BSS_ATTR static detect_ring_t s_ring;
static SemaphoreHandle_t s_lock;
static StaticSemaphore_t s_lock_buf;
static detect_alert_cb_t s_alert_cb;
static void *s_alert_ctx;
static detect_mac_lookup_t s_mac_lookup;
static uint32_t s_last_activity_s;
static bool s_any_activity;

uint32_t detect_now_s(void)
{
    return (uint32_t)(esp_timer_get_time() / 1000000);
}

esp_err_t detect_init(detect_alert_cb_t alert_cb, void *ctx, detect_mac_lookup_t mac_lookup)
{
    ESP_RETURN_ON_FALSE(s_lock == NULL, ESP_ERR_INVALID_STATE, TAG, "already initialised");
    detect_ring_init(&s_ring);
    s_alert_cb = alert_cb;
    s_alert_ctx = ctx;
    s_mac_lookup = mac_lookup;
    s_lock = xSemaphoreCreateMutexStatic(&s_lock_buf);
    ESP_RETURN_ON_FALSE(s_lock != NULL, ESP_ERR_NO_MEM, TAG, "mutex");
    return ESP_OK;
}

/* Shared tail of both report functions: MAC, bookkeeping, alert. Called with
 * the lock held; releases it before invoking the alert callback. */
static void finish_locked(detect_event_t *e, const detect_hit_t *hit, bool is_new, bool has_mac,
                          const uint8_t mac[6], uint32_t now)
{
    detect_event_t copy = { 0 };
    bool alarming = false, new_alert = false, announce = false;
    char service[DETECT_SERVICE_MAX + 1] = "";
    if (e != NULL) {
        if (has_mac) {
            e->has_mac = true;
            memcpy(e->mac, mac, 6);
        }
        detect_ring_inherit_ident(&s_ring, e);
        s_last_activity_s = now;
        s_any_activity = true;
        /* Knock vs doorknob (D-06): only alarm severity alarms, once per event. */
        alarming = e->severity >= DETECT_ALARM_SEVERITY && !e->pending;
        new_alert = alarming && !e->alerted;
        if (new_alert) e->alerted = true;
        /* Each new service hit at alarm severity is a new alarm. */
        if (alarming) announce = detect_event_alarm(e, hit, DETECT_ALARM_SEVERITY, new_alert, service);
        copy = *e;
    }
    xSemaphoreGive(s_lock);

    if (e == NULL) return;
    char ip[MOONSTONE_ADDR_STR_MAX];
    if (new_alert || (is_new && !alarming)) moonstone_addr_format(&copy.src, ip, sizeof(ip));
    if (copy.kind == DETECT_KIND_ARP) {
        if (new_alert) {
            const uint8_t *m = copy.mac, *g = copy.arp_expected_mac, *a = copy.arp_claimed_ip;
            ESP_LOGW(TAG, "NEW DETECTION #%" PRIu32 " (ARP spoof): %02x:%02x:%02x:%02x:%02x:%02x claims to be the "
                     "gateway %u.%u.%u.%u (gateway is %02x:%02x:%02x:%02x:%02x:%02x)", copy.id,
                     m[0], m[1], m[2], m[3], m[4], m[5], a[0], a[1], a[2], a[3], g[0], g[1], g[2], g[3], g[4], g[5]);
        }
        /* One alarm per spoof, not one per packet: a spoofer repeats every second or two. */
        if (new_alert && s_alert_cb != NULL) s_alert_cb(&copy, true, "", s_alert_ctx);
        return;
    }
    if (new_alert) {
        /* Name the port that tipped it into an alarm, not the event's first. */
        ESP_LOGW(TAG, "NEW DETECTION #%" PRIu32 " (%s): %s:%u -> port %u (%s)", copy.id,
                 copy.kind == DETECT_KIND_LOGIN ? "login"
                 : copy.connections == 0 ? "SYN scan" : "scan", ip,
                 copy.last_src_port, hit->port, hit->service != NULL ? hit->service : "?");
    } else if (announce) {
        ESP_LOGW(TAG, "detection #%" PRIu32 ": new service %s (port %u), alarm", copy.id, service, hit->port);
    } else if (is_new && !alarming && !copy.pending) {
        ESP_LOGI(TAG, "visit #%" PRIu32 ": %s -> port %u (%s), logged, no alarm", copy.id, ip,
                 hit->port, hit->service != NULL ? hit->service : "?");
    }
    if (alarming && s_alert_cb != NULL) s_alert_cb(&copy, new_alert, announce ? service : NULL, s_alert_ctx);
}

static bool lookup_mac(const moonstone_addr_t *src, uint8_t mac[6])
{
    if (s_mac_lookup == NULL || src->family != 4) return false;
    uint32_t ip;
    memcpy(&ip, src->addr, 4);
    return s_mac_lookup(ip, mac);
}

void detect_report_connection(const moonstone_addr_t *src, uint16_t src_port, const detect_hit_t *hit)
{
    if (s_lock == NULL || src == NULL || hit == NULL) return;
    uint8_t mac[6];
    const bool has_mac = lookup_mac(src, mac);   /* before locking: calls into lwIP */
    const uint32_t now = detect_now_s();
    bool is_new = false;

    xSemaphoreTake(s_lock, portMAX_DELAY);
    detect_event_t *e = detect_ring_connection(&s_ring, now, src, src_port, hit, &is_new);
    finish_locked(e, hit, is_new, has_mac, mac, now);
}

void detect_report_probe(const moonstone_addr_t *src, const detect_hit_t *hit)
{
    if (s_lock == NULL || src == NULL || hit == NULL) return;
    uint8_t mac[6];
    const bool has_mac = lookup_mac(src, mac);
    const uint32_t now = detect_now_s();
    bool is_new = false;

    xSemaphoreTake(s_lock, portMAX_DELAY);
    detect_event_t *e = detect_ring_probe(&s_ring, now, src, hit, &is_new);
    detect_hit_t capped = *hit;     /* as the ring recorded it */
    if (capped.severity > DETECT_PROBE_SEV_MAX) capped.severity = DETECT_PROBE_SEV_MAX;
    finish_locked(e, &capped, is_new, has_mac, mac, now);
}

void detect_report_login(const moonstone_addr_t *src, uint16_t src_port, const detect_hit_t *hit,
                         const char *username, size_t username_len, uint16_t cred)
{
    if (s_lock == NULL || src == NULL || hit == NULL) return;
    uint8_t mac[6];
    const bool has_mac = lookup_mac(src, mac);
    const uint32_t now = detect_now_s();
    bool is_new = false;

    /* Log the sanitised, truncated form only. Passwords are never seen here. */
    char name[DETECT_USERNAME_MAX + 1];
    detect_sanitize(name, sizeof(name), username, username != NULL ? username_len : 0);

    xSemaphoreTake(s_lock, portMAX_DELAY);
    detect_event_t *e = detect_ring_login(&s_ring, now, src, src_port, hit,
                                          username, username_len, cred, &is_new);
    if (e != NULL) {
        ESP_LOGI(TAG, "login attempt #%" PRIu32 " on event #%" PRIu32 ", user \"%s\"",
                 e->login_attempts, e->id, name);
    }
    finish_locked(e, hit, is_new, has_mac, mac, now);
}

void detect_report_client(const moonstone_addr_t *src, uint16_t src_port, const detect_hit_t *hit,
                          const char *hello, size_t hello_len)
{
    if (s_lock == NULL || src == NULL || hit == NULL) return;
    uint8_t mac[6];
    const bool has_mac = lookup_mac(src, mac);
    const uint32_t now = detect_now_s();
    bool is_new = false;

    xSemaphoreTake(s_lock, portMAX_DELAY);
    detect_event_t *e = detect_ring_client(&s_ring, now, src, src_port, hit, hello, hello_len, &is_new);
    if (e != NULL) {
        char line[DETECT_CLIENT_MAX + 1];      /* what arrived (sanitised), not the last one kept */
        detect_sanitize(line, sizeof(line), hello, hello_len);
        ESP_LOGI(TAG, "client on event #%" PRIu32 ": \"%s\"", e->id, line);
    }
    finish_locked(e, hit, is_new, has_mac, mac, now);
}

uint32_t detect_report_arp(const uint8_t mac[6], const uint8_t ip[4], const uint8_t real_mac[6], uint8_t target)
{
    if (s_lock == NULL || mac == NULL || ip == NULL || real_mac == NULL) return 0;
    const uint32_t now = detect_now_s();
    bool is_new = false;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    detect_event_t *e = detect_ring_arp(&s_ring, now, mac, ip, real_mac, target, &is_new);
    const uint32_t id = e != NULL ? e->id : 0;
    finish_locked(e, NULL, is_new, true, mac, now);
    return id;
}

bool detect_set_src(uint32_t id, const moonstone_addr_t *src)
{
    if (s_lock == NULL) return false;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    const bool ok = detect_ring_set_src(&s_ring, id, src);
    if (ok) {
        detect_event_t *e = NULL;
        for (size_t i = 0; (e = (detect_event_t *)detect_ring_newest(&s_ring, i)) != NULL; i++) {
            if (e->id == id) break;
        }
        if (e != NULL) detect_ring_inherit_ident(&s_ring, e);   /* a result for that device may exist */
    }
    xSemaphoreGive(s_lock);
    return ok;
}

void detect_clear(void)
{
    if (s_lock == NULL) return;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    detect_ring_clear(&s_ring);
    s_any_activity = false;
    s_last_activity_s = 0;
    xSemaphoreGive(s_lock);
    ESP_LOGW(TAG, "all detections cleared");
}

size_t detect_set_ident(uint32_t id, const moonstone_addr_t *src, const uint8_t *mac, const detect_ident_t *ident)
{
    if (s_lock == NULL) return 0;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    const size_t n = detect_ring_set_ident(&s_ring, id, src, mac, ident);
    xSemaphoreGive(s_lock);
    return n;
}

bool detect_get_newest(size_t i, detect_event_t *out)
{
    if (s_lock == NULL || out == NULL) return false;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    const detect_event_t *e = detect_ring_newest(&s_ring, i);
    if (e != NULL) *out = *e;
    xSemaphoreGive(s_lock);
    return e != NULL;
}

bool detect_last_alarm(uint32_t *uptime_s)
{
    if (s_lock == NULL || uptime_s == NULL) return false;
    bool found = false;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    for (size_t i = 0; !found; i++) {
        const detect_event_t *e = detect_ring_newest(&s_ring, i);
        if (e == NULL) break;
        if (!e->alerted) continue;
        *uptime_s = e->first_s;
        found = true;
    }
    xSemaphoreGive(s_lock);
    return found;
}

bool detect_last_activity(uint32_t *uptime_s)
{
    if (s_lock == NULL || uptime_s == NULL) return false;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    const bool any = s_any_activity;
    *uptime_s = s_last_activity_s;
    xSemaphoreGive(s_lock);
    return any;
}
