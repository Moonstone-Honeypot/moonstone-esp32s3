#include <stdio.h>
#include <string.h>
#include <time.h>
#include "auth.h"
#include "board.h"
#include "alarm.h"
#include "clock.h"
#include "decoy_core.h"
#include "engine_adb.h"
#include "engine_banner.h"
#include "engine_http.h"
#include "engine_line_login.h"
#include "engine_rtsp.h"
#include "engine_ssh.h"
#include "detect.h"
#include "display.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_system.h"
#include "hostid.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"
#include "netmgr.h"
#include "packs.h"
#include "sdkconfig.h"
#include "settings.h"
#include "storage.h"
#include "voice.h"
#include "webui.h"

#if CONFIG_MOONSTONE_ALARM_SPEAKER
#define ALARM_SPEAKER_DEFAULT true
#else
#define ALARM_SPEAKER_DEFAULT false
#endif
#ifdef CONFIG_MOONSTONE_SCANBACK
#define SCANBACK_DEFAULT true
#else
#define SCANBACK_DEFAULT false
#endif
#ifdef CONFIG_MOONSTONE_ARPWATCH
#define ARPWATCH_DEFAULT true
#else
#define ARPWATCH_DEFAULT false
#endif

static const char *TAG = "main";

#define DISPLAY_TASK_STACK  6144
#define DISPLAY_TASK_PRIO   3        /* below Wi-Fi / lwIP / httpd */
#define DISPLAY_RETRY_MS    10000
#define DISPLAY_TICK_MS     10000     /* idle screen check (clock slot, alarms, nightly) */

/* Single-slot mailbox: the latest IP wins, intermediate ones are dropped. */
static QueueHandle_t s_ip_mailbox;
static TaskHandle_t s_display_task;
/* Owner settings as loaded at boot: traps follow these until the next reboot. */
static settings_t s_settings_boot;
#if CONFIG_MOONSTONE_WEBUI_8080
#define UI_8080 1
#else
#define UI_8080 0
#endif
static volatile uint16_t s_login_port;     /* the persona's HTTP trap port: the QR login (D-11) */

/* ---- e-paper ------------------------------------------------------------ */

/* netmgr callback, runs in the event-loop task: hand off, never block. */
static void on_ip_changed(esp_ip4_addr_t ip, void *ctx)
{
    (void)ctx;
    const uint32_t addr = ip.addr;
    xQueueOverwrite(s_ip_mailbox, &addr);
    if (s_display_task != NULL) xTaskNotifyGive(s_display_task);
    if (addr != 0) clock_network_up();   /* gateway as NTP server 0; (re)start SNTP */
}

/* Local wall time as the idle screen wants it; false before the first sync. */
static bool local_time(int64_t epoch, idle_time_t *out)
{
    const time_t t = (time_t)epoch;
    struct tm tm;
    if (localtime_r(&t, &tm) == NULL) return false;
    *out = (idle_time_t){ tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min };
    return true;
}

/* What the idle screen should show now. The alert is the newest event that
 * alarmed (the ring: /api/clear removes it), unless the nightly refresh has
 * cleared everything up to s_alert_cleared_s. */
static bool s_alert_cleared;
static uint32_t s_alert_cleared_s;

static void idle_input(uint32_t ip, idle_input_t *in)
{
    memset(in, 0, sizeof(*in));
    in->ip = ip;
    const uint32_t now_up = detect_now_s();
    int64_t epoch = 0;
    in->clock_set = clock_now(&epoch) && local_time(epoch, &in->now);
    uint32_t alarm_up;
    if (detect_last_alarm(&alarm_up) && (!s_alert_cleared || alarm_up > s_alert_cleared_s)) {
        in->alert = true;
        in->alert_time_set = in->clock_set && local_time(epoch - (int64_t)(now_up - alarm_up), &in->alert_at);
    }
}

/* The QR: the login token on the HTTP trap port (D-11). Without a token or
 * an HTTP trap: the :8080 UI if it is on, else just the address. */
static void qr_url(uint32_t ip, char *url, size_t cap, uint32_t *gen)
{
    const esp_ip4_addr_t a = { .addr = ip };
    char tok[AUTH_TOKEN_LEN + 1];
    const uint16_t port = s_login_port;
    *gen = 0;
    if (port != 0 && auth_qr_token(tok, gen)) {
        if (port == 80) snprintf(url, cap, "HTTP://" IPSTR "/%s", IP2STR(&a), tok);
        else snprintf(url, cap, "HTTP://" IPSTR ":%u/%s", IP2STR(&a), (unsigned)port, tok);
    } else if (UI_8080) {
        snprintf(url, cap, "HTTP://" IPSTR ":%d/", IP2STR(&a), WEBUI_PORT);
    } else {
        snprintf(url, cap, "HTTP://" IPSTR "/", IP2STR(&a));
    }
}

/* A login burned the token (decoy worker): redraw the QR at once. */
static void on_token_used(void)
{
    if (s_display_task != NULL) xTaskNotifyGive(s_display_task);
}

static void display_task(void *arg)
{
    (void)arg;

    esp_err_t err = display_init();
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "display init failed: %s, display disabled", esp_err_to_name(err));
        vTaskDelete(NULL);
        return;
    }
    err = display_show_message("MOONSTONE", "CONNECTING");
    if (err != ESP_OK) ESP_LOGW(TAG, "splash failed: %s", esp_err_to_name(err));

    /* Idle screen (D-18): checked every DISPLAY_TICK_MS and at once on an IP
     * change or a new alarm (task notification from on_alert). */
    idle_state_t st = { 0 };
    uint32_t ip = 0, qr_ip = 0;
    TickType_t retry_at = 0;
    for (;;) {
        uint32_t got;
        if (xQueueReceive(s_ip_mailbox, &got, 0) == pdTRUE) ip = got;
        if (ip != 0) qr_ip = ip;                  /* offline: keep the last address in the QR */
        if (qr_ip != 0 && (int32_t)(xTaskGetTickCount() - retry_at) >= 0) {   /* wrap-safe */
            idle_input_t in;
            idle_input(ip, &in);
            char url[64];   /* "HTTP://255.255.255.255:65535/" + 16-char token = 45 chars */
            qr_url(qr_ip, url, sizeof(url), &in.qr_gen);
            idle_state_t next = st;
            idle_screen_t scr;
            bool nightly = false;
            const idle_action_t act = idle_plan(&next, &in, &scr, &nightly);
            if (act != IDLE_NONE) {
                err = display_show_idle(&scr, url, act == IDLE_PARTIAL);
                if (err == ESP_OK) {
                    st = next;
                    if (nightly) {                /* the nightly refresh clears the alert */
                        s_alert_cleared = true;
                        s_alert_cleared_s = detect_now_s();
                    }
                    ESP_LOGI(TAG, "idle screen: %s refresh (%s | %s)", act == IDLE_PARTIAL ? "partial" : "full",
                             scr.header, scr.status);
                } else {
                    ESP_LOGE(TAG, "idle screen failed: %s (retry in %d s)", esp_err_to_name(err),
                             DISPLAY_RETRY_MS / 1000);
                    retry_at = xTaskGetTickCount() + pdMS_TO_TICKS(DISPLAY_RETRY_MS);
                }
            }
        }
        /* Sleep until just after the next minute (the time line), at most a
         * tick, or until an IP change or an alarm wakes us. */
        uint32_t wait_ms = DISPLAY_TICK_MS;
        int64_t epoch;
        if (clock_now(&epoch)) {
            const uint32_t to_minute = (uint32_t)(60 - epoch % 60) * 1000u + 300u;
            if (to_minute < wait_ms) wait_ms = to_minute;
        }
        (void)ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(wait_ms));
    }
}

/* ---- detections --------------------------------------------------------- */

/* The announcement's typed values (rule 8): our service id (the one that
 * raised this alarm), the source address as bytes, the device class only
 * when scan-back is fairly sure. */
static void alarm_vars(const detect_event_t *ev, const char *service, announce_vars_t *v)
{
    memset(v, 0, sizeof(*v));
    v->kind = ev->kind == DETECT_KIND_LOGIN ? ANNOUNCE_LOGIN
            : ev->kind != DETECT_KIND_ARP   ? ANNOUNCE_SCAN
            : ev->arp_target == DETECT_ARP_SESSION ? ANNOUNCE_SESSION_SPOOF : ANNOUNCE_ARP_SPOOF;
    snprintf(v->service, sizeof(v->service), "%s", service);
    v->has_ip = ev->src.family == 4;
    if (v->has_ip) memcpy(v->ip, ev->src.addr, 4);
    const bool sure = ev->ident.device_class != IDENT_CLASS_UNKNOWN && ev->ident.confidence >= IDENT_CONF_MEDIUM;
    v->device_class = sure ? (int8_t)ev->ident.device_class : -1;
    /* Matched against our vendor table by announce.c, never spoken as is. */
    if (sure) snprintf(v->vendor, sizeof(v->vendor), "%s", ev->ident.vendor);
    v->count = ev->kind == DETECT_KIND_LOGIN ? ev->login_attempts : ev->n_targets;
}

/* Further alarms of one event within this many seconds of its last beep are a
 * burst (one scan sweeping several decoys): they don't beep again. */
#define ALARM_BURST_S 10

static portMUX_TYPE s_alarm_mux = portMUX_INITIALIZER_UNLOCKED;
static uint32_t s_beep_event, s_beep_s;     /* under s_alarm_mux */

/* Called for every attempt on an event at alarm severity; is_new once per event. */
static void on_alert(const detect_event_t *ev, bool is_new, const char *alarm_service, void *ctx)
{
    (void)ctx;
    if (is_new) {
        storage_count_detection();
        if (s_display_task != NULL) xTaskNotifyGive(s_display_task);   /* "! ALERT" now */
    }
    hostid_on_alert(ev, is_new);   /* watch the source; scan back after a completed handshake */
    if (ev->kind == DETECT_KIND_ARP) auth_end_sessions();   /* D-10: every spoofed ARP */
    if (alarm_service == NULL) return;
    /* An alarm per event and per new service in it (Telnet, then SSH): beep,
     * then the announcement naming that service. A newer alarm cancels the
     * one in progress. S4: repeat until acknowledged. */
    const uint32_t now = detect_now_s();
    portENTER_CRITICAL(&s_alarm_mux);
    const bool burst = !is_new && ev->id == s_beep_event && now - s_beep_s < ALARM_BURST_S;
    if (!burst) {
        s_beep_event = ev->id;
        s_beep_s = now;
    }
    portEXIT_CRITICAL(&s_alarm_mux);
    announce_vars_t v;
    alarm_vars(ev, alarm_service, &v);
    voice_alarm(&v, !burst);
}

/* Scan-back identified an alarm's source (scan task): a spoken update, no beep. */
static void on_identified(const uint8_t ip[4], const detect_ident_t *d)
{
    announce_vars_t v = { .kind = ANNOUNCE_IDENTIFIED, .has_ip = true, .device_class = (int8_t)d->device_class };
    memcpy(v.ip, ip, 4);
    snprintf(v.vendor, sizeof(v.vendor), "%.*s", IDENT_VENDOR_MAX, d->vendor);
    voice_identified(&v);
}

/* ---- decoys ------------------------------------------------------------- */

/* Same name lwIP falls back to (CONFIG_LWIP_LOCAL_HOSTNAME), never "espressif". */
#define FALLBACK_HOSTNAME "android"

/* Hand every trap of the persona to its engine. A trap whose engine this
 * firmware lacks is skipped with an error; the others still run. */
static esp_err_t register_traps(const pack_t *pack, const char *hostname)
{
    size_t ok = 0;
    for (uint8_t i = 0; i < pack->n_traps; i++) {
        const pack_trap_t *t = &pack->traps[i];
        if (!settings_core_trap_on(&s_settings_boot, t->id)) {
            ESP_LOGW(TAG, "trap %s off (owner setting)", t->id);
            continue;
        }
        esp_err_t err;
        switch (t->engine) {
        case PACK_ENGINE_LINE_LOGIN:
            err = engine_line_login_register(pack, t, hostname);
            break;
        case PACK_ENGINE_BANNER:
            err = engine_banner_register(t, hostname);
            break;
        case PACK_ENGINE_HTTP_LOGIN:
            err = engine_http_register(pack, t, hostname);
            if (err == ESP_OK && s_login_port == 0 && t->n_ports > 0) s_login_port = t->ports[0];
            break;
        case PACK_ENGINE_ADB_CNXN:
            err = engine_adb_register(t);
            break;
        case PACK_ENGINE_RTSP:
            err = engine_rtsp_register(pack, t);
            break;
        case PACK_ENGINE_SSH_LOGIN:
            err = engine_ssh_register(pack, t);
            break;
        default:
            err = ESP_ERR_NOT_SUPPORTED;
            break;
        }
        if (err == ESP_OK) {
            ok++;
        } else {
            ESP_LOGE(TAG, "trap %s (engine %u) not started: %s", t->id, t->engine, esp_err_to_name(err));
        }
    }
    return ok > 0 ? ESP_OK : ESP_FAIL;
}

/* ---- owner settings (S4) -------------------------------------------------- */

/* In the settings task (internal RAM) or app_main: apply what changed. */
static void on_settings(const settings_t *old, const settings_t *now)
{
    const unsigned pct = settings_core_volume_pct(now->volume);
    alarm_set_output(now->speaker, pct);
    voice_set_output(now->voice, pct);
    hostid_set_scanback(now->scanback);
    hostid_set_arpwatch(now->arpwatch);
    char tz[48];
    settings_tz(tz, sizeof(tz));
    if (old == NULL || strcmp(old->tz, now->tz) != 0) {
        clock_set_tz(tz);
        if (old != NULL && s_display_task != NULL) xTaskNotifyGive(s_display_task);   /* redraw the time */
    }
}

static void on_settings_action(settings_action_t a)
{
    switch (a) {
    case SETTINGS_ACT_TEST_ALARM: {
        const announce_vars_t v = { .kind = ANNOUNCE_TEST, .device_class = -1 };
        if (!alarm_sound_on()) ESP_LOGW(TAG, "test alarm: alarm sound is off (setting), log only");
        voice_alarm(&v, true);
        break;
    }
    case SETTINGS_ACT_CLEAR:
        if (webui_clear_enabled()) webui_clear();
        break;
    case SETTINGS_ACT_ACCEPT_GATEWAY:
        hostid_relearn_gateway();
        break;
    case SETTINGS_ACT_REBOOT:
        vTaskDelay(pdMS_TO_TICKS(1000));        /* let the dashboard's answer go out */
        esp_restart();
        break;
    case SETTINGS_ACT_FACTORY_RESET:
        vTaskDelay(pdMS_TO_TICKS(1000));
        storage_factory_reset();
        break;
    case SETTINGS_ACT_NONE:
        break;
    }
}

/* Defaults: Kconfig for the switches, the pack for the traps. The HTTP trap
 * that hosts the dashboard login can't be turned off from the dashboard. */
static void settings_start(const pack_t *pack)
{
    static settings_defaults_t d;
    d.speaker = ALARM_SPEAKER_DEFAULT;
    d.voice = true;
    d.volume = 4;
    d.scanback = SCANBACK_DEFAULT;
    d.arpwatch = ARPWATCH_DEFAULT;
    snprintf(d.tz_posix, sizeof(d.tz_posix), "%s", CONFIG_MOONSTONE_TZ);
    bool login_locked = false;
    for (uint8_t i = 0; pack != NULL && i < pack->n_traps && d.n_traps < SETTINGS_MAX_TRAPS; i++) {
        const pack_trap_t *t = &pack->traps[i];
        settings_trap_t *o = &d.traps[d.n_traps++];
        snprintf(o->id, sizeof(o->id), "%s", t->id);
        int n = snprintf(o->label, sizeof(o->label), "%s (", t->service);
        for (uint8_t k = 0; k < t->n_ports && n > 0 && (size_t)n < sizeof(o->label); k++) {
            n += snprintf(o->label + n, sizeof(o->label) - (size_t)n, "%s%u", k ? ", " : "", (unsigned)t->ports[k]);
        }
        if (n > 0 && (size_t)n < sizeof(o->label)) snprintf(o->label + n, sizeof(o->label) - (size_t)n, ")");
        if (!login_locked && t->engine == PACK_ENGINE_HTTP_LOGIN) o->locked = login_locked = true;
    }
    if (settings_init(&d, on_settings, on_settings_action) != ESP_OK) ESP_LOGE(TAG, "settings not started: defaults");
    settings_get(&s_settings_boot);
}

/* ---- startup ------------------------------------------------------------ */

void app_main(void)
{
    ESP_ERROR_CHECK(board_init());
    ESP_ERROR_CHECK(storage_init());
    if (alarm_init() != ESP_OK) ESP_LOGE(TAG, "alarm init failed; alarms are log-only");
    if (voice_init() != ESP_OK) ESP_LOGE(TAG, "voice init failed; alarms beep only");
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    ESP_ERROR_CHECK(detect_init(on_alert, NULL, netmgr_lookup_mac));

    s_ip_mailbox = xQueueCreate(1, sizeof(uint32_t));
    ESP_ERROR_CHECK(s_ip_mailbox != NULL ? ESP_OK : ESP_ERR_NO_MEM);
    if (xTaskCreate(display_task, "display", DISPLAY_TASK_STACK, NULL,
                    DISPLAY_TASK_PRIO, &s_display_task) != pdPASS) {
        ESP_LOGE(TAG, "could not create display task");
    }

    /* Persona from the compiled pack. Without it the unit still boots (UI,
     * display), just with no decoys: a bad pack must never brick it. */
    const pack_t *pack = packs_load() == ESP_OK ? packs_get() : NULL;

    /* Persona hostname ("android-{rand4hex}"), validated once here so DHCP and
     * every prompt show the same name; FALLBACK_HOSTNAME otherwise. */
    char hostname[PACK_STR_MAX + 1] = FALLBACK_HOSTNAME;
    if (pack == NULL || !pack_hostname(&pack->persona, storage_unit_id(), hostname, sizeof(hostname)) ||
        !netmgr_hostname_valid(hostname)) {
        ESP_LOGE(TAG, "no valid persona hostname; using \"%s\"", FALLBACK_HOSTNAME);
        snprintf(hostname, sizeof(hostname), "%s", FALLBACK_HOSTNAME);
    }
    /* Wall clock: the persona's NTP host and interval (S4). */
    clock_init(pack != NULL ? pack->persona.ntp_host : NULL, pack != NULL ? pack->persona.ntp_every_min.min : 60,
               pack != NULL ? pack->persona.ntp_every_min.max : 240);
    settings_start(pack);           /* after clock_init (time zone), before the traps */

    esp_err_t err = netmgr_start(hostname, pack != NULL && pack->persona.dhcp_vendor_class[0] != '\0'
                                               ? pack->persona.dhcp_vendor_class : NULL,
                                 on_ip_changed, NULL);
    if (err != ESP_OK) ESP_LOGE(TAG, "Wi-Fi not started: %s", esp_err_to_name(err));

    err = hostid_start(packs_intel(), on_identified);
    if (err != ESP_OK) ESP_LOGE(TAG, "host identification not started: %s", esp_err_to_name(err));

    err = webui_start();
    if (err != ESP_OK) ESP_LOGE(TAG, "web UI not started: %s", esp_err_to_name(err));

    /* Decoys bind to INADDR_ANY, so they can start before DHCP completes. */
    if (pack != NULL) {
        const pack_persona_t *ps = &pack->persona;
        decoy_core_set_timing(ps->connect_delay_ms.min, ps->connect_delay_ms.max,
                              ps->response_jitter_ms.min, ps->response_jitter_ms.max, storage_unit_id());
    }
    if (auth_init(on_token_used) != ESP_OK) ESP_LOGE(TAG, "login not started: the HTTP trap is only a trap");
    err = pack != NULL ? register_traps(pack, hostname) : ESP_ERR_INVALID_STATE;
    if (err == ESP_OK) err = decoy_core_start();
    if (err != ESP_OK) ESP_LOGE(TAG, "decoys not started: %s", esp_err_to_name(err));
    uint16_t ports[DECOY_MAX_SERVICES];
    webui_set_decoy_ports(ports, decoy_core_ports(ports, DECOY_MAX_SERVICES));
}
