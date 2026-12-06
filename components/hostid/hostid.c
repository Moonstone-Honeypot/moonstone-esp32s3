#include "hostid.h"

#include <inttypes.h>
#include <stdatomic.h>
#include <string.h>
#include "decoy_core.h"
#include "detect.h"
#include "esp_attr.h"
#include "esp_check.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_netif_net_stack.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "gateway_core.h"
#include "hostid_core.h"
#include "ident_core.h"
#include "lwip/etharp.h"
#include "lwip/pbuf.h"
#include "lwip/prot/ethernet.h"
#include "netmgr.h"
#include "scanback.h"
#include "sdkconfig.h"
#include "storage.h"
#include "tcpfp.h"

static const char *TAG = "hostid";

#define ARP_Q_LEN        16
#define HOSTID_STACK     6144     /* internal RAM: writes the gateway's MAC to NVS (rule 11) */
#define HOSTID_PRIO      3        /* below lwIP and the decoys */
#define SCAN_STACK       6144     /* internal RAM: sockets only, never flash (rule 11) */
#define SCAN_PRIO        2
#define POLL_MS          (CONFIG_MOONSTONE_PRESENCE_POLL_S * 1000)
#define MAC_CHECK_MS     600      /* wait for an ARP answer before scanning */
#define PROBE_MS         1200     /* collect ARP answers for one IP (two requests) */
#define GW_LEARN_RETRY_S 5        /* nobody answered for the gateway */
#define GW_CONFLICT_S    60       /* several MACs answered: try again later */
#define GW_PIN_S         5        /* re-assert the static ARP entry (lwIP drops it on link loss) */
#define GW_NVS_KEY       "gw"

#ifdef CONFIG_MOONSTONE_ARPWATCH
#define ARPWATCH 1
#else
#define ARPWATCH 0
#endif
#ifdef CONFIG_MOONSTONE_ARPWATCH_PIN
#define GW_PIN 1
#else
#define GW_PIN 0
#endif

/* Runtime switches (owner settings, S4) on top of the Kconfig ones. */
static atomic_bool s_scanback_rt = true, s_arpwatch_rt = true;

#ifdef CONFIG_MOONSTONE_SCANBACK
#define SCANBACK_ON 1
#define SCAN_QUEUE   CONFIG_MOONSTONE_SCANBACK_QUEUE
#define RESCAN_S     ((uint32_t)CONFIG_MOONSTONE_SCANBACK_RESCAN_MIN * 60u)
#define MAX_PACKETS  CONFIG_MOONSTONE_SCANBACK_MAX_PACKETS
#define MAX_MS       CONFIG_MOONSTONE_SCANBACK_MAX_MS
#define PARALLEL     CONFIG_MOONSTONE_SCANBACK_PARALLEL
#define QUIET_S      ((uint32_t)CONFIG_MOONSTONE_SCANBACK_QUIET_S)
#define MAX_WAIT_S   ((uint32_t)CONFIG_MOONSTONE_SCANBACK_MAX_WAIT_S)
#ifdef CONFIG_MOONSTONE_SCANBACK_FOLLOWUP
#define FOLLOWUP 1
#else
#define FOLLOWUP 0
#endif
#else
#define SCANBACK_ON 0
#define SCAN_QUEUE   1
#define RESCAN_S     (30u * 60u)
#define MAX_PACKETS  80
#define MAX_MS       10000
#define PARALLEL     8
#define QUIET_S      30u
#define MAX_WAIT_S   300u
#define FOLLOWUP     0
#endif
#define SCANBACK_LIVE (SCANBACK_ON && atomic_load(&s_scanback_rt))

typedef struct {
    uint8_t mac[6];
    uint8_t ip[4];
} arp_item_t;

typedef struct {
    uint8_t ip[4];
    uint8_t mac[6];
    bool has_mac;
    uint32_t event_id;
    bool followup;
    bool spoof;                     /* ARP spoofer: its IP must be answered by its MAC alone */
} scan_job_t;

typedef struct {
    uint8_t ip[4];
    uint8_t mac[6];
} gw_rec_t;                         /* NVS "gw": the gateway's MAC for that gateway IP */

typedef enum { GWS_DOWN = 0, GWS_LEARNING, GWS_OK, GWS_CONFLICT } gw_state_t;

EXT_RAM_BSS_ATTR static hostid_table_t s_table;
static hostid_identified_cb_t s_on_identified;
EXT_RAM_BSS_ATTR static ident_obs_t s_obs;
EXT_RAM_BSS_ATTR static ident_obs_t s_pobs;          /* passive classification (alert path) */
static SemaphoreHandle_t s_classify_lock;           /* ident_classify is not reentrant */
static SemaphoreHandle_t s_lock;
static StaticSemaphore_t s_lock_buf, s_classify_buf;
static const intel_t *s_intel;
static QueueHandle_t s_arp_q, s_scan_q;
static _Atomic uint32_t s_watch_ip[HOSTID_MAX_WATCHED];   /* ARP filter for the lwIP thread */
static _Atomic uint32_t s_arp_dropped;
static bool s_started;

/* Gateway watch (S3.2). s_gw is under s_lock; the tap's copies under s_tap_mux. */
EXT_RAM_BSS_ATTR static gw_watch_t s_gw;
static _Atomic uint32_t s_gw_ip;                    /* tap: ARP claiming this IP */
static portMUX_TYPE s_tap_mux = portMUX_INITIALIZER_UNLOCKED;
static uint8_t s_tap_spoof[GW_MAX_SPOOFERS][6];     /* tap: ARP from these MACs */
static uint8_t s_tap_n_spoof;
static gw_probe_t s_probe;                          /* tap: answers for s_probe.ip */
static bool s_probing;
static SemaphoreHandle_t s_probe_lock;              /* one probe at a time */
static StaticSemaphore_t s_probe_buf;
static _Atomic bool s_relearn;
static _Atomic uint8_t s_gw_state;                  /* gw_state_t */
static _Atomic bool s_gw_from_nvs, s_gw_pinned;
static uint32_t s_pinned_ip;                        /* hostid task only */

/* ---- tap (lwIP thread: filter, copy, go) ------------------------------------------ */

static void eth_tap(struct pbuf *p, uint16_t type)
{
    if (type != ETHTYPE_ARP) return;            /* D-24: nothing else is looked at */
    uint8_t a[SIZEOF_ETH_HDR + 28];
    if (pbuf_copy_partial(p, a, sizeof(a), 0) != sizeof(a)) return;
    const uint8_t *arp = a + SIZEOF_ETH_HDR;
    /* Ethernet / IPv4, 6-byte MAC, 4-byte IP */
    if (arp[0] != 0 || arp[1] != 1 || arp[2] != 0x08 || arp[3] != 0 || arp[4] != 6 || arp[5] != 4) return;
    uint32_t sender;
    memcpy(&sender, arp + 14, 4);
    if (sender == 0) return;                    /* ARP probe */
    const uint8_t *smac = arp + 8;
    /* Only: the suspects' own ARP, ARP claiming the gateway's IP, ARP from a
     * known spoofer's MAC, and answers to our own probe (rule 10, S3.2). */
    bool fwd = sender == atomic_load(&s_gw_ip);
    for (size_t i = 0; i < HOSTID_MAX_WATCHED && !fwd; i++) fwd = atomic_load(&s_watch_ip[i]) == sender;
    taskENTER_CRITICAL(&s_tap_mux);
    if (s_probing) gw_probe_add(&s_probe, smac, arp + 14);
    for (size_t i = 0; i < s_tap_n_spoof && !fwd; i++) fwd = memcmp(s_tap_spoof[i], smac, 6) == 0;
    taskEXIT_CRITICAL(&s_tap_mux);
    if (!fwd) return;
    arp_item_t it;
    memcpy(it.mac, arp + 8, 6);
    memcpy(it.ip, arp + 14, 4);
    if (xQueueSend(s_arp_q, &it, 0) != pdTRUE) atomic_fetch_add(&s_arp_dropped, 1);
}

/* ---- helpers ---------------------------------------------------------------------- */

static uint32_t now_s(void)
{
    return detect_now_s();
}

static esp_netif_t *sta(void)
{
    return esp_netif_get_handle_from_ifkey("WIFI_STA_DEF");
}

/* Same subnet as us, and not us, the network or the broadcast address. */
static bool on_lan(const uint8_t ip[4])
{
    esp_netif_t *n = sta();
    esp_netif_ip_info_t me;
    if (n == NULL || esp_netif_get_ip_info(n, &me) != ESP_OK || me.ip.addr == 0) return false;
    uint32_t a;
    memcpy(&a, ip, 4);
    const uint32_t mask = me.netmask.addr;
    return (a & mask) == (me.ip.addr & mask) && a != me.ip.addr &&
           (a & ~mask) != 0 && (a & ~mask) != (0xFFFFFFFFu & ~mask);
}

static void fmt_ip(const uint8_t ip[4], char out[16])
{
    snprintf(out, 16, "%u.%u.%u.%u", ip[0], ip[1], ip[2], ip[3]);
}

/* Call with s_lock held. */
static void update_filter_locked(void)
{
    uint8_t ips[HOSTID_MAX_WATCHED][4];
    const size_t n = hostid_core_watched_ips(&s_table, ips, HOSTID_MAX_WATCHED);
    for (size_t i = 0; i < HOSTID_MAX_WATCHED; i++) {
        uint32_t v = 0;
        if (i < n) memcpy(&v, ips[i], 4);
        atomic_store(&s_watch_ip[i], v);
    }
}

typedef struct {
    struct netif *nif;
    uint8_t ip[HOSTID_MAX_WATCHED][4];
    size_t n;
} arp_req_t;

static esp_err_t send_arp_requests(void *ctx)
{
    arp_req_t *r = ctx;
    for (size_t i = 0; i < r->n; i++) {
        ip4_addr_t a;
        memcpy(&a.addr, r->ip[i], 4);
        if (etharp_request(r->nif, &a) != ERR_OK) ESP_LOGD(TAG, "etharp_request failed");
    }
    return ESP_OK;
}

static void arp_ask(const uint8_t ips[][4], size_t n)
{
    esp_netif_t *e = sta();
    struct netif *nif = e != NULL ? esp_netif_get_netif_impl(e) : NULL;
    if (nif == NULL || n == 0) return;
    arp_req_t req = { .nif = nif, .n = n < HOSTID_MAX_WATCHED ? n : HOSTID_MAX_WATCHED };
    memcpy(req.ip, ips, req.n * 4);
    if (esp_netif_tcpip_exec(send_arp_requests, &req) != ESP_OK) ESP_LOGW(TAG, "ARP requests not sent");
}

/* Who answers for ip? Two ARP requests, answers collected by the tap for
 * PROBE_MS. Blocks; one probe at a time. */
static gw_verdict_t arp_probe(const uint8_t ip[4], const uint8_t *expect, uint8_t mac_out[6])
{
    xSemaphoreTake(s_probe_lock, portMAX_DELAY);
    taskENTER_CRITICAL(&s_tap_mux);
    gw_probe_start(&s_probe, ip);
    s_probing = true;
    taskEXIT_CRITICAL(&s_tap_mux);
    arp_ask((const uint8_t (*)[4])ip, 1);
    vTaskDelay(pdMS_TO_TICKS(PROBE_MS / 3));
    arp_ask((const uint8_t (*)[4])ip, 1);
    vTaskDelay(pdMS_TO_TICKS(PROBE_MS - PROBE_MS / 3));
    taskENTER_CRITICAL(&s_tap_mux);
    s_probing = false;
    const gw_probe_t got = s_probe;
    taskEXIT_CRITICAL(&s_tap_mux);
    xSemaphoreGive(s_probe_lock);
    return gw_probe_verdict(&got, expect, mac_out);
}

static void fmt_mac(const uint8_t m[6], char out[18])
{
    snprintf(out, 18, "%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5]);
}

/* Call with s_lock held: hand the spoofer MACs to the tap. */
static void update_tap_spoofers_locked(void)
{
    uint8_t macs[GW_MAX_SPOOFERS][6];
    uint8_t n = 0;
    for (size_t i = 0; i < GW_MAX_SPOOFERS; i++) {
        if (s_gw.sp[i].used) memcpy(macs[n++], s_gw.sp[i].mac, 6);
    }
    taskENTER_CRITICAL(&s_tap_mux);
    memcpy(s_tap_spoof, macs, sizeof(macs));
    s_tap_n_spoof = n;
    taskEXIT_CRITICAL(&s_tap_mux);
}

typedef struct {
    struct netif *nif;
    ip4_addr_t ip;
    struct eth_addr mac;
    bool remove;
    err_t err;
} pin_ctx_t;

static esp_err_t pin_in_tcpip(void *ctx)
{
    pin_ctx_t *c = ctx;
    /* A static entry is never aged out and never overwritten by incoming ARP,
     * so a spoofer can't redirect Moonstone's own traffic. Re-adding it is
     * harmless (lwIP drops all entries of a netif when the link goes down). */
    c->err = c->remove ? etharp_remove_static_entry(&c->ip) : etharp_add_static_entry(&c->ip, &c->mac);
    return ESP_OK;
}

static bool gw_pin(uint32_t ip, const uint8_t *mac, bool remove)
{
    esp_netif_t *e = sta();
    pin_ctx_t c = { .nif = e != NULL ? esp_netif_get_netif_impl(e) : NULL, .ip = { .addr = ip }, .remove = remove };
    if (c.nif == NULL || ip == 0) return false;
    if (mac != NULL) memcpy(c.mac.addr, mac, 6);
    if (esp_netif_tcpip_exec(pin_in_tcpip, &c) != ESP_OK) return false;
    return c.err == ERR_OK;
}

static void gw_unpin(void)
{
    if (s_pinned_ip != 0 && !gw_pin(s_pinned_ip, NULL, true)) ESP_LOGD(TAG, "gateway unpin failed");
    s_pinned_ip = 0;
    atomic_store(&s_gw_pinned, false);
}

static void set_state(const scan_job_t *job, uint8_t state)
{
    moonstone_addr_t src = { .family = 4 };
    memcpy(src.addr, job->ip, 4);
    const detect_ident_t d = { .state = state };
    (void)detect_set_ident(job->event_id, &src, job->has_mac ? job->mac : NULL, &d);
}

/* ---- presence task ----------------------------------------------------------------- */

static void poll_presence(void)
{
    const uint32_t now = now_s();
    size_t changed[HOSTID_MAX_WATCHED];
    struct {
        uint8_t ip[4];
        bool online;
        uint32_t ago;
    } log[HOSTID_MAX_WATCHED];
    size_t n_log = 0;
    uint8_t ips[HOSTID_MAX_WATCHED][4];

    xSemaphoreTake(s_lock, portMAX_DELAY);
    const size_t n = hostid_core_presence(&s_table, now, changed, HOSTID_MAX_WATCHED);
    for (size_t i = 0; i < n && i < HOSTID_MAX_WATCHED; i++) {
        const hostid_suspect_t *s = &s_table.s[changed[i]];
        memcpy(log[n_log].ip, s->ip, 4);
        log[n_log].online = s->online;
        log[n_log].ago = now - s->last_seen_s;
        n_log++;
    }
    const size_t n_ips = hostid_core_watched_ips(&s_table, ips, HOSTID_MAX_WATCHED);
    update_filter_locked();
    xSemaphoreGive(s_lock);

    for (size_t i = 0; i < n_log; i++) {
        char ip[16];
        fmt_ip(log[i].ip, ip);
        if (log[i].online) {
            ESP_LOGW(TAG, "presence: %s is back ONLINE", ip);
        } else {
            ESP_LOGW(TAG, "presence: %s went OFFLINE (no ARP answer for %" PRIu32 " s)", ip, log[i].ago);
        }
    }
    arp_ask((const uint8_t (*)[4])ips, n_ips);
}

static void queue_followups(void)
{
    xSemaphoreTake(s_lock, portMAX_DELAY);
    (void)hostid_core_followups(&s_table, now_s(), RESCAN_S, NULL, HOSTID_MAX_SUSPECTS);   /* they wait for quiet */
    xSemaphoreGive(s_lock);
}

/* Wait for quiet (D-24): an open decoy session from a waiting source keeps it
 * "active"; once quiet (or after the maximum wait) its scan is queued. */
static void start_ready_scans(void)
{
    uint8_t ips[HOSTID_MAX_SUSPECTS][4];
    size_t n_wait = 0;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    for (size_t i = 0; i < HOSTID_MAX_SUSPECTS; i++) {
        if (s_table.s[i].used && s_table.s[i].waiting) memcpy(ips[n_wait++], s_table.s[i].ip, 4);
    }
    xSemaphoreGive(s_lock);
    if (n_wait == 0) return;
    for (size_t i = 0; i < n_wait; i++) {
        moonstone_addr_t a = { .family = 4 };
        memcpy(a.addr, ips[i], 4);
        if (decoy_core_sessions_from(&a) == 0) continue;
        xSemaphoreTake(s_lock, portMAX_DELAY);
        hostid_core_activity(&s_table, now_s(), ips[i]);
        xSemaphoreGive(s_lock);
    }
    size_t idx[HOSTID_MAX_SUSPECTS];
    scan_job_t jobs[HOSTID_MAX_SUSPECTS];
    xSemaphoreTake(s_lock, portMAX_DELAY);
    const size_t n = hostid_core_ready(&s_table, now_s(), QUIET_S, MAX_WAIT_S, idx, HOSTID_MAX_SUSPECTS);
    for (size_t i = 0; i < n; i++) {
        const hostid_suspect_t *s = &s_table.s[idx[i]];
        jobs[i] = (scan_job_t){ .has_mac = s->has_mac, .event_id = s->event_id, .followup = s->wait_followup,
                                .spoof = s->spoofer };
        memcpy(jobs[i].ip, s->ip, 4);
        memcpy(jobs[i].mac, s->mac, 6);
    }
    xSemaphoreGive(s_lock);
    for (size_t i = 0; i < n; i++) {
        if (xQueueSend(s_scan_q, &jobs[i], 0) == pdTRUE) continue;
        xSemaphoreTake(s_lock, portMAX_DELAY);    /* queue full: keep waiting, retry next tick */
        hostid_suspect_t *s = hostid_core_find(&s_table, jobs[i].ip, jobs[i].has_mac ? jobs[i].mac : NULL);
        if (s != NULL && s->queued) s->waiting = true;
        xSemaphoreGive(s_lock);
    }
}

/* ---- gateway watch (S3.2) ------------------------------------------------------------ */

static void classify_passive(const scan_job_t *job, uint8_t state);
static void alert_source(const scan_job_t *in, bool handshake, bool is_new, uint8_t cur_state);

/* A spoofer whose IP is not known yet: what its MAC says (vendor, private bit). */
static void classify_mac_only(uint32_t event_id, const uint8_t mac[6])
{
    static detect_ident_t d;
    xSemaphoreTake(s_classify_lock, portMAX_DELAY);
    ident_obs_init(&s_pobs);
    s_pobs.has_mac = true;
    memcpy(s_pobs.mac, mac, 6);
    ident_classify(&s_pobs, s_intel, now_s(), &d);
    d.state = IDENT_STATE_NO_IP;
    d.scans = 0;
    const detect_ident_t out = d;
    xSemaphoreGive(s_classify_lock);
    const moonstone_addr_t none = { 0 };
    (void)detect_set_ident(event_id, &none, mac, &out);
}

/* The spoofer's IP is confirmed: name it in the event, watch it (presence,
 * unplug test) and scan it back once quiet. Scan-back exception: a gateway
 * spoof from a confirmed IP counts like a completed handshake. */
static void spoofer_known(const uint8_t ip[4], const uint8_t mac[6], uint32_t event_id)
{
    moonstone_addr_t src = { .family = 4 };
    memcpy(src.addr, ip, 4);
    if (!detect_set_src(event_id, &src)) return;     /* event aged out */
    scan_job_t job = { .has_mac = true, .event_id = event_id, .spoof = true };
    memcpy(job.ip, ip, 4);
    memcpy(job.mac, mac, 6);
    alert_source(&job, true, true, IDENT_STATE_NONE);
}

static void handle_arp(const arp_item_t *a)
{
    const uint32_t now = now_s();
    size_t idx = 0;
    uint8_t gw_ip[4] = { 0 }, gw_mac[6] = { 0 }, ip[4] = { 0 };
    bool has_ip = false;
    uint32_t old_id = 0;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    (void)hostid_core_arp(&s_table, now, a->mac, a->ip);
    const gw_arp_t r = ARPWATCH && atomic_load(&s_arpwatch_rt) ? gw_arp(&s_gw, now, a->mac, a->ip, &idx) : GW_ARP_IGNORED;
    const bool spoof = r == GW_ARP_SPOOF_NEW || r == GW_ARP_SPOOF;
    if (spoof) {
        memcpy(gw_ip, s_gw.gw_ip, 4);
        memcpy(gw_mac, s_gw.gw_mac, 6);
        has_ip = s_gw.sp[idx].has_ip;
        memcpy(ip, s_gw.sp[idx].ip, 4);
        old_id = s_gw.sp[idx].event_id;
        if (has_ip) hostid_core_activity(&s_table, now, ip);   /* still spoofing: not quiet (D-24) */
    }
    if (r == GW_ARP_SPOOF_NEW) update_tap_spoofers_locked();
    xSemaphoreGive(s_lock);
    if (!spoof) return;

    const uint32_t id = detect_report_arp(a->mac, gw_ip, gw_mac, DETECT_ARP_GATEWAY);
    if (id == 0 || id == old_id) return;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    if (s_gw.sp[idx].used && memcmp(s_gw.sp[idx].mac, a->mac, 6) == 0) s_gw.sp[idx].event_id = id;
    xSemaphoreGive(s_lock);
    /* A new event for this spoofer: what is known about it so far. */
    if (has_ip) spoofer_known(ip, a->mac, id); else classify_mac_only(id, a->mac);
}

/* Learn the gateway's MAC (exactly one MAC must answer), keep it in NVS, pin it. */
static void gateway_tick(int64_t now_us)
{
    static int64_t next_learn, next_pin;
    esp_netif_t *n = sta();
    esp_netif_ip_info_t me;
    if (n == NULL || esp_netif_get_ip_info(n, &me) != ESP_OK) memset(&me, 0, sizeof(me));
    uint8_t my[4], mask[4], gw[4];
    memcpy(my, &me.ip.addr, 4);
    memcpy(mask, &me.netmask.addr, 4);
    memcpy(gw, &me.gw.addr, 4);
    char gws[16], macs[18];
    fmt_ip(gw, gws);

    if (atomic_exchange(&s_relearn, false)) {
        xSemaphoreTake(s_lock, portMAX_DELAY);
        gw_forget(&s_gw);
        update_tap_spoofers_locked();
        xSemaphoreGive(s_lock);
        gw_unpin();
        const gw_rec_t none = { 0 };
        const esp_err_t err = storage_set_blob(GW_NVS_KEY, &none, sizeof(none));
        if (err != ESP_OK) ESP_LOGW(TAG, "gateway: NVS not cleared: %s", esp_err_to_name(err));
        atomic_store(&s_gw_from_nvs, false);
        atomic_store(&s_gw_state, GWS_LEARNING);
        next_learn = 0;
        ESP_LOGW(TAG, "gateway: MAC forgotten, learning it again");
    }

    uint8_t mac[6];
    xSemaphoreTake(s_lock, portMAX_DELAY);
    const bool changed = gw_set_net(&s_gw, my, mask, gw);
    const bool up = s_gw.has_net;
    bool have = s_gw.has_baseline;
    memcpy(mac, s_gw.gw_mac, 6);
    if (changed) update_tap_spoofers_locked();      /* a new network: spoofers forgotten */
    xSemaphoreGive(s_lock);
    atomic_store(&s_gw_ip, up ? me.gw.addr : 0);
    if (!up) {
        atomic_store(&s_gw_state, GWS_DOWN);
        return;
    }
    if (changed) {
        gw_unpin();                                 /* a pin for the previous gateway */
        atomic_store(&s_gw_from_nvs, false);
        atomic_store(&s_gw_state, GWS_LEARNING);
        next_learn = 0;
        gw_rec_t rec;
        size_t len = sizeof(rec);
        if (storage_get_blob(GW_NVS_KEY, &rec, &len) == ESP_OK && len == sizeof(rec) && memcmp(rec.ip, gw, 4) == 0) {
            xSemaphoreTake(s_lock, portMAX_DELAY);
            gw_set_baseline(&s_gw, rec.mac);
            have = s_gw.has_baseline;
            memcpy(mac, s_gw.gw_mac, 6);
            xSemaphoreGive(s_lock);
            if (have) {
                atomic_store(&s_gw_from_nvs, true);
                fmt_mac(mac, macs);
                ESP_LOGI(TAG, "gateway %s: MAC %s (remembered)", gws, macs);
            }
        }
    }
    if (!have) {
        if (now_us < next_learn) return;
        uint8_t got[6];
        const gw_verdict_t v = arp_probe(gw, NULL, got);
        if (v != GW_PROBE_UNIQUE) {
            const bool conflict = v == GW_PROBE_CONFLICT;
            atomic_store(&s_gw_state, conflict ? GWS_CONFLICT : GWS_LEARNING);
            if (conflict) {
                ESP_LOGW(TAG, "gateway %s: several MACs answer for it, MAC not learned (ARP spoofing?); "
                         "retry in %d s", gws, GW_CONFLICT_S);
            }
            next_learn = now_us + (int64_t)(conflict ? GW_CONFLICT_S : GW_LEARN_RETRY_S) * 1000000;
            return;
        }
        xSemaphoreTake(s_lock, portMAX_DELAY);
        const bool same = s_gw.has_net && memcmp(s_gw.gw_ip, gw, 4) == 0;
        if (same) gw_set_baseline(&s_gw, got);
        xSemaphoreGive(s_lock);
        if (!same) return;
        memcpy(mac, got, 6);
        gw_rec_t rec;
        memcpy(rec.ip, gw, 4);
        memcpy(rec.mac, got, 6);
        const esp_err_t err = storage_set_blob(GW_NVS_KEY, &rec, sizeof(rec));
        fmt_mac(mac, macs);
        ESP_LOGI(TAG, "gateway %s: learned MAC %s%s%s", gws, macs, err == ESP_OK ? "" : ", not saved: ",
                 err == ESP_OK ? "" : esp_err_to_name(err));
    }
    atomic_store(&s_gw_state, GWS_OK);
    if (GW_PIN && now_us >= next_pin) {
        next_pin = now_us + (int64_t)GW_PIN_S * 1000000;
        const bool ok = gw_pin(me.gw.addr, mac, false);
        if (ok) s_pinned_ip = me.gw.addr;
        if (ok != atomic_load(&s_gw_pinned)) {
            if (ok) ESP_LOGI(TAG, "gateway %s: MAC pinned (static ARP entry)", gws);
            else ESP_LOGW(TAG, "gateway %s: static ARP entry not set", gws);
        }
        atomic_store(&s_gw_pinned, ok);
    }
}

/* A spoofer used an IP of its own in its ARP: trust it only if an ARP
 * request for that IP is answered by the spoofer's MAC and no other. */
static void confirm_spoofers(void)
{
    size_t idx = 0;
    uint8_t ip[4], mac[6];
    xSemaphoreTake(s_lock, portMAX_DELAY);
    const bool due = gw_confirm_due(&s_gw, now_s(), &idx);
    if (due) {
        memcpy(ip, s_gw.sp[idx].cand_ip, 4);
        memcpy(mac, s_gw.sp[idx].mac, 6);
    }
    xSemaphoreGive(s_lock);
    if (!due) return;

    const gw_verdict_t v = arp_probe(ip, mac, NULL);
    const bool ok = v == GW_PROBE_UNIQUE;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    const bool same = s_gw.sp[idx].used && memcmp(s_gw.sp[idx].mac, mac, 6) == 0;
    const bool known = same && gw_confirm_done(&s_gw, idx, ip, ok);
    const uint32_t id = same ? s_gw.sp[idx].event_id : 0;
    xSemaphoreGive(s_lock);
    char ips[16], macs[18];
    fmt_ip(ip, ips);
    fmt_mac(mac, macs);
    if (!known) {
        ESP_LOGW(TAG, "ARP spoofer %s: IP %s not confirmed (%s); nothing sent to it", macs, ips, gw_verdict_name(v));
        return;
    }
    ESP_LOGW(TAG, "ARP spoofer %s is %s (only its MAC answers for that IP)", macs, ips);
    if (id != 0) spoofer_known(ip, mac, id);
}

static void hostid_task(void *arg)
{
    (void)arg;
    int64_t next_poll = 0, next_stats = 0, next_ready = 0, next_gw = 0;
    for (;;) {
        arp_item_t a;
        if (xQueueReceive(s_arp_q, &a, pdMS_TO_TICKS(250)) == pdTRUE) handle_arp(&a);
        const int64_t now = esp_timer_get_time();
        if (ARPWATCH && now >= next_gw) {
            next_gw = now + 1000LL * 1000;
            gateway_tick(now);
            confirm_spoofers();
        }
        if (SCANBACK_LIVE && now >= next_ready) {
            next_ready = now + 1000LL * 1000;
            start_ready_scans();
        }
        if (now < next_poll) continue;
        next_poll = now + (int64_t)POLL_MS * 1000;
        esp_netif_t *n = sta();
        esp_netif_ip_info_t me;
        if (n == NULL || esp_netif_get_ip_info(n, &me) != ESP_OK || me.ip.addr == 0) continue;
        poll_presence();
        if (SCANBACK_LIVE && FOLLOWUP) queue_followups();
        if (now >= next_stats) {
            next_stats = now + 60LL * 1000 * 1000;
            const uint32_t dropped = atomic_exchange(&s_arp_dropped, 0);
            if (dropped > 0) ESP_LOGW(TAG, "%" PRIu32 " ARP packets from suspects not handled (queue full)", dropped);
            xSemaphoreTake(s_lock, portMAX_DELAY);
            const uint32_t over = s_gw.dropped;
            s_gw.dropped = 0;
            xSemaphoreGive(s_lock);
            if (over > 0) ESP_LOGW(TAG, "%" PRIu32 " gateway-spoof packets from further new MACs not reported "
                                   "(more than %d new per minute)", over, GW_NEW_PER_MIN);
        }
    }
}

/* ---- scan-back task ----------------------------------------------------------------- */

/* The IP must still belong to the MAC the alarm came from (D-24: identity is IP + MAC). */
static uint8_t check_mac(const scan_job_t *job)
{
    uint32_t ip;
    memcpy(&ip, job->ip, 4);
    uint8_t mac[6];
    bool have = netmgr_lookup_mac(ip, mac);
    if (!have) {
        arp_ask((const uint8_t (*)[4])&job->ip, 1);
        vTaskDelay(pdMS_TO_TICKS(MAC_CHECK_MS));
        have = netmgr_lookup_mac(ip, mac);
    }
    if (!have) return IDENT_STATE_OFFLINE;
    if (job->has_mac && memcmp(mac, job->mac, 6) != 0) return IDENT_STATE_MAC_CHANGED;
    return IDENT_STATE_DONE;
}

/* An ARP spoofer can claim any IP: just before the scan, its IP must still be
 * answered by its MAC and no other. */
static uint8_t check_unique(const scan_job_t *job)
{
    switch (arp_probe(job->ip, job->mac, NULL)) {
    case GW_PROBE_UNIQUE:   return IDENT_STATE_DONE;
    case GW_PROBE_NONE:     return IDENT_STATE_OFFLINE;
    case GW_PROBE_OTHER:    return IDENT_STATE_MAC_CHANGED;
    case GW_PROBE_CONFLICT: return IDENT_STATE_IP_CONFLICT;
    }
    return IDENT_STATE_OFFLINE;
}

static void scan_task(void *arg)
{
    (void)arg;
    scan_job_t job;
    for (;;) {
        if (xQueueReceive(s_scan_q, &job, portMAX_DELAY) != pdTRUE) continue;
        char ip[16];
        fmt_ip(job.ip, ip);
        uint8_t st = !on_lan(job.ip) ? IDENT_STATE_NOT_LAN : job.spoof ? check_unique(&job) : check_mac(&job);

        xSemaphoreTake(s_lock, portMAX_DELAY);
        hostid_suspect_t *s = hostid_core_find(&s_table, job.ip, job.has_mac ? job.mac : NULL);
        hostid_core_scan_started(s, now_s(), st == IDENT_STATE_DONE);
        ident_obs_init(&s_obs);
        s_obs.has_mac = job.has_mac;
        memcpy(s_obs.mac, job.mac, 6);
        if (s != NULL && s->has_syn) {
            s_obs.has_syn = true;
            s_obs.syn_os = s->syn_os;
            memcpy(s_obs.syn_label, s->syn_label, sizeof(s_obs.syn_label));
        }
        xSemaphoreGive(s_lock);

        if (st != IDENT_STATE_DONE) {
            ESP_LOGW(TAG, "scan-back %s skipped: %s", ip, ident_state_name(st));
            if (!job.followup) set_state(&job, st);
            continue;
        }
        if (!job.followup) set_state(&job, IDENT_STATE_PENDING);
        scanback_cfg_t cfg = { .max_packets = MAX_PACKETS, .max_ms = MAX_MS, .parallel = PARALLEL };
        memcpy(cfg.ip, job.ip, 4);
        ESP_LOGI(TAG, "scan-back %s%s: started", ip, job.followup ? " (follow-up)" : "");
        scanback_run(&cfg, s_intel, &s_obs);

        static detect_ident_t d;
        xSemaphoreTake(s_classify_lock, portMAX_DELAY);
        ident_classify(&s_obs, s_intel, now_s(), &d);
        xSemaphoreGive(s_classify_lock);
        moonstone_addr_t src = { .family = 4 };
        memcpy(src.addr, job.ip, 4);
        const size_t n = detect_set_ident(job.event_id, &src, job.has_mac ? job.mac : NULL, &d);
        /* Log our own labels and counts; device text (names, models) stays out of the log. */
        ESP_LOGI(TAG, "scan-back %s: %s / %s, confidence %s; %u open, %u refused, %u timeout; ping %u/%u; "
                 "%u packets, %u ms%s; %u event(s) updated", ip, ident_class_name(d.device_class),
                 ident_os_name(d.os_class), ident_conf_name(d.confidence), d.n_open, d.n_refused, d.n_timeout,
                 d.ping_replies, d.ping_sent, d.packets, d.duration_ms,
                 (d.flags & (1u << IDENT_FL_BUDGET_EXHAUSTED)) ? " (budget reached)" : "", (unsigned)n);

        /* A spoken update when this tells us something new about the source (D-19). */
        xSemaphoreTake(s_lock, portMAX_DELAY);
        const bool news = hostid_core_ident_news(hostid_core_find(&s_table, job.ip, job.has_mac ? job.mac : NULL),
                                                 &d, IDENT_CONF_MEDIUM);
        xSemaphoreGive(s_lock);
        if (news && s_on_identified != NULL) s_on_identified(job.ip, &d);
    }
}

/* ---- SYN fingerprints (decoy detection task) ---------------------------------------- */

static void on_syn(const moonstone_addr_t *peer, uint16_t port, const decoy_syn_info_t *syn)
{
    (void)port;
    if (peer == NULL || syn == NULL || peer->family != 4 || syn->ttl == 0) return;
    tcpfp_raw_t raw = { .ttl = syn->ttl, .df = syn->df, .win = syn->win,
                        .optlen = syn->optlen <= TCPFP_OPTS_MAX ? syn->optlen : TCPFP_OPTS_MAX };
    memcpy(raw.opts, syn->opts, raw.optlen);
    tcpfp_t fp;
    tcpfp_describe(&raw, &fp);
    const intel_tcpsig_t *rule = tcpfp_classify(&fp, raw.win, s_intel);
    ESP_LOGD(TAG, "SYN fingerprint %s -> %s", fp.sig, rule != NULL ? rule->label : "(no rule)");
    xSemaphoreTake(s_lock, portMAX_DELAY);
    hostid_core_syn(&s_table, now_s(), peer->addr, rule != NULL ? rule->os : 0, rule != NULL ? rule->label : NULL);
    xSemaphoreGive(s_lock);
}

/* SYN probes only (no handshake, rule 10): nothing is sent to the source, but
 * what we already hold (its MAC from ARP, its SYN fingerprint) still says
 * something. Never touches the scan-back rate limit. */
static void classify_passive(const scan_job_t *job, uint8_t state)
{
    static detect_ident_t d;
    xSemaphoreTake(s_classify_lock, portMAX_DELAY);
    ident_obs_init(&s_pobs);
    s_pobs.has_mac = job->has_mac;
    memcpy(s_pobs.mac, job->mac, 6);
    xSemaphoreTake(s_lock, portMAX_DELAY);
    const hostid_suspect_t *s = hostid_core_find(&s_table, job->ip, job->has_mac ? job->mac : NULL);
    if (s != NULL && s->has_syn) {
        s_pobs.has_syn = true;
        s_pobs.syn_os = s->syn_os;
        memcpy(s_pobs.syn_label, s->syn_label, sizeof(s_pobs.syn_label));
    }
    xSemaphoreGive(s_lock);
    ident_classify(&s_pobs, s_intel, now_s(), &d);
    d.state = state;
    d.scans = 0;
    detect_ident_t out = d;
    xSemaphoreGive(s_classify_lock);
    moonstone_addr_t src = { .family = 4 };
    memcpy(src.addr, job->ip, 4);
    (void)detect_set_ident(job->event_id, &src, job->has_mac ? job->mac : NULL, &out);
}

/* ---- public ---------------------------------------------------------------------- */

/* Watch the source of event job->event_id; its scan-back waits for quiet.
 * cur_state: the event's ident state now. */
static void alert_source(const scan_job_t *in, bool handshake, bool is_new, uint8_t cur_state)
{
    const scan_job_t job = *in;
    const bool lan = on_lan(job.ip);

    xSemaphoreTake(s_lock, portMAX_DELAY);
    hostid_suspect_t *s = hostid_core_alert(&s_table, now_s(), job.ip, job.has_mac ? job.mac : NULL, job.event_id,
                                            handshake);
    if (s != NULL && job.spoof) s->spoofer = true;
    const bool scan = SCANBACK_LIVE && s != NULL && lan && hostid_core_scan_due(s, now_s(), RESCAN_S);
    const bool waiting = s != NULL && s->waiting && !s->wait_followup;
    update_filter_locked();
    xSemaphoreGive(s_lock);

    if (scan || (waiting && cur_state != IDENT_STATE_DONE)) {
        /* Wait for quiet (start_ready_scans); meanwhile what we hold without sending anything. */
        classify_passive(&job, IDENT_STATE_WAITING);
        return;
    }
    if (((!handshake && lan) || (job.spoof && SCANBACK_LIVE)) && cur_state != IDENT_STATE_DONE) {
        /* each probe alert: the SYN may be newer; a spoofer scanned < RESCAN_S ago keeps its result */
        classify_passive(&job, IDENT_STATE_PASSIVE);
        return;
    }
    if (!is_new || cur_state != IDENT_STATE_NONE) return;   /* rate-limited: result inherited */
    if (!SCANBACK_LIVE) set_state(&job, IDENT_STATE_OFF);
    else if (!lan) set_state(&job, IDENT_STATE_NOT_LAN);
    else if (!handshake) set_state(&job, IDENT_STATE_NO_HANDSHAKE);
}

void hostid_on_alert(const detect_event_t *ev, bool is_new)
{
    if (!s_started || ev == NULL || ev->src.family != 4) return;
    if (ev->kind == DETECT_KIND_ARP) return;            /* raised by hostid itself (handle_arp) */
    scan_job_t job = { .has_mac = ev->has_mac, .event_id = ev->id };
    memcpy(job.ip, ev->src.addr, 4);
    if (ev->has_mac) memcpy(job.mac, ev->mac, 6);
    /* Rule 10: only after a completed handshake (a SYN probe can be forged). */
    const bool handshake = ev->connections > 0 || ev->login_attempts > 0;
    alert_source(&job, handshake, is_new, ev->ident.state);
}

void hostid_event_presence(jw_t *w, const detect_event_t *e, void *arg)
{
    (void)arg;
    if (!s_started || e == NULL || e->src.family != 4) {
        JW_LIT(w, "null");
        return;
    }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    hostid_core_presence_json(w, &s_table, e->src.addr, e->has_mac ? e->mac : NULL, now_s());
    xSemaphoreGive(s_lock);
}

void hostid_reset_scans(void)
{
    if (!s_started) return;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    hostid_core_reset_scans(&s_table);
    xSemaphoreGive(s_lock);
}

void hostid_relearn_gateway(void)
{
    atomic_store(&s_relearn, true);
}

void hostid_gateway_json(jw_t *w)
{
    if (!s_started || !ARPWATCH || !atomic_load(&s_arpwatch_rt)) {   /* off: shown as not watched */
        JW_LIT(w, "null");
        return;
    }
    static const char *const names[] = { "down", "learning", "ok", "conflict" };
    xSemaphoreTake(s_lock, portMAX_DELAY);
    const bool up = s_gw.has_net, have = s_gw.has_baseline;
    uint8_t ip[4], mac[6];
    memcpy(ip, s_gw.gw_ip, 4);
    memcpy(mac, s_gw.gw_mac, 6);
    unsigned n = 0;
    for (size_t i = 0; i < GW_MAX_SPOOFERS; i++) n += s_gw.sp[i].used;
    xSemaphoreGive(s_lock);
    const uint8_t st = atomic_load(&s_gw_state);
    char ips[16], macs[18];
    fmt_ip(ip, ips);
    fmt_mac(mac, macs);
    jw_fmt(w, "{\"state\":\"%s\",\"ip\":", st < 4 ? names[st] : "?");
    if (up) jw_str(w, ips); else JW_LIT(w, "null");
    JW_LIT(w, ",\"mac\":");
    if (have) jw_str(w, macs); else JW_LIT(w, "null");
    jw_fmt(w, ",\"remembered\":%s,\"pinned\":%s,\"spoofers\":%u}", atomic_load(&s_gw_from_nvs) ? "true" : "false",
           atomic_load(&s_gw_pinned) ? "true" : "false", n);
}

esp_err_t hostid_start(const intel_t *intel, hostid_identified_cb_t on_identified)
{
    ESP_RETURN_ON_FALSE(!s_started, ESP_ERR_INVALID_STATE, TAG, "already started");
    s_on_identified = on_identified;
    hostid_core_init(&s_table);
    gw_init(&s_gw);
    s_intel = intel;
    s_probe_lock = xSemaphoreCreateMutexStatic(&s_probe_buf);
    s_lock = xSemaphoreCreateMutexStatic(&s_lock_buf);
    s_classify_lock = xSemaphoreCreateMutexStatic(&s_classify_buf);
    s_arp_q = xQueueCreate(ARP_Q_LEN, sizeof(arp_item_t));
    s_scan_q = xQueueCreate(SCAN_QUEUE, sizeof(scan_job_t));
    ESP_RETURN_ON_FALSE(s_lock && s_classify_lock && s_probe_lock && s_arp_q && s_scan_q, ESP_ERR_NO_MEM, TAG, "alloc");
    ESP_RETURN_ON_FALSE(xTaskCreate(hostid_task, "hostid", HOSTID_STACK, NULL, HOSTID_PRIO, NULL) == pdPASS,
                        ESP_ERR_NO_MEM, TAG, "task");
    ESP_RETURN_ON_FALSE(xTaskCreate(scan_task, "scanback", SCAN_STACK, NULL, SCAN_PRIO, NULL) == pdPASS,
                        ESP_ERR_NO_MEM, TAG, "scan task");
    s_started = true;
    decoy_core_set_syn_cb(on_syn);
    decoy_core_set_eth_tap(eth_tap);   /* last: the tap feeds the queue above */
    ESP_LOGI(TAG, "started: %u vendors, %" PRIu32 " MAC prefixes, %u ports, %u hints, %u probes, %u rules; "
             "scan-back %s (%d packets, %d ms, every %u min%s), presence poll %d s, gateway watch %s%s",
             intel ? intel->n_vendors : 0, intel ? intel->n_oui : 0, intel ? intel->n_ports : 0,
             intel ? intel->n_hints : 0, intel ? intel->n_probes : 0, intel ? intel->n_rules : 0,
             SCANBACK_ON ? "on" : "off", MAX_PACKETS, MAX_MS, (unsigned)(RESCAN_S / 60),
             FOLLOWUP ? ", follow-ups" : "", CONFIG_MOONSTONE_PRESENCE_POLL_S, ARPWATCH ? "on" : "off",
             ARPWATCH && GW_PIN ? " (pinned)" : "");
    return ESP_OK;
}

void hostid_set_scanback(bool on)
{
    atomic_store(&s_scanback_rt, on);
}

void hostid_set_arpwatch(bool on)
{
    atomic_store(&s_arpwatch_rt, on);   /* off: no spoof detection; the gateway stays pinned */
}
