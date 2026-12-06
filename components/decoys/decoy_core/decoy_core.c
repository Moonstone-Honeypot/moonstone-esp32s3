#include "decoy_core.h"

#include <stdatomic.h>
#include <string.h>
#include "detect.h"
#include "esp_check.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "freertos/idf_additions.h"
#include "lwip/ip.h"
#include "lwip/sockets.h"
#include "lwip/priv/tcp_priv.h"
#include "lwip/tcp.h"
#include "decoy_lwip_hook.h"

static const char *TAG = "decoy";

#define LISTEN_BACKLOG       4
#define ACCEPTOR_STACK       4096
#define ACCEPTOR_PRIO        5
/* Session workers run the engines, incl. the SSH key exchange (wolfSSL
 * ECDH + ECDSA in software): 12 KB each, in PSRAM so 8 of them don't eat
 * internal RAM. They never touch flash with the cache disabled, which is
 * what PSRAM stacks forbid. */
#define WORKER_STACK         12288
#define WORKER_PRIO          4
#define REJECT_LOG_PERIOD_US (5 * 1000 * 1000)
#define HS_QUEUE_LEN         32
#define HS_TASK_STACK        4096   /* detect copies a 760-byte event onto this stack */
#define HS_TASK_PRIO         4

struct decoy_session {
    int fd;
    const decoy_service_t *svc;
    moonstone_addr_t peer;
    uint16_t peer_port;
    int64_t deadline_us;
    size_t rx_total;
    bool answer_due;              /* data arrived since our last send: next send is an answer */
};

/* ---- per-unit timing ------------------------------------------------------ */

typedef struct {
    uint16_t base;                /* this unit's point inside the range */
    uint16_t span;                /* per-event randomness around it (+/- span/2) */
    uint16_t min, max;
} timing_t;

static timing_t s_connect, s_jitter;   /* set once before start, read-only after */

static timing_t timing_for(uint16_t lo, uint16_t hi, uint32_t seed)
{
    timing_t t = { .min = lo, .max = hi };
    if (hi <= lo) {
        t.base = lo;
        return t;
    }
    const uint32_t range = (uint32_t)(hi - lo) + 1u;
    t.base = (uint16_t)(lo + seed % range);
    t.span = (uint16_t)(range / 4u);  /* units stay distinguishable from each other */
    return t;
}

static bool s_started;

void decoy_core_set_timing(uint16_t connect_min, uint16_t connect_max,
                           uint16_t jitter_min, uint16_t jitter_max, uint32_t unit_seed)
{
    if (s_started) return;              /* read-only once sessions run */
    const uint32_t h = unit_seed * 2654435761u;           /* spread nearby unit ids apart */
    s_connect = timing_for(connect_min, connect_max, h);
    s_jitter = timing_for(jitter_min, jitter_max, h >> 16 | h << 16);
    ESP_LOGI(TAG, "timing: connect ~%u ms, answer jitter ~%u ms (this unit)", s_connect.base, s_jitter.base);
}

static uint32_t timing_pick(const timing_t *t)
{
    int32_t v = t->base;
    if (t->span > 0) v += (int32_t)(esp_random() % ((uint32_t)t->span + 1u)) - t->span / 2;
    if (v < t->min) v = t->min;
    if (v > t->max) v = t->max;
    return (uint32_t)v;
}

typedef struct {
    decoy_service_t svc;
    int fd;                       /* listening socket, -1 if not open */
} listener_t;

typedef struct {
    bool busy;
    moonstone_addr_t peer;
} slot_t;

typedef struct {
    int fd;
    size_t listener;
    moonstone_addr_t peer;
    uint16_t peer_port;
    size_t slot;
} job_t;

static listener_t s_listeners[DECOY_MAX_SERVICES];
static size_t s_n_listeners;

static slot_t s_slots[DECOY_MAX_SESSIONS];
static SemaphoreHandle_t s_slot_lock;
static StaticSemaphore_t s_slot_lock_buf;
static QueueHandle_t s_jobs;

/* Handshake steps seen by the lwIP hook, drained by the detection task. */
typedef enum {
    HS_SYN = 1,     /* SYN reached a decoy listener: a handshake may follow */
    HS_DONE,        /* the ACK completing our SYN-ACK: a full connection */
    HS_RESET,       /* valid RST while half-open: SYN scan (nmap -sS) */
} hs_step_t;

typedef struct {
    moonstone_addr_t peer;
    uint16_t peer_port;
    uint16_t port;
    uint8_t step;                 /* hs_step_t */
    decoy_syn_info_t syn;         /* HS_SYN only */
} handshake_t;
static QueueHandle_t s_hs_queue;
static _Atomic uint32_t s_hs_dropped;

/*
 * Half-open tracking (detection task only, no locking). A SYN opens an entry;
 * the completing ACK closes it as a connection; a RST or PROBE_TIMEOUT_US of
 * silence closes it as a SYN probe. Full table: the oldest entry is evicted
 * unreported (a SYN flood cannot grow memory or flood the ring).
 */
#define PROBE_PENDING_MAX    32
#define PROBE_TIMEOUT_US     (10 * 1000 * 1000)   /* > lwIP's first SYN-ACK retransmit (~3 s) */
#define PROBE_SWEEP_MS       1000
/* Distinct probe sources reported per window. SYN probes can carry a forged
 * LAN source address; this caps how many hosts one flood can put in the ring. */
#define PROBE_SRC_MAX        8
#define PROBE_SRC_WINDOW_US  (60 * 1000 * 1000)

typedef struct {
    bool used;
    moonstone_addr_t peer;
    uint16_t peer_port;
    uint16_t port;
    int64_t seen_us;
} half_open_t;

static half_open_t s_half[PROBE_PENDING_MAX];
static moonstone_addr_t s_probe_src[PROBE_SRC_MAX];
static size_t s_n_probe_src;
static int64_t s_probe_window_us;
static uint32_t s_probe_evicted, s_probe_limited;

/* Rejection stats, acceptor task only. */
static uint32_t s_rejected_global, s_rejected_source;
static int64_t s_last_reject_log_us;

/* ---- registration ------------------------------------------------------- */

esp_err_t decoy_core_register(const decoy_service_t *svc)
{
    ESP_RETURN_ON_FALSE(!s_started, ESP_ERR_INVALID_STATE, TAG, "already started");
    ESP_RETURN_ON_FALSE(svc != NULL && svc->port != 0 && svc->service != NULL,
                        ESP_ERR_INVALID_ARG, TAG, "bad service");
    ESP_RETURN_ON_FALSE(s_n_listeners < DECOY_MAX_SERVICES, ESP_ERR_NO_MEM, TAG, "too many services");
    for (size_t i = 0; i < s_n_listeners; i++) {
        ESP_RETURN_ON_FALSE(s_listeners[i].svc.port != svc->port, ESP_ERR_INVALID_ARG, TAG,
                            "port %u registered twice", svc->port);
    }
    s_listeners[s_n_listeners].svc = *svc;
    s_listeners[s_n_listeners].fd = -1;
    s_n_listeners++;
    return ESP_OK;
}

size_t decoy_core_ports(uint16_t *out, size_t max)
{
    size_t n = 0;
    for (size_t i = 0; i < s_n_listeners && n < max; i++) {
        if (s_listeners[i].fd >= 0) out[n++] = s_listeners[i].svc.port;
    }
    return n;
}

/* ---- helpers ------------------------------------------------------------ */

static bool sockaddr_to_moonstone(const struct sockaddr_storage *ss, moonstone_addr_t *a, uint16_t *port)
{
    memset(a, 0, sizeof(*a));
    if (ss->ss_family == AF_INET) {
        const struct sockaddr_in *in = (const struct sockaddr_in *)ss;
        a->family = 4;
        memcpy(a->addr, &in->sin_addr.s_addr, 4);
        *port = ntohs(in->sin_port);
        return true;
    }
#if CONFIG_LWIP_IPV6
    if (ss->ss_family == AF_INET6) {
        const struct sockaddr_in6 *in6 = (const struct sockaddr_in6 *)ss;
        a->family = 6;
        memcpy(a->addr, in6->sin6_addr.s6_addr, 16);
        *port = ntohs(in6->sin6_port);
        return true;
    }
#endif
    return false;
}

/* Close with RST so rejected/aborted connections free their PCB at once. */
static void close_abortive(int fd)
{
    const struct linger lg = { .l_onoff = 1, .l_linger = 0 };
    if (setsockopt(fd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg)) != 0) {
        ESP_LOGD(TAG, "SO_LINGER: errno %d", errno);
    }
    close(fd);
}

static bool set_blocking(int fd, bool blocking)
{
    const int fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0) return false;
    return fcntl(fd, F_SETFL, blocking ? (fl & ~O_NONBLOCK) : (fl | O_NONBLOCK)) == 0;
}

size_t decoy_core_sessions_from(const moonstone_addr_t *peer)
{
    if (peer == NULL || s_slot_lock == NULL) return 0;
    size_t n = 0;
    xSemaphoreTake(s_slot_lock, portMAX_DELAY);
    for (int i = 0; i < DECOY_MAX_SESSIONS; i++) {
        if (s_slots[i].busy && moonstone_addr_equal(&s_slots[i].peer, peer)) n++;
    }
    xSemaphoreGive(s_slot_lock);
    return n;
}

/* Claim a session slot respecting both caps. Returns slot index or -1/-2. */
#define CLAIM_FULL       (-1)
#define CLAIM_PER_SOURCE (-2)
static int claim_slot(const moonstone_addr_t *peer)
{
    int free_slot = CLAIM_FULL, same = 0;
    xSemaphoreTake(s_slot_lock, portMAX_DELAY);
    for (int i = 0; i < DECOY_MAX_SESSIONS; i++) {
        if (s_slots[i].busy) {
            if (moonstone_addr_equal(&s_slots[i].peer, peer)) same++;
        } else if (free_slot < 0) {
            free_slot = i;
        }
    }
    int ret;
    if (same >= DECOY_MAX_PER_SOURCE) {
        ret = CLAIM_PER_SOURCE;
    } else if (free_slot < 0) {
        ret = CLAIM_FULL;
    } else {
        s_slots[free_slot].busy = true;
        s_slots[free_slot].peer = *peer;
        ret = free_slot;
    }
    xSemaphoreGive(s_slot_lock);
    return ret;
}

static void release_slot(size_t i)
{
    xSemaphoreTake(s_slot_lock, portMAX_DELAY);
    s_slots[i].busy = false;
    xSemaphoreGive(s_slot_lock);
}

static void log_rejections(bool force)
{
    const int64_t now = esp_timer_get_time();
    if (!force && now - s_last_reject_log_us < REJECT_LOG_PERIOD_US) return;
    if (s_rejected_global == 0 && s_rejected_source == 0) return;
    ESP_LOGW(TAG, "rejected %" PRIu32 " (sessions full) + %" PRIu32 " (per-source cap); free heap %u",
             s_rejected_global, s_rejected_source,
             (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL));
    s_rejected_global = s_rejected_source = 0;
    s_last_reject_log_us = now;
}

/* ---- handler API --------------------------------------------------------- */

static int64_t remaining_us(const decoy_session_t *s)
{
    return s->deadline_us - esp_timer_get_time();
}

size_t decoy_recv(decoy_session_t *s, uint8_t *buf, size_t cap)
{
    if (s == NULL || buf == NULL || cap == 0) return 0;
    if (s->rx_total >= s->svc->max_rx_bytes) return 0;
    if (cap > s->svc->max_rx_bytes - s->rx_total) cap = s->svc->max_rx_bytes - s->rx_total;

    int64_t wait_us = (int64_t)s->svc->idle_timeout_ms * 1000;
    const int64_t left = remaining_us(s);
    if (left <= 0) return 0;
    if (wait_us > left) wait_us = left;

    const struct timeval tv = { .tv_sec = wait_us / 1000000, .tv_usec = wait_us % 1000000 };
    if (setsockopt(s->fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) != 0) return 0;
    const ssize_t n = recv(s->fd, buf, cap, 0);
    if (n <= 0) return 0;      /* closed, timeout (EAGAIN) or error */
    s->rx_total += (size_t)n;
    s->answer_due = true;
    return (size_t)n;
}

bool decoy_send(decoy_session_t *s, const void *buf, size_t len)
{
    if (s == NULL || (buf == NULL && len > 0)) return false;
    if (s->answer_due) {                /* first byte of an answer: this unit's "think time" */
        s->answer_due = false;
        const uint32_t ms = timing_pick(&s_jitter);
        if (ms > 0 && !decoy_sleep(s, ms)) return false;
    }
    const uint8_t *p = buf;
    while (len > 0) {
        const int64_t left = remaining_us(s);
        if (left <= 0) return false;
        const struct timeval tv = { .tv_sec = left / 1000000, .tv_usec = left % 1000000 };
        if (setsockopt(s->fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) != 0) return false;
        const ssize_t n = send(s->fd, p, len, 0);
        if (n <= 0) return false;
        p += n;
        len -= (size_t)n;
    }
    return true;
}

bool decoy_sleep(decoy_session_t *s, uint32_t ms)
{
    if (s == NULL) return false;
    const int64_t left = remaining_us(s);
    if (left <= 0) return false;
    if ((int64_t)ms * 1000 >= left) {
        vTaskDelay(pdMS_TO_TICKS(left / 1000));
        return false;
    }
    vTaskDelay(pdMS_TO_TICKS(ms));
    return true;
}

void decoy_report_login(decoy_session_t *s, const char *username, size_t len, uint16_t cred)
{
    if (s == NULL) return;
    const detect_hit_t hit = { .port = s->svc->port, .service = s->svc->service,
                               .trap = s->svc->trap_id, .severity = s->svc->sev_login };
    detect_report_login(&s->peer, s->peer_port, &hit, username, len, cred);
}

void decoy_report_client(decoy_session_t *s, const char *hello, size_t len)
{
    if (s == NULL) return;
    const detect_hit_t hit = { .port = s->svc->port, .service = s->svc->service,
                               .trap = s->svc->trap_id, .severity = s->svc->sev_handshake };
    detect_report_client(&s->peer, s->peer_port, &hit, hello, len);
}

/* ---- Ethernet tap (lwIP hook) ------------------------------------------------ */

static decoy_eth_tap_t volatile s_eth_tap;
static decoy_eth_tap_t volatile s_owner_tap;

void decoy_core_set_owner_tap(decoy_eth_tap_t tap)
{
    s_owner_tap = tap;
}

void decoy_session_peer(const decoy_session_t *s, moonstone_addr_t *out)
{
    if (out == NULL) return;
    if (s == NULL) {
        memset(out, 0, sizeof(*out));
        return;
    }
    *out = s->peer;
}
static decoy_syn_cb_t volatile s_syn_cb;

void decoy_core_set_syn_cb(decoy_syn_cb_t cb)
{
    s_syn_cb = cb;
}

void decoy_core_set_eth_tap(decoy_eth_tap_t tap)
{
    s_eth_tap = tap;
}

/* ethernet_input(), lwIP thread, every received frame. Never alters routing. */
struct netif *decoy_eth_input_hook(struct pbuf *p, struct netif *netif, uint16_t ethertype)
{
    const decoy_eth_tap_t tap = s_eth_tap;
    if (tap != NULL && p != NULL) tap(p, ethertype);
    const decoy_eth_tap_t owner = s_owner_tap;
    if (owner != NULL && p != NULL) owner(p, ethertype);
    return netif;
}

/* ---- handshake detection (lwIP hook) -------------------------------------- */

static const decoy_service_t *service_for_port(uint16_t port)
{
    for (size_t i = 0; i < s_n_listeners; i++) {
        if (s_listeners[i].svc.port == port) return &s_listeners[i].svc;
    }
    return NULL;
}

static void addr_from_ip(moonstone_addr_t *out, const ip_addr_t *ip)
{
    memset(out, 0, sizeof(*out));
    if (IP_IS_V4(ip)) {
        out->family = 4;
        memcpy(out->addr, &ip_2_ip4(ip)->addr, 4);
    }
#if LWIP_IPV6
    else {
        out->family = 6;
        memcpy(out->addr, ip_2_ip6(ip)->addr, 16);
    }
#endif
}

/* Runs in the lwIP thread for every segment that matches a PCB: keep it
 * tiny and never block. NB: tcp_input() has already converted hdr->src,
 * dest, seqno and ackno to host order in place. */
err_t decoy_tcp_inpacket_hook(struct tcp_pcb *pcb, struct tcp_hdr *hdr, u16_t optlen,
                              u16_t opt1len, u8_t *opt2, struct pbuf *p)
{
    (void)p;
    if (s_hs_queue == NULL || pcb == NULL || hdr == NULL) return ERR_OK;
    const u8_t flags = TCPH_FLAGS(hdr);
    handshake_t hs = { .port = pcb->local_port };

    if (pcb->state == LISTEN) {
        /* pcb is a tcp_pcb_listen here: only the common fields are valid,
         * so the peer comes from the packet being processed. */
        if (!(flags & TCP_SYN) || (flags & (TCP_ACK | TCP_RST))) return ERR_OK;
        hs.step = HS_SYN;
        hs.peer_port = hdr->src;
        addr_from_ip(&hs.peer, ip_current_src_addr());
        /* Passive fingerprint: TTL/DF from the IPv4 header being processed,
         * options read the way tcp_get_next_optbyte() does (may be split). */
        const struct ip_hdr *iph = hs.peer.family == 4 ? ip4_current_header() : NULL;
        if (iph != NULL) {
            hs.syn.ttl = IPH_TTL(iph);
            hs.syn.df = (lwip_ntohs(IPH_OFFSET(iph)) & IP_DF) != 0;
        }
        hs.syn.win = hdr->wnd;
        const u16_t n = optlen < DECOY_SYN_OPTS_MAX ? optlen : DECOY_SYN_OPTS_MAX;
        const u8_t *o1 = (const u8_t *)hdr + TCP_HLEN;
        for (u16_t i = 0; i < n; i++) {
            hs.syn.opts[i] = (opt2 == NULL || i < opt1len) ? o1[i] : opt2[i - opt1len];
        }
        hs.syn.optlen = (uint8_t)n;
    } else if (pcb->state == SYN_RCVD) {
        if (flags & TCP_RST) {
            /* Only the RST lwIP itself will accept (exact seqno): a reply
             * to our SYN-ACK, as nmap -sS's kernel sends. */
            if (hdr->seqno != pcb->rcv_nxt) return ERR_OK;
            hs.step = HS_RESET;
        } else if ((flags & TCP_ACK) && !(flags & TCP_SYN) && hdr->ackno == pcb->snd_nxt) {
            /* The handshake ACK acknowledges our SYN: ackno == ISS + 1. A
             * forged source cannot produce it without seeing our SYN-ACK. */
            hs.step = HS_DONE;
        } else {
            return ERR_OK;
        }
        hs.peer_port = pcb->remote_port;
        addr_from_ip(&hs.peer, &pcb->remote_ip);
    } else {
        return ERR_OK;
    }
    if (service_for_port(hs.port) == NULL) return ERR_OK;   /* e.g. the web UI */
    if (xQueueSend(s_hs_queue, &hs, 0) != pdTRUE) atomic_fetch_add(&s_hs_dropped, 1);
    return ERR_OK;
}

static half_open_t *half_open_find(const handshake_t *hs)
{
    for (size_t i = 0; i < PROBE_PENDING_MAX; i++) {
        half_open_t *h = &s_half[i];
        if (h->used && h->port == hs->port && h->peer_port == hs->peer_port &&
            moonstone_addr_equal(&h->peer, &hs->peer)) {
            return h;
        }
    }
    return NULL;
}

static void half_open_add(const handshake_t *hs, int64_t now)
{
    half_open_t *h = half_open_find(hs);   /* retransmitted SYN: same entry */
    if (h == NULL) {
        half_open_t *oldest = &s_half[0];
        for (size_t i = 0; i < PROBE_PENDING_MAX && h == NULL; i++) {
            if (!s_half[i].used) h = &s_half[i];
            else if (s_half[i].seen_us < oldest->seen_us) oldest = &s_half[i];
        }
        if (h == NULL) {
            h = oldest;
            s_probe_evicted++;
        }
        *h = (half_open_t){ .used = true, .peer = hs->peer, .peer_port = hs->peer_port,
                            .port = hs->port };
    }
    h->seen_us = now;
}

/* Rate limit on new probe sources (see PROBE_SRC_MAX). */
static bool probe_source_allowed(const moonstone_addr_t *src, int64_t now)
{
    if (now - s_probe_window_us >= PROBE_SRC_WINDOW_US) {
        s_n_probe_src = 0;
        s_probe_window_us = now;
    }
    for (size_t i = 0; i < s_n_probe_src; i++) {
        if (moonstone_addr_equal(&s_probe_src[i], src)) return true;
    }
    if (s_n_probe_src >= PROBE_SRC_MAX) {
        s_probe_limited++;
        return false;
    }
    s_probe_src[s_n_probe_src++] = *src;
    return true;
}

static void report_probe(const moonstone_addr_t *peer, uint16_t port, int64_t now)
{
    const decoy_service_t *svc = service_for_port(port);
    if (svc == NULL || peer->family == 0 || !probe_source_allowed(peer, now)) return;
    const detect_hit_t hit = { .port = port, .service = svc->service,
                               .trap = svc->trap_id, .severity = svc->sev_handshake };
    detect_report_probe(peer, &hit);
}

static void half_open_sweep(int64_t now)
{
    for (size_t i = 0; i < PROBE_PENDING_MAX; i++) {
        half_open_t *h = &s_half[i];
        if (!h->used || now - h->seen_us < PROBE_TIMEOUT_US) continue;
        h->used = false;                    /* SYN-ACK never answered: a silent SYN probe */
        report_probe(&h->peer, h->port, now);
    }
}

static void log_probe_stats(void)
{
    const uint32_t dropped = atomic_exchange(&s_hs_dropped, 0);
    if (dropped > 0 || s_probe_evicted > 0 || s_probe_limited > 0) {
        ESP_LOGW(TAG, "SYN flood? %" PRIu32 " hook reports dropped (queue full), %" PRIu32
                 " half-open entries evicted, %" PRIu32 " probes over the source limit",
                 dropped, s_probe_evicted, s_probe_limited);
        s_probe_evicted = s_probe_limited = 0;
    }
}

static void detection_task(void *arg)
{
    QueueHandle_t q = arg;   /* passed in: never read the global before it is published */
    handshake_t hs;
    int64_t last_stats = 0;
    for (;;) {
        const bool got = xQueueReceive(q, &hs, pdMS_TO_TICKS(PROBE_SWEEP_MS)) == pdTRUE;
        const int64_t now = esp_timer_get_time();
        if (got && hs.peer.family != 0) {
            half_open_t *h = half_open_find(&hs);
            switch (hs.step) {
            case HS_SYN: {
                const bool fresh = h == NULL;        /* not a retransmit */
                half_open_add(&hs, now);
                const decoy_syn_cb_t cb = s_syn_cb;
                if (fresh && cb != NULL) cb(&hs.peer, hs.port, &hs.syn);
                break;
            }
            case HS_RESET:
                if (h != NULL) h->used = false;
                report_probe(&hs.peer, hs.port, now);
                break;
            case HS_DONE: {
                if (h != NULL) h->used = false;
                const decoy_service_t *svc = service_for_port(hs.port);
                if (svc == NULL) break;
                /* MAC lookup inside detect calls into lwIP: fine here, not in the hook. */
                const detect_hit_t hit = { .port = hs.port, .service = svc->service,
                                           .trap = svc->trap_id, .severity = svc->sev_handshake };
                detect_report_connection(&hs.peer, hs.peer_port, &hit);
                break;
            }
            default:
                break;
            }
        }
        half_open_sweep(now);
        if (now - last_stats >= REJECT_LOG_PERIOD_US) {
            log_probe_stats();
            last_stats = now;
        }
    }
}

/* ---- tasks --------------------------------------------------------------- */

static void worker_task(void *arg)
{
    (void)arg;
    job_t job;
    for (;;) {
        if (xQueueReceive(s_jobs, &job, portMAX_DELAY) != pdTRUE) continue;
        const listener_t *l = &s_listeners[job.listener];
        decoy_session_t sess = {
            .fd = job.fd,
            .svc = &l->svc,
            .peer = job.peer,
            .peer_port = job.peer_port,
            .deadline_us = esp_timer_get_time() + (int64_t)l->svc.session_limit_ms * 1000,
        };
        if (set_blocking(job.fd, true) && l->svc.handler != NULL) {
            const uint32_t ms = timing_pick(&s_connect);
            if (ms == 0 || decoy_sleep(&sess, ms)) l->svc.handler(&sess, l->svc.ctx);
        }
        /* The core owns the socket: always closed here, whatever the handler did. */
        shutdown(job.fd, SHUT_RDWR);
        close(job.fd);
        release_slot(job.slot);
    }
}

static void handle_accept(size_t li)
{
    struct sockaddr_storage ss;
    socklen_t sl = sizeof(ss);
    const int fd = accept(s_listeners[li].fd, (struct sockaddr *)&ss, &sl);
    if (fd < 0) return;   /* EAGAIN (connection vanished) or out of sockets */

    moonstone_addr_t peer;
    uint16_t peer_port = 0;
    if (!sockaddr_to_moonstone(&ss, &peer, &peer_port)) {
        close_abortive(fd);
        return;
    }
    const decoy_service_t *svc = &s_listeners[li].svc;
    /* Detection already happened in the lwIP hook when the handshake
     * completed; here we only decide whether to run a session. */

    if (svc->handler == NULL) {
        close_abortive(fd);
        return;
    }
    const int slot = claim_slot(&peer);
    if (slot < 0) {
        if (slot == CLAIM_PER_SOURCE) s_rejected_source++; else s_rejected_global++;
        close_abortive(fd);
        log_rejections(false);
        return;
    }
    const job_t job = { .fd = fd, .listener = li, .peer = peer, .peer_port = peer_port, .slot = (size_t)slot };
    /* Cannot block: one queue entry per slot, and we hold a slot. */
    if (xQueueSend(s_jobs, &job, 0) != pdTRUE) {
        ESP_LOGE(TAG, "job queue full (bug)");
        close_abortive(fd);
        release_slot((size_t)slot);
    }
}

static void acceptor_task(void *arg)
{
    (void)arg;
    for (;;) {
        fd_set rd;
        FD_ZERO(&rd);
        int maxfd = -1;
        for (size_t i = 0; i < s_n_listeners; i++) {
            if (s_listeners[i].fd < 0) continue;
            FD_SET(s_listeners[i].fd, &rd);
            if (s_listeners[i].fd > maxfd) maxfd = s_listeners[i].fd;
        }
        struct timeval tv = { .tv_sec = 5, .tv_usec = 0 };   /* wake to flush reject stats */
        const int n = select(maxfd + 1, &rd, NULL, NULL, &tv);
        if (n < 0) {
            ESP_LOGE(TAG, "select: errno %d", errno);
            vTaskDelay(pdMS_TO_TICKS(100));
            continue;
        }
        if (n == 0) {
            log_rejections(true);
            continue;
        }
        for (size_t i = 0; i < s_n_listeners; i++) {
            if (s_listeners[i].fd >= 0 && FD_ISSET(s_listeners[i].fd, &rd)) handle_accept(i);
        }
    }
}

static int open_listener(uint16_t port)
{
    const int fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (fd < 0) return -1;
    const int one = 1;
    struct sockaddr_in a = {
        .sin_family = AF_INET,
        .sin_port = htons(port),
        .sin_addr.s_addr = htonl(INADDR_ANY),
    };
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) != 0 ||
        bind(fd, (struct sockaddr *)&a, sizeof(a)) != 0 ||
        listen(fd, LISTEN_BACKLOG) != 0 ||
        !set_blocking(fd, false)) {
        ESP_LOGE(TAG, "listen on %u failed: errno %d", port, errno);
        close(fd);
        return -1;
    }
    return fd;
}

esp_err_t decoy_core_start(void)
{
    ESP_RETURN_ON_FALSE(!s_started, ESP_ERR_INVALID_STATE, TAG, "already started");
    s_slot_lock = xSemaphoreCreateMutexStatic(&s_slot_lock_buf);
    s_jobs = xQueueCreate(DECOY_MAX_SESSIONS, sizeof(job_t));
    QueueHandle_t hs = xQueueCreate(HS_QUEUE_LEN, sizeof(handshake_t));
    ESP_RETURN_ON_FALSE(s_slot_lock != NULL && s_jobs != NULL && hs != NULL, ESP_ERR_NO_MEM, TAG, "alloc");
    ESP_RETURN_ON_FALSE(xTaskCreate(detection_task, "decoy_det", HS_TASK_STACK, hs,
                                    HS_TASK_PRIO, NULL) == pdPASS,
                        ESP_ERR_NO_MEM, TAG, "detection task");
    s_hs_queue = hs;   /* publish last: arms the lwIP hook */

    size_t open = 0;
    for (size_t i = 0; i < s_n_listeners; i++) {
        s_listeners[i].fd = open_listener(s_listeners[i].svc.port);
        if (s_listeners[i].fd >= 0) {
            open++;
            ESP_LOGI(TAG, "decoy %s listening on port %u", s_listeners[i].svc.service,
                     s_listeners[i].svc.port);
        }
    }
    ESP_RETURN_ON_FALSE(open > 0, ESP_FAIL, TAG, "no decoy listeners");

    for (int i = 0; i < DECOY_MAX_SESSIONS; i++) {
        char name[16];
        snprintf(name, sizeof(name), "decoy_w%d", i);
        ESP_RETURN_ON_FALSE(xTaskCreateWithCaps(worker_task, name, WORKER_STACK, NULL, WORKER_PRIO, NULL,
                                                MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT) == pdPASS,
                            ESP_ERR_NO_MEM, TAG, "worker");
    }
    ESP_RETURN_ON_FALSE(xTaskCreate(acceptor_task, "decoy_acc", ACCEPTOR_STACK, NULL,
                                    ACCEPTOR_PRIO, NULL) == pdPASS,
                        ESP_ERR_NO_MEM, TAG, "acceptor");
    s_started = true;
    return ESP_OK;
}
