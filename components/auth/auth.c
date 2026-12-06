#include "auth.h"

#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "decoy_core.h"
#include "detect.h"
#include "engine_http.h"
#include "http_req.h"
#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "lwip/pbuf.h"
#include "netmgr.h"
#include "settings.h"
#include "webui.h"

static const char *TAG = "auth";

static SemaphoreHandle_t s_lock;
static auth_core_t s_core;
static void (*s_on_token)(void);

/* Session binding: the IPv4 address and MAC the session
 * logged in from. The frame tap (lwIP thread) only raises s_mitm; the
 * revoke itself happens in a task (check_mitm). */
static portMUX_TYPE s_bind_mux = portMUX_INITIALIZER_UNLOCKED;
static uint32_t s_bind_ip;               /* 0 = no session bound */
static uint8_t s_bind_mac[6];
static uint8_t s_mitm_mac[6];            /* the MAC that claimed the address */
static uint32_t s_mitm_ip;               /* the session's address it claimed */
static uint8_t s_mitm_real[6];           /* the session's MAC */
static atomic_bool s_mitm;

static void unbind(void)
{
    taskENTER_CRITICAL(&s_bind_mux);
    s_bind_ip = 0;
    memset(s_bind_mac, 0, sizeof(s_bind_mac));
    taskEXIT_CRITICAL(&s_bind_mux);
}

/* Every received frame (lwIP thread): never blocks, never alters the frame. */
static void owner_tap(struct pbuf *p, uint16_t type)
{
    if (type != 0x0800 && type != 0x0806) return;
    taskENTER_CRITICAL(&s_bind_mux);
    const uint32_t ip = s_bind_ip;
    uint8_t mac[6];
    memcpy(mac, s_bind_mac, 6);
    taskEXIT_CRITICAL(&s_bind_mux);
    if (ip == 0) return;
    uint8_t f[AUTH_FRAME_PEEK];
    const size_t n = pbuf_copy_partial(p, f, sizeof(f), 0);
    if (!auth_core_frame_mismatch(f, n, ip, mac)) return;
    taskENTER_CRITICAL(&s_bind_mux);
    if (s_bind_ip == ip) {
        memcpy(s_mitm_mac, type == 0x0806 && memcmp(f + 14 + 8, mac, 6) != 0 ? f + 14 + 8 : f + 6, 6);
        s_mitm_ip = ip;
        memcpy(s_mitm_real, mac, 6);
        s_bind_ip = 0;                   /* once: the session is over */
    }
    taskEXIT_CRITICAL(&s_bind_mux);
    atomic_store(&s_mitm, true);
    if (s_on_token != NULL) s_on_token();   /* wake the display task: it revokes and redraws */
}

/* Task context: a flagged mismatch ends the session and voids the token. */
static void check_mitm(void)
{
    if (!atomic_exchange(&s_mitm, false)) return;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    auth_core_revoke(&s_core);
    xSemaphoreGive(s_lock);
    uint8_t m[6], real[6];
    uint32_t ip;
    taskENTER_CRITICAL(&s_bind_mux);
    memcpy(m, s_mitm_mac, 6);
    memcpy(real, s_mitm_real, 6);
    ip = s_mitm_ip;
    taskEXIT_CRITICAL(&s_bind_mux);
    ESP_LOGW(TAG, "session address claimed by another MAC (%02x:%02x:%02x:%02x:%02x:%02x): session ended, "
                  "new QR token (rescan)", m[0], m[1], m[2], m[3], m[4], m[5]);
    /* An attack on the owner's session: a high event, alarm and announcement. */
    (void)detect_report_arp(m, (const uint8_t *)&ip, real, DETECT_ARP_SESSION);
}

static uint32_t peer_ip(decoy_session_t *s)
{
    moonstone_addr_t a;
    decoy_session_peer(s, &a);
    uint32_t ip = 0;
    if (a.family == 4) memcpy(&ip, a.addr, 4);
    return ip;
}

static uint32_t now_s(void)
{
    return (uint32_t)(esp_timer_get_time() / 1000000);
}

static void rng(void *buf, size_t len, void *ctx)
{
    (void)ctx;
    esp_fill_random(buf, len);
}

/* ---- owner routes (decoy workers: PSRAM stacks, never touch flash) -------- */

static bool o_redeem(decoy_session_t *s, const char *path, size_t n, char sid[HTTP_SID_MAX + 1], void *ctx)
{
    (void)ctx;
    check_mitm();
    /* Bind to the address and the MAC we answer it at (our ARP cache: the
     * handshake just needed it). No MAC: no login, the token stays valid. */
    const uint32_t ip = peer_ip(s);
    uint8_t mac[6];
    if (ip == 0 || !netmgr_lookup_mac(ip, mac)) return false;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    const bool ok = auth_core_redeem(&s_core, path, n, now_s(), sid);
    if (ok) {                            /* under s_lock: a session and its binding change together */
        taskENTER_CRITICAL(&s_bind_mux);
        s_bind_ip = ip;
        memcpy(s_bind_mac, mac, 6);
        taskEXIT_CRITICAL(&s_bind_mux);
    }
    xSemaphoreGive(s_lock);
    if (ok) {
        ESP_LOGI(TAG, "login by QR token: new session, new token");
        if (s_on_token != NULL) s_on_token();
    }
    return ok;
}

static bool o_session(decoy_session_t *s, const char *sid, size_t n, void *ctx)
{
    (void)ctx;
    check_mitm();
    const uint32_t ip = peer_ip(s);
    uint8_t mac[6];
    const bool have_mac = ip != 0 && netmgr_lookup_mac(ip, mac);
    xSemaphoreTake(s_lock, portMAX_DELAY);
    bool ok = auth_core_session(&s_core, sid, n, now_s());
    bool hijack = false;
    uint32_t bound_ip = 0;
    uint8_t bound_mac[6] = { 0 };
    if (ok) {
        taskENTER_CRITICAL(&s_bind_mux);
        hijack = ip != s_bind_ip || (have_mac && memcmp(mac, s_bind_mac, 6) != 0);
        bound_ip = s_bind_ip;
        memcpy(bound_mac, s_bind_mac, 6);
        taskEXIT_CRITICAL(&s_bind_mux);
        if (hijack) {                    /* the right cookie from the wrong place: hard end, rescan */
            auth_core_revoke(&s_core);
            ok = false;
        }
    }
    xSemaphoreGive(s_lock);
    if (hijack) {
        unbind();
        ESP_LOGW(TAG, "session cookie from another address or MAC: session ended, new QR token (rescan)");
        if (s_on_token != NULL) s_on_token();
        /* The session's cookie used from elsewhere: a high event like a spoof.
         * The user is identified by its MAC (if known) and, when it used its
         * own address, by that address too. */
        if (!have_mac) memset(mac, 0, sizeof(mac));
        const uint32_t id = detect_report_arp(mac, (const uint8_t *)&bound_ip, bound_mac, DETECT_ARP_SESSION);
        if (id != 0 && ip != bound_ip && ip != 0) {
            moonstone_addr_t src = { .family = 4 };
            memcpy(src.addr, &ip, 4);
            (void)detect_set_src(id, &src);
        }
    } else if (!ok) {
        ESP_LOGI(TAG, "session cookie rejected (ended, expired or wrong): trap");   /* never the value */
    }
    return ok;
}

static bool path_is(const http_req_t *r, const char *lit)
{
    return r->path_len == strlen(lit) && memcmp(r->path, lit, r->path_len) == 0;
}

/* Status line and headers; len < 0: no Content-Length (body ends at close). */
static bool head(decoy_session_t *s, const char *server, const char *status, const char *type, long len)
{
    char h[512];
    char cl[40] = "";
    if (len >= 0) snprintf(cl, sizeof(cl), "Content-Length: %ld\r\n", len);
    const int n = snprintf(h, sizeof(h), "HTTP/1.1 %s\r\nServer: %s\r\n%s%s%s%s%sConnection: close\r\n\r\n",
                           status, server, webui_security_headers(), type ? "Content-Type: " : "",
                           type ? type : "", type ? "\r\n" : "", cl);
    return n > 0 && (size_t)n < sizeof(h) && decoy_send(s, h, (size_t)n);
}

static bool send_piece(void *ctx, const char *buf, size_t len)
{
    return decoy_send(ctx, buf, len);
}

static void o_serve(decoy_session_t *s, const http_req_t *req, const char *server, void *ctx)
{
    (void)ctx;
    const bool get = req->method == HTTP_M_GET, head_only = req->method == HTTP_M_HEAD;
    const char *body, *type;
    size_t len;
    if ((get || head_only) && webui_asset(req->path, req->path_len, &body, &len, &type)) {
        if (head(s, server, "200 OK", type, (long)len) && get) decoy_send(s, body, len);
        return;
    }
    if (get && path_is(req, "/api/status")) {
        char *buf = malloc(1536);
        const size_t n = buf != NULL ? webui_status_json(buf, 1536) : 0;
        if (n == 0) {
            head(s, server, "500 Internal Server Error", NULL, 0);
        } else if (head(s, server, "200 OK", "application/json", (long)n)) {
            decoy_send(s, buf, n);
        }
        free(buf);
        return;
    }
    if (get && path_is(req, "/api/events")) {
        if (head(s, server, "200 OK", "application/json", -1)) (void)webui_events_json(send_piece, s);
        return;
    }
    if (req->method == HTTP_M_POST && path_is(req, "/api/clear") && webui_clear_enabled()) {
        webui_clear();
        ESP_LOGW(TAG, "detections cleared by the owner's session");
        head(s, server, "204 No Content", NULL, -1);
        return;
    }
    if (get && path_is(req, "/api/settings")) {
        enum { CAP = 4096 };
        char *buf = malloc(CAP);
        jw_t w = { .buf = buf, .cap = CAP };
        if (buf != NULL) settings_json(&w, webui_clear_enabled());
        if (buf == NULL || w.overflow) {
            head(s, server, "500 Internal Server Error", NULL, 0);
        } else if (head(s, server, "200 OK", "application/json", (long)w.len)) {
            decoy_send(s, buf, w.len);
        }
        free(buf);
        return;
    }
    /* One change (key=..&value=..) or one action (do=..) per POST. Applied by
     * the settings task, never here: this runs on a decoy worker (PSRAM stack,
     * rule 11: no flash). SameSite=Lax keeps the cookie off cross-site POSTs.
     * Changes that reduce protection apply with the session alone until
     * rescan-to-confirm exists. */
    if (req->method == HTTP_M_POST && (path_is(req, "/api/settings") || path_is(req, "/api/action"))) {
        char k[HTTP_CRED_MAX + 1], v[HTTP_CRED_MAX + 1];
        size_t kl = 0, vl = 0;
        const char *err = "missing field";
        bool ok = false;
        if (req->body != NULL && path_is(req, "/api/settings")) {
            if (http_form_field(req->body, req->body_len, "key", k, &kl) &&
                http_form_field(req->body, req->body_len, "value", v, &vl)) {
                ok = settings_request(k, kl, v, vl, &err);
            }
        } else if (req->body != NULL && http_form_field(req->body, req->body_len, "do", k, &kl)) {
            ok = settings_request_action(k, kl, &err);
        }
        char out[160];
        jw_t w = { .buf = out, .cap = sizeof(out) };
        if (ok) {
            JW_LIT(&w, "{\"ok\":true}");
        } else {
            JW_LIT(&w, "{\"error\":");
            jw_str(&w, err != NULL ? err : "refused");
            JW_LIT(&w, "}");
        }
        if (!w.overflow && head(s, server, ok ? "200 OK" : "400 Bad Request", "application/json", (long)w.len)) {
            decoy_send(s, out, w.len);
        }
        return;
    }
    static const char nf[] = "<html><body><h1>404 Not Found</h1></body></html>\n";
    if (head(s, server, "404 Not Found", "text/html", (long)sizeof(nf) - 1)) decoy_send(s, nf, sizeof(nf) - 1);
}

static const http_owner_t s_owner = { o_redeem, o_session, o_serve, NULL };

/* ---- API -------------------------------------------------------------------- */

esp_err_t auth_init(void (*on_token)(void))
{
    if (s_lock != NULL) return ESP_ERR_INVALID_STATE;
    s_lock = xSemaphoreCreateMutex();
    if (s_lock == NULL) return ESP_ERR_NO_MEM;
    auth_core_init(&s_core, rng, NULL);
    s_on_token = on_token;
    engine_http_set_owner(&s_owner);
    decoy_core_set_owner_tap(owner_tap);
    return ESP_OK;
}

bool auth_qr_token(char out[AUTH_TOKEN_LEN + 1], uint32_t *gen)
{
    if (s_lock == NULL) return false;
    check_mitm();
    xSemaphoreTake(s_lock, portMAX_DELAY);
    const bool ok = auth_core_token(&s_core, now_s(), out, gen);
    xSemaphoreGive(s_lock);
    return ok;
}

void auth_end_sessions(void)
{
    if (s_lock == NULL) return;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    auth_core_end_sessions(&s_core);
    xSemaphoreGive(s_lock);
    unbind();
    ESP_LOGW(TAG, "all web sessions ended");
}
