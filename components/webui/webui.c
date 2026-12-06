#include "webui.h"

#include <inttypes.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "clock.h"
#include "detect.h"
#include "esp_app_desc.h"
#include "esp_check.h"
#include "esp_heap_caps.h"
#include "esp_http_server.h"
#include "esp_log.h"
#include "event_schema.h"
#include "hostid.h"
#include "json_writer.h"
#include "netmgr.h"
#include "packs.h"
#include "sdkconfig.h"
#include "storage.h"
#include "voice.h"

static const char *TAG = "webui";

#if CONFIG_MOONSTONE_WEBUI_ALLOW_CLEAR
#define CLEAR_ENABLED_JSON ",\"clear_enabled\":true"
#else
#define CLEAR_ENABLED_JSON ",\"clear_enabled\":false"
#endif

#define JSON_CHUNK_MAX  EVENT_JSON_MAX   /* one event object, worst case included */
#define MAX_DECOY_PORTS 8

/* EMBED_TXTFILES appends a NUL terminator, which we must not send. */
extern const char index_html_start[] asm("_binary_index_html_start");
extern const char index_html_end[]   asm("_binary_index_html_end");
extern const char app_js_start[]     asm("_binary_app_js_start");
extern const char app_js_end[]       asm("_binary_app_js_end");

static httpd_handle_t s_server;
static uint16_t s_ports[MAX_DECOY_PORTS];
static _Atomic size_t s_n_ports;

void webui_set_decoy_ports(const uint16_t *ports, size_t n)
{
    if (ports == NULL) n = 0;
    if (n > MAX_DECOY_PORTS) n = MAX_DECOY_PORTS;
    atomic_store(&s_n_ports, 0);
    memcpy(s_ports, ports, n * sizeof(uint16_t));
    atomic_store(&s_n_ports, n);
}

/* ---- content (shared by :8080 and the owner routes on the HTTP trap) ----- */

#define CSP "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"

const char *webui_security_headers(void)
{
    return "Content-Security-Policy: " CSP "\r\n"
           "X-Content-Type-Options: nosniff\r\n"
           "Referrer-Policy: no-referrer\r\n"
           "Cache-Control: no-store\r\n";
}

static bool path_is(const char *p, size_t n, const char *lit)
{
    return n == strlen(lit) && memcmp(p, lit, n) == 0;
}

bool webui_asset(const char *path, size_t n, const char **body, size_t *len, const char **type)
{
    const char *start, *end;
    if (path_is(path, n, "/")) {
        start = index_html_start, end = index_html_end, *type = "text/html; charset=utf-8";
    } else if (path_is(path, n, "/app.js")) {
        start = app_js_start, end = app_js_end, *type = "text/javascript; charset=utf-8";
    } else {
        return false;
    }
    if (end <= start) return false;
    *body = start;
    *len = (size_t)(end - start) - 1;              /* EMBED_TXTFILES adds a NUL */
    return true;
}

size_t webui_status_json(char *buf, size_t cap)
{
    jw_t w = { .buf = buf, .cap = cap };
    const uint32_t now = detect_now_s();

    char ip[16] = "";
    esp_ip4_addr_t addr;
    if (netmgr_get_ip(&addr)) snprintf(ip, sizeof(ip), IPSTR, IP2STR(&addr));

    const esp_app_desc_t *app = esp_app_get_description();
    const pack_t *pack = packs_get();
    JW_LIT(&w, "{\"ip\":");
    jw_str(&w, ip);
    JW_LIT(&w, ",\"persona\":");
    if (pack != NULL) jw_str(&w, pack->persona.id); else JW_LIT(&w, "null");
    JW_LIT(&w, ",\"hostname\":");
    jw_str(&w, netmgr_hostname());
    JW_LIT(&w, ",\"version\":");
    jw_str(&w, app != NULL ? app->version : "");
    JW_LIT(&w, CLEAR_ENABLED_JSON);
    JW_LIT(&w, ",\"gateway\":");
    hostid_gateway_json(&w);
    JW_LIT(&w, ",\"clock\":");
    clock_status_json(&w);
    if (voice_enabled()) {               /* timings only, never the sentence */
        char *v = malloc(512);
        if (v != NULL) {
            voice_status_json(v, 512);
            JW_LIT(&w, ",\"voice\":");
            jw_raw(&w, v, strlen(v));
            free(v);
        }
    }
    jw_fmt(&w, ",\"uptime_s\":%" PRIu32 ",\"boots\":%" PRIu32 ",\"total_detections\":%" PRIu32
               ",\"free_heap\":%u,\"min_free_heap\":%u,\"decoy_ports\":[",
           now, storage_boot_count(), storage_total_detections(),
           (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL),
           (unsigned)heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL));
    const size_t n = atomic_load(&s_n_ports);
    for (size_t i = 0; i < n; i++) jw_fmt(&w, "%s%u", i ? "," : "", s_ports[i]);
    uint32_t last;
    if (detect_last_activity(&last)) {
        jw_fmt(&w, "],\"last_detection_ago_s\":%" PRIu32 "}", now - last);
    } else {
        JW_LIT(&w, "],\"last_detection_ago_s\":null}");
    }
    return w.overflow ? 0 : w.len;
}

bool webui_events_json(webui_send_fn send, void *ctx)
{
    char *buf = malloc(JSON_CHUNK_MAX);
    detect_event_t *e = malloc(sizeof(*e));
    if (buf == NULL || e == NULL) {
        free(buf);
        free(e);
        return false;
    }
    const pack_t *pack = packs_get();
    int64_t now_epoch = 0;
    if (!clock_now(&now_epoch)) now_epoch = 0;      /* times are null until the clock is set */
    const event_ctx_t ectx = { .now_s = detect_now_s(), .now_epoch = now_epoch, .persona = pack != NULL ? pack->persona.id : NULL,
                               .presence = hostid_event_presence };
    jw_t w = { .buf = buf, .cap = JSON_CHUNK_MAX };
    jw_fmt(&w, "{\"schema\":%d,\"max_events\":%d,\"dedupe_window_s\":%d,\"events\":[",
           EVENT_SCHEMA_VERSION, DETECT_MAX_EVENTS, DETECT_DEDUPE_WINDOW_S);
    bool ok = send(ctx, w.buf, w.len);

    bool first = true;
    for (size_t i = 0; i < DETECT_MAX_EVENTS && ok; i++) {
        if (!detect_get_newest(i, e)) break;
        w.len = 0;
        w.overflow = false;
        if (!first) JW_LIT(&w, ",");
        /* Local status UI: all fields. Shareable-only views are for telemetry. */
        event_to_json(&w, e, &ectx, EVENT_VIEW_ALL);
        if (w.overflow) {
            ESP_LOGW(TAG, "event #%" PRIu32 " exceeds %d bytes, skipped", e->id, JSON_CHUNK_MAX);
            continue;
        }
        ok = send(ctx, w.buf, w.len);
        first = false;
    }
    if (ok) ok = send(ctx, "]}", 2);
    free(buf);
    free(e);
    return ok;
}

bool webui_clear_enabled(void)
{
#if CONFIG_MOONSTONE_WEBUI_ALLOW_CLEAR
    return true;
#else
    return false;
#endif
}

void webui_clear(void)
{
    detect_clear();
    hostid_reset_scans();     /* testing: the next alarm scans again */
    hostid_relearn_gateway(); /* testing: until S4's authenticated "accept new gateway" */
}

/* ---- :8080 (CONFIG_MOONSTONE_WEBUI_8080) --------------------------------- */

static esp_err_t set_common_headers(httpd_req_t *req)
{
    ESP_RETURN_ON_ERROR(httpd_resp_set_hdr(req, "Content-Security-Policy", CSP), TAG, "csp");
    ESP_RETURN_ON_ERROR(httpd_resp_set_hdr(req, "X-Content-Type-Options", "nosniff"), TAG, "nosniff");
    ESP_RETURN_ON_ERROR(httpd_resp_set_hdr(req, "Referrer-Policy", "no-referrer"), TAG, "referrer");
    ESP_RETURN_ON_ERROR(httpd_resp_set_hdr(req, "Cache-Control", "no-store"), TAG, "cache");
    return ESP_OK;
}

static esp_err_t asset_get(httpd_req_t *req)
{
    const char *body, *type;
    size_t len;
    if (!webui_asset(req->uri, strlen(req->uri), &body, &len, &type)) {
        return httpd_resp_send_err(req, HTTPD_404_NOT_FOUND, NULL);
    }
    ESP_RETURN_ON_ERROR(set_common_headers(req), TAG, "headers");
    ESP_RETURN_ON_ERROR(httpd_resp_set_type(req, type), TAG, "type");
    return httpd_resp_send(req, body, (ssize_t)len);
}

static esp_err_t status_get(httpd_req_t *req)
{
    char buf[1536];
    const size_t n = webui_status_json(buf, sizeof(buf));
    if (n == 0) return httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR, NULL);
    ESP_RETURN_ON_ERROR(set_common_headers(req), TAG, "headers");
    ESP_RETURN_ON_ERROR(httpd_resp_set_type(req, "application/json"), TAG, "type");
    return httpd_resp_send(req, buf, (ssize_t)n);
}

static bool httpd_chunk(void *ctx, const char *buf, size_t len)
{
    return httpd_resp_send_chunk(ctx, buf, (ssize_t)len) == ESP_OK;
}

static esp_err_t events_get(httpd_req_t *req)
{
    esp_err_t err = set_common_headers(req);
    if (err == ESP_OK) err = httpd_resp_set_type(req, "application/json");
    if (err != ESP_OK) return err;
    if (!webui_events_json(httpd_chunk, req)) return ESP_FAIL;
    return httpd_resp_send_chunk(req, NULL, 0);
}

#if CONFIG_MOONSTONE_WEBUI_ALLOW_CLEAR
/* POST /api/clear (testing aid). Requires "X-Moonstone-Action: clear": browsers
 * only send custom headers same-origin (cross-origin needs a CORS preflight
 * we never answer), so other web pages can't trigger this via your browser. */
static esp_err_t clear_post(httpd_req_t *req)
{
    char action[8] = "";
    if (httpd_req_get_hdr_value_str(req, "X-Moonstone-Action", action, sizeof(action)) != ESP_OK ||
        strcmp(action, "clear") != 0) {
        return httpd_resp_send_err(req, HTTPD_403_FORBIDDEN, "missing X-Moonstone-Action");
    }
    if (req->content_len > 0) {
        return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "no body expected");
    }
    webui_clear();
    ESP_RETURN_ON_ERROR(set_common_headers(req), TAG, "headers");
    ESP_RETURN_ON_ERROR(httpd_resp_set_status(req, "204 No Content"), TAG, "status");
    return httpd_resp_send(req, NULL, 0);
}
#endif

esp_err_t webui_start(void)
{
    ESP_RETURN_ON_FALSE(s_server == NULL, ESP_ERR_INVALID_STATE, TAG, "already started");
#if !CONFIG_MOONSTONE_WEBUI_8080
    ESP_LOGI(TAG, "status UI on port %d disabled (CONFIG_MOONSTONE_WEBUI_8080)", WEBUI_PORT);
    return ESP_OK;
#endif

    httpd_config_t cfg = HTTPD_DEFAULT_CONFIG();
    cfg.server_port = WEBUI_PORT;
    cfg.ctrl_port = 32769;            /* default 32768; keep clear of other httpd instances */
    cfg.max_uri_handlers = 6;
    cfg.max_open_sockets = 4;
    cfg.lru_purge_enable = true;
    cfg.recv_wait_timeout = 5;
    cfg.send_wait_timeout = 5;
    cfg.stack_size = 6144;

    ESP_RETURN_ON_ERROR(httpd_start(&s_server, &cfg), TAG, "httpd_start");

    static const httpd_uri_t routes[] = {
        { .uri = "/",           .method = HTTP_GET, .handler = asset_get },
        { .uri = "/app.js",     .method = HTTP_GET, .handler = asset_get },
        { .uri = "/api/status", .method = HTTP_GET, .handler = status_get },
        { .uri = "/api/events", .method = HTTP_GET, .handler = events_get },
#if CONFIG_MOONSTONE_WEBUI_ALLOW_CLEAR
        { .uri = "/api/clear",  .method = HTTP_POST, .handler = clear_post },
#endif
    };
    for (size_t i = 0; i < sizeof(routes) / sizeof(routes[0]); i++) {
        esp_err_t err = httpd_register_uri_handler(s_server, &routes[i]);
        if (err != ESP_OK) {
            ESP_LOGE(TAG, "register %s: %s", routes[i].uri, esp_err_to_name(err));
            httpd_stop(s_server);
            s_server = NULL;
            return err;
        }
    }
    ESP_LOGI(TAG, "status UI listening on port %d", WEBUI_PORT);
    return ESP_OK;
}
