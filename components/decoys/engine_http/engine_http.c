#include "engine_http.h"

#include "decoy_core.h"
#include "esp_check.h"
#include "esp_log.h"
#include "esp_random.h"
#include "http_login.h"

static const char *TAG = "http";

static http_login_cfg_t s_cfg[PACK_MAX_TRAPS];   /* read-only once decoys start */
static size_t s_n_cfg;
static const http_owner_t *s_owner;

void engine_http_set_owner(const http_owner_t *owner)
{
    s_owner = owner;
    for (size_t i = 0; i < s_n_cfg; i++) s_cfg[i].owner = owner;
}

esp_err_t engine_http_register(const pack_t *pack, const pack_trap_t *trap, const char *hostname)
{
    ESP_RETURN_ON_FALSE(s_n_cfg < PACK_MAX_TRAPS, ESP_ERR_NO_MEM, TAG, "too many traps");
    http_login_cfg_t *c = &s_cfg[s_n_cfg];
    ESP_RETURN_ON_FALSE(http_login_prepare(c, pack, trap, hostname, esp_random), ESP_ERR_INVALID_ARG, TAG,
                        "trap %s: bad config", trap != NULL ? trap->id : "?");
    c->owner = s_owner;
    for (uint8_t i = 0; i < trap->n_ports; i++) {
        const decoy_service_t svc = {
            .port = trap->ports[i],
            .service = trap->service,
            .trap_id = trap->id,
            .sev_handshake = trap->sev_handshake,
            .sev_login = trap->sev_login,
            .handler = http_login_session,
            .ctx = c,
            .idle_timeout_ms = trap->idle_timeout_ms,
            .session_limit_ms = trap->session_deadline_ms,
            .max_rx_bytes = trap->max_bytes,
        };
        ESP_RETURN_ON_ERROR(decoy_core_register(&svc), TAG, "register port %u", trap->ports[i]);
    }
    s_n_cfg++;
    ESP_LOGI(TAG, "trap %s on %u port(s), Server: %s", trap->id, trap->n_ports, trap->http_server);
    return ESP_OK;
}
