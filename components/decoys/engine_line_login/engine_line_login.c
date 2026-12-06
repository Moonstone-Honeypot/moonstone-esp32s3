#include "engine_line_login.h"

#include "decoy_core.h"
#include "esp_check.h"
#include "esp_log.h"
#include "esp_random.h"
#include "line_login.h"

static const char *TAG = "line-login";

/* One prepared config per line-login trap; read-only once decoys start. */
static line_login_cfg_t s_cfg[PACK_MAX_TRAPS];
static size_t s_n_cfg;

esp_err_t engine_line_login_register(const pack_t *pack, const pack_trap_t *trap, const char *hostname)
{
    ESP_RETURN_ON_FALSE(s_n_cfg < PACK_MAX_TRAPS, ESP_ERR_NO_MEM, TAG, "too many traps");
    line_login_cfg_t *c = &s_cfg[s_n_cfg];
    ESP_RETURN_ON_FALSE(line_login_prepare(c, pack, trap, hostname, esp_random), ESP_ERR_INVALID_ARG,
                        TAG, "trap %s: bad config or prompt too long", trap != NULL ? trap->id : "?");
    for (uint8_t i = 0; i < trap->n_ports; i++) {
        const decoy_service_t svc = {
            .port = trap->ports[i],
            .service = trap->service,
            .trap_id = trap->id,
            .sev_handshake = trap->sev_handshake,
            .sev_login = trap->sev_login,
            .handler = line_login_session,
            .ctx = c,
            .idle_timeout_ms = trap->idle_timeout_ms,
            .session_limit_ms = trap->session_deadline_ms,
            .max_rx_bytes = trap->max_bytes,
        };
        ESP_RETURN_ON_ERROR(decoy_core_register(&svc), TAG, "register port %u", trap->ports[i]);
    }
    s_n_cfg++;
    ESP_LOGI(TAG, "trap %s on %u port(s), prompt \"%s\"", trap->id, trap->n_ports, c->prompt);
    return ESP_OK;
}
