#include "engine_adb.h"

#include "adb.h"
#include "decoy_core.h"
#include "esp_check.h"
#include "esp_log.h"
#include "esp_random.h"

static const char *TAG = "adb";

static adb_cfg_t s_cfg[PACK_MAX_TRAPS];   /* read-only once decoys start */
static size_t s_n_cfg;

esp_err_t engine_adb_register(const pack_trap_t *trap)
{
    ESP_RETURN_ON_FALSE(s_n_cfg < PACK_MAX_TRAPS, ESP_ERR_NO_MEM, TAG, "too many traps");
    adb_cfg_t *c = &s_cfg[s_n_cfg];
    ESP_RETURN_ON_FALSE(adb_prepare(c, trap, esp_random), ESP_ERR_INVALID_ARG, TAG, "trap %s: bad config",
                        trap != NULL ? trap->id : "?");
    for (uint8_t i = 0; i < trap->n_ports; i++) {
        const decoy_service_t svc = {
            .port = trap->ports[i],
            .service = trap->service,
            .trap_id = trap->id,
            .sev_handshake = trap->sev_handshake,
            .sev_login = trap->sev_login,
            .handler = adb_session,
            .ctx = c,
            .idle_timeout_ms = trap->idle_timeout_ms,
            .session_limit_ms = trap->session_deadline_ms,
            .max_rx_bytes = trap->max_bytes,
        };
        ESP_RETURN_ON_ERROR(decoy_core_register(&svc), TAG, "register port %u", trap->ports[i]);
    }
    s_n_cfg++;
    ESP_LOGI(TAG, "trap %s on %u port(s), auth %s", trap->id, trap->n_ports,
             trap->adb_auth == ADB_AUTH_TOKEN ? "token" : "none");
    return ESP_OK;
}
