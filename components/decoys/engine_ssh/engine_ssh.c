/*
 * ssh-login engine on wolfSSH. wolfSSH does the protocol and crypto; this
 * file only bridges its I/O to decoy_core (so the byte cap, idle timeout and
 * session deadline still apply), supplies the host key and decides every
 * authentication: always "wrong password".
 */
#include "engine_ssh.h"

#include <stdatomic.h>
#include <string.h>
#include "decoy_core.h"
#include "esp_check.h"
#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/idf_additions.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "storage.h"

/* wolfSSL's settings must come before any other wolfSSL/wolfSSH header. */
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/asn_public.h>
#include <wolfssl/wolfcrypt/ecc.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssh/ssh.h>

static const char *TAG = "ssh";

#define HOSTKEY_NVS_KEY  "ssh_hostkey"     /* ECDSA P-256 private key, DER */
#define HOSTKEY_DER_MAX  256

typedef struct {
    const pack_t *pack;
    const pack_trap_t *trap;
} ssh_cfg_t;

typedef struct {
    decoy_session_t *s;
    const ssh_cfg_t *cfg;
    uint8_t attempts;
} ssh_sess_t;

static WOLFSSH_CTX *s_ctx;              /* one server context, shared (read-only after init) */
static ssh_cfg_t s_cfg;                 /* one ssh-login trap per persona */
static _Atomic int s_active;            /* concurrent SSH sessions */
static uint32_t s_rejected_busy;

/* ---- I/O bridge: wolfSSH reads and writes through decoy_core ------------- */

static int io_recv(WOLFSSH *ssh, void *buf, word32 sz, void *ctx)
{
    (void)ssh;
    ssh_sess_t *ss = ctx;
    const size_t n = decoy_recv(ss->s, buf, sz);
    return n > 0 ? (int)n : WS_CBIO_ERR_CONN_CLOSE;   /* closed, idle, deadline or byte cap */
}

static int io_send(WOLFSSH *ssh, void *buf, word32 sz, void *ctx)
{
    (void)ssh;
    ssh_sess_t *ss = ctx;
    return decoy_send(ss->s, buf, sz) ? (int)sz : WS_CBIO_ERR_CONN_CLOSE;
}

/* ---- authentication: always fails ---------------------------------------- */

static uint32_t failure_delay(const pack_trap_t *t)
{
    const pack_range_t r = t->failure_delay_ms;
    if (r.max <= r.min) return r.min;
    return r.min + esp_random() % ((uint32_t)(r.max - r.min) + 1u);
}

static int user_auth(byte type, WS_UserAuthData *d, void *ctx)
{
    ssh_sess_t *ss = ctx;
    if (ss == NULL || d == NULL) return WOLFSSH_USERAUTH_FAILURE;
    if (type != WOLFSSH_USERAUTH_PASSWORD) {
        /* "none" / publickey probes: not an attempt; the client falls back
         * to password, like against a password-only Dropbear. */
        return WOLFSSH_USERAUTH_FAILURE;
    }
    const pack_trap_t *t = ss->cfg->trap;
    uint16_t cred = DETECT_CRED_UNCLASSIFIED;
    if (t->credentials == PACK_CREDS_CLASSIFY) {
        cred = pack_classify(ss->cfg->pack, (const char *)d->username, d->usernameSz,
                             (const char *)d->sf.password.password, d->sf.password.passwordSz);
    }
    /* Only the username and the classification leave this function. */
    decoy_report_login(ss->s, (const char *)d->username, d->usernameSz, cred);
    ss->attempts++;
    if (!decoy_sleep(ss->s, failure_delay(t))) return WOLFSSH_USERAUTH_REJECTED;
    return ss->attempts >= t->max_attempts ? WOLFSSH_USERAUTH_REJECTED
                                           : WOLFSSH_USERAUTH_INVALID_PASSWORD;
}

/* ---- session --------------------------------------------------------------- */

static void ssh_session(decoy_session_t *s, void *ctx)
{
    if (atomic_fetch_add(&s_active, 1) >= ENGINE_SSH_MAX_SESSIONS) {
        atomic_fetch_sub(&s_active, 1);
        s_rejected_busy++;                 /* the handshake was already reported */
        return;
    }
    ssh_sess_t ss = { .s = s, .cfg = ctx };
    WOLFSSH *ssh = wolfSSH_new(s_ctx);
    if (ssh == NULL) {
        ESP_LOGW(TAG, "wolfSSH_new failed (out of memory?)");
    } else {
        wolfSSH_SetIOReadCtx(ssh, &ss);
        wolfSSH_SetIOWriteCtx(ssh, &ss);
        wolfSSH_SetUserAuthCtx(ssh, &ss);
        const int64_t t0 = esp_timer_get_time();
        const int ret = wolfSSH_accept(ssh);
        /* Never WS_SUCCESS: authentication always fails. */
        ESP_LOGD(TAG, "session end: %d (%s), %u attempt(s), %d ms", ret, wolfSSH_get_error_name(ssh),
                 ss.attempts, (int)((esp_timer_get_time() - t0) / 1000));
        wolfSSH_free(ssh);
    }
    atomic_fetch_sub(&s_active, 1);
}

/* ---- host key and context ----------------------------------------------------
 *
 * Flash rule: a task whose stack is in PSRAM must never touch flash (NVS):
 * flash operations disable the cache PSRAM depends on, and IDF aborts. So
 * the main task reads and writes NVS; the PSRAM-stack task below only does
 * the CPU- and stack-heavy parts (key generation, wolfSSH setup). Getting
 * this wrong boot-looped the board: generate, write from PSRAM task, abort.
 */

static uint8_t s_der[HOSTKEY_DER_MAX];      /* host key, DER; the CTX references it */
static size_t s_der_len;

/* New ECDSA P-256 host key into s_der. No flash access. */
static esp_err_t generate_host_key(void)
{
    WC_RNG rng;
    ecc_key key;
    int ret = wc_InitRng(&rng);
    if (ret != 0) return ESP_FAIL;
    ret = wc_ecc_init(&key);
    if (ret == 0) ret = wc_ecc_make_key(&rng, 32, &key);
    const int sz = ret == 0 ? wc_EccKeyToDer(&key, s_der, (word32)sizeof(s_der)) : ret;
    wc_ecc_free(&key);
    wc_FreeRng(&rng);
    ESP_RETURN_ON_FALSE(sz > 0, ESP_FAIL, TAG, "key generation failed (%d)", sz);
    s_der_len = (size_t)sz;
    return ESP_OK;
}

/* wolfSSH server context with the trap's version string and s_der. No flash access. */
static esp_err_t ctx_init(const pack_trap_t *trap)
{
    ESP_RETURN_ON_FALSE(wolfSSH_Init() == WS_SUCCESS, ESP_FAIL, TAG, "wolfSSH_Init");
    s_ctx = wolfSSH_CTX_new(WOLFSSH_ENDPOINT_SERVER, NULL);
    ESP_RETURN_ON_FALSE(s_ctx != NULL, ESP_ERR_NO_MEM, TAG, "CTX_new");
    wolfSSH_SetIORecv(s_ctx, io_recv);
    wolfSSH_SetIOSend(s_ctx, io_send);
    wolfSSH_SetUserAuth(s_ctx, user_auth);
    /* Announce the trap's version string, e.g. "SSH-2.0-dropbear_2020.81\r\n". */
    ESP_RETURN_ON_FALSE(wolfSSH_CTX_SetSshProtoIdStr(s_ctx, trap->banner) == WS_SUCCESS, ESP_FAIL,
                        TAG, "version string");
    ESP_RETURN_ON_FALSE(wolfSSH_CTX_UsePrivateKey_buffer(s_ctx, s_der, (word32)s_der_len,
                                                         WOLFSSH_FORMAT_ASN1) == WS_SUCCESS,
                        ESP_FAIL, TAG, "use host key");
    return ESP_OK;
}

typedef struct {
    const pack_trap_t *trap;
    bool generate;
    esp_err_t result;
    SemaphoreHandle_t done;
} init_job_t;

static void init_task(void *arg)
{
    init_job_t *job = arg;
    job->result = job->generate ? generate_host_key() : ESP_OK;
    if (job->result == ESP_OK) job->result = ctx_init(job->trap);
    xSemaphoreGive(job->done);
    vTaskDeleteWithCaps(NULL);
}

#define INIT_TASK_STACK 12288

esp_err_t engine_ssh_register(const pack_t *pack, const pack_trap_t *trap)
{
    ESP_RETURN_ON_FALSE(pack != NULL && trap != NULL && trap->engine == PACK_ENGINE_SSH_LOGIN,
                        ESP_ERR_INVALID_ARG, TAG, "not an ssh-login trap");
    ESP_RETURN_ON_FALSE(s_ctx == NULL, ESP_ERR_INVALID_STATE, TAG, "only one ssh-login trap");

    /* NVS read here, on the caller's (internal-RAM) stack. */
    size_t len = sizeof(s_der);
    const bool have_key = storage_get_blob(HOSTKEY_NVS_KEY, s_der, &len) == ESP_OK && len > 0;
    s_der_len = have_key ? len : 0;
    if (!have_key) ESP_LOGI(TAG, "no host key yet: generating ECDSA P-256 (once per unit)");

    init_job_t job = { .trap = trap, .generate = !have_key, .result = ESP_FAIL,
                       .done = xSemaphoreCreateBinary() };
    ESP_RETURN_ON_FALSE(job.done != NULL, ESP_ERR_NO_MEM, TAG, "semaphore");
    if (xTaskCreateWithCaps(init_task, "ssh_init", INIT_TASK_STACK, &job, 5, NULL,
                            MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT) != pdPASS) {
        vSemaphoreDelete(job.done);
        return ESP_ERR_NO_MEM;
    }
    xSemaphoreTake(job.done, portMAX_DELAY);
    vSemaphoreDelete(job.done);
    ESP_RETURN_ON_ERROR(job.result, TAG, "init");

    /* NVS write here too. If it fails the key still works this boot; the next
     * boot makes a new one and returning clients see "host key changed". */
    if (!have_key && storage_set_blob(HOSTKEY_NVS_KEY, s_der, s_der_len) != ESP_OK) {
        ESP_LOGE(TAG, "could not store the host key; it will change on reboot");
    }

    s_cfg = (ssh_cfg_t){ .pack = pack, .trap = trap };
    for (uint8_t i = 0; i < trap->n_ports; i++) {
        const decoy_service_t svc = {
            .port = trap->ports[i],
            .service = trap->service,
            .trap_id = trap->id,
            .sev_handshake = trap->sev_handshake,
            .sev_login = trap->sev_login,
            .handler = ssh_session,
            .ctx = &s_cfg,
            .idle_timeout_ms = trap->idle_timeout_ms,
            .session_limit_ms = trap->session_deadline_ms,
            .max_rx_bytes = trap->max_bytes,
        };
        ESP_RETURN_ON_ERROR(decoy_core_register(&svc), TAG, "register port %u", trap->ports[i]);
    }
    ESP_LOGI(TAG, "trap %s on %u port(s), max %d concurrent", trap->id, trap->n_ports,
             ENGINE_SSH_MAX_SESSIONS);
    return ESP_OK;
}
