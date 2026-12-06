/*
 * Spoken alarm (D-19): voice sanoTTS e12nano (294k params, int8, 24 kHz),
 * all on the chip.
 *
 * Per alarm: beep at once (alarm task), then the announcement: sentence from
 * announce.c (fixed text + typed values, rule 8) -> dictionary
 * text-to-phoneme (misaki us_gold) -> e12nano -> float PCM in PSRAM -> level
 * (Kconfig: normalise, optional soft-limited boost) -> speaker. Synthesis
 * finishes before playback starts, so the audio rail is on only while the
 * speech plays. A newer alarm cancels the current one wherever it is
 * (synthesis or playback); there is never a queue, only the latest alarm.
 * An identification update (scan-back, no beep) is lower priority: an alarm
 * cancels it, it never cancels an alarm (dropped while one is in progress).
 *
 * The suffix ("Scan the Q R code ...", fixed text) is synthesised once after
 * the self-test and kept in PSRAM; each announcement appends it, so it adds
 * no delay. If that failed, it is synthesised with each announcement.
 *
 * Memory: the engine needs one arena in internal SRAM (its SIMD kernels
 * can't read PSRAM): ~84 KB for full speed, any less still works but more of
 * the maths takes the slow path. It is borrowed per announcement and given
 * back. The voice task (internal stack) exists only while there is work.
 */
#include "voice.h"

#include <math.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "alarm.h"
#include "esp_check.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "nano_lex_g2p.h"
#include "sdkconfig.h"
#include "snt_nano.h"
#include "voice_level.h"
#include "announce.h"

static const char *TAG = "voice";

#define SAMPLE_RATE     24000
#define MAX_IDS         NANO_LEX_MAX_TOKENS  /* the model's limit per call (207) */
#define MAX_SECONDS     20
#define MAX_SAMPLES     (SAMPLE_RATE * MAX_SECONDS)
#define ARENA_MAX       (96u * 1024u)     /* full speed needs 84,208 B */
#define ARENA_MIN       (24u * 1024u)     /* works from ~24 KB, mostly on the slow path */
#define INT_RESERVE     (64u * 1024u)     /* internal RAM always left for the decoys, Wi-Fi, lwIP */
#define BLOCK_SLACK     (8u * 1024u)      /* never take the whole largest block */
#define TASK_STACK      (12u * 1024u)
#define TASK_PRIO       2                 /* below the alarm (3) and the network */
#define PART_MAX_CHARS  120               /* keeps one part under the model's 207 ids */
#define NOISE_SEED      0x6d6f6f6e73746fULL  /* fixed: the same text sounds the same */
#define GOLD_SEED       2236265385529901705ULL  /* rows.txt: the golden row's seed */
#define SUFFIX_GAP_MS   250               /* pause before the suffix */
#define SUFFIX_MAX_SAMPLES (SAMPLE_RATE * 6)

extern const uint8_t front_start[] asm("_binary_front_q8_bin_start");
extern const uint8_t dec_start[]   asm("_binary_model_q8_bin_start");
extern const uint8_t gids_start[]  asm("_binary_r00_ids_bin_start");
extern const uint8_t gids_end[]    asm("_binary_r00_ids_bin_end");
extern const uint8_t gdurs_start[] asm("_binary_r00_durs_bin_start");
extern const uint8_t gaud_start[]  asm("_binary_r00_audio_bin_start");
extern const uint8_t gaud_end[]    asm("_binary_r00_audio_bin_end");

/* SIMD/scalar MAC counters kept by snt_kernels_esp32s3.c */
extern int64_t g_snt_macs_simd, g_snt_macs_scalar;
void snt_res_reset(void);

typedef struct {
    bool done;
    int rc;                 /* 0 ok; <0 our error; >0 engine error */
    bool cancelled;         /* a newer alarm took over */
    uint8_t kind;           /* announce_kind_t */
    unsigned chars, parts, ids, oov, frames;
    unsigned g2p_ms, synth_ms, audio_ms, play_ms;
    unsigned arena_kb, simd_pct, stack_free, heap_min;
    bool clipped;
} result_t;

static portMUX_TYPE s_mux = portMUX_INITIALIZER_UNLOCKED;
/* The latest alarm (under s_mux). s_gen counts alarms; the task works on the
 * newest and anything older is cancelled by comparing generations. */
static announce_vars_t s_req;
static atomic_uint s_gen;
static unsigned s_served;                   /* under s_mux: the last generation finished */
static bool s_running;                      /* under s_mux: the voice task exists */
static float *s_suffix;                     /* voice task only: pre-rendered suffix (PSRAM) */
static size_t s_suffix_n;
static result_t s_last;                     /* under s_mux */
static unsigned s_spoken, s_cancelled;      /* under s_mux */
static bool s_selftest_done;                /* voice task only */
static int s_selftest_ok = -1;              /* -1 not run, 0 fail, 1 pass */
static double s_selftest_corr;

static const char *const KIND_NAMES[] = { "login", "scan", "arp_spoof", "identified", "session_spoof", "test" };
static atomic_bool s_voice_on = true;           /* owner setting "Spoken announcements" */
static _Atomic int s_peak = CONFIG_MOONSTONE_VOICE_PEAK;   /* scaled by the volume setting */

void voice_set_output(bool on, unsigned volume_pct)
{
    atomic_store(&s_voice_on, on);
    const long p = (long)CONFIG_MOONSTONE_VOICE_PEAK * (long)volume_pct / 100;
    atomic_store(&s_peak, (int)(p > 32767 ? 32767 : p));
}
#define N_KIND_NAMES (sizeof(KIND_NAMES) / sizeof(KIND_NAMES[0]))

bool voice_enabled(void)
{
    return true;
}

/* ---- arena ------------------------------------------------------------------- */

static void *arena_get(size_t *size)
{
    const size_t largest = heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    const size_t total = heap_caps_get_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    size_t want = largest > BLOCK_SLACK ? largest - BLOCK_SLACK : 0;
    const size_t budget = total > INT_RESERVE ? total - INT_RESERVE : 0;
    if (want > budget) want = budget;
    if (want > ARENA_MAX) want = ARENA_MAX;
    want &= ~(size_t)15;
    void *p = want >= ARENA_MIN ? heap_caps_aligned_alloc(16, want, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT) : NULL;
    if (p == NULL) {
        ESP_LOGW(TAG, "not enough internal RAM (largest block %u, free %u)", (unsigned)largest, (unsigned)total);
        want = 0;
    }
    *size = want;
    return p;
}

static unsigned simd_pct(void)
{
    const int64_t all = g_snt_macs_simd + g_snt_macs_scalar;
    return all > 0 ? (unsigned)(g_snt_macs_simd * 100 / all) : 0;
}

/* ---- PCM sinks --------------------------------------------------------------- */

static bool superseded(void *ctx)
{
    return atomic_load(&s_gen) != *(const unsigned *)ctx;
}

typedef struct {
    float *pcm;
    size_t n, cap;
    bool clipped;
    unsigned calls;
    unsigned gen;           /* the alarm this is for */
} pcm_sink_t;

static int pcm_cb(const float *pcm, int n, void *user)
{
    pcm_sink_t *s = user;
    if (superseded(&s->gen)) return 1;       /* a newer alarm: stop synthesising */
    for (int i = 0; i < n; i++) {
        if (s->n >= s->cap) {
            s->clipped = true;
            return 1;                    /* longer than MAX_SECONDS: stop */
        }
        s->pcm[s->n++] = pcm[i];
    }
    /* Let the idle task (task watchdog) and lower-priority work run now and then. */
    if (++s->calls % 8 == 0) vTaskDelay(1);
    return 0;
}

typedef struct {
    const float *gold;
    size_t n_gold, pos;
    double sa, sb, saa, sbb, sab;
    unsigned calls;
} corr_sink_t;

static int corr_cb(const float *pcm, int n, void *user)
{
    corr_sink_t *c = user;
    for (int i = 0; i < n && c->pos < c->n_gold; i++, c->pos++) {
        const double a = pcm[i], b = c->gold[c->pos];
        c->sa += a;
        c->sb += b;
        c->saa += a * a;
        c->sbb += b * b;
        c->sab += a * b;
    }
    if (++c->calls % 8 == 0) vTaskDelay(1);
    return 0;
}

/* ---- self-test: the golden row must match the float model -------------------- */

static void selftest(void)
{
    s_selftest_done = true;
    size_t asz = 0;
    void *arena = arena_get(&asz);
    /* EMBED_FILES data is only byte-aligned: copy the int32/float tables. */
    const size_t n_ids = (size_t)(gids_end - gids_start) / 4;
    const size_t n_gold = (size_t)(gaud_end - gaud_start) / 4;
    int32_t *ids = heap_caps_malloc(n_ids * 4 * 2, MALLOC_CAP_SPIRAM);
    float *gold = heap_caps_malloc(n_gold * 4, MALLOC_CAP_SPIRAM);
    if (arena == NULL || ids == NULL || gold == NULL) {
        heap_caps_free(arena);
        heap_caps_free(ids);
        heap_caps_free(gold);
        return;
    }
    memcpy(ids, gids_start, n_ids * 4);
    memcpy(ids + n_ids, gdurs_start, n_ids * 4);
    memcpy(gold, gaud_start, n_gold * 4);

    corr_sink_t c = { .gold = gold, .n_gold = n_gold };
    const snt_nano_config cfg = { .front_blob = front_start, .dec_blob = dec_start, .arena = arena,
                                  .arena_size = asz, .dur_override = ids + n_ids, .noise_seed = GOLD_SEED };
    snt_nano_stats st = { 0 };
    snt_res_reset();
    const int rc = snt_nano_synthesize(&cfg, ids, (int)n_ids, corr_cb, &c, &st);
    const double n = (double)c.pos;
    double corr = 0, rms = 0;
    if (rc == 0 && n > 0) {
        const double cov = c.sab - c.sa * c.sb / n;
        corr = cov / sqrt((c.saa - c.sa * c.sa / n) * (c.sbb - c.sb * c.sb / n) + 1e-30);
        rms = sqrt((c.saa + 1e-30) / (c.sbb + 1e-30));
    }
    s_selftest_corr = corr;
    s_selftest_ok = rc == 0 && corr > 0.98 && rms > 0.80 && rms < 1.25;
    const int audio_ms = st.samples * 1000 / SAMPLE_RATE;
    ESP_LOGI(TAG, "self-test %s: corr %.4f, rms ratio %.3f; %d ms audio in %lld ms (RTF %.2f), "
             "arena %u KB (peak %u), SIMD %u%% of MACs",
             s_selftest_ok ? "PASS" : "FAIL", corr, rms, audio_ms, (long long)(st.elapsed_us / 1000),
             audio_ms ? (double)st.elapsed_us / 1000.0 / audio_ms : 0.0, (unsigned)(asz / 1024),
             (unsigned)st.arena_peak, simd_pct());
    heap_caps_free(arena);
    heap_caps_free(ids);
    heap_caps_free(gold);
}

/* Length of the next part of text: up to and including a sentence or clause
 * end (". ! ? ; :" before a space or the end), a comma once the part is long,
 * or a space once it is very long. Never 0 for non-empty text. */
static size_t next_part(const char *s)
{
    size_t i = 0, last_space = 0;
    for (; s[i] != '\0'; i++) {
        const char c = s[i], next = s[i + 1];
        const bool at_gap = next == ' ' || next == '\0';
        if (at_gap && (c == '.' || c == '!' || c == '?' || c == ';' || c == ':')) return i + 1;
        if (at_gap && c == ',' && i >= 60) return i + 1;
        if (c == ' ') last_space = i;
        if (i >= PART_MAX_CHARS && last_space > 0) return last_space + 1;
        if (i >= PART_MAX_CHARS) return i + 1;      /* one huge "word": cut it */
    }
    return i;
}

/* Synthesise text into sink, one sentence or clause per engine call. Returns
 * the engine's rc (0 ok); counts go into r. */
static int synth_text(const char *text, const snt_nano_config *cfg, int32_t *ids, pcm_sink_t *sink, result_t *r)
{
    int rc = 0;
    for (const char *p = text; *p != '\0' && rc == 0 && !sink->clipped;) {
        char part[PART_MAX_CHARS + 2];
        const size_t len = next_part(p);
        memcpy(part, p, len);
        part[len] = '\0';
        p += len;

        int64_t t0 = esp_timer_get_time();
        int n = nano_lex_g2p_text_to_ids(part, ids, MAX_IDS);
        nano_lex_g2p_stats_t gs;
        nano_lex_g2p_get_stats(&gs);
        r->oov += gs.oov_words;
        if (n == NANO_LEX_E_CAP) n = MAX_IDS;      /* truncated but well framed: speak it */
        r->g2p_ms += (unsigned)((esp_timer_get_time() - t0) / 1000);
        if (n <= 2) continue;                       /* nothing pronounceable in this part */
        r->ids += (unsigned)n;

        snt_nano_stats st = { 0 };
        t0 = esp_timer_get_time();
        rc = snt_nano_synthesize(cfg, ids, n, pcm_cb, sink, &st);
        r->synth_ms += (unsigned)((esp_timer_get_time() - t0) / 1000);
        r->frames += (unsigned)st.frames;
        r->parts++;
    }
    return rc;
}

/* Append n samples of silence, then the pre-rendered suffix, if they fit. */
static void append_suffix(pcm_sink_t *sink)
{
    const size_t gap = SAMPLE_RATE * SUFFIX_GAP_MS / 1000;
    if (sink->n + gap + s_suffix_n > sink->cap) {
        sink->clipped = true;
        return;
    }
    memset(sink->pcm + sink->n, 0, gap * sizeof(float));
    sink->n += gap;
    memcpy(sink->pcm + sink->n, s_suffix, s_suffix_n * sizeof(float));
    sink->n += s_suffix_n;
}

/* Synthesise the suffix once (voice task, after the self-test). On failure
 * s_suffix stays NULL and speak() synthesises it each time instead. */
static void render_suffix(void)
{
    const char *text = announce_suffix();
    if (text == NULL || s_suffix != NULL) return;
    int32_t *ids = heap_caps_malloc(MAX_IDS * sizeof(int32_t), MALLOC_CAP_SPIRAM);
    pcm_sink_t sink = { .pcm = heap_caps_malloc(SUFFIX_MAX_SAMPLES * sizeof(float), MALLOC_CAP_SPIRAM),
                        .cap = SUFFIX_MAX_SAMPLES, .gen = atomic_load(&s_gen) };
    size_t asz = 0;
    void *arena = NULL;
    result_t r = { 0 };
    int rc = -2;
    if (ids != NULL && sink.pcm != NULL && (arena = arena_get(&asz)) != NULL) {
        snt_res_reset();
        const snt_nano_config cfg = { .front_blob = front_start, .dec_blob = dec_start, .arena = arena,
                                      .arena_size = asz, .dur_override = NULL, .noise_seed = NOISE_SEED };
        rc = synth_text(text, &cfg, ids, &sink, &r);
    }
    heap_caps_free(arena);
    heap_caps_free(ids);
    /* An alarm during rendering stops it (pcm_cb): try again after that alarm. */
    if (rc == 0 && !sink.clipped && sink.n > 0 && !superseded(&sink.gen)) {
        float *keep = heap_caps_realloc(sink.pcm, sink.n * sizeof(float), MALLOC_CAP_SPIRAM);
        s_suffix = keep != NULL ? keep : sink.pcm;
        s_suffix_n = sink.n;
        ESP_LOGI(TAG, "suffix rendered: %u ms of speech in %u ms, %u unknown word(s)",
                 (unsigned)(sink.n * 1000 / SAMPLE_RATE), r.synth_ms, r.oov);
    } else {
        heap_caps_free(sink.pcm);
        ESP_LOGW(TAG, "suffix not rendered (%d); synthesised with each announcement", rc);
    }
}

static void speak(const announce_vars_t *v, unsigned gen, result_t *r)
{
    char text[ANNOUNCE_TEXT_MAX + ANNOUNCE_SUFFIX_MAX + 2];
    r->kind = v->kind;
    if (announce_build(v, text, ANNOUNCE_TEXT_MAX + 1) == 0) {
        r->rc = -1;                     /* no sentence for these values */
        return;
    }
    /* No pre-rendered suffix: synthesise it with the sentence. */
    const char *suffix = announce_suffix();
    if (s_suffix == NULL && suffix != NULL && strlen(suffix) <= ANNOUNCE_SUFFIX_MAX) {
        strcat(text, " ");
        strcat(text, suffix);
    }
    r->chars = (unsigned)strlen(text);

    int32_t *ids = heap_caps_malloc(MAX_IDS * sizeof(int32_t), MALLOC_CAP_SPIRAM);
    pcm_sink_t sink = { .pcm = heap_caps_malloc(MAX_SAMPLES * sizeof(float), MALLOC_CAP_SPIRAM),
                        .cap = MAX_SAMPLES, .gen = gen };
    int16_t *out = NULL;
    size_t asz = 0;
    void *arena = NULL;
    if (ids == NULL || sink.pcm == NULL || (arena = arena_get(&asz)) == NULL) {
        r->rc = -2;
        goto done;
    }
    r->arena_kb = (unsigned)(asz / 1024);
    snt_res_reset();

    /* One sentence (or clause) per engine call; the PCM simply appends. */
    const snt_nano_config cfg = { .front_blob = front_start, .dec_blob = dec_start, .arena = arena,
                                  .arena_size = asz, .dur_override = NULL, .noise_seed = NOISE_SEED };
    int rc = synth_text(text, &cfg, ids, &sink, r);
    if (rc == 0 && !sink.clipped && sink.n > 0 && s_suffix != NULL) append_suffix(&sink);
    r->clipped = sink.clipped;
    r->simd_pct = simd_pct();
    heap_caps_free(arena);              /* internal RAM back before playing */
    arena = NULL;
    r->heap_min = (unsigned)heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL);
    if (superseded(&gen)) {
        r->cancelled = true;
        r->rc = -5;
        goto done;
    }
    if (rc != 0 && !sink.clipped) {
        r->rc = rc;
        goto done;
    }
    if (r->parts == 0 || sink.n == 0) {
        r->rc = -3;                     /* nothing pronounceable */
        goto done;
    }
    r->audio_ms = (unsigned)(sink.n * 1000 / SAMPLE_RATE);
    ESP_LOGI(TAG, "%s announcement: %u chars -> %u ids, %u unknown word(s) -> %u ms of speech in %u ms "
             "(RTF %.2f), SIMD %u%%",
             KIND_NAMES[r->kind % N_KIND_NAMES], r->chars, r->ids, r->oov, r->audio_ms, r->synth_ms,
             r->audio_ms ? (double)r->synth_ms / r->audio_ms : 0.0, r->simd_pct);

    out = heap_caps_malloc(sink.n * sizeof(int16_t), MALLOC_CAP_SPIRAM);
    if (out == NULL) {
        r->rc = -2;
        goto done;
    }
    voice_level_apply(sink.pcm, out, sink.n, atomic_load(&s_peak), CONFIG_MOONSTONE_VOICE_BOOST_DB,
                      CONFIG_MOONSTONE_VOICE_LIMIT_KNEE);
    const int64_t t_play = esp_timer_get_time();
    const esp_err_t err = alarm_pcm_play(out, sink.n, SAMPLE_RATE, superseded, &gen);
    r->play_ms = (unsigned)((esp_timer_get_time() - t_play) / 1000);
    if (err == ESP_ERR_INVALID_STATE && superseded(&gen)) {
        r->cancelled = true;
        r->rc = -5;
    } else {
        r->rc = err == ESP_OK ? 0 : -4;
    }

done:
    memset(text, 0, sizeof(text));
    heap_caps_free(arena);
    heap_caps_free(ids);
    heap_caps_free(sink.pcm);
    heap_caps_free(out);
}

/* Runs while there is work: the self-test once, then the newest alarm until
 * no newer one has arrived. */
static void voice_task(void *arg)
{
    (void)arg;
    if (!s_selftest_done) {
        vTaskDelay(pdMS_TO_TICKS(3000));            /* let the boot settle first */
        selftest();
    }
    static unsigned suffix_tries;               /* voice task only */
    for (;;) {
        portENTER_CRITICAL(&s_mux);
        const unsigned gen = atomic_load(&s_gen);
        /* Idle: render the suffix first if it is missing (never in front of an alarm). */
        const bool render = gen == s_served && s_selftest_ok == 1 && s_suffix == NULL &&
                            announce_suffix() != NULL && suffix_tries < 3;
        if (render) {
            portEXIT_CRITICAL(&s_mux);
            suffix_tries++;
            render_suffix();
            continue;
        }
        if (gen == s_served || s_selftest_ok == 0) {
            s_running = false;
            portEXIT_CRITICAL(&s_mux);
            break;
        }
        const announce_vars_t req = s_req;
        portEXIT_CRITICAL(&s_mux);

        result_t r = { .done = true };
        speak(&req, gen, &r);
        r.stack_free = (unsigned)uxTaskGetStackHighWaterMark(NULL);
        if (r.rc != 0 && !r.cancelled) ESP_LOGW(TAG, "announcement failed (%d)", r.rc);
        if (r.cancelled) ESP_LOGI(TAG, "announcement cut short by a newer alarm");
        portENTER_CRITICAL(&s_mux);
        s_last = r;
        if (r.cancelled) s_cancelled++;
        else if (r.rc == 0) s_spoken++;
        s_served = gen;
        portEXIT_CRITICAL(&s_mux);
    }
    vTaskDelete(NULL);
}

/* Start the task unless it is running. It may be just about to exit; it
 * checks s_gen under s_mux before it does, so the new work is never lost. */
static void kick(void)
{
    portENTER_CRITICAL(&s_mux);
    const bool start = !s_running;
    s_running = true;
    portEXIT_CRITICAL(&s_mux);
    if (!start) return;
    /* Internal-RAM stack (xTaskCreate's default). Core 0: the engine runs
     * single-core by design and core 1 is busy with Wi-Fi/lwIP. */
    if (xTaskCreatePinnedToCore(voice_task, "voice", TASK_STACK, NULL, TASK_PRIO, NULL, 0) != pdPASS) {
        portENTER_CRITICAL(&s_mux);
        s_running = false;
        portEXIT_CRITICAL(&s_mux);
        ESP_LOGW(TAG, "no memory for the voice task; beep only");
    }
}

esp_err_t voice_init(void)
{
    kick();                             /* self-test in the background */
    return ESP_OK;
}

void voice_identified(const announce_vars_t *v)
{
    if (v == NULL || s_selftest_ok == 0 || !atomic_load(&s_voice_on)) return;
    portENTER_CRITICAL(&s_mux);
    /* An alarm still being prepared or spoken wins: drop the update. */
    const bool alarm_busy = s_req.kind != ANNOUNCE_IDENTIFIED && atomic_load(&s_gen) != s_served;
    if (!alarm_busy) {
        s_req = *v;
        s_req.kind = ANNOUNCE_IDENTIFIED;
        atomic_fetch_add(&s_gen, 1);    /* replaces an older update */
    }
    portEXIT_CRITICAL(&s_mux);
    if (alarm_busy) {
        ESP_LOGI(TAG, "identification update dropped: an alarm is being spoken");
        return;
    }
    kick();
}

void voice_alarm(const announce_vars_t *v, bool beep)
{
    if (beep) alarm_beep();
    if (v == NULL || s_selftest_ok == 0) return;        /* voice broken: the beep alone */
    if (!atomic_load(&s_voice_on)) return;              /* owner setting: beep only */
    portENTER_CRITICAL(&s_mux);
    s_req = *v;
    atomic_fetch_add(&s_gen, 1);        /* cancels whatever is in progress */
    portEXIT_CRITICAL(&s_mux);
    kick();
}

void voice_status_json(char *buf, size_t cap)
{
    if (buf == NULL || cap == 0) return;
    portENTER_CRITICAL(&s_mux);
    const result_t r = s_last;
    const bool running = s_running;
    const unsigned spoken = s_spoken, cancelled = s_cancelled;
    portEXIT_CRITICAL(&s_mux);
    const char *self = s_selftest_ok < 0 ? "not run" : s_selftest_ok ? "pass" : "fail";
    int n = snprintf(buf, cap,
                     "{\"voice\":\"e12nano\",\"state\":\"%s\",\"selftest\":\"%s\",\"selftest_corr\":%.4f,"
                     "\"level\":{\"peak\":%d,\"boost_db\":%d},\"spoken\":%u,\"cancelled\":%u,\"last\":",
                     running ? "speaking" : "idle", self, s_selftest_corr, atomic_load(&s_peak),
                     CONFIG_MOONSTONE_VOICE_BOOST_DB, spoken, cancelled);
    if (n < 0 || (size_t)n >= cap) {
        buf[0] = '\0';
        return;
    }
    if (!r.done) {
        snprintf(buf + n, cap - (size_t)n, "null}");
        return;
    }
    snprintf(buf + n, cap - (size_t)n,
             "{\"kind\":\"%s\",\"rc\":%d,\"cancelled\":%s,\"chars\":%u,\"parts\":%u,\"ids\":%u,\"oov\":%u,"
             "\"frames\":%u,\"g2p_ms\":%u,\"synth_ms\":%u,\"audio_ms\":%u,\"play_ms\":%u,\"arena_kb\":%u,"
             "\"simd_pct\":%u,\"stack_free\":%u,\"heap_min\":%u,\"clipped\":%s}}",
             KIND_NAMES[r.kind % 3], r.rc, r.cancelled ? "true" : "false", r.chars, r.parts, r.ids, r.oov,
             r.frames, r.g2p_ms, r.synth_ms, r.audio_ms, r.play_ms, r.arena_kb, r.simd_pct, r.stack_free,
             r.heap_min, r.clipped ? "true" : "false");
}
