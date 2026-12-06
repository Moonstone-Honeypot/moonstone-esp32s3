/*
 * Alarm tone through the board's speaker connector J2.
 *
 * Signal path: ESP32 I2S0 TX -> ES8311 DAC -> NS4150B amp (U11) -> J2.
 * The amp, the codec and the microphone share one rail (GPIO42 -> Q6 ->
 * PAVCC -> A3V3), so the rail is switched on only for the length of a beep
 * session. The microphone is NEVER recorded:
 *   - the I2S channel is created TX-only (no RX handle exists), and the
 *     codec->ESP data pin GPIO16 (I2S DIN) is never configured;
 *   - the codec's ADC serial output is muted, its PGA input deselected with
 *     0 dB gain, ADC volume 0, and the ADC bias/reference and PGA/modulator
 *     powered down.
 * The first guarantee alone makes capture impossible; the codec settings
 * are defence in depth.
 *
 * Register sequence derived from Espressif's esp_codec_dev ES8311 driver
 * (open + config_sample + start), with every ADC-side write changed to
 * keep the ADC off. That driver powers the ADC even in DAC-only mode.
 */
#include "speaker.h"

#include <stdatomic.h>

#include <stdbool.h>
#include "board.h"
#include "driver/gpio.h"
#include "driver/i2c_master.h"
#include "driver/i2s_std.h"
#include "esp_check.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "sdkconfig.h"

static const char *TAG = "speaker";

/* Board wiring (Waveshare V2: codec_board board_cfg.txt + schematic). */
#define PIN_I2C_SDA     GPIO_NUM_47
#define PIN_I2C_SCL     GPIO_NUM_48
#define PIN_I2S_MCLK    GPIO_NUM_14
#define PIN_I2S_BCLK    GPIO_NUM_15
#define PIN_I2S_WS      GPIO_NUM_38
#define PIN_I2S_DOUT    GPIO_NUM_45   /* ESP -> codec DSDIN */
/* GPIO16 (codec ASDOUT -> ESP) is deliberately never touched. */
#define PIN_PA_CTRL     GPIO_NUM_46   /* NS4150B CTRL, R69 pulls it low (amp off) */
#define ES8311_ADDR     0x18          /* 7-bit */

#define SAMPLE_RATE     16000                 /* beeps; speech may use another rate */
/* MCLK is always 256 x fs. The ES8311 vendor clock table has the same row for
 * every fs at that ratio (16 kHz / 4.096 MHz, 22.05 kHz / 5.6448 MHz, ...), so
 * the codec set-up below holds for any rate in speaker_session_begin(). */
#define TONE_HZ         CONFIG_MOONSTONE_SPEAKER_TONE_HZ
#define BEEP_MS         CONFIG_MOONSTONE_BEEP_MS
#define FADE_MS         4
#define AMPLITUDE       CONFIG_MOONSTONE_SPEAKER_AMPLITUDE   /* peak, of 32767; scaled by the volume setting */
#define RAIL_SETTLE_MS  30
#define CODEC_SETTLE_MS 40
#define I2C_TIMEOUT_MS  50
#define CHUNK_FRAMES    256

static i2c_master_bus_handle_t s_bus;
static i2c_master_dev_handle_t s_codec;
static i2s_chan_handle_t s_tx;
static bool s_rail_on;
static int64_t s_rail_on_us;
static unsigned s_beeps;
static bool s_pa_cfg;
static uint32_t s_rate = SAMPLE_RATE;

/* ---- ES8311 register access --------------------------------------------- */

static esp_err_t wr(uint8_t reg, uint8_t val)
{
    const uint8_t b[2] = { reg, val };
    return i2c_master_transmit(s_codec, b, sizeof(b), I2C_TIMEOUT_MS);
}

static esp_err_t rd(uint8_t reg, uint8_t *val)
{
    return i2c_master_transmit_receive(s_codec, &reg, 1, val, 1, I2C_TIMEOUT_MS);
}

typedef struct { uint8_t reg, val; } regval_t;

static esp_err_t wr_list(const regval_t *l, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        ESP_RETURN_ON_ERROR(wr(l[i].reg, l[i].val), TAG, "write reg 0x%02x", l[i].reg);
    }
    return ESP_OK;
}

static esp_err_t codec_init_dac_only(void)
{
    uint8_t id1 = 0, id2 = 0;
    ESP_RETURN_ON_ERROR(rd(0xFD, &id1), TAG, "chip id");
    ESP_RETURN_ON_ERROR(rd(0xFE, &id2), TAG, "chip id");
    ESP_RETURN_ON_FALSE(id1 == 0x83 && id2 == 0x11, ESP_ERR_NOT_FOUND, TAG,
                        "not an ES8311 (id %02x%02x)", id1, id2);

    static const regval_t open_seq[] = {
        { 0x44, 0x08 }, { 0x44, 0x08 },  /* I2C noise immunity (written twice per vendor) */
        { 0x01, 0x30 }, { 0x02, 0x00 }, { 0x03, 0x10 }, { 0x16, 0x24 },
        { 0x04, 0x10 }, { 0x05, 0x00 }, { 0x0B, 0x00 }, { 0x0C, 0x00 },
        { 0x10, 0x1F }, { 0x11, 0x7F },
        { 0x00, 0x80 },                  /* slave mode, power on state machine */
        { 0x01, 0x3F },                  /* clocks on, MCLK from MCLK pin, not inverted */
    };
    ESP_RETURN_ON_ERROR(wr_list(open_seq, sizeof(open_seq) / sizeof(open_seq[0])), TAG, "open");

    uint8_t v = 0;
    ESP_RETURN_ON_ERROR(rd(0x06, &v), TAG, "rd 06");
    /* SCLK not inverted; BCLK divider for 4.096 MHz / 16 kHz row (bclk_div 4). */
    ESP_RETURN_ON_ERROR(wr(0x06, (uint8_t)((v & 0xC0) | (4 - 1))), TAG, "wr 06");

    /* Clock coefficients for MCLK 4.096 MHz, fs 16 kHz (vendor table row):
     * pre_div 1, mult x1, adc_div 1, dac_div 1, single speed, lrck 0x00FF,
     * adc_osr 0x10, dac_osr 0x20. */
    static const regval_t clk_seq[] = {
        { 0x02, 0x00 }, { 0x05, 0x00 }, { 0x03, 0x10 }, { 0x04, 0x20 },
        { 0x07, 0x00 }, { 0x08, 0xFF },
        { 0x13, 0x10 },                  /* output driver */
        { 0x1B, 0x0A }, { 0x1C, 0x6A },  /* ADC HPF defaults (ADC stays off) */
        { 0x44, 0x08 },                  /* no DAC->ADC internal reference loop */
    };
    ESP_RETURN_ON_ERROR(wr_list(clk_seq, sizeof(clk_seq) / sizeof(clk_seq[0])), TAG, "clocks");

    static const regval_t start_seq[] = {
        { 0x00, 0x80 },                  /* slave */
        { 0x01, 0x3F },
        { 0x09, 0x0C },                  /* DAC serial in: I2S, 16-bit, unmuted */
        { 0x0A, 0x4C },                  /* ADC serial out: 16-bit, MUTED (bit 6) */
        { 0x17, 0x00 },                  /* ADC volume 0 (vendor: 0xBF) */
        { 0x0E, 0x72 },                  /* PGA + ADC modulator powered down (vendor: 0x02) */
        { 0x12, 0x00 },                  /* DAC powered up */
        { 0x14, 0x00 },                  /* no analog input selected, PGA gain 0 dB (vendor: 0x1A) */
        { 0x0D, 0x31 },                  /* analog on, ADC bias + ADC vref OFF (vendor: 0x01) */
        { 0x15, 0x00 },                  /* ADC ramp / DMIC sense off (vendor: 0x40) */
        { 0x37, 0x08 },                  /* DAC ramp rate */
        { 0x45, 0x00 },
        { 0x31, 0x00 },                  /* DAC unmute */
        { 0x32, 0xBF },                  /* DAC volume 0 dB; level set by AMPLITUDE */
    };
    return wr_list(start_seq, sizeof(start_seq) / sizeof(start_seq[0]));
}

/* Vendor suspend sequence: everything in the codec powered down. */
static void codec_suspend(void)
{
    static const regval_t seq[] = {
        { 0x32, 0x00 }, { 0x17, 0x00 }, { 0x0E, 0xFF }, { 0x12, 0x02 }, { 0x14, 0x00 },
        { 0x0D, 0xFA }, { 0x15, 0x00 }, { 0x02, 0x10 }, { 0x00, 0x00 }, { 0x00, 0x1F },
        { 0x01, 0x30 }, { 0x01, 0x00 }, { 0x45, 0x00 }, { 0x0D, 0xFC }, { 0x02, 0x00 },
    };
    for (size_t i = 0; i < sizeof(seq) / sizeof(seq[0]); i++) (void)wr(seq[i].reg, seq[i].val);
}

/* ---- PA ------------------------------------------------------------------- */

static esp_err_t pa_enable(bool on)
{
    if (!s_pa_cfg) {
        ESP_RETURN_ON_ERROR(gpio_set_level(PIN_PA_CTRL, 0), TAG, "pa level");
        const gpio_config_t c = { .pin_bit_mask = 1ULL << PIN_PA_CTRL, .mode = GPIO_MODE_OUTPUT };
        ESP_RETURN_ON_ERROR(gpio_config(&c), TAG, "pa gpio");
        s_pa_cfg = true;
    }
    return gpio_set_level(PIN_PA_CTRL, on ? 1 : 0);
}

/* ---- session ---------------------------------------------------------------- */

static esp_err_t i2s_tx_start(void)
{
    i2s_chan_config_t chan = I2S_CHANNEL_DEFAULT_CONFIG(I2S_NUM_0, I2S_ROLE_MASTER);
    chan.auto_clear = true;                                   /* underrun -> silence */
    ESP_RETURN_ON_ERROR(i2s_new_channel(&chan, &s_tx, NULL), TAG, "i2s chan");   /* TX ONLY */
    const i2s_std_config_t std = {
        .clk_cfg = I2S_STD_CLK_DEFAULT_CONFIG(s_rate),   /* MCLK = 256 * fs */
        .slot_cfg = I2S_STD_PHILIPS_SLOT_DEFAULT_CONFIG(I2S_DATA_BIT_WIDTH_16BIT, I2S_SLOT_MODE_STEREO),
        .gpio_cfg = {
            .mclk = PIN_I2S_MCLK,
            .bclk = PIN_I2S_BCLK,
            .ws = PIN_I2S_WS,
            .dout = PIN_I2S_DOUT,
            .din = I2S_GPIO_UNUSED,                            /* never route codec output in */
        },
    };
    ESP_RETURN_ON_ERROR(i2s_channel_init_std_mode(s_tx, &std), TAG, "i2s std");
    return i2s_channel_enable(s_tx);
}

esp_err_t speaker_session_begin(uint32_t rate_hz)
{
    ESP_RETURN_ON_FALSE(rate_hz >= 8000 && rate_hz <= 48000, ESP_ERR_INVALID_ARG, TAG, "rate");
    s_rate = rate_hz;
    esp_err_t err = board_audio_rail(true);
    if (err == ESP_OK) {
        s_rail_on = true;
        s_rail_on_us = esp_timer_get_time();
        s_beeps = 0;
        vTaskDelay(pdMS_TO_TICKS(RAIL_SETTLE_MS));
        /* MCLK must run before the codec is configured. */
        err = i2s_tx_start();
    }
    if (err == ESP_OK) {
        const i2c_master_bus_config_t bus = {
            .i2c_port = I2C_NUM_0,
            .sda_io_num = PIN_I2C_SDA,
            .scl_io_num = PIN_I2C_SCL,
            .clk_source = I2C_CLK_SRC_DEFAULT,
            .glitch_ignore_cnt = 7,
            .flags.enable_internal_pullup = true,
        };
        err = i2c_new_master_bus(&bus, &s_bus);
    }
    if (err == ESP_OK) {
        const i2c_device_config_t dev = {
            .dev_addr_length = I2C_ADDR_BIT_LEN_7,
            .device_address = ES8311_ADDR,
            .scl_speed_hz = 100000,
        };
        err = i2c_master_bus_add_device(s_bus, &dev, &s_codec);
    }
    if (err == ESP_OK) err = codec_init_dac_only();
    if (err == ESP_OK) {
        vTaskDelay(pdMS_TO_TICKS(CODEC_SETTLE_MS));
        err = pa_enable(true);
    }
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "session start failed: %s", esp_err_to_name(err));
        speaker_session_end();
    }
    return err;
}

/* One period of the tone at SAMPLE_RATE, computed once (integer sine table). */
static int16_t s_period[SAMPLE_RATE / 400 + 1];   /* room for tones >= 400 Hz */
static size_t s_period_len;
static _Atomic int s_amp = AMPLITUDE;              /* set by the volume setting */
static int s_period_amp;                           /* the amplitude s_period was built for */

void speaker_set_amplitude(int amp)
{
    if (amp < 0) amp = 0;
    if (amp > 32767) amp = 32767;
    atomic_store(&s_amp, amp);
}

static void build_period(void)
{
    const int amp = atomic_load(&s_amp);
    if (s_period_len != 0 && s_period_amp == amp) return;
    s_period_amp = amp;
    /* Quarter-wave sine in Q15, 16 steps; linear interpolation is ample for a beep. */
    static const int16_t q[17] = { 0, 3212, 6393, 9512, 12540, 15447, 18205, 20788, 23170,
                                   25330, 27246, 28899, 30274, 31357, 32138, 32610, 32767 };
    s_period_len = SAMPLE_RATE / TONE_HZ;
    for (size_t i = 0; i < s_period_len; i++) {
        const uint32_t ph = (uint32_t)(i * 64u * 256u / s_period_len);   /* 0..64*256 = 1 turn */
        const uint32_t quad = ph / (16u * 256u), pos = ph % (16u * 256u);
        uint32_t idx = (quad & 1u) ? (16u * 256u - pos) : pos;            /* mirror 2nd/4th quarter */
        const uint32_t k = idx >> 8, f = idx & 0xFFu;
        const int32_t a = q[k], b = q[k < 16 ? k + 1 : 16];
        int32_t v = a + (int32_t)(((b - a) * (int32_t)f) >> 8);
        if (quad >= 2u) v = -v;
        s_period[i] = (int16_t)(v * amp / 32767);
    }
}

esp_err_t speaker_beep(void)
{
    ESP_RETURN_ON_FALSE(s_tx != NULL && s_rate == SAMPLE_RATE, ESP_ERR_INVALID_STATE, TAG, "no beep session");
    build_period();
    int16_t buf[CHUNK_FRAMES * 2];
    const size_t total = (size_t)SAMPLE_RATE * BEEP_MS / 1000;
    const size_t fade = (size_t)SAMPLE_RATE * FADE_MS / 1000;
    size_t frame = 0;
    while (frame < total) {
        size_t n = 0;
        for (; n < CHUNK_FRAMES && frame < total; n++, frame++) {
            int32_t s = s_period[frame % s_period_len];
            if (frame < fade) s = s * (int32_t)frame / (int32_t)fade;                       /* fade in */
            if (total - frame < fade) s = s * (int32_t)(total - frame) / (int32_t)fade;     /* fade out */
            buf[2 * n] = buf[2 * n + 1] = (int16_t)s;
        }
        size_t written = 0;
        ESP_RETURN_ON_ERROR(i2s_channel_write(s_tx, buf, n * 2 * sizeof(int16_t), &written, 200),
                            TAG, "i2s write");
    }
    s_beeps++;
    return ESP_OK;
}

esp_err_t speaker_write(const int16_t *mono, size_t n)
{
    ESP_RETURN_ON_FALSE(s_tx != NULL, ESP_ERR_INVALID_STATE, TAG, "no session");
    ESP_RETURN_ON_FALSE(mono != NULL || n == 0, ESP_ERR_INVALID_ARG, TAG, "pcm");
    int16_t buf[CHUNK_FRAMES * 2];
    while (n > 0) {
        const size_t k = n < CHUNK_FRAMES ? n : CHUNK_FRAMES;
        for (size_t i = 0; i < k; i++) buf[2 * i] = buf[2 * i + 1] = mono[i];
        size_t written = 0;
        ESP_RETURN_ON_ERROR(i2s_channel_write(s_tx, buf, k * 2 * sizeof(int16_t), &written, 200),
                            TAG, "i2s write");
        mono += k;
        n -= k;
    }
    return ESP_OK;
}

void speaker_session_end(void)
{
    if (s_pa_cfg) (void)pa_enable(false);              /* amp off first: no pop */
    if (s_codec != NULL) {
        codec_suspend();
        (void)i2c_master_bus_rm_device(s_codec);
        s_codec = NULL;
    }
    if (s_bus != NULL) {
        (void)i2c_del_master_bus(s_bus);
        s_bus = NULL;
    }
    if (s_tx != NULL) {
        (void)i2s_channel_disable(s_tx);
        (void)i2s_del_channel(s_tx);
        s_tx = NULL;
    }
    if (s_rail_on) {
        if (board_audio_rail(false) != ESP_OK) {
            ESP_LOGE(TAG, "FAILED to switch the audio rail off");
        } else {
            s_rail_on = false;
            ESP_LOGI(TAG, "%u beep(s); audio rail (amp/codec/mic) was on for %d ms, now OFF",
                     s_beeps, (int)((esp_timer_get_time() - s_rail_on_us) / 1000));
        }
    }
}
