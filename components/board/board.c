#include "board.h"

#include "driver/gpio.h"
#include "esp_check.h"
#include "esp_log.h"

static const char *TAG = "board";

/*
 * Power switches are P-channel MOSFETs: level 0 = rail ON, level 1 = rail OFF.
 *
 * GPIO42 (net PA_EN) gates Q6 (AO3401), which feeds PAVCC -> A3V3: the
 * speaker amp, the ES8311 codec AND the microphone share that one rail.
 * Policy: the rail is OFF except while the alarm plays a
 * beep through the speaker (~0.5 s). The microphone is then electrically
 * powered but never recorded: no I2S RX channel exists and the codec->ESP
 * data pin (GPIO16) is never configured. R73 pulls the gate up, so the rail
 * is also off while the chip is in reset. OFF = HIGH; do not "fix" to 0.
 */
#define PIN_EPD_PWR    GPIO_NUM_6
#define PIN_AUDIO_PWR  GPIO_NUM_42
#define PWR_ON_LEVEL   0
#define PWR_OFF_LEVEL  1

esp_err_t board_init(void)
{
    /* Latch OFF level into the output register before enabling the driver,
     * so neither rail glitches on. */
    ESP_RETURN_ON_ERROR(gpio_set_level(PIN_AUDIO_PWR, PWR_OFF_LEVEL), TAG, "audio pwr level");
    ESP_RETURN_ON_ERROR(gpio_set_level(PIN_EPD_PWR, PWR_OFF_LEVEL), TAG, "epd pwr level");

    const gpio_config_t cfg = {
        .pin_bit_mask = (1ULL << PIN_AUDIO_PWR) | (1ULL << PIN_EPD_PWR),
        .mode = GPIO_MODE_OUTPUT,
        .pull_up_en = GPIO_PULLUP_DISABLE,
        .pull_down_en = GPIO_PULLDOWN_DISABLE,
        .intr_type = GPIO_INTR_DISABLE,
    };
    ESP_RETURN_ON_ERROR(gpio_config(&cfg), TAG, "power gpio config");

    ESP_RETURN_ON_ERROR(gpio_set_level(PIN_AUDIO_PWR, PWR_OFF_LEVEL), TAG, "audio pwr off");
    ESP_RETURN_ON_ERROR(gpio_set_level(PIN_EPD_PWR, PWR_OFF_LEVEL), TAG, "epd pwr off");

    /* Hold the audio rail off through light sleep / GPIO reconfiguration. */
    ESP_RETURN_ON_ERROR(gpio_hold_en(PIN_AUDIO_PWR), TAG, "audio pwr hold");

    ESP_LOGI(TAG, "audio/mic rail OFF (GPIO42 high, held), e-paper power OFF");
    return ESP_OK;
}

esp_err_t board_audio_rail(bool on)
{
    /* The pin is held between switches so nothing else can flip it. */
    ESP_RETURN_ON_ERROR(gpio_hold_dis(PIN_AUDIO_PWR), TAG, "hold dis");
    const esp_err_t err = gpio_set_level(PIN_AUDIO_PWR, on ? PWR_ON_LEVEL : PWR_OFF_LEVEL);
    ESP_RETURN_ON_ERROR(gpio_hold_en(PIN_AUDIO_PWR), TAG, "hold en");
    return err;
}

esp_err_t board_epd_power(bool on)
{
    return gpio_set_level(PIN_EPD_PWR, on ? PWR_ON_LEVEL : PWR_OFF_LEVEL);
}
