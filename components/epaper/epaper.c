/*
 * SSD1681-class driver for the Waveshare ESP32-S3-ePaper-1.54 V2.
 * Full refresh: command sequence and waveform LUT ported from Waveshare's
 * 10_LVGL_V9_Test/components/epaper_driver_bsp. Partial refresh (S4 idle
 * clock): written from the SSD1681 command set; the controller's built-in
 * display-mode-2 waveform, with the previous image (kept here) in the "old"
 * RAM so only changed pixels move.
 */
#include "epaper.h"

#include <stdbool.h>
#include <string.h>
#include "board.h"
#include "driver/gpio.h"
#include "driver/spi_master.h"
#include "esp_check.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

static const char *TAG = "epaper";

#define PIN_DC   ((gpio_num_t)BOARD_EPD_PIN_DC)
#define PIN_CS   ((gpio_num_t)BOARD_EPD_PIN_CS)
#define PIN_SCK  ((gpio_num_t)BOARD_EPD_PIN_SCK)
#define PIN_MOSI ((gpio_num_t)BOARD_EPD_PIN_MOSI)
#define PIN_RST  ((gpio_num_t)BOARD_EPD_PIN_RST)
#define PIN_BUSY ((gpio_num_t)BOARD_EPD_PIN_BUSY)

#define SPI_CLOCK_HZ     (10 * 1000 * 1000)  /* SSD1681 write spec is 20 MHz max */
#define BUSY_TIMEOUT_MS  5000
#define BUSY_POLL_MS     5

/* Full-refresh waveform from Waveshare (WF_Full_1IN54): 153 LUT bytes + 6 voltage/gate bytes. */
static const uint8_t WF_FULL_1IN54[159] = {
    0x80, 0x48, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x40, 0x48, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x80, 0x48, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x40, 0x48, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x0A, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x08, 0x01, 0x00, 0x08, 0x01, 0x00, 0x02,
    0x0A, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x00, 0x00, 0x00,
    0x22, 0x17, 0x41, 0x00, 0x32, 0x20,
};
#define LUT_LEN 153

static spi_device_handle_t s_spi;
static bool s_ready;
/* What the panel shows now (internal DRAM: DMA-capable). Partial refresh
 * needs it in the controller's old-image RAM, which deep sleep doesn't keep
 * reliably across the reset that wakes it, so it is rewritten every time. */
static uint8_t s_prev[EPAPER_FB_SIZE] __attribute__((aligned(4)));
static bool s_have_prev;

/* ---- low level ---------------------------------------------------------- */

static esp_err_t spi_write(const uint8_t *data, size_t len)
{
    while (len > 0) {
        const size_t chunk = len > EPAPER_FB_SIZE ? EPAPER_FB_SIZE : len;
        spi_transaction_t t = {
            .length = chunk * 8,
            .tx_buffer = data,
        };
        ESP_RETURN_ON_ERROR(spi_device_polling_transmit(s_spi, &t), TAG, "spi tx");
        data += chunk;
        len -= chunk;
    }
    return ESP_OK;
}

/* Send one command byte followed by optional data bytes. CS is driven by the
 * SPI peripheral per transaction; DC selects command (0) vs data (1). */
static esp_err_t send(uint8_t cmd, const uint8_t *data, size_t len)
{
    ESP_RETURN_ON_ERROR(gpio_set_level(PIN_DC, 0), TAG, "dc");
    ESP_RETURN_ON_ERROR(spi_write(&cmd, 1), TAG, "cmd 0x%02x", cmd);
    if (len > 0) {
        ESP_RETURN_ON_ERROR(gpio_set_level(PIN_DC, 1), TAG, "dc");
        ESP_RETURN_ON_ERROR(spi_write(data, len), TAG, "data for 0x%02x", cmd);
    }
    return ESP_OK;
}

#define SEND(cmd, ...)                                                        \
    do {                                                                      \
        static const uint8_t d_[] = { __VA_ARGS__ };                          \
        ESP_RETURN_ON_ERROR(send((cmd), d_, sizeof(d_)), TAG, "send 0x%02x", (cmd)); \
    } while (0)

/* BUSY is high while the controller works. Bounded wait. */
static esp_err_t wait_idle(void)
{
    for (int waited = 0; gpio_get_level(PIN_BUSY) == 1; waited += BUSY_POLL_MS) {
        if (waited >= BUSY_TIMEOUT_MS) {
            ESP_LOGE(TAG, "BUSY stuck high after %d ms", waited);
            return ESP_ERR_TIMEOUT;
        }
        vTaskDelay(pdMS_TO_TICKS(BUSY_POLL_MS));
    }
    return ESP_OK;
}

static esp_err_t hw_reset(void)
{
    ESP_RETURN_ON_ERROR(gpio_set_level(PIN_RST, 1), TAG, "rst");
    vTaskDelay(pdMS_TO_TICKS(50));
    ESP_RETURN_ON_ERROR(gpio_set_level(PIN_RST, 0), TAG, "rst");
    vTaskDelay(pdMS_TO_TICKS(20));
    ESP_RETURN_ON_ERROR(gpio_set_level(PIN_RST, 1), TAG, "rst");
    vTaskDelay(pdMS_TO_TICKS(50));
    return wait_idle();
}

/* Waveshare EPD_Init(): HW reset is also the only way out of deep sleep. */
static esp_err_t controller_init(void)
{
    ESP_RETURN_ON_ERROR(hw_reset(), TAG, "reset");
    ESP_RETURN_ON_ERROR(send(0x12, NULL, 0), TAG, "swreset");
    ESP_RETURN_ON_ERROR(wait_idle(), TAG, "swreset busy");

    SEND(0x01, 0xC7, 0x00, 0x01);              /* driver output: 200 gates */
    SEND(0x11, 0x01);                          /* data entry: X+, Y- */
    SEND(0x44, 0x00, (EPAPER_WIDTH - 1) >> 3); /* RAM X window 0..24 (bytes) */
    SEND(0x45, (EPAPER_HEIGHT - 1) & 0xFF, (EPAPER_HEIGHT - 1) >> 8, 0x00, 0x00); /* Y 199..0 */
    SEND(0x3C, 0x01);                          /* border waveform */
    SEND(0x18, 0x80);                          /* internal temperature sensor */
    SEND(0x22, 0xB1);                          /* load temp + waveform */
    ESP_RETURN_ON_ERROR(send(0x20, NULL, 0), TAG, "activate");
    SEND(0x4E, 0x00);                          /* RAM X counter */
    SEND(0x4F, (EPAPER_HEIGHT - 1) & 0xFF, (EPAPER_HEIGHT - 1) >> 8); /* RAM Y counter */
    ESP_RETURN_ON_ERROR(wait_idle(), TAG, "init busy");

    /* Custom full-refresh LUT */
    ESP_RETURN_ON_ERROR(send(0x32, WF_FULL_1IN54, LUT_LEN), TAG, "lut");
    ESP_RETURN_ON_ERROR(wait_idle(), TAG, "lut busy");
    ESP_RETURN_ON_ERROR(send(0x3F, &WF_FULL_1IN54[153], 1), TAG, "eopt");
    ESP_RETURN_ON_ERROR(send(0x03, &WF_FULL_1IN54[154], 1), TAG, "vgh");
    ESP_RETURN_ON_ERROR(send(0x04, &WF_FULL_1IN54[155], 3), TAG, "vsh/vsl");
    ESP_RETURN_ON_ERROR(send(0x2C, &WF_FULL_1IN54[158], 1), TAG, "vcom");
    return ESP_OK;
}

/* Reset + the geometry part of controller_init(), for the built-in partial
 * waveform (no custom LUT). Border held (0x80) so the frame doesn't flash. */
static esp_err_t controller_init_partial(void)
{
    ESP_RETURN_ON_ERROR(hw_reset(), TAG, "reset");
    ESP_RETURN_ON_ERROR(send(0x12, NULL, 0), TAG, "swreset");
    ESP_RETURN_ON_ERROR(wait_idle(), TAG, "swreset busy");
    SEND(0x01, 0xC7, 0x00, 0x01);              /* driver output: 200 gates */
    SEND(0x11, 0x01);                          /* data entry: X+, Y- */
    SEND(0x44, 0x00, (EPAPER_WIDTH - 1) >> 3);
    SEND(0x45, (EPAPER_HEIGHT - 1) & 0xFF, (EPAPER_HEIGHT - 1) >> 8, 0x00, 0x00);
    SEND(0x3C, 0x80);                          /* border: hold (no flash) */
    SEND(0x18, 0x80);                          /* internal temperature sensor */
    return wait_idle();
}

static esp_err_t ram_cursor_home(void)
{
    SEND(0x4E, 0x00);
    SEND(0x4F, (EPAPER_HEIGHT - 1) & 0xFF, (EPAPER_HEIGHT - 1) >> 8);
    return ESP_OK;
}

/* ---- public ------------------------------------------------------------- */

esp_err_t epaper_init(void)
{
    ESP_RETURN_ON_FALSE(!s_ready, ESP_ERR_INVALID_STATE, TAG, "already initialised");

    /* RST/DC idle high before they become outputs. */
    ESP_RETURN_ON_ERROR(gpio_set_level(PIN_RST, 1), TAG, "rst");
    ESP_RETURN_ON_ERROR(gpio_set_level(PIN_DC, 1), TAG, "dc");
    const gpio_config_t out = {
        .pin_bit_mask = (1ULL << PIN_RST) | (1ULL << PIN_DC),
        .mode = GPIO_MODE_OUTPUT,
    };
    ESP_RETURN_ON_ERROR(gpio_config(&out), TAG, "out gpio");
    const gpio_config_t in = {
        .pin_bit_mask = 1ULL << PIN_BUSY,
        .mode = GPIO_MODE_INPUT,
        .pull_up_en = GPIO_PULLUP_DISABLE,
        .pull_down_en = GPIO_PULLDOWN_DISABLE,
    };
    ESP_RETURN_ON_ERROR(gpio_config(&in), TAG, "busy gpio");

    const spi_bus_config_t bus = {
        .mosi_io_num = PIN_MOSI,
        .miso_io_num = -1,
        .sclk_io_num = PIN_SCK,
        .quadwp_io_num = -1,
        .quadhd_io_num = -1,
        .max_transfer_sz = EPAPER_FB_SIZE,
    };
    ESP_RETURN_ON_ERROR(spi_bus_initialize(BOARD_EPD_SPI_HOST, &bus, SPI_DMA_CH_AUTO), TAG, "spi bus");
    const spi_device_interface_config_t dev = {
        .clock_speed_hz = SPI_CLOCK_HZ,
        .mode = 0,
        .spics_io_num = PIN_CS,
        .queue_size = 1,
    };
    esp_err_t err = spi_bus_add_device(BOARD_EPD_SPI_HOST, &dev, &s_spi);
    if (err != ESP_OK) {
        spi_bus_free(BOARD_EPD_SPI_HOST);
        ESP_LOGE(TAG, "spi device: %s", esp_err_to_name(err));
        return err;
    }

    ESP_RETURN_ON_ERROR(board_epd_power(true), TAG, "power on");
    vTaskDelay(pdMS_TO_TICKS(10));   /* let the rail settle */
    s_ready = true;
    ESP_LOGI(TAG, "panel powered, SPI %d MHz", SPI_CLOCK_HZ / 1000000);
    return ESP_OK;
}

esp_err_t epaper_show(const uint8_t *fb, size_t len)
{
    ESP_RETURN_ON_FALSE(s_ready, ESP_ERR_INVALID_STATE, TAG, "not initialised");
    ESP_RETURN_ON_FALSE(fb != NULL && len == EPAPER_FB_SIZE, ESP_ERR_INVALID_ARG, TAG, "bad fb");

    ESP_RETURN_ON_ERROR(controller_init(), TAG, "controller init");
    ESP_RETURN_ON_ERROR(send(0x24, fb, len), TAG, "write RAM");
    SEND(0x22, 0xC7);                                  /* full update sequence */
    ESP_RETURN_ON_ERROR(send(0x20, NULL, 0), TAG, "update");
    ESP_RETURN_ON_ERROR(wait_idle(), TAG, "update busy");
    SEND(0x10, 0x01);                                  /* deep sleep; image is retained */
    memcpy(s_prev, fb, len);
    s_have_prev = true;
    return ESP_OK;
}

esp_err_t epaper_show_partial(const uint8_t *fb, size_t len)
{
    ESP_RETURN_ON_FALSE(s_ready, ESP_ERR_INVALID_STATE, TAG, "not initialised");
    ESP_RETURN_ON_FALSE(fb != NULL && len == EPAPER_FB_SIZE, ESP_ERR_INVALID_ARG, TAG, "bad fb");
    if (!s_have_prev) return epaper_show(fb, len);     /* nothing to diff against */

    ESP_RETURN_ON_ERROR(controller_init_partial(), TAG, "controller init");
    ESP_RETURN_ON_ERROR(ram_cursor_home(), TAG, "cursor");
    ESP_RETURN_ON_ERROR(send(0x24, fb, len), TAG, "write new");
    ESP_RETURN_ON_ERROR(ram_cursor_home(), TAG, "cursor");
    ESP_RETURN_ON_ERROR(send(0x26, s_prev, len), TAG, "write old");
    SEND(0x22, 0xFF);                                  /* clock + analog on, load temp, mode-2 LUT, display, off */
    ESP_RETURN_ON_ERROR(send(0x20, NULL, 0), TAG, "update");
    ESP_RETURN_ON_ERROR(wait_idle(), TAG, "update busy");
    SEND(0x10, 0x01);                                  /* deep sleep */
    memcpy(s_prev, fb, len);
    return ESP_OK;
}
