#include <stdio.h>
#include "alarm.h"
#include "voice.h"

bool voice_enabled(void) { return false; }

esp_err_t voice_init(void) { return ESP_OK; }

void voice_alarm(const announce_vars_t *v, bool beep)
{
    (void)v;
    if (beep) alarm_beep();
}

void voice_identified(const announce_vars_t *v)
{
    (void)v;
}

void voice_status_json(char *buf, size_t cap)
{
    if (buf != NULL && cap > 0) snprintf(buf, cap, "null");
}
