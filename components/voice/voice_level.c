#include "voice_level.h"

#include <math.h>

static float soft_limit(float x, float knee)
{
    const float a = fabsf(x);
    if (a <= knee) return x;
    /* Above the knee: approach 1.0 smoothly (slope 1 at the knee, never reaches 1). */
    const float y = knee + (1.0f - knee) * tanhf((a - knee) / (1.0f - knee));
    return x < 0 ? -y : y;
}

void voice_level_apply(const float *in, int16_t *out, size_t n, int peak, int boost_db, int knee_pct)
{
    if (in == NULL || out == NULL) return;
    if (peak < 1) peak = 1;
    if (peak > 32767) peak = 32767;
    if (boost_db < 0) boost_db = 0;
    if (boost_db > 18) boost_db = 18;
    if (knee_pct < 30) knee_pct = 30;
    if (knee_pct > 95) knee_pct = 95;

    float max = 0.0f;
    for (size_t i = 0; i < n; i++) {
        const float a = fabsf(in[i]);
        if (a > max && isfinite(a)) max = a;
    }
    if (max <= 1e-9f) {
        for (size_t i = 0; i < n; i++) out[i] = 0;
        return;
    }
    const float gain = powf(10.0f, (float)boost_db / 20.0f) / max;
    const float knee = (float)knee_pct / 100.0f;
    for (size_t i = 0; i < n; i++) {
        float x = isfinite(in[i]) ? in[i] * gain : 0.0f;
        if (boost_db > 0) x = soft_limit(x, knee);
        if (x > 1.0f) x = 1.0f;          /* only rounding can get here */
        if (x < -1.0f) x = -1.0f;
        out[i] = (int16_t)lrintf(x * (float)peak);
    }
}
