/* Host tests for components/voice/voice_level.c (normalise + soft limiter). */
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include "voice_level.h"

static int checks, fails;
#define CHECK(c) do { checks++; if (!(c)) { fails++; printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #c); } } while (0)

static int maxabs(const int16_t *x, size_t n)
{
    int m = 0;
    for (size_t i = 0; i < n; i++) m = abs(x[i]) > m ? abs(x[i]) : m;
    return m;
}

int main(void)
{
    enum { N = 2400 };
    static float in[N];
    static int16_t out[N];
    for (int i = 0; i < N; i++) in[i] = 0.345f * sinf((float)i * 0.05f) * (i % 600 < 300 ? 1.0f : 0.2f);

    /* plain normalisation: peak reached exactly, shape kept */
    voice_level_apply(in, out, N, 16000, 0, 70);
    CHECK(maxabs(out, N) == 16000);
    CHECK(maxabs(out + 300, 300) < 4000);   /* the quiet part stays quiet */

    /* boost: never above the peak, quiet parts louder than without boost */
    for (int db = 1; db <= 18; db++) {
        static int16_t b[N];
        voice_level_apply(in, b, N, 16000, db, 70);
        CHECK(maxabs(b, N) <= 16000);
        int q0 = maxabs(out + 300, 300), qb = maxabs(b + 300, 300);
        CHECK(qb > q0);
    }

    /* limiter below the knee is transparent: a sample at 50% stays 50% (boost 6 dB on 25%) */
    float two[2] = { 1.0f, 0.25f };
    int16_t t2[2];
    voice_level_apply(two, t2, 2, 10000, 6, 70);
    CHECK(t2[1] >= 4980 && t2[1] <= 5000);   /* 0.25 * 1.995 = 0.4988 */
    CHECK(t2[0] < 10000 && t2[0] > 9000);

    /* silence, NaN, inf, clamped arguments */
    float z[4] = { 0, 0, 0, 0 };
    int16_t zo[4] = { 1, 1, 1, 1 };
    voice_level_apply(z, zo, 4, 16000, 6, 70);
    CHECK(zo[0] == 0 && zo[3] == 0);
    float bad[4] = { NAN, INFINITY, -0.5f, 0.25f };
    int16_t bo[4];
    voice_level_apply(bad, bo, 4, 99999, 99, 5);
    CHECK(bo[0] == 0 && bo[1] == 0 && maxabs(bo, 4) <= 32767 && bo[2] < 0 && bo[3] > 0);
    voice_level_apply(NULL, bo, 4, 1000, 0, 70);
    voice_level_apply(in, out, 0, 1000, 0, 70);

    printf("test_voice_level: %d checks, %d failures\n", checks, fails);
    return fails != 0;
}
