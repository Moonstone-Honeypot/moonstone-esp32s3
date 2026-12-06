#pragma once
/* Speech level (pure C, host-tested): normalise an utterance to a peak, with
 * an optional boost whose peaks a soft limiter keeps under that peak. */
#include <stddef.h>
#include <stdint.h>

/**
 * in:  n float samples (any scale). out: n int16 samples.
 * peak: output peak, 1..32767. boost_db: 0..18 (0 = plain normalisation).
 * knee_pct: 30..95, where the limiter starts (share of peak); boost > 0 only.
 * Silence stays silence. Never exceeds +-peak.
 */
void voice_level_apply(const float *in, int16_t *out, size_t n, int peak, int boost_db, int knee_pct);
