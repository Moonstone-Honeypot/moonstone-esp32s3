#include "tcpfp.h"

#include <stdio.h>
#include <string.h>

uint8_t tcpfp_ittl(uint8_t ttl)
{
    if (ttl <= 32) return 32;
    if (ttl <= 64) return 64;
    if (ttl <= 128) return 128;
    return 255;
}

/* Append a layout token, with a comma; false if it no longer fits. */
static bool tok(char *lay, size_t *w, const char *t)
{
    const size_t n = strlen(t) + (*w > 0);
    if (*w + n > TCPFP_LAYOUT_MAX) return false;
    if (*w > 0) lay[(*w)++] = ',';
    memcpy(lay + *w, t, strlen(t));
    *w += strlen(t);
    lay[*w] = '\0';
    return true;
}

void tcpfp_describe(const tcpfp_raw_t *raw, tcpfp_t *out)
{
    if (out == NULL) return;
    memset(out, 0, sizeof(*out));
    out->ws = -1;
    if (raw == NULL) return;
    out->ittl = tcpfp_ittl(raw->ttl);

    const size_t len = raw->optlen <= TCPFP_OPTS_MAX ? raw->optlen : TCPFP_OPTS_MAX;
    const uint8_t *o = raw->opts;
    size_t i = 0, w = 0;
    bool ok = true;
    while (i < len && ok) {
        const uint8_t kind = o[i];
        if (kind == 0) {                       /* EOL: rest is padding */
            ok = tok(out->layout, &w, "E");
            break;
        }
        if (kind == 1) {
            ok = tok(out->layout, &w, "N");
            i++;
            continue;
        }
        if (i + 1 >= len || o[i + 1] < 2 || o[i + 1] > len - i) {
            (void)tok(out->layout, &w, "!");   /* malformed length */
            break;
        }
        const uint8_t ol = o[i + 1];
        char unk[6];
        switch (kind) {
        case 2:
            if (ol == 4) out->mss = (uint16_t)(o[i + 2] << 8 | o[i + 3]);
            ok = tok(out->layout, &w, "M");
            break;
        case 3:
            if (ol == 3) out->ws = (int8_t)(o[i + 2] > 14 ? 14 : o[i + 2]);
            ok = tok(out->layout, &w, "W");
            break;
        case 4:
            ok = tok(out->layout, &w, "S");
            break;
        case 8:
            ok = tok(out->layout, &w, "T");
            break;
        default:
            snprintf(unk, sizeof(unk), "?%u", kind);
            ok = tok(out->layout, &w, unk);
            break;
        }
        i += ol;
    }

    int n = snprintf(out->sig, sizeof(out->sig), "ttl=%u/%u win=%u%s", raw->ttl, out->ittl, raw->win,
                     raw->df ? " df" : "");
    if (n > 0 && (size_t)n < sizeof(out->sig) && out->mss) {
        n += snprintf(out->sig + n, sizeof(out->sig) - (size_t)n, " mss=%u", out->mss);
    }
    if (n > 0 && (size_t)n < sizeof(out->sig) && out->ws >= 0) {
        n += snprintf(out->sig + n, sizeof(out->sig) - (size_t)n, " ws=%d", out->ws);
    }
    if (n > 0 && (size_t)n < sizeof(out->sig)) {
        snprintf(out->sig + n, sizeof(out->sig) - (size_t)n, " opts=%s", out->layout[0] ? out->layout : "-");
    }
}

const intel_tcpsig_t *tcpfp_classify(const tcpfp_t *fp, uint16_t win, const intel_t *intel)
{
    if (fp == NULL || intel == NULL) return NULL;
    for (uint8_t r = 0; r < intel->n_tcpsigs; r++) {
        const intel_tcpsig_t *s = &intel->tcpsigs[r];
        if (s->ittl != 0 && s->ittl != fp->ittl) continue;
        if (s->any_layout == 0 && strcmp(s->layout, fp->layout) != 0) continue;
        if (s->n_win > 0) {
            bool hit = false;
            for (uint8_t k = 0; k < s->n_win && !hit; k++) hit = s->win[k] == win;
            if (!hit) continue;
        }
        return s;
    }
    return NULL;
}
