#include "announce.h"

#include <string.h>

#include "announce_table.h"

#define N(a) (sizeof(a) / sizeof((a)[0]))

enum { V_DEFAULT = 0, V_WITH_DEVICE, V_NO_IP, V_WITH_VENDOR };

typedef struct {
    char *p;
    size_t len, cap;
    bool ok;
} out_t;

static void put(out_t *o, const char *s, size_t n)
{
    if (!o->ok) return;
    if (o->len + n + 1 > o->cap) {
        o->ok = false;
        return;
    }
    memcpy(o->p + o->len, s, n);
    o->len += n;
    o->p[o->len] = '\0';
}

static void puts_(out_t *o, const char *s)
{
    put(o, s, strlen(s));
}

static const char *const ONES[] = {
    "zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten",
    "eleven", "twelve", "thirteen", "fourteen", "fifteen", "sixteen", "seventeen", "eighteen", "nineteen",
};
static const char *const TENS[] = {
    "", "", "twenty", "thirty", "forty", "fifty", "sixty", "seventy", "eighty", "ninety",
};

/* 1..999 */
static void words999(out_t *o, uint32_t n)
{
    if (n >= 100) {
        puts_(o, ONES[n / 100]);
        puts_(o, " hundred");
        n %= 100;
        if (n) puts_(o, " ");
    }
    if (n >= 20) {
        puts_(o, TENS[n / 10]);
        if (n % 10) {
            puts_(o, " ");
            puts_(o, ONES[n % 10]);
        }
    } else if (n > 0) {
        puts_(o, ONES[n]);
    }
}

static void words(out_t *o, uint32_t n)
{
    if (n > 999999) n = 999999;
    if (n == 0) {
        puts_(o, ONES[0]);
        return;
    }
    if (n >= 1000) {
        words999(o, n / 1000);
        puts_(o, " thousand");
        n %= 1000;
        if (n) puts_(o, " ");
    }
    if (n) words999(o, n);
}

size_t announce_number_words(uint32_t n, char *out, size_t cap)
{
    if (out == NULL || cap == 0) return 0;
    out[0] = '\0';
    out_t o = { out, 0, cap, true };
    words(&o, n);
    if (!o.ok) {
        out[0] = '\0';
        return 0;
    }
    return o.len;
}

static const char *service_name(const char *id)
{
    for (size_t i = 0; i < N(ANNOUNCE_SERVICES); i++) {
        if (strcmp(id, ANNOUNCE_SERVICES[i].id) == 0) return ANNOUNCE_SERVICES[i].spoken;
    }
    return ANNOUNCE_SERVICE_FALLBACK;
}

static const char *device_name(int c)
{
    return c > 0 && c < ANNOUNCE_N_CLASSES ? ANNOUNCE_DEVICES[c] : NULL;
}

/* Our spoken name for an exactly matching vendor id, else NULL (rule 8). */
static const char *vendor_name(const char *id, size_t cap)
{
    if (memchr(id, '\0', cap) == NULL || id[0] == '\0') return NULL;
    for (size_t i = 0; i < ANNOUNCE_N_VENDORS; i++) {
        if (strcmp(id, ANNOUNCE_VENDORS[i].id) == 0) return ANNOUNCE_VENDORS[i].spoken;
    }
    return NULL;
}

const char *announce_suffix(void)
{
    return ANNOUNCE_SUFFIX;
}

size_t announce_build(const announce_vars_t *v, char *out, size_t cap)
{
    if (out == NULL || cap == 0) return 0;
    out[0] = '\0';
    if (v == NULL || v->kind >= N(ANNOUNCE_TPL)) return 0;
    /* The service id must be a terminated string; anything else means "unknown". */
    const bool svc_ok = memchr(v->service, '\0', sizeof(v->service)) != NULL;

    const char *const *t = ANNOUNCE_TPL[v->kind];
    const char *dev = device_name(v->device_class);
    const char *ven = dev != NULL ? vendor_name(v->vendor, sizeof(v->vendor)) : NULL;
    const char *tpl;
    if (!v->has_ip) {
        tpl = t[V_NO_IP];                          /* only an ARP spoof can lack an address */
    } else if (ven != NULL && t[V_WITH_VENDOR] != NULL) {
        tpl = t[V_WITH_VENDOR];
    } else if (dev != NULL && t[V_WITH_DEVICE] != NULL) {
        tpl = t[V_WITH_DEVICE];
    } else {
        tpl = t[V_DEFAULT];                        /* NULL for an update: nothing to say */
    }
    if (tpl == NULL) return 0;

    out_t o = { out, 0, cap, true };
    for (const char *p = tpl; *p != '\0';) {
        if (*p != '{') {
            const char *b = strchr(p, '{');
            const size_t n = b ? (size_t)(b - p) : strlen(p);
            put(&o, p, n);
            p += n;
            continue;
        }
        const char *e = strchr(p, '}');
        if (e == NULL) break;                      /* voicegen rejects this; be safe anyway */
        const size_t n = (size_t)(e - p - 1);
        const char *name = p + 1;
        if (n == 7 && memcmp(name, "service", 7) == 0) {
            puts_(&o, service_name(svc_ok ? v->service : ""));
        } else if (n == 6 && memcmp(name, "src_ip", 6) == 0) {
            words(&o, v->ip[3]);
        } else if (n == 11 && memcmp(name, "device_type", 11) == 0) {
            if (dev != NULL) puts_(&o, dev);
        } else if (n == 6 && memcmp(name, "vendor", 6) == 0) {
            if (ven != NULL) puts_(&o, ven);
        } else if (n == 5 && memcmp(name, "count", 5) == 0) {
            words(&o, v->count);
        }
        p = e + 1;
    }
    if (!o.ok) {
        out[0] = '\0';
        return 0;
    }
    return o.len;
}
