#include "ident.h"

#include <string.h>

/* Order = enum order. tools/packc.py keeps the same lists (IDENT_* there). */
static const char *const CLASSES[] = {
    "unknown", "tv", "streamer", "console", "phone_tablet", "computer", "vm", "printer",
    "camera", "nas", "router", "iot",
};
static const char *const OSES[] = {
    "unknown", "android", "ios", "android_or_ios", "macos", "ios_or_macos", "windows", "linux",
    "android_or_linux", "unix_like", "embedded", "tizen", "webos",
};
static const char *const CONFS[] = { "none", "low", "medium", "high" };
static const char *const EVS[] = {
    "OUI", "MAC_VM", "PRIVATE_MAC", "TTL64", "TTL128", "TTL255", "RTT_POWERSAVE", "PING_NONE",
    "SYN", "PTR", "MDNS", "MDNS_TXT", "SSDP", "SSDP_XML", "NETBIOS", "PORTS_NONE",
    "PORTS_REFUSED", "PORT_SIG", "BANNER", "HTTP", "API", "NAME_HINT", "MODEL_HINT", "EUI64",
};
static const char *const FLAGS[] = {
    "private_mac", "claimed_addr_mismatch", "behind_bridge_suspected", "vm", "budget_exhausted",
};
static const char *const STATES[] = {
    "none", "pending", "done", "off", "not_lan", "no_handshake", "busy", "mac_changed", "offline", "passive", "waiting", "no_ip", "ip_conflict",
};

#define N(a) (sizeof(a) / sizeof((a)[0]))
_Static_assert(N(CLASSES) == IDENT_CLASS_MAX_ + 1, "class names");
_Static_assert(N(OSES) == IDENT_OS_MAX_ + 1, "os names");
_Static_assert(N(CONFS) == IDENT_CONF_MAX_ + 1, "confidence names");
_Static_assert(N(EVS) == IDENT_EV_COUNT_, "evidence names");
_Static_assert(IDENT_EV_COUNT_ <= 32, "evidence fits in u32");
_Static_assert(N(FLAGS) == IDENT_FL_COUNT_, "flag names");
_Static_assert(IDENT_FL_COUNT_ <= 16, "flags fit in u16");
_Static_assert(N(STATES) == IDENT_STATE_MAX_ + 1, "state names");

static const char *pick(const char *const *names, size_t n, uint8_t i)
{
    return i < n ? names[i] : names[0];
}

const char *ident_class_name(uint8_t c) { return pick(CLASSES, N(CLASSES), c); }
const char *ident_os_name(uint8_t os) { return pick(OSES, N(OSES), os); }
const char *ident_conf_name(uint8_t c) { return pick(CONFS, N(CONFS), c); }
const char *ident_state_name(uint8_t st) { return pick(STATES, N(STATES), st); }
const char *ident_ev_name(uint8_t ev) { return ev < N(EVS) ? EVS[ev] : "?"; }
const char *ident_flag_name(uint8_t fl) { return fl < N(FLAGS) ? FLAGS[fl] : "?"; }

static int find(const char *const *names, size_t n, const char *name)
{
    for (size_t i = 0; name != NULL && i < n; i++) {
        if (strcmp(names[i], name) == 0) return (int)i;
    }
    return -1;
}

int ident_class_from(const char *name) { return find(CLASSES, N(CLASSES), name); }
int ident_os_from(const char *name) { return find(OSES, N(OSES), name); }
int ident_ev_from(const char *name) { return find(EVS, N(EVS), name); }
