#pragma once

/*
 * Compiled LAN intel: what Moonstone knows about OTHER devices, used by
 * scan-back to classify the source of an alarm (D-24). Produced by
 * tools/packc.py from packs/intel/ and parsed at boot. Pure C (host-tested
 * and fuzzed): a malformed blob is rejected, never trusted. Separate from the
 * persona pack because the OUI table alone is ~50 KB (the pack format caps
 * at 64 KB) and it changes on its own schedule.
 *
 * Blob layout (little endian):
 *   "MSIN"  u8 format (INTEL_FORMAT)  u8 flags (0)  u16 0  u32 payload_len
 *   payload = records: u8 tag, u32 len, len bytes of value
 * Unknown tags are skipped. Tag numbers and every enum value below must
 * match tools/packc.py. Classes, OS classes, strengths and evidence codes are
 * the ident.h enums.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "ident.h"

#ifdef __cplusplus
extern "C" {
#endif

#define INTEL_FORMAT      2
#define INTEL_HEADER_LEN  12

enum {
    IT_VENDOR = 0x01,   /* repeated, in index order: u8 class, name */
    IT_OUI    = 0x02,   /* once: n x {u8 prefix[3] (MAC byte order), u8 vendor index}, strictly ascending */
    IT_PORT   = 0x03,   /* repeated, scan order: u16 port, u8 flags, u8 class, u8 os, u8 strength, hint */
    IT_TCPSIG = 0x04,   /* repeated, first match wins: u8 ittl (0 any), u8 flags (INTEL_SIG_*), u8 os,
                           u8 n_win, n_win x u16 window, u8 layout_len, layout, label */
    IT_MACPFX = 0x05,   /* once: n x {u8 prefix[3], u8 vendor index}, strictly ascending; checked
                           before the OUI table, may be locally administered (52:54:00 QEMU) */
    IT_HINT   = 0x06,   /* repeated, first match per source wins: u8 source, u8 match, u8 class, u8 os,
                           u8 strength, u8 vendor_len, vendor, pattern (lowercase) */
    IT_PROBE  = 0x07,   /* repeated: u16 port, u8 format, u8 class, u8 os, u8 strength, u8 id_len, id,
                           u8 vendor_len, vendor, u8 path_len, path, u8 n_fields,
                           n_fields x {u8 target, u8 key_len, key} */
    IT_RULE   = 0x08,   /* repeated, all matching apply: u32 all, u32 none (evidence bits),
                           u8 class, u8 os, u8 strength */
    IT_PARAM  = 0x09,   /* repeated: u8 id, u16 value */
};

#define INTEL_MAX_VENDORS 255
#define INTEL_VENDOR_MAX  24      /* vendor display name, printable */
#define INTEL_MAX_OUI     32768
#define INTEL_MAX_MACPFX  64
#define INTEL_MAX_PORTS   48
#define INTEL_HINT_MAX    24      /* scan-back port hint, printable */
#define INTEL_MAX_TCPSIGS 32
#define INTEL_SIG_WIN_MAX 4
#define INTEL_LAYOUT_MAX  40      /* "M,N,W,N,N,T,S,E" */
#define INTEL_LABEL_MAX   32
#define INTEL_SIG_ANY_LAYOUT 0x01
#define INTEL_MAX_HINTS   192
#define INTEL_PATTERN_MAX 40
#define INTEL_MAX_PROBES  16
#define INTEL_PROBE_ID_MAX IDENT_API_MAX
#define INTEL_PATH_MAX    64
#define INTEL_MAX_FIELDS  4
#define INTEL_KEY_MAX     40
#define INTEL_MAX_RULES   24

#define INTEL_PORT_BANNER 0x01    /* read what the service says first (never send) */
#define INTEL_PORT_HTTP   0x02    /* plain HTTP: GET / when open (Server header, <title>) */

/* Where a hint's pattern is matched (all text from the device: never shown
 * from here, only matched; the hint's own vendor/class/os are our text). */
typedef enum {
    INTEL_SRC_MDNS_SERVICE = 0,   /* "_googlecast._tcp" */
    INTEL_SRC_MODEL,              /* model from mDNS TXT, UPnP, device API */
    INTEL_SRC_DEVICE_TYPE,        /* UPnP deviceType, device API type field */
    INTEL_SRC_OS_TEXT,            /* device API OS field */
    INTEL_SRC_NAME,               /* friendly name, NetBIOS name, mDNS host name, PTR name */
    INTEL_SRC_MANUFACTURER,       /* UPnP manufacturer, device API vendor field */
    INTEL_SRC_BANNER,             /* first line of an SSH / FTP / Telnet banner */
    INTEL_SRC_HTTP_SERVER,        /* HTTP Server header */
    INTEL_SRC_HTTP_TITLE,         /* HTML <title> */
    INTEL_SRC_SSDP_SERVER,        /* SSDP SERVER header */
    INTEL_SRC_COUNT_
} intel_src_t;

typedef enum { INTEL_MATCH_PREFIX = 0, INTEL_MATCH_CONTAINS, INTEL_MATCH_EXACT, INTEL_MATCH_COUNT_ } intel_match_t;

typedef enum { INTEL_FMT_JSON = 1, INTEL_FMT_XML = 2 } intel_fmt_t;

typedef enum {
    INTEL_FIELD_VENDOR = 1, INTEL_FIELD_MODEL, INTEL_FIELD_FRIENDLY, INTEL_FIELD_DEVICE_TYPE,
    INTEL_FIELD_OS_TEXT, INTEL_FIELD_REQUIRE,     /* must be present; value discarded */
    INTEL_FIELD_MAX_ = INTEL_FIELD_REQUIRE,
} intel_field_t;

typedef enum {
    INTEL_PARAM_RTT_PS_MIN_MS = 1,     /* min RTT at or above this: power save */
    INTEL_PARAM_RTT_PS_SPREAD_MS = 2,  /* max - min at or above this: power save */
    INTEL_PARAM_MAX_ = INTEL_PARAM_RTT_PS_SPREAD_MS,
} intel_param_t;

typedef struct {
    char name[INTEL_VENDOR_MAX + 1];
    uint8_t cls;                  /* ident_class_t (unknown when the maker makes many kinds) */
} intel_vendor_t;

typedef struct {
    uint16_t port;
    uint8_t flags;                /* INTEL_PORT_* */
    uint8_t cls, os, strength;    /* what an OPEN port suggests (strength 0 = nothing) */
    char hint[INTEL_HINT_MAX + 1];
} intel_port_t;

/* TCP SYN signature rule (tcpfp.h). Informational only: never affects detection. */
typedef struct {
    uint8_t ittl;                 /* 0 = any, else 32/64/128/255 */
    uint8_t any_layout;           /* 1 = layout not checked */
    uint8_t os;                   /* ident_os_t */
    uint8_t n_win;                /* 0 = any window */
    uint16_t win[INTEL_SIG_WIN_MAX];
    char layout[INTEL_LAYOUT_MAX + 1];
    char label[INTEL_LABEL_MAX + 1];
} intel_tcpsig_t;

typedef struct {
    uint8_t source, match, cls, os, strength;
    char vendor[INTEL_VENDOR_MAX + 1];     /* "" = none */
    char pattern[INTEL_PATTERN_MAX + 1];   /* lowercase */
} intel_hint_t;

typedef struct {
    uint8_t target;               /* intel_field_t */
    char key[INTEL_KEY_MAX + 1];  /* JSON "a.b.c" / XML "tag" or "tag@attr" */
} intel_probe_field_t;

typedef struct {
    uint16_t port;
    uint8_t format;               /* intel_fmt_t */
    uint8_t cls, os, strength;
    char id[INTEL_PROBE_ID_MAX + 1];       /* [a-z0-9_] */
    char vendor[INTEL_VENDOR_MAX + 1];     /* "" = none */
    char path[INTEL_PATH_MAX + 1];         /* starts with '/' */
    uint8_t n_fields;
    intel_probe_field_t fields[INTEL_MAX_FIELDS];
} intel_probe_t;

typedef struct {
    uint32_t all, none;           /* evidence bits that must all be set / must all be clear */
    uint8_t cls, os, strength;
} intel_rule_t;

typedef struct {
    uint8_t n_vendors;
    intel_vendor_t vendors[INTEL_MAX_VENDORS];
    const uint8_t *oui;           /* points into the blob: n_oui * 4 bytes */
    uint32_t n_oui;
    const uint8_t *macpfx;        /* points into the blob: n_macpfx * 4 bytes */
    uint32_t n_macpfx;
    uint8_t n_ports;
    intel_port_t ports[INTEL_MAX_PORTS];
    uint8_t n_tcpsigs;
    intel_tcpsig_t tcpsigs[INTEL_MAX_TCPSIGS];
    uint8_t n_hints;
    intel_hint_t hints[INTEL_MAX_HINTS];
    uint8_t n_probes;
    intel_probe_t probes[INTEL_MAX_PROBES];
    uint8_t n_rules;
    intel_rule_t rules[INTEL_MAX_RULES];
    uint16_t rtt_ps_min_ms, rtt_ps_spread_ms;   /* 0 = that test off */
} intel_t;

typedef enum {
    INTEL_OK = 0, INTEL_ERR_ARG = -1, INTEL_ERR_HEADER = -2, INTEL_ERR_TRUNCATED = -3,
    INTEL_ERR_FIELD = -4, INTEL_ERR_LIMIT = -5,
} intel_err_t;

/** Parse and validate a blob into *out (fully overwritten; keeps pointers into blob). */
intel_err_t intel_parse(const uint8_t *blob, size_t len, intel_t *out);

/**
 * Vendor of a MAC address, or NULL: the explicit prefix list first (VMs,
 * may be locally administered), then the IEEE OUI table (universal
 * addresses only).
 */
const intel_vendor_t *intel_vendor_for(const intel_t *in, const uint8_t mac[6]);

/** True for a locally administered MAC (phones' private Wi-Fi addresses, VMs). */
bool intel_mac_randomised(const uint8_t mac[6]);

/**
 * First hint of `source` whose pattern matches text (case-insensitive), or
 * NULL. text is untrusted and need not be NUL-terminated.
 */
const intel_hint_t *intel_hint_for(const intel_t *in, uint8_t source, const char *text, size_t len);

/** The signature-port entry for port, or NULL. */
const intel_port_t *intel_port_for(const intel_t *in, uint16_t port);

#ifdef __cplusplus
}
#endif
