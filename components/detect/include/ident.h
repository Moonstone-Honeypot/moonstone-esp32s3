#pragma once

/*
 * What scan-back learned about an event's source (D-24): Moonstone's own
 * classification plus a few allow-listed, sanitised strings. Lives inside
 * the detection event and ages out with it. Pure C, no ESP-IDF.
 *
 * Privacy: all of it is private-class (it identifies a device on the
 * owner's network). vendor / model / friendly may come from the device
 * itself: attacker-controlled text, printable ASCII, never spoken (rule 8).
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define IDENT_VENDOR_MAX  32
#define IDENT_MODEL_MAX   48
#define IDENT_NAME_MAX    48      /* friendly name */
#define IDENT_API_MAX     15      /* device-API probe id from packs/intel ("samsung") */
#define IDENT_LABEL_MAX   32      /* SYN fingerprint label from packs/intel (our text) */
#define IDENT_MAX_OPEN    12      /* open ports kept, in scan order */

/* Device class: Moonstone's own categories (never taken from the device). */
typedef enum {
    IDENT_CLASS_UNKNOWN = 0, IDENT_CLASS_TV, IDENT_CLASS_STREAMER, IDENT_CLASS_CONSOLE,
    IDENT_CLASS_PHONE_TABLET, IDENT_CLASS_COMPUTER, IDENT_CLASS_VM, IDENT_CLASS_PRINTER,
    IDENT_CLASS_CAMERA, IDENT_CLASS_NAS, IDENT_CLASS_ROUTER, IDENT_CLASS_IOT,
    IDENT_CLASS_MAX_ = IDENT_CLASS_IOT,
} ident_class_t;

typedef enum {
    IDENT_OS_UNKNOWN = 0, IDENT_OS_ANDROID, IDENT_OS_IOS, IDENT_OS_ANDROID_OR_IOS, IDENT_OS_MACOS,
    IDENT_OS_IOS_OR_MACOS, IDENT_OS_WINDOWS, IDENT_OS_LINUX, IDENT_OS_ANDROID_OR_LINUX,
    IDENT_OS_UNIX_LIKE, IDENT_OS_EMBEDDED, IDENT_OS_TIZEN, IDENT_OS_WEBOS,
    IDENT_OS_MAX_ = IDENT_OS_WEBOS,
} ident_os_t;

/* Confidence of the class (and strength of a hint in packs/intel). */
typedef enum {
    IDENT_CONF_NONE = 0, IDENT_CONF_LOW, IDENT_CONF_MEDIUM, IDENT_CONF_HIGH,
    IDENT_CONF_MAX_ = IDENT_CONF_HIGH,
} ident_conf_t;

/* Evidence codes: one bit each. Output names in ident.c; packs/intel rules
 * refer to them by name, so the order is part of the intel format. */
typedef enum {
    IDENT_EV_OUI = 0,          /* vendor from the MAC prefix */
    IDENT_EV_MAC_VM,           /* MAC prefix of a hypervisor */
    IDENT_EV_PRIVATE_MAC,      /* locally administered MAC */
    IDENT_EV_TTL64, IDENT_EV_TTL128, IDENT_EV_TTL255,
    IDENT_EV_RTT_POWERSAVE,    /* ping RTT says Wi-Fi power save (mobile device) */
    IDENT_EV_PING_NONE,        /* no echo reply */
    IDENT_EV_SYN,              /* SYN fingerprint matched (output as SYN_<OS>) */
    IDENT_EV_PTR,              /* reverse DNS name at the gateway */
    IDENT_EV_MDNS,             /* answered unicast mDNS */
    IDENT_EV_MDNS_TXT,         /* model or friendly name from an mDNS TXT record */
    IDENT_EV_SSDP,             /* answered unicast M-SEARCH */
    IDENT_EV_SSDP_XML,         /* UPnP device description fetched and parsed */
    IDENT_EV_NETBIOS,          /* NetBIOS node status name */
    IDENT_EV_PORTS_NONE,       /* no open port */
    IDENT_EV_PORTS_REFUSED,    /* closed ports actively refused (no stealth firewall) */
    IDENT_EV_PORT_SIG,         /* an open port matched a signature port */
    IDENT_EV_BANNER,           /* a banner matched a hint */
    IDENT_EV_HTTP,             /* an HTTP Server header or title matched a hint */
    IDENT_EV_API,              /* a device API answered (output as API_<ID>) */
    IDENT_EV_NAME_HINT,        /* a name (friendly, NetBIOS, PTR, mDNS) matched a hint */
    IDENT_EV_MODEL_HINT,       /* the model matched a hint */
    IDENT_EV_EUI64,            /* an IPv6 link-local address embeds a MAC */
    IDENT_EV_COUNT_
} ident_ev_t;

typedef enum {
    IDENT_FL_PRIVATE_MAC = 0,
    IDENT_FL_CLAIMED_ADDR_MISMATCH,   /* it advertised an address that isn't its own */
    IDENT_FL_BEHIND_BRIDGE,           /* behind_bridge_suspected: embedded MAC != source MAC */
    IDENT_FL_VM,
    IDENT_FL_BUDGET_EXHAUSTED,        /* the scan hit its packet or time budget */
    IDENT_FL_COUNT_
} ident_flag_t;

typedef enum {
    IDENT_STATE_NONE = 0,             /* no scan for this event */
    IDENT_STATE_PENDING,              /* queued or running */
    IDENT_STATE_DONE,
    IDENT_STATE_OFF,                  /* scan-back disabled */
    IDENT_STATE_NOT_LAN,              /* source not on our subnet */
    IDENT_STATE_NO_HANDSHAKE,         /* SYN probes only: never scanned (rule 10) */
    IDENT_STATE_BUSY,                 /* queue full */
    IDENT_STATE_MAC_CHANGED,          /* the IP now belongs to another MAC: nothing sent */
    IDENT_STATE_OFFLINE,              /* no ARP answer: its MAC could not be confirmed, nothing sent */
    IDENT_STATE_PASSIVE,              /* SYN probes only: classified from its MAC + SYN, nothing sent */
    IDENT_STATE_WAITING,              /* scan pending until the source goes quiet; MAC + SYN result meanwhile */
    IDENT_STATE_NO_IP,                /* ARP spoofer whose own IP is not confirmed yet; MAC-only result */
    IDENT_STATE_IP_CONFLICT,          /* its IP also answered from another MAC: nothing sent */
    IDENT_STATE_MAX_ = IDENT_STATE_IP_CONFLICT,
} ident_state_t;

typedef struct {
    uint8_t state;                    /* ident_state_t */
    uint8_t device_class;             /* ident_class_t */
    uint8_t os_class;                 /* ident_os_t */
    uint8_t confidence;               /* ident_conf_t */
    uint8_t syn_os;                   /* ident_os_t of the SYN fingerprint rule */
    uint32_t evidence;                /* 1 << ident_ev_t */
    uint16_t flags;                   /* 1 << ident_flag_t */
    char vendor[IDENT_VENDOR_MAX + 1];
    char model[IDENT_MODEL_MAX + 1];
    char friendly[IDENT_NAME_MAX + 1];
    char api[IDENT_API_MAX + 1];
    char syn_label[IDENT_LABEL_MAX + 1];
    uint8_t n_ports;                  /* ports tried */
    uint8_t n_open, n_refused, n_timeout;
    uint16_t open[IDENT_MAX_OPEN];
    uint8_t ping_sent, ping_replies;
    uint8_t ttl;                      /* of the echo replies */
    uint16_t rtt_min_ms, rtt_max_ms;
    uint32_t scanned_s;               /* uptime when the scan finished */
    uint16_t duration_ms;
    uint8_t packets;                  /* packets Moonstone sent */
    uint8_t scans;                    /* scans merged into this result */
} detect_ident_t;

const char *ident_class_name(uint8_t c);
const char *ident_os_name(uint8_t os);
const char *ident_conf_name(uint8_t c);
const char *ident_ev_name(uint8_t ev);
const char *ident_flag_name(uint8_t fl);
const char *ident_state_name(uint8_t st);

/** Index of name in the class / OS / evidence / flag list, or -1. */
int ident_class_from(const char *name);
int ident_os_from(const char *name);
int ident_ev_from(const char *name);

#ifdef __cplusplus
}
#endif
