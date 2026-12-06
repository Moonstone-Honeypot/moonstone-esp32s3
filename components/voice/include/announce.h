#pragma once
/*
 * Alarm sentences (D-19, rule 8). Pure C, host-tested.
 *
 * The sentence is built here from fixed text (packs/voice/announcements.yaml,
 * compiled by tools/voicegen.py) and typed values only. Nothing in these
 * inputs is text a device sent: the service is matched against Moonstone's
 * own table (the pack's service id selects a spoken name), the device class
 * is an index into Moonstone's table, the vendor is spoken only if it
 * matches Moonstone's vendor table exactly, the address and count are
 * numbers.
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    ANNOUNCE_LOGIN = 0,          /* order = kinds in tools/voicegen.py */
    ANNOUNCE_SCAN,
    ANNOUNCE_ARP_SPOOF,
    ANNOUNCE_IDENTIFIED,         /* scan-back update after an alarm (no beep) */
    ANNOUNCE_SESSION_SPOOF,      /* another MAC claimed the dashboard session's device (D-11) */
    ANNOUNCE_TEST,               /* the dashboard's "Test alarm" (owner settings, S4) */
} announce_kind_t;

#define ANNOUNCE_SERVICE_ID_MAX 15
#define ANNOUNCE_VENDOR_ID_MAX  32       /* = IDENT_VENDOR_MAX */
#define ANNOUNCE_TEXT_MAX       200
#define ANNOUNCE_SUFFIX_MAX     60       /* tools/voicegen.py SUFFIX_MAX */

typedef struct {
    uint8_t kind;                                /* announce_kind_t */
    char service[ANNOUNCE_SERVICE_ID_MAX + 1];   /* pack service id ("telnet"), or "" */
    bool has_ip;
    uint8_t ip[4];                               /* IPv4, network order */
    int8_t device_class;                         /* ident_class_t, or -1 when not known well enough */
    char vendor[ANNOUNCE_VENDOR_ID_MAX + 1];     /* scan-back's vendor name, or "" (matched, never spoken as is) */
    uint32_t count;
} announce_vars_t;

/**
 * Write the sentence for v into out (NUL-terminated). Returns its length,
 * or 0 when nothing fits, v is invalid or there is no sentence for it (an
 * update with no device type; out is then "").
 */
size_t announce_build(const announce_vars_t *v, char *out, size_t cap);

/** The fixed sentence spoken after every announcement, or NULL. */
const char *announce_suffix(void);

/** n (0..999999) in English words, e.g. "two hundred fifty four". Returns length, 0 if it doesn't fit. */
size_t announce_number_words(uint32_t n, char *out, size_t cap);

#ifdef __cplusplus
}
#endif
