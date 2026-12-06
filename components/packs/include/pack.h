#pragma once

/*
 * Compiled pack: the persona, its traps and the known-default credential
 * list, produced by tools/packc.py from packs/ (YAML) and parsed here at boot.
 * Pure C (host-tested and fuzzed): a malformed blob is rejected, never trusted.
 *
 * Blob layout (little endian):
 *   "MSPK"  u8 format (PACK_FORMAT)  u8 flags (0)  u16 payload_len
 *   payload = records, each: u8 tag, u16 len, len bytes of value
 * Top-level records are containers (persona, trap, cred) whose values are
 * records again. Unknown tags are skipped (newer packc, older firmware);
 * every known field is length- and range-checked against the limits below.
 * Tag numbers must match tools/packc.py.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PACK_FORMAT      1
#define PACK_HEADER_LEN  8

#define PACK_ID_MAX      32     /* trap / persona ids */
#define PACK_STR_MAX     64     /* prompts, hostname template, vendor class */
#define PACK_BANNER_MAX  256
#define PACK_NEG_MAX     64     /* negotiation bytes */
#define PACK_CRED_MAX    32     /* known-default user / password */
#define PACK_MAX_TRAPS   8
#define PACK_MAX_PORTS   4
#define PACK_MAX_CREDS   64

/* Container tags */
enum { PT_PERSONA = 0x01, PT_TRAP = 0x02, PT_CRED = 0x03 };
/* Persona fields */
enum {
    PF_ID = 0x10, PF_HOSTNAME = 0x11, PF_DHCP_VENDOR = 0x12, PF_DEVICE_TYPE = 0x13,
    PF_CONNECT_DELAY = 0x14, PF_JITTER = 0x15, PF_NTP_HOST = 0x16, PF_NTP_EVERY = 0x17,
};
/* Trap fields */
enum {
    TF_ID = 0x20, TF_ENGINE = 0x21, TF_PORT = 0x22, TF_MAX_BYTES = 0x23, TF_IDLE_MS = 0x24,
    TF_DEADLINE_MS = 0x25, TF_MAX_ATTEMPTS = 0x26, TF_NEGOTIATION = 0x27, TF_BANNER = 0x28,
    TF_LOGIN = 0x29, TF_PASSWORD = 0x2A, TF_FAILURE = 0x2B, TF_FAILURE_DELAY = 0x2C,
    TF_SEV_HANDSHAKE = 0x2D, TF_SEV_LOGIN = 0x2E, TF_CREDENTIALS = 0x2F,
};
/* Credential fields */
enum { CF_ID = 0x30, CF_USER = 0x31, CF_PASS = 0x32 };
/* Trap fields, continued */
enum {
    TF_SERVICE = 0x40,
    TF_HTTP_SERVER = 0x41, TF_HTTP_AUTH = 0x42, TF_HTTP_REALM = 0x43, TF_HTTP_PAGE = 0x44,
    TF_HTTP_USER_FIELD = 0x45, TF_HTTP_PASS_FIELD = 0x46, TF_HTTP_ERROR = 0x47,
    TF_RTSP_PUBLIC = 0x48, TF_ADB_AUTH = 0x49, TF_ADB_RESPONSES = 0x4A, TF_ADB_NOT_FOUND = 0x4B,
};

#define PACK_PUBLIC_MAX 128     /* RTSP "Public:" method list */
#define PACK_ADB_CMD_MAX 64     /* canned shell answer: command text */
#define PACK_ADB_OUT_MAX 1024   /* canned shell answer: output */
#define PACK_ADB_MAX_RESPONSES 64

#define PACK_HTTP_PAGE_MAX 4096 /* login page HTML (points into the blob) */
#define PACK_FIELD_MAX     32   /* form field names */

typedef enum { PACK_HTTP_AUTH_FORM = 1, PACK_HTTP_AUTH_BASIC = 2, PACK_HTTP_AUTH_DIGEST = 3 } pack_http_auth_t;

#define PACK_SERVICE_MAX 11     /* short protocol name, e.g. "telnet", "ssh" */

typedef enum {
    PACK_ENGINE_LINE_LOGIN = 1,
    PACK_ENGINE_BANNER     = 2,
    PACK_ENGINE_HTTP_LOGIN = 3,
    PACK_ENGINE_ADB_CNXN   = 4,
    PACK_ENGINE_RTSP       = 5,
    PACK_ENGINE_SSH_BANNER = 6,
    PACK_ENGINE_SSH_LOGIN  = 7,
    PACK_ENGINE_MAX_       = 7,
} pack_engine_t;

typedef enum { PACK_SEV_LOW = 1, PACK_SEV_MEDIUM = 2, PACK_SEV_HIGH = 3 } pack_severity_t;
typedef enum { PACK_CREDS_IGNORE = 0, PACK_CREDS_CLASSIFY = 1 } pack_creds_mode_t;

typedef struct {
    uint16_t min, max;
} pack_range_t;

typedef struct {
    char id[PACK_ID_MAX + 1];
    char hostname[PACK_STR_MAX + 1];       /* template, e.g. "android-{rand4hex}" */
    char dhcp_vendor_class[PACK_STR_MAX + 1];
    char device_type[PACK_ID_MAX + 1];     /* fixed text for voice templates */
    pack_range_t connect_delay_ms;
    pack_range_t response_jitter_ms;
    char ntp_host[PACK_STR_MAX + 1];       /* the persona's NTP server (DNS name), or "" */
    pack_range_t ntp_every_min;            /* sync interval range, minutes (15..1440) */
} pack_persona_t;

typedef struct {
    char id[PACK_ID_MAX + 1];
    uint8_t engine;                        /* pack_engine_t */
    char service[PACK_SERVICE_MAX + 1];    /* "telnet", "ssh", ... */
    uint8_t n_ports;
    uint16_t ports[PACK_MAX_PORTS];
    uint16_t max_bytes;
    uint16_t idle_timeout_ms;
    uint16_t session_deadline_ms;
    uint8_t max_attempts;
    uint8_t negotiation_len;
    uint8_t negotiation[PACK_NEG_MAX];
    char banner[PACK_BANNER_MAX + 1];
    char login[PACK_STR_MAX + 1];          /* may contain "{hostname}" */
    char password[PACK_STR_MAX + 1];
    char failure[PACK_STR_MAX + 1];
    pack_range_t failure_delay_ms;
    uint8_t sev_handshake;                 /* pack_severity_t */
    uint8_t sev_login;
    uint8_t credentials;                   /* pack_creds_mode_t */
    /* http-login only */
    uint8_t http_auth;                     /* pack_http_auth_t */
    char http_server[PACK_STR_MAX + 1];    /* Server: header, e.g. "lighttpd/1.4.59" */
    char http_realm[PACK_STR_MAX + 1];     /* Basic auth realm */
    char http_user_field[PACK_FIELD_MAX + 1];
    char http_pass_field[PACK_FIELD_MAX + 1];
    char http_error[PACK_STR_MAX + 1];     /* replaces {error} after a failed login */
    const char *http_page;                 /* NOT NUL-terminated; points into the blob */
    uint16_t http_page_len;
    /* rtsp only (also uses http_server, http_realm, http_auth) */
    char rtsp_public[PACK_PUBLIC_MAX + 1];
    /* adb-cnxn only (banner = the device banner) */
    uint8_t adb_auth;                      /* 1 none, 2 token (adb_auth_mode_t) */
    /* Canned shell answers, kept in the blob: repeated
     *   u8 cmd_len, cmd, u16 out_len (LE), out, u8 exit_code
     * cmd 1..PACK_ADB_CMD_MAX printable; out 0..PACK_ADB_OUT_MAX, no NUL.
     * Validated by the parser; walk with pack_adb_response(). */
    const uint8_t *adb_responses;
    uint16_t adb_responses_len;
    uint8_t adb_n_responses;
    char adb_not_found[PACK_STR_MAX + 1];  /* "/system/bin/sh: {cmd}: not found\n" */
} pack_trap_t;

typedef struct {
    uint16_t id;                           /* KD-0001 -> 1 */
    char user[PACK_CRED_MAX + 1];
    char pass[PACK_CRED_MAX + 1];
} pack_cred_t;

typedef struct {
    pack_persona_t persona;
    uint8_t n_traps;
    uint8_t n_creds;
    pack_trap_t traps[PACK_MAX_TRAPS];
    pack_cred_t creds[PACK_MAX_CREDS];
} pack_t;

typedef enum {
    PACK_OK = 0,
    PACK_ERR_ARG = -1,
    PACK_ERR_HEADER = -2,        /* magic, format or length */
    PACK_ERR_TRUNCATED = -3,     /* a record runs past its container */
    PACK_ERR_FIELD = -4,         /* a field has a bad length or value */
    PACK_ERR_LIMIT = -5,         /* too many traps / ports / creds */
    PACK_ERR_MISSING = -6,       /* required field or record absent */
} pack_err_t;

/** Parse and validate a blob into *out (fully overwritten). PACK_OK or an error. */
pack_err_t pack_parse(const uint8_t *blob, size_t len, pack_t *out);

const char *pack_strerror(pack_err_t err);

/**
 * Classify a login attempt against the known-default list. Returns the
 * known-default id (>0) or 0 for unknown. Only compares: the caller wipes the
 * password right after.
 */
uint16_t pack_classify(const pack_t *p, const char *user, size_t user_len,
                       const char *pass, size_t pass_len);

/**
 * Expand the persona hostname template: "{rand4hex}" becomes unit_id as four
 * lower-case hex digits. False (and "") if the result does not fit.
 */
bool pack_hostname(const pack_persona_t *persona, uint16_t unit_id, char *out, size_t cap);

/**
 * Copy a prompt template, replacing "{hostname}" with `hostname` (our own
 * value, never attacker text). False (and "") if the result does not fit.
 */
bool pack_expand(const char *tpl, const char *hostname, char *out, size_t cap);

/** i-th canned adb answer of a trap (validated at parse). False past the end. */
bool pack_adb_response(const pack_trap_t *t, uint8_t i, const char **cmd, size_t *cmd_len,
                       const char **out, size_t *out_len, uint8_t *exit_code);

/** Trap with this id, or NULL. */
const pack_trap_t *pack_find_trap(const pack_t *p, const char *id);

#ifdef __cplusplus
}
#endif
