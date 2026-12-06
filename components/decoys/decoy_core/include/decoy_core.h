#pragma once

/*
 * Decoy TCP listener framework.
 *
 * Architecture: ONE acceptor task select()s over every decoy listening
 * socket. Each completed handshake is reported to detect immediately (that
 * alone is a detection), then checked against the session caps:
 *   - global: DECOY_MAX_SESSIONS concurrent sessions
 *   - per source: DECOY_MAX_PER_SOURCE concurrent sessions per IP
 * Connections over a cap are reset at once. Admitted ones are handed to a
 * fixed pool of DECOY_MAX_SESSIONS worker tasks created at start-up, so an
 * attacker can never make us allocate tasks or stacks.
 *
 * Service handlers never see the socket. They talk through decoy_recv /
 * decoy_send, which enforce the idle timeout, the hard session deadline and
 * the per-session byte cap, and the core always closes the socket.
 * Addresses are carried as moonstone_addr_t so IPv6 listeners can be added
 * without touching handlers.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "detect_core.h"
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

#define DECOY_MAX_SERVICES    8
/* nmap -sV holds one connection per decoy port at once, and path brute
 * forcers (nmap rtsp-url-brute) open ~10 in parallel to one port; a cap
 * below that shows as resets ("tcpwrapped", "errors"), which a real device
 * wouldn't give. Two slots always stay free for other sources. Worker
 * stacks are in PSRAM; lwIP sockets: CONFIG_LWIP_MAX_SOCKETS covers these. */
#define DECOY_MAX_SESSIONS    12
#define DECOY_MAX_PER_SOURCE  (DECOY_MAX_SESSIONS - 2)

typedef struct decoy_session decoy_session_t;

/** Session handler. Return to end the session; never close anything. */
typedef void (*decoy_handler_t)(decoy_session_t *s, void *ctx);

typedef struct {
    uint16_t port;
    const char *service;          /* short static name, e.g. "telnet" */
    const char *trap_id;          /* pack trap id (static), e.g. "telnet-busybox" */
    uint8_t sev_handshake;        /* DETECT_SEV_* for a completed handshake */
    uint8_t sev_login;            /* DETECT_SEV_* for a login attempt */
    decoy_handler_t handler;      /* NULL = report the handshake and close */
    void *ctx;
    uint32_t idle_timeout_ms;     /* max wait for each decoy_recv */
    uint32_t session_limit_ms;    /* hard wall-clock limit per session */
    size_t max_rx_bytes;          /* total bytes accepted from the peer */
} decoy_service_t;

/** Register a service (copied). Only before decoy_core_start(). */
esp_err_t decoy_core_register(const decoy_service_t *svc);

/** Open all listeners and start the acceptor and worker tasks. */
esp_err_t decoy_core_start(void);

/**
 * Per-unit timing (persona "timing"), so two units never answer alike:
 *   connect delay: pause before a session's first byte
 *   response jitter: pause before the first byte of each answer to a request
 * Each unit takes a stable point inside each range (from `unit_seed`), plus a
 * little randomness per session/answer. Ranges in ms; {0,0} = none.
 * Call before decoy_core_start(). Never extends a session past its deadline.
 */
void decoy_core_set_timing(uint16_t connect_min, uint16_t connect_max,
                           uint16_t jitter_min, uint16_t jitter_max, uint32_t unit_seed);

/** Ports actually listening. Returns the count written to out. */
size_t decoy_core_ports(uint16_t *out, size_t max);

/** Decoy sessions currently open from peer (hostid: wait for quiet before a scan-back). */
size_t decoy_core_sessions_from(const moonstone_addr_t *peer);

/**
 * Tap on every received Ethernet frame (p->payload = Ethernet header,
 * ethertype in host order). Runs in the lwIP thread for every frame: it must
 * be fast, never block, and never modify or free p. Set once at start-up.
 */
struct pbuf;
typedef void (*decoy_eth_tap_t)(struct pbuf *p, uint16_t ethertype);
void decoy_core_set_eth_tap(decoy_eth_tap_t tap);

/** A second tap with the same contract, for the owner-session check (auth). */
void decoy_core_set_owner_tap(decoy_eth_tap_t tap);

/** The session's peer address. */
void decoy_session_peer(const decoy_session_t *s, moonstone_addr_t *out);

/** What a SYN to a decoy port looked like (for passive OS fingerprinting). */
#define DECOY_SYN_OPTS_MAX 40
typedef struct {
    uint8_t ttl;                  /* IPv4 TTL as received (0 = unknown) */
    bool df;
    uint16_t win;                 /* host order */
    uint8_t optlen;
    uint8_t opts[DECOY_SYN_OPTS_MAX];
} decoy_syn_info_t;

/**
 * Called from the decoy detection task (not the lwIP thread) for each new
 * SYN to a decoy port (retransmits excluded). Must not block for long.
 * Set once at start-up.
 */
typedef void (*decoy_syn_cb_t)(const moonstone_addr_t *peer, uint16_t port, const decoy_syn_info_t *syn);
void decoy_core_set_syn_cb(decoy_syn_cb_t cb);

/* ---- for handlers ------------------------------------------------------ */

/**
 * Receive up to cap bytes. Returns >0 bytes read, or 0 when the session must
 * end: peer closed, idle timeout, deadline reached, byte cap reached, error.
 */
size_t decoy_recv(decoy_session_t *s, uint8_t *buf, size_t cap);

/** Send all of buf. False if the session must end. */
bool decoy_send(decoy_session_t *s, const void *buf, size_t len);

/** Sleep, but never past the session deadline. False if the deadline hit. */
bool decoy_sleep(decoy_session_t *s, uint32_t ms);

/**
 * Report a login attempt. Username bytes are untrusted. `cred` is the
 * password's classification (DETECT_CRED_*): never pass the password.
 */
void decoy_report_login(decoy_session_t *s, const char *username, size_t len, uint16_t cred);

/** Report what the client announced (banner traps; untrusted bytes). */
void decoy_report_client(decoy_session_t *s, const char *hello, size_t len);

#ifdef __cplusplus
}
#endif
