#pragma once
/*
 * Home-mode login core (D-11), pure C, host-tested (test_auth).
 *
 * - The login token is the QR: 16 chars A-Z0-9 (~82 bits), single use. It
 *   only *redeems*: GET /<TOKEN> burns it, starts a session and the caller
 *   redirects to the dashboard. Nothing is ever served at the token URL.
 *   A token expires after AUTH_TOKEN_TTL_S; a new one replaces it.
 * - One session at a time (a new login ends the old one), idle timeout
 *   AUTH_SESSION_IDLE_S. auth_core_end_sessions() ends it (ARP spoof, D-10).
 * - The session id is 128 random bits as 32 lowercase hex chars (cookie).
 * - Tokens and session ids are compared in constant time.
 * - Times are uptime seconds (uint32, wrap-safe differences).
 *
 * Session binding: a session belongs to the IPv4
 * address and MAC it logged in from. auth_core_frame_mismatch() spots a
 * received frame that claims that address from another MAC (a relayed
 * frame of a man in the middle, or ARP poisoning us); the caller then
 * revokes: the session ends and the QR token is replaced (rescan).
 *
 * Not here yet: action tokens for "rescan to confirm" (D-11).
 * Not thread-safe: the caller locks.
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define AUTH_TOKEN_LEN        16
#define AUTH_SID_LEN          32
#define AUTH_TOKEN_TTL_S      (24u * 3600u)
#define AUTH_SESSION_IDLE_S   (15u * 60u)

/* Fills buf with len random bytes (esp_fill_random on the board). */
typedef void (*auth_rng_t)(void *buf, size_t len, void *ctx);

typedef struct {
    auth_rng_t rng;
    void *rng_ctx;
    char token[AUTH_TOKEN_LEN + 1];
    bool token_valid;
    uint32_t token_made_s;
    uint32_t token_gen;              /* bumps on every new token: redraw the QR */
    char sid[AUTH_SID_LEN + 1];
    bool sid_valid;
    uint32_t sid_seen_s;
} auth_core_t;

void auth_core_init(auth_core_t *a, auth_rng_t rng, void *rng_ctx);

/* The current login token (a new one if none or expired). false if the RNG
 * could not make one. gen (optional) changes whenever the token does. */
bool auth_core_token(auth_core_t *a, uint32_t now_s, char out[AUTH_TOKEN_LEN + 1], uint32_t *gen);

/* path is the request path as received ("/" + token, nothing else). On a
 * match: burns the token, mints the next one, starts a new session (ending
 * any other) and writes its id. false otherwise; nothing changes. */
bool auth_core_redeem(auth_core_t *a, const char *path, size_t path_len, uint32_t now_s,
                      char sid_out[AUTH_SID_LEN + 1]);

/* true if sid is the live session and not idle too long; refreshes it. */
bool auth_core_session(auth_core_t *a, const char *sid, size_t sid_len, uint32_t now_s);

void auth_core_end_sessions(auth_core_t *a);

/* End the session and void the token: the next auth_core_token() mints a
 * new one (gen changes, the QR is redrawn). */
void auth_core_revoke(auth_core_t *a);

#define AUTH_FRAME_PEEK 42   /* bytes of a frame the check needs: Ethernet + ARP */

/* frame: the start of a received Ethernet frame (len bytes, may be short).
 * true if it is IPv4 from ip (network order) with another Ethernet source
 * than mac, or ARP whose sender is ip with another MAC (in either field). */
bool auth_core_frame_mismatch(const uint8_t *frame, size_t len, uint32_t ip, const uint8_t mac[6]);
