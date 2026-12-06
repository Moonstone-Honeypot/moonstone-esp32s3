#pragma once

/*
 * HTTP/RTSP Digest authentication (RFC 2617 / RFC 7616 with MD5): parse an
 * "Authorization: Digest ..." header and check whether a candidate password
 * produces the client's response. Used to classify camera logins against the
 * known-default list without the password ever being sent or stored.
 * Pure C (host-tested, fuzzed). MD5 here only recomputes what a client sent;
 * it protects nothing.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint32_t a, b, c, d;
    uint64_t len;
    uint8_t buf[64];
} md5_ctx_t;

void md5_init(md5_ctx_t *c);
void md5_update(md5_ctx_t *c, const void *data, size_t n);
void md5_final(md5_ctx_t *c, uint8_t out[16]);

typedef struct {
    const char *username; size_t username_len;
    const char *realm;    size_t realm_len;
    const char *nonce;    size_t nonce_len;
    const char *uri;      size_t uri_len;
    const char *response; size_t response_len;
    const char *qop;      size_t qop_len;      /* "auth" or absent */
    const char *nc;       size_t nc_len;
    const char *cnonce;   size_t cnonce_len;
} digest_auth_t;

/** Parse "Digest k=v, k=\"v\", ...". All pointers into auth. False if not Digest or no username/response. */
bool digest_parse(const char *auth, size_t len, digest_auth_t *out);

/**
 * True if `password` yields d->response for this request method:
 *   HA1 = MD5(user:realm:pass), HA2 = MD5(method:uri)
 *   response = MD5(HA1:nonce:HA2)                      (no qop)
 *            = MD5(HA1:nonce:nc:cnonce:qop:HA2)        (qop=auth)
 * `realm` and `nonce` are OURS (what we challenged with), not the client's.
 */
bool digest_check(const digest_auth_t *d, const char *method, size_t method_len,
                  const char *realm, const char *nonce, const char *password, size_t password_len);

#ifdef __cplusplus
}
#endif
