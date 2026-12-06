#pragma once

/*
 * Minimal request parsing for HTTP/1.x and RTSP/1.0 (same shape: request
 * line, headers, optional Content-Length body), shared by the http-login and
 * rtsp traps. Pure C, no allocation, no I/O: host-tested and fuzzed. Every
 * input byte is hostile; all results point into the caller's buffer and are
 * length-bounded.
 */

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HTTP_HDR_MAX   2048   /* request line + headers, incl. the blank line */
#define HTTP_BODY_MAX  512    /* form body accepted */
#define HTTP_CRED_MAX  64     /* decoded username / password kept */

typedef enum { HTTP_M_GET, HTTP_M_HEAD, HTTP_M_POST, HTTP_M_OTHER } http_method_t;

typedef enum {
    HTTP_PARSE_INCOMPLETE = 0,   /* need more bytes */
    HTTP_PARSE_OK = 1,
    HTTP_PARSE_BAD = -1,         /* malformed, or over a size cap */
} http_parse_t;

typedef struct {
    http_method_t method;        /* HTTP methods; RTSP requests are HTTP_M_OTHER */
    const char *method_str;      /* the method token as sent */
    size_t method_len;
    const char *line;            /* request line, without CR LF */
    size_t line_len;
    const char *path;
    size_t path_len;
    const char *auth;            /* Authorization header value, or NULL */
    size_t auth_len;
    bool form;                   /* Content-Type is application/x-www-form-urlencoded */
    const char *body;            /* exactly Content-Length bytes, or NULL */
    size_t body_len;
    const char *cookie;          /* Cookie header value (the last one), or NULL */
    size_t cookie_len;
    const char *cseq;            /* CSeq header value (RTSP), or NULL */
    size_t cseq_len;
    size_t total_len;            /* bytes this request used: headers + body */
} http_req_t;

/**
 * Parse one request from buf[0..len). HTTP_PARSE_INCOMPLETE until the header
 * block (and a Content-Length body, if any) is complete. BAD on a malformed
 * request line, headers over HTTP_HDR_MAX, or a body over HTTP_BODY_MAX.
 */
http_parse_t http_parse(const char *buf, size_t len, http_req_t *out);

/** Same, for RTSP/1.x requests ("DESCRIBE rtsp://... RTSP/1.0"). */
http_parse_t rtsp_parse(const char *buf, size_t len, http_req_t *out);

/**
 * Decode "Basic <base64(user:pass)>". Writes NUL-terminated, truncated to
 * HTTP_CRED_MAX; *_len are the bytes written. False if not Basic or malformed.
 */
bool http_basic_decode(const char *auth, size_t auth_len,
                       char user[HTTP_CRED_MAX + 1], size_t *user_len,
                       char pass[HTTP_CRED_MAX + 1], size_t *pass_len);

/**
 * Find form field `name` in an urlencoded body and URL-decode its value
 * (%XX, '+'), NUL-terminated and truncated to HTTP_CRED_MAX. False if absent.
 */
bool http_form_field(const char *body, size_t body_len, const char *name,
                     char out[HTTP_CRED_MAX + 1], size_t *out_len);

/**
 * Find cookie `name` (exact, case-sensitive) in a Cookie header value
 * ("a=1; b=2"). *val points into cookie, not NUL-terminated, may be empty.
 */
bool http_cookie_get(const char *cookie, size_t cookie_len, const char *name,
                     const char **val, size_t *val_len);

#ifdef __cplusplus
}
#endif
