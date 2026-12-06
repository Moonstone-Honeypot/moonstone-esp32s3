#pragma once

/*
 * Bounded parsers for what a suspect returns to scan-back's read-only HTTP
 * GETs (D-24): the response head, chunked bodies, an HTML <title>, one XML
 * element or attribute, one JSON value by dotted path, and the LOCATION URL
 * rule. Everything is untrusted: pure C, no allocation, no recursion deeper
 * than WEB_JSON_DEPTH, host-tested and fuzzed. Extracted strings are reduced
 * to printable ASCII, whitespace-collapsed and NUL-terminated.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define WEB_SERVER_MAX  64
#define WEB_JSON_DEPTH  16
#define WEB_PATH_MAX    128     /* LOCATION path limit (D-24) */

typedef struct {
    int status;                         /* 200, 404, ... */
    char server[WEB_SERVER_MAX + 1];    /* Server header, "" if none */
    size_t body_off, body_len;          /* body within the buffer (dechunked in place) */
} web_resp_t;

/**
 * Parse an HTTP/1.x response held in buf[0..len) (possibly cut short at the
 * size cap). False if the status line or header block is malformed or
 * incomplete. A chunked body is decoded in place (up to the first malformed
 * or missing chunk); a Content-Length shorter than what arrived trims it.
 */
bool web_parse_response(uint8_t *buf, size_t len, web_resp_t *out);

/** Text of the first <title> (case-insensitive), entities decoded. False if none or empty. */
bool web_html_title(const uint8_t *body, size_t len, char *out, size_t cap);

/**
 * XML: "tag" -> text of the first element named tag (namespace prefix
 * ignored); "tag@attr" -> that attribute of the first such element.
 * Entities decoded. False if absent or empty.
 */
bool web_xml_value(const uint8_t *body, size_t len, const char *key, char *out, size_t cap);

/**
 * JSON: value at a dotted path of object keys ("device.modelName"). Strings,
 * numbers and booleans are returned as text; objects, arrays and null are
 * not values. False if absent, empty or malformed on the way.
 */
bool web_json_value(const uint8_t *body, size_t len, const char *path, char *out, size_t cap);

/**
 * The LOCATION rule (D-24): true only for "http://A.B.C.D[:port]/path" whose
 * address equals ip (network order), port 1..65535 (default 80) and path of
 * at most WEB_PATH_MAX printable, space-free chars. port and path out. Any
 * other URL (other host, a name, https, junk) is false: don't fetch, flag
 * claimed_addr_mismatch if it names another address.
 */
bool web_location_ok(const char *url, const uint8_t ip[4], uint16_t *port, char *path, size_t cap);

/** True if url is "http(s)://" + an address or name that is not ip (a claimed address). */
bool web_location_other_host(const char *url, const uint8_t ip[4]);

#ifdef __cplusplus
}
#endif
