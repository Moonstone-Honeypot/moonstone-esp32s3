#pragma once

/*
 * Wire formats for scan-back's UDP/ICMP questions to the suspect (D-24):
 * unicast mDNS, SSDP M-SEARCH, NetBIOS node status, ICMP echo, and reverse
 * DNS at the gateway. Every answer is untrusted (the suspect can send
 * anything): pure C, bounded, host-tested and fuzzed. Output strings are
 * reduced to printable ASCII and NUL-terminated.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define LAN_NAME_MAX      48      /* mDNS host name, model, friendly name */
#define LAN_SERVICE_MAX   32      /* "_googlecast._tcp" */
#define LAN_MAX_SERVICES  8
#define LAN_INSTANCE_MAX  96      /* "Living Room._googlecast._tcp.local" */
#define LAN_MAX_INSTANCES 4
#define LAN_SSDP_MAX      96      /* SERVER header */
#define LAN_SSDP_TYPE_MAX 64      /* ST header */
#define LAN_URL_MAX       200     /* LOCATION header */
#define LAN_DNS_NAME_MAX  63
#define LAN_NETBIOS_MAX   15

/** Copy len untrusted bytes keeping printable ASCII ('?' otherwise); always NUL-terminates. */
void lan_text(char *dst, size_t cap, const uint8_t *src, size_t len);

/* ---- reverse DNS (PTR) via the gateway's DNS ---------------------------------- */

/** "d.c.b.a.in-addr.arpa" for ip; 0 if cap is too small. */
size_t lan_reverse_name(const uint8_t ip[4], char *out, size_t cap);

/** Build a PTR query for ip (RD set). Returns its length, 0 if cap is too small. */
size_t lan_ptr_query(const uint8_t ip[4], uint16_t id, uint8_t *buf, size_t cap);

/**
 * Parse the answer to lan_ptr_query(ip, id): true and the PTR target in name
 * (sanitised, truncated to cap) if the response matches id and question and
 * holds a PTR record for it. False for NXDOMAIN, errors and anything else.
 */
bool lan_parse_ptr(const uint8_t *p, size_t len, uint16_t id, const uint8_t ip[4], char *name, size_t cap);

/* ---- unicast mDNS ------------------------------------------------------------- */

/**
 * Build a DNS query (no RD) with up to 4 questions: names[i] ("a.b.local",
 * dotted; labels over 63 bytes make it fail) and types[i]. Returns its
 * length, 0 on error.
 */
size_t lan_dns_query(uint16_t id, const char *const *names, const uint16_t *types, size_t n, uint8_t *buf,
                     size_t cap);

#define LAN_TYPE_A    1
#define LAN_TYPE_PTR  12
#define LAN_TYPE_TXT  16
#define LAN_TYPE_AAAA 28
#define LAN_TYPE_SRV  33

/** What the suspect's mDNS answers said; filled across several responses. */
typedef struct {
    char hostname[LAN_NAME_MAX + 1];      /* reverse PTR target, else SRV target / own A owner ("x.local") */
    char model[LAN_NAME_MAX + 1];         /* TXT md= / model= / am= / rpMd= / usb_MDL= / ty= / product= */
    char friendly[LAN_NAME_MAX + 1];      /* TXT fn= */
    uint8_t n_services;
    char services[LAN_MAX_SERVICES][LAN_SERVICE_MAX + 1];      /* "_googlecast._tcp" */
    uint8_t n_instances;
    char instances[LAN_MAX_INSTANCES][LAN_INSTANCE_MAX + 1];   /* full instance names */
    bool instance_txt[LAN_MAX_INSTANCES];                      /* its TXT record was seen */
    bool a_own;                           /* an A record with the sender's own address */
    bool a_other;                         /* an A record with another address (claimed) */
    bool eui64;                           /* a link-local AAAA embeds a MAC: eui64_mac */
    uint8_t eui64_mac[6];                 /* transient: compared, then discarded */
} lan_mdns_t;

void lan_mdns_init(lan_mdns_t *m);

/**
 * Merge one mDNS response (UDP payload) into m. id must match the query's
 * (legacy unicast echoes it). src_ip (network order) is the sender. False if
 * it is not a matching response; truncated packets yield what was parsed
 * before the cut. Compression pointers must point backwards (no loops).
 */
bool lan_parse_mdns(const uint8_t *p, size_t len, uint16_t id, const uint8_t src_ip[4], lan_mdns_t *m);

/* ---- SSDP ----------------------------------------------------------------------- */

/** The unicast M-SEARCH (ST ssdp:all) sent to ip:1900. Returns its length, 0 if cap is too small. */
size_t lan_ssdp_msearch(const uint8_t ip[4], uint8_t *buf, size_t cap);

typedef struct {
    char server[LAN_SSDP_MAX + 1];
    char st[LAN_SSDP_TYPE_MAX + 1];
    char location[LAN_URL_MAX + 1];       /* "" if absent or too long */
} lan_ssdp_t;

/** Parse an M-SEARCH response ("HTTP/1.1 200"). False if it isn't one or holds nothing. */
bool lan_parse_ssdp(const uint8_t *p, size_t len, lan_ssdp_t *out);

/* ---- NetBIOS node status ------------------------------------------------------------ */

/** NBSTAT query for "*" (UDP 137). Returns its length, 0 if cap is too small. */
size_t lan_nbstat_query(uint16_t id, uint8_t *buf, size_t cap);

/**
 * Parse an NBSTAT response: the first unique workstation name (suffix 0x00),
 * trimmed. The MAC address in the response is never read. False otherwise.
 */
bool lan_parse_nbstat(const uint8_t *p, size_t len, uint16_t id, char *name, size_t cap);

/* ---- ICMP echo ---------------------------------------------------------------------- */

#define LAN_ICMP_ECHO_LEN 24

/** An ICMP echo request (type 8) with id/seq and a fixed 16-byte payload. */
size_t lan_icmp_echo(uint16_t id, uint16_t seq, uint8_t *buf, size_t cap);

/**
 * Parse what a raw ICMP socket returns (IPv4 header + ICMP): true for an echo
 * reply with this id from src (network order); seq and the IP TTL out.
 */
bool lan_parse_icmp_reply(const uint8_t *p, size_t len, uint16_t id, const uint8_t src[4], uint16_t *seq,
                          uint8_t *ttl);

#ifdef __cplusplus
}
#endif
