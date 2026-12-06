#pragma once

/*
 * Passive TCP SYN fingerprint (p0f-style, much simpler): what a host's own
 * SYN to a decoy port says about its operating system. Nothing is sent.
 * Pure C, host-tested and fuzzed (the SYN is attacker-controlled).
 *
 * Signature text: "ttl=64/64 win=64240 df mss=1460 ws=7 opts=M,S,T,N,W"
 *   ttl     observed / initial guess (32, 64, 128, 255; same subnet = no hops)
 *   opts    option layout: M mss, N nop, W window scale, S sack-ok,
 *           T timestamps, E end, ?<kind> anything else
 * The OS label comes from rules in packs/intel/tcpsig.yaml (first match).
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "intel.h"

#ifdef __cplusplus
extern "C" {
#endif

#define TCPFP_OPTS_MAX   40
#define TCPFP_SIG_MAX    95
#define TCPFP_LAYOUT_MAX 40

typedef struct {
    uint8_t ttl;                  /* IP TTL as received */
    bool df;                      /* IP don't-fragment */
    uint16_t win;                 /* TCP window, host order */
    uint8_t optlen;
    uint8_t opts[TCPFP_OPTS_MAX]; /* raw TCP options */
} tcpfp_raw_t;

typedef struct {
    uint8_t ittl;                 /* initial TTL guess */
    uint16_t mss;                 /* 0 = absent */
    int8_t ws;                    /* -1 = absent */
    char layout[TCPFP_LAYOUT_MAX + 1];   /* "M,S,T,N,W" ("" = no options) */
    char sig[TCPFP_SIG_MAX + 1];         /* full signature text */
} tcpfp_t;

/** Initial TTL guess: the next of 32, 64, 128, 255 at or above ttl. */
uint8_t tcpfp_ittl(uint8_t ttl);

/** Decode the options and build the signature. Malformed options end the layout with "!". */
void tcpfp_describe(const tcpfp_raw_t *raw, tcpfp_t *out);

/** The first matching intel rule (label + OS class), or NULL. */
const intel_tcpsig_t *tcpfp_classify(const tcpfp_t *fp, uint16_t win, const intel_t *intel);

#ifdef __cplusplus
}
#endif
