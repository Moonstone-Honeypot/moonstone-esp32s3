#pragma once

/*
 * The scan-back engine (D-24, rule 10): one bounded, read-only scan of one
 * suspect. Private to hostid; runs on the scanback task (internal-RAM stack,
 * never touches flash).
 */

#include <stdbool.h>
#include <stdint.h>
#include "ident_core.h"
#include "intel.h"

typedef struct {
    uint8_t ip[4];                /* network order; already checked to be on our LAN */
    unsigned max_packets;         /* packets Moonstone may send */
    unsigned max_ms;              /* wall time */
    unsigned parallel;            /* TCP connects in flight */
} scanback_cfg_t;

/** Probe the suspect and fill obs (obs already holds MAC / SYN data). */
void scanback_run(const scanback_cfg_t *cfg, const intel_t *in, ident_obs_t *obs);
