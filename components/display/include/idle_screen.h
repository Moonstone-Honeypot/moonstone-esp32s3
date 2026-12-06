#pragma once
/*
 * Idle screen policy (D-18): what the e-paper shows and how it refreshes.
 * Pure C, host-tested; display.c draws, main.c feeds it.
 *
 *          MOONSTONE                brand, large, centred
 *         DEC 05 15:07              time, small (partial refresh every minute)
 *   [ QR ]                          dashboard URL (later: login token, D-11)
 *   * ALL QUIET  |  ! ALERT 15:07   status (alert: time of the last alarm)
 *   192.168.1.97
 *
 * Full refresh: first draw, IP or status change, and nightly after
 * IDLE_NIGHT_HOUR local time (clears ghosting; also clears the alert).
 * Partial refresh: only the time line, when a new minute starts.
 */
#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define IDLE_NIGHT_HOUR  3      /* local hour of the nightly full refresh */
#define IDLE_SLOT_MIN    1      /* time line granularity (partial refresh), minutes */
#define IDLE_TEXT_MAX    16

typedef struct {
    int year, mon, mday, hour, min;     /* mon 1..12 */
} idle_time_t;

typedef struct {
    uint32_t ip;                        /* IPv4, network order; 0 = not connected */
    bool clock_set;
    idle_time_t now;                    /* local time, valid if clock_set */
    bool alert;                         /* an alarm since the last clear */
    bool alert_time_set;
    idle_time_t alert_at;               /* local time of that alarm, if alert_time_set */
    uint32_t qr_gen;                    /* login token generation: a change redraws the QR */
} idle_input_t;

typedef struct {
    char header[IDLE_TEXT_MAX];         /* "DEC 05 15:07" or "--:--" (below MOONSTONE) */
    char status[IDLE_TEXT_MAX];         /* "* ALL QUIET", "! ALERT 15:07", "! ALERT" */
    bool alert;                         /* draw the status inverted */
    char ip[IDLE_TEXT_MAX];             /* "192.168.1.97" */
} idle_screen_t;

typedef enum { IDLE_NONE = 0, IDLE_PARTIAL, IDLE_FULL } idle_action_t;

typedef struct {
    bool drawn;
    idle_screen_t shown;
    uint32_t shown_ip;
    uint32_t shown_qr_gen;
    long night_key;                     /* day number of the last nightly boundary handled */
    long slot_key;                      /* 5-minute slot the header shows */
} idle_state_t;

/**
 * Decide the next screen. st is updated as if the action succeeded: call
 * on a copy and keep it only once the panel was drawn. *nightly is set when
 * this is the nightly full refresh: the caller forgets the alert (the
 * returned screen already shows ALL QUIET).
 */
idle_action_t idle_plan(idle_state_t *st, const idle_input_t *in, idle_screen_t *out, bool *nightly);

#ifdef __cplusplus
}
#endif
