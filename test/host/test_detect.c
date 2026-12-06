/* Unit tests for the detection ring buffer and dedupe (detect_core.c). */
#include <stdio.h>
#include <string.h>
#include "detect_core.h"

#define H(P_, S_) (&(detect_hit_t){ .port = (uint16_t)(P_), .service = (S_), .trap = "t", .severity = DETECT_SEV_HIGH })

static int fails, checks;
#define CHECK(c) do { checks++; if (!(c)) { fails++; printf("  FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

static moonstone_addr_t v4(uint8_t a, uint8_t b, uint8_t c, uint8_t d)
{
    moonstone_addr_t s = { .family = 4 };
    s.addr[0] = a; s.addr[1] = b; s.addr[2] = c; s.addr[3] = d;
    return s;
}

static detect_ring_t r;

static bool same_ip(const detect_event_t *e, uint8_t a, uint8_t b, uint8_t c, uint8_t d)
{
    return e != NULL && e->src.family == 4 && e->src.addr[0] == a && e->src.addr[1] == b &&
           e->src.addr[2] == c && e->src.addr[3] == d;
}   /* ~4.5 KB: keep off the stack */

static void test_new_then_dedupe(void)
{
    detect_ring_init(&r);
    const moonstone_addr_t a = v4(192, 168, 1, 50);
    bool is_new = false;

    detect_event_t *e = detect_ring_connection(&r, 100, &a, 40000, H(23, "telnet"), &is_new);
    CHECK(e != NULL && is_new && e->id == 1 && e->connections == 1 && r.count == 1);

    /* same source, other port, inside window: update, no new alert */
    e = detect_ring_connection(&r, 130, &a, 40001, H(2323, "telnet"), &is_new);
    CHECK(e != NULL && !is_new && e->id == 1 && e->connections == 2 && r.count == 1);
    CHECK(e->n_targets == 2 && e->targets[1].port == 2323 && e->last_src_port == 40001);
    CHECK(e->first_s == 100 && e->last_s == 130);

    /* window slides with activity: 60 s after the LAST activity still dedupes */
    e = detect_ring_connection(&r, 190, &a, 40002, H(23, "telnet"), &is_new);
    CHECK(!is_new && e->connections == 3 && e->n_targets == 2);

    /* 61 s of silence: new event */
    e = detect_ring_connection(&r, 251, &a, 40003, H(23, "telnet"), &is_new);
    CHECK(is_new && e->id == 2 && r.count == 2);
}

static void test_distinct_sources(void)
{
    detect_ring_init(&r);
    bool n1 = false, n2 = false;
    const moonstone_addr_t a = v4(10, 0, 0, 1), b = v4(10, 0, 0, 2);
    detect_ring_connection(&r, 5, &a, 1, H(23, "telnet"), &n1);
    detect_ring_connection(&r, 5, &b, 1, H(23, "telnet"), &n2);
    CHECK(n1 && n2 && r.count == 2);
    CHECK(detect_ring_newest(&r, 0)->src.addr[3] == 2);
    CHECK(detect_ring_newest(&r, 1)->src.addr[3] == 1);
    CHECK(detect_ring_newest(&r, 2) == NULL);
}

static void test_scan_of_many_hosts_is_bounded(void)
{
    detect_ring_init(&r);
    bool is_new;
    for (int i = 0; i < 500; i++) {
        const moonstone_addr_t s = v4(10, 1, (uint8_t)(i >> 8), (uint8_t)i);
        detect_ring_connection(&r, 1000, &s, 1, H(23, "telnet"), &is_new);
        CHECK(is_new);
    }
    CHECK(r.count == DETECT_MAX_EVENTS);
    const detect_event_t *newest = detect_ring_newest(&r, 0);
    const detect_event_t *oldest = detect_ring_newest(&r, DETECT_MAX_EVENTS - 1);
    CHECK(newest->id == 500 && oldest->id == 500 - DETECT_MAX_EVENTS + 1);
    for (size_t i = 1; i < DETECT_MAX_EVENTS; i++) {
        CHECK(detect_ring_newest(&r, i)->id + 1 == detect_ring_newest(&r, i - 1)->id);
    }
    /* the source of an evicted event alerts again */
    const moonstone_addr_t first = v4(10, 1, 0, 0);
    detect_ring_connection(&r, 1001, &first, 1, H(23, "telnet"), &is_new);
    CHECK(is_new);
}

static void test_same_source_flood_is_one_event(void)
{
    detect_ring_init(&r);
    const moonstone_addr_t a = v4(192, 168, 1, 66);
    int alerts = 0;
    bool is_new;
    for (uint32_t i = 0; i < 500; i++) {
        detect_ring_connection(&r, 2000 + i / 100, &a, (uint16_t)(30000 + i), H((i & 1) ? 23 : 2323, "telnet"), &is_new);
        alerts += is_new;
    }
    CHECK(alerts == 1 && r.count == 1 && detect_ring_newest(&r, 0)->connections == 500);
}

static void test_usernames(void)
{
    detect_ring_init(&r);
    const moonstone_addr_t a = v4(1, 2, 3, 4);
    bool is_new;
    detect_event_t *e = detect_ring_login(&r, 10, &a, 5, H(23, "telnet"), "root", 4, DETECT_CRED_UNCLASSIFIED, &is_new);
    CHECK(is_new && e->login_attempts == 1 && e->connections == 0 && e->n_usernames == 1);
    detect_ring_login(&r, 11, &a, 5, H(23, "telnet"), "root", 4, DETECT_CRED_UNCLASSIFIED, &is_new);         /* duplicate */
    CHECK(!is_new && e->login_attempts == 2 && e->n_usernames == 1);

    const char xss[] = "<script>alert(1)</script>";
    detect_ring_login(&r, 12, &a, 5, H(23, "telnet"), xss, sizeof(xss) - 1, DETECT_CRED_UNCLASSIFIED, &is_new);
    CHECK(strcmp(e->usernames[1], xss) == 0);     /* stored as text; escaping is the UI's job */

    const char bin[] = { 'a', 0x00, 0x1b, '[', 'X', (char)0xff, 'z' };
    detect_ring_login(&r, 13, &a, 5, H(23, "telnet"), bin, sizeof(bin), DETECT_CRED_UNCLASSIFIED, &is_new);
    CHECK(strcmp(e->usernames[2], "a??[X?z") == 0);   /* NUL/ESC/0xFF neutralised, no early stop */

    char longname[200];
    memset(longname, 'L', sizeof(longname));
    detect_ring_login(&r, 14, &a, 5, H(23, "telnet"), longname, sizeof(longname), DETECT_CRED_UNCLASSIFIED, &is_new);
    CHECK(e->n_usernames == DETECT_MAX_USERNAMES);               /* full: first names kept */
    CHECK(strcmp(e->usernames[0], "root") == 0);
    CHECK(strcmp(e->usernames[1], xss) == 0);
    CHECK(e->usernames_more == 1);
    CHECK(e->login_attempts == 5);
    detect_ring_login(&r, 14, &a, 5, H(23, "telnet"), "root", 4, DETECT_CRED_UNCLASSIFIED, &is_new);         /* listed: not "more" */
    CHECK(e->usernames_more == 1 && e->login_attempts == 6);

    detect_ring_login(&r, 15, &a, 5, H(23, "telnet"), NULL, 10, DETECT_CRED_UNCLASSIFIED, &is_new);           /* NULL username */
    CHECK(e->login_attempts == 7 && e->kind == DETECT_KIND_LOGIN);
}

/* A plain login session: its handshake must not leave a separate scan event. */
static void test_login_session_is_one_event(void)
{
    detect_ring_init(&r);
    const moonstone_addr_t a = v4(10, 0, 0, 9);
    bool is_new;
    detect_event_t *e = detect_ring_connection(&r, 100, &a, 50000, H(23, "telnet"), &is_new);
    CHECK(is_new && e->kind == DETECT_KIND_SCAN && r.count == 1);
    const uint32_t logged_id = e->id;                 /* the id the "NEW DETECTION" log shows */
    e = detect_ring_login(&r, 103, &a, 50000, H(23, "telnet"), "admin", 5, DETECT_CRED_UNCLASSIFIED, &is_new);
    CHECK(!is_new);                                   /* the handshake already alerted */
    CHECK(e->id == logged_id);                        /* same event, converted in place */
    CHECK(r.count == 1 && e->kind == DETECT_KIND_LOGIN);
    CHECK(e->connections == 1 && e->login_attempts == 1 && strcmp(e->usernames[0], "admin") == 0);
    detect_ring_login(&r, 105, &a, 50000, H(23, "telnet"), "root", 4, DETECT_CRED_UNCLASSIFIED, &is_new);   /* 2nd try, same session */
    CHECK(!is_new && r.count == 1 && e->connections == 1 && e->login_attempts == 2);

    /* A second login session within the window: its handshake must not
     * count as a new detection, and no event may vanish after alerting. */
    int alerts = 0;
    detect_ring_connection(&r, 110, &a, 50001, H(23, "telnet"), &is_new);
    alerts += is_new;
    CHECK(r.count == 2 && detect_ring_newest(&r, 0)->pending);
    detect_ring_login(&r, 111, &a, 50001, H(23, "telnet"), "root", 4, DETECT_CRED_UNCLASSIFIED, &is_new);
    alerts += is_new;
    CHECK(alerts == 0 && r.count == 1);
    CHECK(e->id == logged_id && e->connections == 2 && e->login_attempts == 3);
}

/* Login, then nmap -sV, then a plain scan, all from one PC. */
static void test_scan_and_login_are_separate(void)
{
    detect_ring_init(&r);
    const moonstone_addr_t pc = v4(192, 168, 1, 65);
    bool is_new;
    detect_ring_connection(&r, 10, &pc, 40000, H(23, "telnet"), &is_new);
    detect_ring_login(&r, 11, &pc, 40000, H(23, "telnet"), "admin", 5, DETECT_CRED_UNCLASSIFIED, &is_new);
    CHECK(r.count == 1);
    const uint32_t login_id = detect_ring_newest(&r, 0)->id;

    /* nmap -sV: many connects, some of which type probes at the prompt. */
    detect_event_t *s = detect_ring_connection(&r, 20, &pc, 41000, H(23, "telnet"), &is_new);
    CHECK(!is_new && s->kind == DETECT_KIND_SCAN && s->pending && r.count == 2);  /* held */
    detect_ring_connection(&r, 20, &pc, 41001, H(2323, "telnet"), &is_new);
    CHECK(is_new && !s->pending);                    /* 2nd connection: a scan, alert once */
    detect_ring_connection(&r, 20, &pc, 41002, H(2323, "telnet"), &is_new);
    CHECK(!is_new);
    const char *probes[] = { "GET / HTTP/1.0", "HELP", "OPTIONS sip:nm SIP/2.0", "Call-ID: 50000" };
    for (uint16_t i = 0; i < 4; i++) {
        detect_ring_connection(&r, 21, &pc, (uint16_t)(42000 + i), H(23, "telnet"), &is_new);
        detect_ring_login(&r, 22, &pc, (uint16_t)(42000 + i), H(23, "telnet"), probes[i], strlen(probes[i]), DETECT_CRED_UNCLASSIFIED, &is_new);
        CHECK(!is_new);
    }
    CHECK(r.count == 2);
    const detect_event_t *login = NULL, *scan = NULL;
    for (size_t i = 0; i < r.count; i++) {
        const detect_event_t *x = detect_ring_newest(&r, i);
        if (x->kind == DETECT_KIND_LOGIN) login = x; else scan = x;
    }
    CHECK(login != NULL && scan != NULL && login->id == login_id);
    CHECK(strcmp(login->usernames[0], "admin") == 0);           /* never pushed out */
    CHECK(login->login_attempts == 5 && login->usernames_more == 2);
    CHECK(login->connections == 5);                             /* 1 + the 4 probe sessions */
    CHECK(scan->connections == 3 && scan->login_attempts == 0 && scan->n_targets == 2);

    /* A later plain scan joins the open scan row, not the login row. */
    detect_ring_connection(&r, 40, &pc, 43000, H(23, "telnet"), &is_new);
    CHECK(!is_new && r.count == 2 && scan->connections == 4);
}

/* Removing the scan event must keep every other event intact and in order. */
static void test_remove_keeps_order(void)
{
    detect_ring_init(&r);
    bool is_new;
    for (uint8_t i = 0; i < DETECT_MAX_EVENTS + 5; i++) {      /* wrap the ring */
        const moonstone_addr_t s = v4(10, 1, 0, i);
        detect_ring_connection(&r, 1, &s, 1, H(23, "telnet"), &is_new);
    }
    const moonstone_addr_t a = v4(10, 9, 9, 9);
    detect_ring_login(&r, 2, &a, 700, H(23, "telnet"), "x", 1, DETECT_CRED_UNCLASSIFIED, &is_new);    /* a's login event */
    detect_ring_connection(&r, 2, &a, 777, H(23, "telnet"), &is_new);       /* a's next session */
    const moonstone_addr_t b = v4(10, 9, 9, 10);
    detect_ring_connection(&r, 2, &b, 1, H(23, "telnet"), &is_new);         /* newer than a's scan */
    const uint32_t before = r.count;
    detect_ring_login(&r, 3, &a, 777, H(23, "telnet"), "y", 1, DETECT_CRED_UNCLASSIFIED, &is_new);
    CHECK(r.count == before - 1);                   /* a's scan removed, merged into a's login */
    CHECK(same_ip(detect_ring_newest(&r, 0), 10, 9, 9, 10));
    CHECK(same_ip(detect_ring_newest(&r, 1), 10, 9, 9, 9) &&
          detect_ring_newest(&r, 1)->kind == DETECT_KIND_LOGIN);
    uint32_t prev = UINT32_MAX;
    for (size_t i = 0; i < r.count; i++) {          /* ids strictly decreasing, no holes */
        const detect_event_t *x = detect_ring_newest(&r, i);
        CHECK(x->id != 0 && x->id < prev);
        prev = x->id;
    }
}

static void test_addr_helpers(void)
{
    const moonstone_addr_t a = v4(192, 168, 1, 65), b = v4(192, 168, 1, 66);
    moonstone_addr_t unset;
    memset(&unset, 0, sizeof(unset));
    CHECK(moonstone_addr_equal(&a, &a) && !moonstone_addr_equal(&a, &b));
    CHECK(!moonstone_addr_equal(&unset, &unset) && !moonstone_addr_equal(&a, NULL));

    char buf[MOONSTONE_ADDR_STR_MAX];
    CHECK(moonstone_addr_format(&a, buf, sizeof(buf)) && strcmp(buf, "192.168.1.65") == 0);
    const moonstone_addr_t big = v4(255, 255, 255, 255);
    CHECK(moonstone_addr_format(&big, buf, sizeof(buf)) && strcmp(buf, "255.255.255.255") == 0);
    CHECK(!moonstone_addr_format(&unset, buf, sizeof(buf)) && buf[0] == '\0');
    char small[8] = "zzzzzzz";
    CHECK(!moonstone_addr_format(&a, small, sizeof(small)) && small[0] == '\0');
    CHECK(!moonstone_addr_format(&a, NULL, 16));
}

static void test_creds_severity_trap(void)
{
    detect_ring_init(&r);
    const moonstone_addr_t a = v4(10, 2, 3, 4);
    bool is_new;
    const detect_hit_t low = { .port = 23, .service = "telnet", .trap = "telnet-busybox", .severity = DETECT_SEV_LOW };
    const detect_hit_t high = { .port = 23, .service = "telnet", .trap = "telnet-busybox", .severity = DETECT_SEV_HIGH };
    detect_event_t *e = detect_ring_login(&r, 1, &a, 9, &low, "root", 4, 1, &is_new);
    CHECK(e->severity == DETECT_SEV_LOW && strcmp(e->targets[0].trap, "telnet-busybox") == 0);
    detect_ring_login(&r, 2, &a, 9, &high, "admin", 5, 3, &is_new);
    detect_ring_login(&r, 3, &a, 9, &low, "root", 4, 1, &is_new);              /* repeat id */
    detect_ring_login(&r, 4, &a, 9, &low, "bob", 3, DETECT_CRED_UNKNOWN, &is_new);
    detect_ring_login(&r, 5, &a, 9, &low, "bob", 3, DETECT_CRED_UNCLASSIFIED, &is_new);
    CHECK(e->severity == DETECT_SEV_HIGH);                                     /* highest seen */
    CHECK(e->creds_known == 3 && e->creds_unknown == 1);
    CHECK(e->n_known == 2 && e->known_ids[0] == 1 && e->known_ids[1] == 3);
    for (uint16_t id = 10; id < 20; id++) detect_ring_login(&r, 6, &a, 9, &low, "x", 1, id, &is_new);
    CHECK(e->n_known == DETECT_MAX_KNOWN && e->known_ids[0] == 1 && e->creds_known == 13);
    CHECK(detect_ring_login(&r, 7, &a, 9, NULL, "x", 1, 1, &is_new) == NULL);
    CHECK(detect_ring_connection(&r, 7, &a, 9, NULL, &is_new) == NULL);
    /* Over-long trap id is truncated, never overflows. */
    const detect_hit_t longtrap = { .port = 99, .service = "svc",
        .trap = "a-very-long-trap-identifier-that-goes-on-and-on", .severity = 0 };
    e = detect_ring_connection(&r, 8, &a, 10, &longtrap, &is_new);
    CHECK(strlen(e->targets[0].trap) == DETECT_TRAP_MAX);
}

static void test_client_hello(void)
{
    detect_ring_init(&r);
    const moonstone_addr_t a = v4(10, 3, 3, 3);
    bool is_new;
    detect_event_t *e = detect_ring_connection(&r, 1, &a, 5000, H(22, "ssh"), &is_new);
    CHECK(is_new);
    const char hello[] = "SSH-2.0-libssh2_1.9.0";
    CHECK(detect_ring_client(&r, 2, &a, 5000, H(22, "ssh"), hello, sizeof(hello) - 1, &is_new) == e);
    CHECK(!is_new && strcmp(e->clients[0], hello) == 0 && e->connections == 1 && r.count == 1);
    detect_ring_client(&r, 3, &a, 5001, H(22, "ssh"), hello, sizeof(hello) - 1, &is_new);
    CHECK(e->n_clients == 1);                                 /* duplicate not repeated */
    detect_ring_client(&r, 3, &a, 5001, H(22, "ssh"), "SSH-2.0-Go", 10, &is_new);
    detect_ring_client(&r, 3, &a, 5001, H(80, "http"), "GET /x HTTP/1.1", 15, &is_new);
    detect_ring_client(&r, 3, &a, 5001, H(80, "http"), "GET /shell?cd+/tmp HTTP/1.1", 27, &is_new);
    CHECK(e->n_clients == DETECT_MAX_CLIENTS && strcmp(e->clients[0], hello) == 0 &&        /* first kept */
          strcmp(e->clients[1], "GET /x HTTP/1.1") == 0 &&
          strcmp(e->clients[2], "GET /shell?cd+/tmp HTTP/1.1") == 0 && e->clients_more == 1);   /* latest kept */

    char junk[300];
    memset(junk, 0x1b, sizeof(junk));
    const moonstone_addr_t b = v4(10, 3, 3, 4);
    e = detect_ring_client(&r, 4, &b, 1, H(22, "ssh"), junk, sizeof(junk), &is_new);
    CHECK(is_new && e->connections == 1);                     /* handshake report lost: still one */
    CHECK(strlen(e->clients[0]) == DETECT_CLIENT_MAX && e->clients[0][0] == '?');

    /* A hello releases a scan held back by an open login event. */
    const moonstone_addr_t c = v4(10, 3, 3, 5);
    detect_ring_login(&r, 5, &c, 700, H(22, "ssh"), "root", 4, DETECT_CRED_UNKNOWN, &is_new);
    e = detect_ring_connection(&r, 6, &c, 701, H(22, "ssh"), &is_new);
    CHECK(!is_new && e->pending);
    detect_ring_client(&r, 6, &c, 701, H(22, "ssh"), hello, sizeof(hello) - 1, &is_new);
    CHECK(is_new && !e->pending);
}

#define HS(P_, S_, V_) (&(detect_hit_t){ .port = (uint16_t)(P_), .service = (S_), .trap = "t", .severity = (V_) })

/* Simulates detect.c's finish_locked: which service (if any) alarms. */
static const char *alarm_of(detect_event_t *e, const detect_hit_t *hit)
{
    static char svc[DETECT_SERVICE_MAX + 1];
    if (e->severity < DETECT_SEV_MEDIUM || e->pending) return NULL;
    const bool first = !e->alerted;
    e->alerted = true;
    return detect_event_alarm(e, hit, DETECT_SEV_MEDIUM, first, svc) ? svc : NULL;
}

/* Announce the most recent new attack, and the port that
 * raised the alarm, not the event's first port. */
static void test_alarm_per_new_service(void)
{
    detect_ring_init(&r);
    const moonstone_addr_t a = v4(10, 0, 0, 5);
    bool is_new;
    const char *s;

    /* nmap -sT: port 80 (low, a visit) first, then Telnet: names Telnet. */
    detect_event_t *e = detect_ring_connection(&r, 1, &a, 100, HS(80, "http", DETECT_SEV_LOW), &is_new);
    CHECK(alarm_of(e, HS(80, "http", DETECT_SEV_LOW)) == NULL);
    detect_ring_connection(&r, 1, &a, 101, HS(23, "telnet", DETECT_SEV_HIGH), &is_new);
    s = alarm_of(e, HS(23, "telnet", DETECT_SEV_HIGH));
    CHECK(s != NULL && strcmp(s, "telnet") == 0);
    /* 2323 is Telnet again, RTSP is low: no alarm. SSH and ADB are new. */
    CHECK(alarm_of(e, HS(2323, "telnet", DETECT_SEV_HIGH)) == NULL);
    CHECK(alarm_of(e, HS(554, "rtsp", DETECT_SEV_LOW)) == NULL);
    s = alarm_of(e, HS(22, "ssh", DETECT_SEV_HIGH));
    CHECK(s != NULL && strcmp(s, "ssh") == 0);
    CHECK(alarm_of(e, HS(22, "ssh", DETECT_SEV_HIGH)) == NULL);
    s = alarm_of(e, HS(5555, "adb", DETECT_SEV_HIGH));
    CHECK(s != NULL && strcmp(s, "adb") == 0);
    /* A login on the web page raises the HTTP target to high: a new alarm. */
    s = alarm_of(e, HS(80, "http", DETECT_SEV_HIGH));
    CHECK(s != NULL && strcmp(s, "http") == 0 && e->n_alarmed == 4);

    /* Telnet login, then SSH from the same PC: the SSH connection is a new
     * attack (not held as the next Telnet session) and alarms as SSH. */
    detect_ring_init(&r);
    e = detect_ring_connection(&r, 10, &a, 200, H(23, "telnet"), &is_new);
    s = alarm_of(e, H(23, "telnet"));
    CHECK(is_new && s != NULL && strcmp(s, "telnet") == 0);
    e = detect_ring_login(&r, 12, &a, 200, H(23, "telnet"), "root", 4, DETECT_CRED_UNKNOWN, &is_new);
    CHECK(!is_new && alarm_of(e, H(23, "telnet")) == NULL);
    const uint32_t login_id = e->id;
    detect_event_t *ssh = detect_ring_connection(&r, 20, &a, 201, H(22, "ssh"), &is_new);
    CHECK(is_new && !ssh->pending && ssh->kind == DETECT_KIND_SCAN);
    s = alarm_of(ssh, H(22, "ssh"));
    CHECK(s != NULL && strcmp(s, "ssh") == 0);
    /* Its login joins the Telnet login row and doesn't announce SSH twice. */
    e = detect_ring_login(&r, 22, &a, 201, H(22, "ssh"), "admin", 5, DETECT_CRED_UNKNOWN, &is_new);
    CHECK(!is_new && e->id == login_id && r.count == 1 && e->connections == 2);
    CHECK(alarm_of(e, H(22, "ssh")) == NULL);

    /* Telnet login, then a second Telnet session (port 2323): still held. */
    detect_ring_init(&r);
    detect_ring_connection(&r, 30, &a, 300, H(23, "telnet"), &is_new);
    detect_ring_login(&r, 31, &a, 300, H(23, "telnet"), "root", 4, DETECT_CRED_UNKNOWN, &is_new);
    e = detect_ring_connection(&r, 32, &a, 301, H(2323, "telnet"), &is_new);
    CHECK(!is_new && e->pending);

    /* Released by a low hit: names the held alarm-severity target. */
    detect_ring_client(&r, 33, &a, 301, HS(80, "http", DETECT_SEV_LOW), "GET / HTTP/1.0", 14, &is_new);
    s = alarm_of(e, HS(80, "http", DETECT_SEV_LOW));
    CHECK(is_new && s != NULL && strcmp(s, "telnet") == 0);

    /* A SYN probe on SSH (capped at medium) still counts. */
    detect_ring_init(&r);
    e = detect_ring_probe(&r, 40, &a, H(22, "ssh"), &is_new);
    s = alarm_of(e, HS(22, "ssh", DETECT_PROBE_SEV_MAX));
    CHECK(is_new && s != NULL && strcmp(s, "ssh") == 0 && e->targets[0].severity == DETECT_SEV_MEDIUM);

    /* Bounded: at most DETECT_MAX_ALARMED services alarm per event. */
    detect_ring_init(&r);
    e = detect_ring_connection(&r, 50, &a, 400, H(1, "s0"), &is_new);
    int alarms = 0;
    char name[16];
    for (int i = 0; i < 20; i++) {
        snprintf(name, sizeof(name), "s%d", i);
        alarms += alarm_of(e, H(1000 + i, name)) != NULL;
    }
    CHECK(alarms == DETECT_MAX_ALARMED);

    /* Bad arguments. */
    char out[DETECT_SERVICE_MAX + 1] = "x";
    CHECK(!detect_event_alarm(NULL, H(1, "a"), DETECT_SEV_MEDIUM, true, out) && out[0] == '\0');
    CHECK(!detect_event_alarm(e, H(1, "a"), DETECT_SEV_MEDIUM, false, NULL));
}

static void test_ports_capped(void)
{
    detect_ring_init(&r);
    const moonstone_addr_t a = v4(9, 9, 9, 9);
    bool is_new;
    detect_event_t *e = NULL;
    for (uint16_t p = 1; p <= 10; p++) e = detect_ring_connection(&r, 1, &a, 1, H(p, "svc"), &is_new);
    CHECK(e->n_targets == DETECT_MAX_PORTS && e->connections == 10);
}

static void test_sanitize(void)
{
    char out[8];
    CHECK(detect_sanitize(out, sizeof(out), "abcdefghij", 10) == 7 && strcmp(out, "abcdefg") == 0);
    CHECK(detect_sanitize(out, sizeof(out), "\t\n\x7f", 3) == 3 && strcmp(out, "???") == 0);
    CHECK(detect_sanitize(out, 1, "abc", 3) == 0 && out[0] == '\0');
    CHECK(detect_sanitize(NULL, 5, "abc", 3) == 0);
    CHECK(detect_sanitize(out, sizeof(out), NULL, 3) == 0 && out[0] == '\0');
}

static void test_bad_args(void)
{
    detect_ring_init(&r);
    bool is_new = true;
    const moonstone_addr_t bad = { .family = 7 };
    CHECK(detect_ring_connection(NULL, 1, &bad, 1, H(1, "x"), &is_new) == NULL);
    CHECK(detect_ring_connection(&r, 1, NULL, 1, H(1, "x"), &is_new) == NULL);
    CHECK(detect_ring_connection(&r, 1, &bad, 1, H(1, "x"), &is_new) == NULL);
    CHECK(r.count == 0);
    const moonstone_addr_t a = v4(1, 1, 1, 1);
    CHECK(detect_ring_connection(&r, 1, &a, 1, H(1, NULL), NULL) != NULL);   /* NULL service/is_new ok */
}

static void test_clear(void)
{
    detect_ring_init(&r);
    const moonstone_addr_t a = v4(7, 7, 7, 7);
    bool is_new;
    detect_ring_connection(&r, 1, &a, 1, H(23, "telnet"), &is_new);
    detect_ring_connection(&r, 2, &a, 1, H(23, "telnet"), &is_new);
    CHECK(r.count == 1 && !is_new);
    detect_ring_clear(&r);
    CHECK(r.count == 0 && detect_ring_newest(&r, 0) == NULL);
    /* same source inside the old window: a NEW event after clearing, id keeps increasing */
    detect_event_t *e = detect_ring_connection(&r, 3, &a, 1, H(23, "telnet"), &is_new);
    CHECK(is_new && e->id == 2 && e->connections == 1 && r.count == 1);
    detect_ring_clear(NULL);
}

/* nmap -sS: half-open probes are one SCAN event, capped at medium. */
static void test_syn_probes(void)
{
    detect_ring_init(&r);
    const moonstone_addr_t a = v4(192, 168, 1, 65);
    bool is_new;
    detect_event_t *e = detect_ring_probe(&r, 10, &a, H(23, "telnet"), &is_new);
    CHECK(e != NULL && is_new && e->kind == DETECT_KIND_SCAN && r.count == 1);
    CHECK(e->probes == 1 && e->connections == 0 && e->last_src_port == 0);
    CHECK(e->severity == DETECT_SEV_MEDIUM);          /* HIGH trap capped */
    detect_ring_probe(&r, 11, &a, H(22, "ssh"), &is_new);
    detect_ring_probe(&r, 11, &a, H(2323, "telnet"), &is_new);
    CHECK(!is_new && r.count == 1 && e->probes == 3 && e->n_targets == 3);

    /* Low-severity trap (HTTP page): a probe stays low, no escalation. */
    const moonstone_addr_t b = v4(192, 168, 1, 66);
    const detect_hit_t low = { .port = 80, .service = "http", .trap = "t", .severity = DETECT_SEV_LOW };
    e = detect_ring_probe(&r, 12, &b, &low, &is_new);
    CHECK(is_new && e->severity == DETECT_SEV_LOW);

    /* -sS then -sV from the same host: the connects join the probe row and
     * can raise it to the trap's full severity. */
    e = detect_ring_connection(&r, 20, &a, 40000, H(23, "telnet"), &is_new);
    CHECK(!is_new && e->probes == 3 && e->connections == 1 && e->severity == DETECT_SEV_HIGH);

    /* Probes from a silent window later: a new event. */
    e = detect_ring_probe(&r, 200, &a, H(23, "telnet"), &is_new);
    CHECK(is_new && e->probes == 1);

    CHECK(detect_ring_probe(NULL, 1, &a, H(23, "x"), &is_new) == NULL);
    CHECK(detect_ring_probe(&r, 1, NULL, H(23, "x"), &is_new) == NULL);
    CHECK(detect_ring_probe(&r, 1, &a, NULL, &is_new) == NULL);
}

/* A probe never stands in for a login session's handshake, and a login
 * never swallows a probe row. */
static void test_probe_and_login(void)
{
    detect_ring_init(&r);
    const moonstone_addr_t a = v4(10, 0, 0, 7);
    bool is_new;
    detect_ring_probe(&r, 10, &a, H(23, "telnet"), &is_new);
    detect_event_t *s = detect_ring_connection(&r, 11, &a, 50000, H(23, "telnet"), &is_new);
    CHECK(!is_new && s->probes == 1 && s->connections == 1);
    const uint32_t scan_id = s->id;
    detect_event_t *l = detect_ring_login(&r, 12, &a, 50000, H(23, "telnet"), "root", 4, DETECT_CRED_UNKNOWN, &is_new);
    CHECK(is_new && l->kind == DETECT_KIND_LOGIN && r.count == 2);   /* probe row kept */
    const detect_event_t *scan = NULL;
    for (size_t i = 0; i < r.count; i++) {
        if (detect_ring_newest(&r, i)->kind == DETECT_KIND_SCAN) scan = detect_ring_newest(&r, i);
    }
    CHECK(scan != NULL && scan->id == scan_id && scan->probes == 1 && scan->connections == 0);
    CHECK(l->connections == 1);

    /* Login open, then a probe: a scan for sure, so it alerts (not held). */
    detect_ring_init(&r);
    detect_ring_connection(&r, 100, &a, 51000, H(23, "telnet"), &is_new);
    detect_ring_login(&r, 101, &a, 51000, H(23, "telnet"), "root", 4, DETECT_CRED_UNKNOWN, &is_new);
    detect_event_t *p = detect_ring_connection(&r, 110, &a, 51001, H(23, "telnet"), &is_new);
    CHECK(!is_new && p->pending);
    p = detect_ring_probe(&r, 111, &a, H(22, "ssh"), &is_new);
    CHECK(is_new && !p->pending && p->probes == 1);
}

/* Scan-back results live in the events (D-24): set on the event and on the
 * source's other unfinished events, inherited by later ones, never across MACs. */
static void test_ident(void)
{
    detect_ring_init(&r);
    const moonstone_addr_t a = v4(192, 168, 1, 71), b = v4(192, 168, 1, 72);
    const detect_hit_t hit = { .port = 23, .service = "telnet", .severity = DETECT_SEV_HIGH };
    const uint8_t mac[6] = { 2, 1, 1, 1, 1, 1 }, other[6] = { 2, 9, 9, 9, 9, 9 };
    bool is_new = false;
    detect_event_t *e1 = detect_ring_login(&r, 10, &a, 1000, &hit, "root", 4, DETECT_CRED_UNKNOWN, &is_new);
    e1->has_mac = true;
    memcpy(e1->mac, mac, 6);
    const uint32_t id1 = e1->id;
    detect_event_t *eb = detect_ring_connection(&r, 10, &b, 1, &hit, &is_new);
    const detect_ident_t pending = { .state = IDENT_STATE_PENDING };
    CHECK(detect_ring_set_ident(&r, id1, &a, mac, &pending) == 1 && e1->ident.state == IDENT_STATE_PENDING);
    CHECK(eb->ident.state == IDENT_STATE_NONE);

    detect_ident_t d = { .state = IDENT_STATE_DONE, .device_class = IDENT_CLASS_TV, .confidence = IDENT_CONF_MEDIUM };
    memset(d.vendor, 'V', sizeof(d.vendor));          /* unterminated: must be cut */
    CHECK(detect_ring_set_ident(&r, id1, &a, mac, &d) == 1);
    CHECK(e1->ident.state == IDENT_STATE_DONE && e1->ident.scans == 1 && strlen(e1->ident.vendor) == IDENT_VENDOR_MAX);
    /* A later pending state never hides the result; a weaker result only counts. */
    CHECK(detect_ring_set_ident(&r, id1, &a, mac, &pending) == 1 && e1->ident.state == IDENT_STATE_DONE);
    detect_ident_t weak = { .state = IDENT_STATE_DONE, .device_class = IDENT_CLASS_IOT, .confidence = IDENT_CONF_LOW };
    CHECK(detect_ring_set_ident(&r, id1, &a, mac, &weak) == 1);
    CHECK(e1->ident.device_class == IDENT_CLASS_TV && e1->ident.scans == 2);
    detect_ident_t strong = { .state = IDENT_STATE_DONE, .device_class = IDENT_CLASS_TV, .confidence = IDENT_CONF_HIGH };
    CHECK(detect_ring_set_ident(&r, id1, &a, mac, &strong) == 1);
    CHECK(e1->ident.confidence == IDENT_CONF_HIGH && e1->ident.scans == 3);

    /* A new event from the same device inherits; from another MAC at that IP it doesn't. */
    detect_event_t *e2 = detect_ring_connection(&r, 100, &a, 2000, &hit, &is_new);
    CHECK(is_new && e2->ident.state == IDENT_STATE_NONE);
    e2->has_mac = true;
    memcpy(e2->mac, mac, 6);
    detect_ring_inherit_ident(&r, e2);
    CHECK(e2->ident.state == IDENT_STATE_DONE && e2->ident.confidence == IDENT_CONF_HIGH);
    detect_event_t *e3 = detect_ring_probe(&r, 200, &a, &hit, &is_new);
    e3->has_mac = true;
    memcpy(e3->mac, other, 6);
    detect_ring_inherit_ident(&r, e3);
    CHECK(e3->ident.state == IDENT_STATE_NONE);
    /* A result for the other MAC leaves the first device's events alone. */
    CHECK(detect_ring_set_ident(&r, e3->id, &a, other, &weak) == 1 && e3->ident.device_class == IDENT_CLASS_IOT);
    CHECK(e1->ident.device_class == IDENT_CLASS_TV);
    /* Unknown id: still reaches the source's unfinished events; bad args do nothing. */
    detect_event_t *e4 = detect_ring_connection(&r, 400, &a, 3000, &hit, &is_new);
    CHECK(detect_ring_set_ident(&r, 999999, &a, NULL, &d) == 1 && e4->ident.state == IDENT_STATE_DONE);
    CHECK(detect_ring_set_ident(NULL, 1, &a, NULL, &d) == 0 && detect_ring_set_ident(&r, 1, NULL, NULL, &d) == 0);
    CHECK(detect_ring_set_ident(&r, 1, &a, NULL, NULL) == 0);
    /* Passive (MAC + SYN only) shows until a scan result arrives, never replaces one. */
    const moonstone_addr_t c = v4(192, 168, 1, 73);
    detect_event_t *ep = detect_ring_probe(&r, 500, &c, &hit, &is_new);
    detect_ident_t pas = { .state = IDENT_STATE_PASSIVE, .device_class = IDENT_CLASS_COMPUTER, .confidence = IDENT_CONF_LOW };
    CHECK(detect_ring_set_ident(&r, ep->id, &c, NULL, &pas) == 1 && ep->ident.state == IDENT_STATE_PASSIVE);
    CHECK(ep->ident.device_class == IDENT_CLASS_COMPUTER && ep->ident.scans == 0);
    CHECK(detect_ring_set_ident(&r, ep->id, &c, NULL, &strong) == 1 && ep->ident.state == IDENT_STATE_DONE);
    CHECK(detect_ring_set_ident(&r, ep->id, &c, NULL, &pas) == 1 && ep->ident.state == IDENT_STATE_DONE);
    CHECK(ep->ident.device_class == IDENT_CLASS_TV);
    /* Waiting carries its MAC + SYN result the same way; pending keeps it. */
    const moonstone_addr_t w4 = v4(192, 168, 1, 74);
    detect_event_t *ew = detect_ring_connection(&r, 600, &w4, 4000, &hit, &is_new);
    detect_ident_t wt = { .state = IDENT_STATE_WAITING, .device_class = IDENT_CLASS_PHONE_TABLET, .evidence = 1 };
    CHECK(detect_ring_set_ident(&r, ew->id, &w4, NULL, &wt) == 1 && ew->ident.state == IDENT_STATE_WAITING);
    CHECK(detect_ring_set_ident(&r, ew->id, &w4, NULL, &pending) == 1 && ew->ident.state == IDENT_STATE_PENDING);
    CHECK(ew->ident.device_class == IDENT_CLASS_PHONE_TABLET && ew->ident.evidence == 1);
    detect_ring_inherit_ident(NULL, e4);
    detect_ring_inherit_ident(&r, NULL);
}

/* ARP spoof events (S3.2): grouped by the spoofer's MAC, src unset until confirmed. */
static void test_arp(void)
{
    detect_ring_init(&r);
    const uint8_t gw[4] = { 192, 168, 1, 1 }, gwmac[6] = { 0xaa, 1, 2, 3, 4, 5 };
    const uint8_t m1[6] = { 0xee, 1, 1, 1, 1, 1 }, m2[6] = { 0xee, 2, 2, 2, 2, 2 };
    bool is_new = false;
    detect_event_t *e = detect_ring_arp(&r, 10, m1, gw, gwmac, DETECT_ARP_GATEWAY, &is_new);
    CHECK(e != NULL && is_new && e->kind == DETECT_KIND_ARP && e->severity == DETECT_SEV_HIGH);
    CHECK(e->src.family == 0 && e->has_mac && memcmp(e->mac, m1, 6) == 0 && e->arp_packets == 1);
    CHECK(memcmp(e->arp_claimed_ip, gw, 4) == 0 && memcmp(e->arp_expected_mac, gwmac, 6) == 0);
    CHECK(e->n_targets == 0 && e->connections == 0);
    const uint32_t id = e->id;
    e = detect_ring_arp(&r, 40, m1, gw, gwmac, DETECT_ARP_GATEWAY, &is_new);
    CHECK(!is_new && e->id == id && e->arp_packets == 2 && e->last_s == 40);
    detect_event_t *e2 = detect_ring_arp(&r, 41, m2, gw, gwmac, DETECT_ARP_GATEWAY, &is_new);
    CHECK(is_new && e2->id != id);
    /* A pause longer than the dedupe window starts a new event. */
    e = detect_ring_arp(&r, 40 + DETECT_DEDUPE_WINDOW_S + 1, m1, gw, gwmac, DETECT_ARP_GATEWAY, &is_new);
    CHECK(is_new && e->id != id && e->arp_packets == 1);
    const uint32_t id1 = e->id;

    /* MAC-only result before the IP is known: that event only, matching MAC. */
    const moonstone_addr_t none = { 0 };
    const detect_ident_t noip = { .state = IDENT_STATE_NO_IP, .device_class = IDENT_CLASS_COMPUTER };
    CHECK(detect_ring_set_ident(&r, id1, &none, m1, &noip) == 1 && e->ident.state == IDENT_STATE_NO_IP);
    CHECK(detect_ring_set_ident(&r, id1, &none, m2, &noip) == 0);
    CHECK(detect_ring_set_ident(&r, id1, &none, NULL, &noip) == 0);
    CHECK(detect_ring_set_ident(&r, 999999, &none, m1, &noip) == 0);

    /* Confirmed IP: src set; only ARP events take it. */
    const moonstone_addr_t a = v4(192, 168, 1, 66);
    CHECK(detect_ring_set_src(&r, id1, &a) && moonstone_addr_equal(&e->src, &a));
    CHECK(!detect_ring_set_src(&r, id1, &none) && !detect_ring_set_src(&r, 999999, &a));
    CHECK(!detect_ring_set_src(NULL, id1, &a) && !detect_ring_set_src(&r, id1, NULL));
    const detect_hit_t hit = { .port = 23, .service = "telnet", .severity = DETECT_SEV_HIGH };
    detect_event_t *sc = detect_ring_connection(&r, 120, &a, 5000, &hit, &is_new);
    CHECK(is_new && sc->kind == DETECT_KIND_SCAN && sc->id != id1);
    const moonstone_addr_t other = v4(10, 0, 0, 1);
    CHECK(!detect_ring_set_src(&r, sc->id, &other) && moonstone_addr_equal(&sc->src, &a));
    /* A scan result for that IP reaches the ARP event too; MAC-only states never hide it. */
    const detect_ident_t done = { .state = IDENT_STATE_DONE, .device_class = IDENT_CLASS_COMPUTER,
                                  .confidence = IDENT_CONF_MEDIUM };
    CHECK(detect_ring_set_ident(&r, sc->id, &a, m1, &done) == 2 && e->ident.state == IDENT_STATE_DONE);
    CHECK(detect_ring_set_ident(&r, id1, &a, m1, &noip) == 1 && e->ident.state == IDENT_STATE_DONE);
    const detect_ident_t conflict = { .state = IDENT_STATE_IP_CONFLICT };
    CHECK(detect_ring_set_ident(&r, id1, &a, m1, &conflict) == 1 && e->ident.state == IDENT_STATE_DONE);

    /* Many spoofer MACs: bounded by the ring. */
    for (int i = 0; i < 100; i++) {
        uint8_t m[6] = { 0xee, 0, 0, 0, (uint8_t)i, 9 };
        CHECK(detect_ring_arp(&r, 200, m, gw, gwmac, DETECT_ARP_GATEWAY, &is_new) != NULL && is_new);
    }
    CHECK(r.count == DETECT_MAX_EVENTS);
    /* The same MAC claiming the dashboard session's device: its own event, target kept. */
    {
        static detect_ring_t r2;
        detect_ring_init(&r2);
        const uint8_t sip[4] = { 192, 168, 1, 94 }, smac[6] = { 0x36, 0xcc, 0xcf, 1, 2, 3 };
        detect_event_t *g = detect_ring_arp(&r2, 10, m1, gw, gwmac, DETECT_ARP_GATEWAY, &is_new);
        CHECK(g != NULL && is_new && g->arp_target == DETECT_ARP_GATEWAY);
        const uint32_t gid = g->id;
        detect_event_t *se = detect_ring_arp(&r2, 11, m1, sip, smac, DETECT_ARP_SESSION, &is_new);
        CHECK(se != NULL && is_new && se->id != gid && se->arp_target == DETECT_ARP_SESSION);
        CHECK(se->severity == DETECT_SEV_HIGH && memcmp(se->arp_claimed_ip, sip, 4) == 0);
        CHECK(detect_ring_arp(&r2, 12, m1, sip, smac, DETECT_ARP_SESSION, &is_new) == se && !is_new);
        CHECK(detect_ring_arp(&r2, 12, m1, sip, smac, 2, &is_new) == NULL);
    }
    CHECK(detect_ring_arp(NULL, 1, m1, gw, gwmac, DETECT_ARP_GATEWAY, &is_new) == NULL && detect_ring_arp(&r, 1, NULL, gw, gwmac, DETECT_ARP_GATEWAY, NULL) == NULL);
    CHECK(detect_ring_arp(&r, 1, m1, NULL, gwmac, DETECT_ARP_GATEWAY, NULL) == NULL && detect_ring_arp(&r, 1, m1, gw, NULL, DETECT_ARP_GATEWAY, NULL) == NULL);
}

int main(void)
{
    test_new_then_dedupe();
    test_distinct_sources();
    test_scan_of_many_hosts_is_bounded();
    test_same_source_flood_is_one_event();
    test_usernames();
    test_login_session_is_one_event();
    test_scan_and_login_are_separate();
    test_remove_keeps_order();
    test_addr_helpers();
    test_creds_severity_trap();
    test_client_hello();
    test_alarm_per_new_service();
    test_ports_capped();
    test_sanitize();
    test_bad_args();
    test_clear();
    test_syn_probes();
    test_probe_and_login();
    test_ident();
    test_arp();
    printf("test_detect: %d/%d checks passed\n", checks - fails, checks);
    return fails != 0;
}
