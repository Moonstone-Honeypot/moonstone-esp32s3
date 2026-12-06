/* Host tests for the event schema and JSON writer. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "event_schema.h"
#include "json_writer.h"

static int s_checks, s_fail;

#define CTX(t) (&(event_ctx_t){ .now_s = (t), .persona = "android-tvbox" })

#define CHECK(cond)                                                             \
    do {                                                                        \
        s_checks++;                                                             \
        if (!(cond)) {                                                          \
            s_fail++;                                                           \
            fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #cond); \
        }                                                                       \
    } while (0)

static bool has(const char *hay, const char *needle)
{
    return strstr(hay, needle) != NULL;
}

static detect_event_t sample_event(void)
{
    detect_event_t e;
    memset(&e, 0, sizeof(e));
    e.id = 7;
    e.kind = DETECT_KIND_LOGIN;
    e.usernames_more = 4;
    e.severity = DETECT_SEV_HIGH;
    e.creds_known = 3;
    e.creds_unknown = 1;
    e.n_known = 2;
    e.known_ids[0] = 1;
    e.known_ids[1] = 3;
    strcpy(e.clients[0], "SSH-2.0-<b>");
    e.n_clients = 1;
    e.clients_more = 2;
    e.first_s = 100;
    e.last_s = 130;
    e.src.family = 4;
    e.src.addr[0] = 192; e.src.addr[1] = 168; e.src.addr[2] = 1; e.src.addr[3] = 66;
    e.last_src_port = 51515;
    e.has_mac = true;
    const uint8_t mac[6] = { 0xde, 0xad, 0xbe, 0xef, 0x00, 0x01 };
    memcpy(e.mac, mac, 6);
    e.n_targets = 2;
    e.targets[0].port = 23;   strcpy(e.targets[0].service, "telnet"); strcpy(e.targets[0].trap, "telnet-busybox");
    e.targets[1].port = 2323; strcpy(e.targets[1].service, "telnet");
    e.connections = 3;
    e.probes = 2;
    e.login_attempts = 2;
    e.n_usernames = 2;
    strcpy(e.usernames[0], "secretuser");
    strcpy(e.usernames[1], "<script>\"x\\");
    return e;
}

static void test_schema_table(void)
{
    CHECK(event_n_fields > 0);
    for (size_t i = 0; i < event_n_fields; i++) {
        const event_field_t *f = &event_fields[i];
        CHECK(f->name != NULL && f->name[0] != '\0');
        CHECK(f->write != NULL);
        CHECK(f->privacy == EVENT_PRIVATE || f->privacy == EVENT_SHAREABLE);
        CHECK(strcmp(f->name, "schema") != 0 && strcmp(f->name, "view") != 0);
        for (size_t j = i + 1; j < event_n_fields; j++) CHECK(strcmp(f->name, event_fields[j].name) != 0);
    }
    /* Fields the privacy rules name as private must be classed private. */
    const char *must_private[] = { "src", "src_port", "mac", "usernames" };
    for (size_t k = 0; k < sizeof(must_private) / sizeof(must_private[0]); k++) {
        bool found = false;
        for (size_t i = 0; i < event_n_fields; i++) {
            if (strcmp(event_fields[i].name, must_private[k]) == 0) {
                found = true;
                CHECK(event_fields[i].privacy == EVENT_PRIVATE);
            }
        }
        CHECK(found);
    }
    CHECK(strcmp(event_privacy_name(EVENT_PRIVATE), "private") == 0);
    CHECK(strcmp(event_privacy_name(EVENT_SHAREABLE), "shareable") == 0);
}

/* Wall-clock times (schema v10): UTC, ISO 8601; null when not set. */
static void test_times(void)
{
    char t[24];
    CHECK(jw_time_str(1767225600LL, t, sizeof(t)) && strcmp(t, "2026-01-01T00:00:00Z") == 0);
    CHECK(jw_time_str(1796480551LL, t, sizeof(t)) && strcmp(t, "2026-12-05T14:22:31Z") == 0);
    CHECK(jw_time_str(1835481599LL, t, sizeof(t)) && strcmp(t, "2028-02-29T23:59:59Z") == 0);   /* leap day */
    CHECK(jw_time_str(4107542400LL, t, sizeof(t)) && strcmp(t, "2100-03-01T00:00:00Z") == 0);   /* no Feb 29 */
    CHECK(jw_time_str(253402300799LL, t, sizeof(t)) && strcmp(t, "9999-12-31T23:59:59Z") == 0);
    CHECK(!jw_time_str(253402300800LL, t, sizeof(t)) && t[0] == '\0');
    CHECK(!jw_time_str(1767225599LL, t, sizeof(t)) && t[0] == '\0');                     /* before 2026: not set */
    CHECK(!jw_time_str(0, t, sizeof(t)) && !jw_time_str(-5, t, sizeof(t)));
    CHECK(!jw_time_str(1796480551LL, t, 20) && t[0] == '\0');                             /* too small */
    CHECK(!jw_time_str(1796480551LL, NULL, 0));
    /* Every day from 2026 to 2100: the date string matches a day-by-day count. */
    int y = 2026, mo = 1, d = 1;
    static const int mdays[] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    for (long long day = 1767225600LL / 86400; y < 2100; day++) {
        char want[48];
        snprintf(want, sizeof(want), "%04d-%02d-%02dT00:00:00Z", y, mo, d);
        CHECK(jw_time_str(day * 86400, t, sizeof(t)) && strcmp(t, want) == 0);
        const int leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
        if (++d > mdays[mo - 1] + (mo == 2 && leap)) { d = 1; if (++mo > 12) { mo = 1; y++; } }
    }

    const detect_event_t e = sample_event();     /* first_s 100, last_s 130 */
    char buf[1024];
    jw_t w = { .buf = buf, .cap = sizeof(buf) };
    const event_ctx_t ctx = { .now_s = 160, .now_epoch = 1796480551LL };
    event_to_json(&w, &e, &ctx, EVENT_VIEW_SHAREABLE);
    CHECK(!w.overflow && has(buf, "\"first_time\":\"2026-12-05T14:21:31Z\",\"last_time\":\"2026-12-05T14:22:01Z\""));
    jw_t w2 = { .buf = buf, .cap = sizeof(buf) };
    const event_ctx_t bad = { .now_s = 160, .now_epoch = 1000 };          /* clock not set */
    event_to_json(&w2, &e, &bad, EVENT_VIEW_ALL);
    CHECK(!w2.overflow && has(buf, "\"first_time\":null"));
}

static void test_view_all(void)
{
    const detect_event_t e = sample_event();
    char buf[1024];
    jw_t w = { .buf = buf, .cap = sizeof(buf) };
    event_to_json(&w, &e, CTX(160), EVENT_VIEW_ALL);
    CHECK(!w.overflow);
    CHECK(strncmp(buf, "{\"schema\":11,\"view\":\"all\",", 26) == 0);
    CHECK(has(buf, "\"ident\":{\"state\":\"none\"},\"presence\":null,\"arp\":null"));
    CHECK(has(buf, "\"id\":7"));
    CHECK(has(buf, "\"kind\":\"login\""));
    CHECK(has(buf, "\"usernames_more\":4"));
    CHECK(has(buf, "\"first_ago_s\":60"));
    CHECK(has(buf, "\"last_ago_s\":30"));
    CHECK(has(buf, "\"first_time\":null,\"last_time\":null"));     /* no wall clock yet */
    CHECK(has(buf, "\"src\":\"192.168.1.66\""));
    CHECK(has(buf, "\"src_port\":51515"));
    CHECK(has(buf, "\"mac\":\"de:ad:be:ef:00:01\""));
    CHECK(has(buf, "\"targets\":[{\"port\":23,\"service\":\"telnet\",\"trap\":\"telnet-busybox\"},{\"port\":2323,\"service\":\"telnet\",\"trap\":null}]"));
    CHECK(has(buf, "\"persona\":\"android-tvbox\""));
    CHECK(has(buf, "\"clients\":[\"SSH-2.0-\\u003cb\\u003e\"],\"clients_more\":2"));
    CHECK(has(buf, "\"severity\":\"high\""));
    CHECK(has(buf, "\"credentials\":{\"known\":3,\"unknown\":1,\"known_ids\":[\"KD-0001\",\"KD-0003\"]}"));
    CHECK(has(buf, "\"connections\":3"));
    CHECK(has(buf, "\"probes\":2"));
    CHECK(has(buf, "\"login_attempts\":2"));
    CHECK(has(buf, "\"usernames\":[\"secretuser\",\"\\u003cscript\\u003e\\\"x\\\\\"]"));
    CHECK(!has(buf, "<") && !has(buf, ">"));
    CHECK(buf[w.len - 1] == '}');
}

/* A finished scan-back result: our names, codes and flags; device text escaped. */
static void test_ident_json(void)
{
    detect_event_t e = sample_event();
    detect_ident_t *d = &e.ident;
    d->state = IDENT_STATE_DONE;
    d->device_class = IDENT_CLASS_TV;
    d->os_class = IDENT_OS_TIZEN;
    d->confidence = IDENT_CONF_HIGH;
    d->syn_os = IDENT_OS_ANDROID_OR_LINUX;
    d->evidence = (1u << IDENT_EV_OUI) | (1u << IDENT_EV_SYN) | (1u << IDENT_EV_API) | (1u << IDENT_EV_SSDP_XML);
    d->flags = (1u << IDENT_FL_CLAIMED_ADDR_MISMATCH);
    strcpy(d->vendor, "Samsung");
    strcpy(d->model, "UN50NU6900");
    strcpy(d->friendly, "<script>alert(1)</script>");
    strcpy(d->api, "samsung");
    d->n_ports = 39;
    d->n_open = 2;
    d->open[0] = 8001;
    d->open[1] = 9080;
    d->n_refused = 30;
    d->n_timeout = 7;
    d->ping_sent = 5;
    d->ping_replies = 5;
    d->ttl = 64;
    d->rtt_min_ms = 3;
    d->rtt_max_ms = 9;
    d->scanned_s = 100;
    d->duration_ms = 4200;
    d->packets = 61;
    d->scans = 1;
    static char buf[4096];
    jw_t w = { .buf = buf, .cap = sizeof(buf) };
    event_to_json(&w, &e, CTX(160), EVENT_VIEW_ALL);
    CHECK(!w.overflow);
    CHECK(has(buf, "\"ident\":{\"state\":\"done\",\"device_class\":\"tv\",\"os_class\":\"tizen\",\"confidence\":\"high\""));
    CHECK(has(buf, "\"vendor\":\"Samsung\",\"model\":\"UN50NU6900\""));
    CHECK(has(buf, "\"friendly_name\":\"\\u003cscript\\u003ealert(1)\\u003c/script\\u003e\""));
    CHECK(has(buf, "\"syn_label\":null"));
    CHECK(has(buf, "\"evidence\":[\"OUI\",\"SYN_ANDROID_OR_LINUX\",\"SSDP_XML\",\"API_SAMSUNG\"]"));
    CHECK(has(buf, "\"flags\":[\"claimed_addr_mismatch\"]"));
    CHECK(has(buf, "\"ports\":{\"tried\":39,\"open\":[8001,9080],\"refused\":30,\"timeout\":7}"));
    CHECK(has(buf, "\"ping\":{\"sent\":5,\"replies\":5,\"ttl\":64,\"rtt_min_ms\":3,\"rtt_max_ms\":9}"));
    CHECK(has(buf, "\"scan\":{\"ago_s\":60,\"duration_ms\":4200,\"packets\":61,\"scans\":1}"));
    CHECK(!has(buf, "<") && !has(buf, ">"));
    /* Passive: same fields (nothing was sent, so ports/ping are zero). */
    d->state = IDENT_STATE_PASSIVE;
    w = (jw_t){ .buf = buf, .cap = sizeof(buf) };
    event_to_json(&w, &e, CTX(160), EVENT_VIEW_ALL);
    CHECK(!w.overflow && has(buf, "\"ident\":{\"state\":\"passive\",\"device_class\":\"tv\""));
    d->state = IDENT_STATE_WAITING;
    w = (jw_t){ .buf = buf, .cap = sizeof(buf) };
    event_to_json(&w, &e, CTX(160), EVENT_VIEW_ALL);
    CHECK(!w.overflow && has(buf, "\"ident\":{\"state\":\"waiting\",\"device_class\":\"tv\""));
    d->state = IDENT_STATE_PENDING;                       /* the scan runs: result kept */
    w = (jw_t){ .buf = buf, .cap = sizeof(buf) };
    event_to_json(&w, &e, CTX(160), EVENT_VIEW_ALL);
    CHECK(!w.overflow && has(buf, "\"ident\":{\"state\":\"pending\",\"device_class\":\"tv\""));
    d->evidence = 0;
    w = (jw_t){ .buf = buf, .cap = sizeof(buf) };
    event_to_json(&w, &e, CTX(160), EVENT_VIEW_ALL);
    CHECK(!w.overflow && has(buf, "\"ident\":{\"state\":\"pending\"}"));
    /* Never in the shareable view. */
    w = (jw_t){ .buf = buf, .cap = sizeof(buf) };
    event_to_json(&w, &e, CTX(160), EVENT_VIEW_SHAREABLE);
    CHECK(!w.overflow && !has(buf, "Samsung") && !has(buf, "\"ident\"") && !has(buf, "\"presence\""));
}

static void test_view_shareable(void)
{
    const detect_event_t e = sample_event();
    char buf[1024];
    jw_t w = { .buf = buf, .cap = sizeof(buf) };
    event_to_json(&w, &e, CTX(160), EVENT_VIEW_SHAREABLE);
    CHECK(!w.overflow);
    CHECK(has(buf, "\"view\":\"shareable\""));
    CHECK(has(buf, "\"credentials\":{") && has(buf, "\"persona\":") && has(buf, "\"severity\":"));
    CHECK(has(buf, "\"targets\":"));
    CHECK(has(buf, "\"login_attempts\":2"));
    CHECK(has(buf, "\"kind\":\"login\""));
    /* No private key and no private value may appear. */
    for (size_t i = 0; i < event_n_fields; i++) {
        if (event_fields[i].privacy != EVENT_PRIVATE) continue;
        char key[48];
        snprintf(key, sizeof(key), "\"%s\":", event_fields[i].name);
        CHECK(!has(buf, key));
    }
    CHECK(!has(buf, "192.168"));
    CHECK(!has(buf, "de:ad"));
    CHECK(!has(buf, "51515"));
    CHECK(!has(buf, "secretuser"));
    CHECK(!has(buf, "script"));
    CHECK(!has(buf, "SSH-2.0"));                     /* client hello is private */
}

/* ARP spoof (S3.2): src null until confirmed; the arp field is private, the kind shareable. */
static void test_arp_json(void)
{
    detect_ring_t *ring = malloc(sizeof(*ring));
    CHECK(ring != NULL);
    if (ring == NULL) return;
    static char buf[2048];
    detect_ring_init(ring);
    const uint8_t gw[4] = { 192, 168, 1, 1 }, gwmac[6] = { 0xaa, 0xbb, 0xcc, 0, 0, 1 }, m[6] = { 0xee, 0xee, 0, 0, 0, 2 };
    bool is_new = false;
    detect_event_t *e = detect_ring_arp(ring, 100, m, gw, gwmac, DETECT_ARP_GATEWAY, &is_new);
    CHECK(e != NULL && detect_ring_arp(ring, 101, m, gw, gwmac, DETECT_ARP_GATEWAY, &is_new) == e);
    jw_t w = { .buf = buf, .cap = sizeof(buf) };
    event_to_json(&w, e, CTX(110), EVENT_VIEW_ALL);
    CHECK(!w.overflow);
    CHECK(has(buf, "\"kind\":\"arp_spoof\""));
    CHECK(has(buf, "\"src\":null"));
    CHECK(has(buf, "\"mac\":\"ee:ee:00:00:00:02\""));
    CHECK(has(buf, "\"severity\":\"high\""));
    CHECK(has(buf, "\"targets\":[]"));
    CHECK(has(buf, "\"arp\":{\"target\":\"gateway\",\"claimed_ip\":\"192.168.1.1\",\"expected_mac\":\"aa:bb:cc:00:00:01\",\"packets\":2}"));
    e->ident.state = IDENT_STATE_NO_IP;
    const moonstone_addr_t a = { .family = 4, .addr = { 192, 168, 1, 66 } };
    CHECK(detect_ring_set_src(ring, e->id, &a));
    w = (jw_t){ .buf = buf, .cap = sizeof(buf) };
    event_to_json(&w, e, CTX(110), EVENT_VIEW_ALL);
    CHECK(has(buf, "\"src\":\"192.168.1.66\"") && has(buf, "\"state\":\"no_ip\""));
    w = (jw_t){ .buf = buf, .cap = sizeof(buf) };
    event_to_json(&w, e, CTX(110), EVENT_VIEW_SHAREABLE);
    CHECK(!w.overflow && has(buf, "\"kind\":\"arp_spoof\""));
    CHECK(!has(buf, "\"arp\":") && !has(buf, "192.168") && !has(buf, "ee:ee") && !has(buf, "aa:bb"));
    free(ring);
}

static void test_edge_values(void)
{
    detect_event_t e;
    memset(&e, 0, sizeof(e));
    e.first_s = 50;              /* clock earlier than the event: ago clamps to 0 */
    e.n_targets = 200;           /* corrupt counts must not read past the arrays */
    e.n_usernames = 200;
    char buf[2048];
    jw_t w = { .buf = buf, .cap = sizeof(buf) };
    event_to_json(&w, &e, CTX(10), EVENT_VIEW_ALL);
    CHECK(!w.overflow);
    CHECK(has(buf, "\"first_ago_s\":0"));
    CHECK(has(buf, "\"src\":null"));
    CHECK(has(buf, "\"mac\":null"));

    w = (jw_t){ .buf = buf, .cap = sizeof(buf) };
    event_to_json(&w, NULL, CTX(0), EVENT_VIEW_ALL);
    CHECK(w.overflow);
    w = (jw_t){ .buf = buf, .cap = sizeof(buf) };
    event_to_json(&w, &e, NULL, EVENT_VIEW_ALL);
    CHECK(w.overflow);
}

static void test_overflow(void)
{
    const detect_event_t e = sample_event();
    char full[1024];
    jw_t w = { .buf = full, .cap = sizeof(full) };
    event_to_json(&w, &e, CTX(160), EVENT_VIEW_ALL);
    const size_t need = w.len;
    /* Every smaller buffer must report overflow and stay NUL-terminated within cap. */
    for (size_t cap = 1; cap <= need; cap++) {
        char small[1024];
        memset(small, 'Z', sizeof(small));
        jw_t s = { .buf = small, .cap = cap };
        event_to_json(&s, &e, CTX(160), EVENT_VIEW_ALL);
        CHECK(s.overflow);
        CHECK(s.len < cap);
        CHECK(small[cap] == 'Z');      /* nothing written past cap */
    }
    jw_t z = { .buf = full, .cap = 0 };
    jw_str(&z, "x");
    jw_fmt(&z, "%d", 1);
    CHECK(z.overflow && z.len == 0);
}

static void test_jw_str(void)
{
    char buf[128];
    jw_t w = { .buf = buf, .cap = sizeof(buf) };
    jw_str(&w, "a\x01\x7f\xff&");
    CHECK(!w.overflow);
    CHECK(strcmp(buf, "\"a\\u0001\\u007f\\u00ff\\u0026\"") == 0);
    w = (jw_t){ .buf = buf, .cap = sizeof(buf) };
    jw_str(&w, NULL);
    CHECK(strcmp(buf, "\"\"") == 0);
}

/* Every field at its maximum, every byte one that escapes to \u00XX: the
 * result must still fit EVENT_JSON_MAX, or the UI would drop the event. */
static void test_worst_case_fits(void)
{
    static detect_event_t e;
    memset(&e, 0, sizeof(e));
    e.id = 4294967295u;
    e.kind = DETECT_KIND_LOGIN;
    e.severity = DETECT_SEV_HIGH;
    e.src.family = 4;
    memset(e.src.addr, 255, 4);
    e.has_mac = true;
    e.n_targets = DETECT_MAX_PORTS;
    for (int i = 0; i < DETECT_MAX_PORTS; i++) {
        e.targets[i].port = 65535;
        memset(e.targets[i].service, '<', DETECT_SERVICE_MAX);
        memset(e.targets[i].trap, '<', DETECT_TRAP_MAX);
    }
    e.n_usernames = DETECT_MAX_USERNAMES;
    for (int i = 0; i < DETECT_MAX_USERNAMES; i++) memset(e.usernames[i], '<', DETECT_USERNAME_MAX);
    e.n_clients = DETECT_MAX_CLIENTS;
    for (int i = 0; i < DETECT_MAX_CLIENTS; i++) memset(e.clients[i], '<', DETECT_CLIENT_MAX);
    e.n_known = DETECT_MAX_KNOWN;
    for (int i = 0; i < DETECT_MAX_KNOWN; i++) e.known_ids[i] = 9999;
    e.connections = e.probes = e.login_attempts = e.usernames_more = e.creds_known = e.creds_unknown = e.clients_more = 4294967295u;
    e.ident.state = IDENT_STATE_DONE;
    e.ident.device_class = IDENT_CLASS_PHONE_TABLET;
    e.ident.os_class = IDENT_OS_ANDROID_OR_LINUX;
    e.ident.syn_os = IDENT_OS_ANDROID_OR_LINUX;
    e.ident.confidence = IDENT_CONF_MEDIUM;
    e.ident.evidence = 0xFFFFFFFFu;
    e.ident.flags = 0xFFFF;
    memset(e.ident.vendor, '<', IDENT_VENDOR_MAX);
    memset(e.ident.model, '<', IDENT_MODEL_MAX);
    memset(e.ident.friendly, '<', IDENT_NAME_MAX);
    memset(e.ident.api, 'z', IDENT_API_MAX);
    memset(e.ident.syn_label, '<', IDENT_LABEL_MAX);
    e.ident.n_ports = e.ident.n_refused = e.ident.n_timeout = e.ident.packets = e.ident.scans = 255;
    e.ident.n_open = IDENT_MAX_OPEN;
    for (int i = 0; i < IDENT_MAX_OPEN; i++) e.ident.open[i] = 65535;
    e.ident.ping_sent = e.ident.ping_replies = e.ident.ttl = 255;
    e.ident.rtt_min_ms = e.ident.rtt_max_ms = e.ident.duration_ms = 65535;
    static char buf[EVENT_JSON_MAX];
    jw_t w = { .buf = buf, .cap = sizeof(buf) };
    event_ctx_t ctx = { .now_s = 4294967295u, .persona = "abcdefghijklmnopqrstuvwxyz012345" };
    event_to_json(&w, &e, &ctx, EVENT_VIEW_ALL);
    CHECK(!w.overflow);
    printf("  worst-case event JSON: %zu of %d bytes\n", w.len, EVENT_JSON_MAX);
}

int main(void)
{
    test_worst_case_fits();
    test_schema_table();
    test_times();
    test_view_all();
    test_view_shareable();
    test_ident_json();
    test_arp_json();
    test_edge_values();
    test_overflow();
    test_jw_str();
    printf("test_event: %d/%d checks passed\n", s_checks - s_fail, s_checks);
    return s_fail ? 1 : 0;
}
