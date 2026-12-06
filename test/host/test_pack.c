/* Host tests for the pack parser (components/packs/pack.c).
 * Usage: test_pack <blob compiled by tools/packc.py for android-tvbox> */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "pack.h"

static int fails, checks;
#define CHECK(c) do { checks++; if (!(c)) { fails++; printf("  FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

static pack_t p;   /* ~11 KB: keep off the stack */

static size_t load(const char *path, uint8_t *buf, size_t cap)
{
    FILE *f = fopen(path, "rb");
    if (f == NULL) return 0;
    const size_t n = fread(buf, 1, cap, f);
    fclose(f);
    return n;
}

static void test_real_pack(const uint8_t *blob, size_t len)
{
    CHECK(pack_parse(blob, len, &p) == PACK_OK);
    CHECK(strcmp(p.persona.id, "android-tvbox") == 0);
    CHECK(strcmp(p.persona.hostname, "android-{rand4hex}") == 0);
    CHECK(strcmp(p.persona.device_type, "Android TV box") == 0);
    CHECK(p.persona.connect_delay_ms.max >= p.persona.connect_delay_ms.min);
    CHECK(strcmp(p.persona.ntp_host, "pool.ntp.org") == 0);                  /* cover_traffic ntp job */
    CHECK(p.persona.ntp_every_min.min == 60 && p.persona.ntp_every_min.max == 240);

    const pack_trap_t *t = pack_find_trap(&p, "telnet-busybox");
    CHECK(t != NULL);
    if (t == NULL) return;
    CHECK(t->engine == PACK_ENGINE_LINE_LOGIN && strcmp(t->service, "telnet") == 0);
    CHECK(t->n_ports == 2 && t->ports[0] == 23 && t->ports[1] == 2323);
    CHECK(t->max_bytes == 4096 && t->idle_timeout_ms == 15000 && t->session_deadline_ms == 30000);
    CHECK(t->max_attempts == 3);
    static const uint8_t neg[] = { 0xFF, 0xFD, 0x01, 0xFF, 0xFD, 0x1F, 0xFF, 0xFD, 0x21,
                                   0xFF, 0xFB, 0x01, 0xFF, 0xFB, 0x03 };
    CHECK(t->negotiation_len == sizeof(neg) && memcmp(t->negotiation, neg, sizeof(neg)) == 0);
    CHECK(strcmp(t->login, "{hostname} login: ") == 0);
    CHECK(strcmp(t->password, "Password: ") == 0);
    CHECK(strcmp(t->failure, "Login incorrect\r\n") == 0);
    CHECK(t->failure_delay_ms.min == 1500 && t->failure_delay_ms.max == 1500);
    CHECK(t->sev_handshake == PACK_SEV_HIGH && t->sev_login == PACK_SEV_HIGH);
    CHECK(t->credentials == PACK_CREDS_CLASSIFY);

    CHECK(p.n_creds >= 10);
    CHECK(pack_classify(&p, "root", 4, "xc3511", 6) == 1);
    CHECK(pack_classify(&p, "admin", 5, "admin", 5) == 3);
    CHECK(pack_classify(&p, "root", 4, "xc351", 5) == 0);          /* prefix is not a match */
    CHECK(pack_classify(&p, "root", 4, "xc35111", 7) == 0);
    CHECK(pack_classify(&p, "rootx", 4, "xc3511", 6) == 1);        /* length-bounded user */
    CHECK(pack_classify(&p, "secret", 6, "hunter2", 7) == 0);
    CHECK(pack_classify(NULL, "a", 1, "b", 1) == 0);

    char host[33];
    CHECK(pack_hostname(&p.persona, 0xb074, host, sizeof(host)) && strcmp(host, "android-b074") == 0);
    CHECK(pack_hostname(&p.persona, 0x000f, host, sizeof(host)) && strcmp(host, "android-000f") == 0);
    CHECK(!pack_hostname(&p.persona, 1, host, 8) && host[0] == '\0');   /* doesn't fit */

    char prompt[65];
    CHECK(pack_expand(t->login, "android-b074", prompt, sizeof(prompt)) &&
          strcmp(prompt, "android-b074 login: ") == 0);
    CHECK(!pack_expand(t->login, "android-b074", prompt, 10) && prompt[0] == '\0');
    CHECK(pack_expand("no placeholder", "x", prompt, sizeof(prompt)) && strcmp(prompt, "no placeholder") == 0);
    CHECK(pack_expand("{hostname}{hostname}", "ab", prompt, sizeof(prompt)) && strcmp(prompt, "abab") == 0);
}

/* Build a minimal valid pack by hand, then break it in specific ways. */
static size_t put(uint8_t *b, size_t at, uint8_t tag, const void *v, uint16_t len)
{
    b[at] = tag;
    b[at + 1] = (uint8_t)(len & 0xFF);
    b[at + 2] = (uint8_t)(len >> 8);
    memcpy(b + at + 3, v, len);
    return at + 3 + len;
}

static size_t put_u16(uint8_t *b, size_t at, uint8_t tag, uint16_t v)
{
    const uint8_t x[2] = { (uint8_t)(v & 0xFF), (uint8_t)(v >> 8) };
    return put(b, at, tag, x, 2);
}

static size_t put_u8(uint8_t *b, size_t at, uint8_t tag, uint8_t v)
{
    return put(b, at, tag, &v, 1);
}

typedef enum { MK_OK, MK_DUP_PORT, MK_BAD_HOST, MK_NO_TRAP, MK_TWO_PERSONAS, MK_BAD_ENGINE,
               MK_NUL_IN_STR, MK_RANGE_INVERTED, MK_UNKNOWN_TAG, MK_NTP_OK, MK_NTP_IP, MK_NTP_NODOT,
               MK_NTP_DASH, MK_NTP_FAST } mk_t;

static size_t make(uint8_t *b, mk_t how)
{
    uint8_t per[128], trap[256];
    size_t pn = 0, tn = 0;
    pn = put(per, pn, PF_ID, "pp", 2);
    pn = how == MK_BAD_HOST ? put(per, pn, PF_HOSTNAME, "Bad Host", 8) : put(per, pn, PF_HOSTNAME, "box-{rand4hex}", 14);
    if (how == MK_RANGE_INVERTED) {
        const uint8_t r[4] = { 10, 0, 5, 0 };
        pn = put(per, pn, PF_JITTER, r, 4);
    }
    if (how == MK_NTP_OK || how == MK_NTP_FAST) {
        pn = put(per, pn, PF_NTP_HOST, "time.Example-1.org", 18);
        const uint8_t r[4] = { how == MK_NTP_FAST ? 1 : 60, 0, 240, 0 };
        pn = put(per, pn, PF_NTP_EVERY, r, 4);
    }
    if (how == MK_NTP_IP) pn = put(per, pn, PF_NTP_HOST, "192.168.1.1", 11);
    if (how == MK_NTP_NODOT) pn = put(per, pn, PF_NTP_HOST, "router", 6);
    if (how == MK_NTP_DASH) pn = put(per, pn, PF_NTP_HOST, "a-.org", 6);
    tn = put(trap, tn, TF_ID, how == MK_NUL_IN_STR ? "t\0" : "tt", 2);
    tn = put_u8(trap, tn, TF_ENGINE, how == MK_BAD_ENGINE ? 99 : PACK_ENGINE_LINE_LOGIN);
    tn = put(trap, tn, TF_SERVICE, "telnet", 6);
    tn = put_u16(trap, tn, TF_PORT, 23);
    if (how == MK_DUP_PORT) tn = put_u16(trap, tn, TF_PORT, 23);
    tn = put_u16(trap, tn, TF_MAX_BYTES, 4096);
    tn = put_u16(trap, tn, TF_IDLE_MS, 15000);
    tn = put_u16(trap, tn, TF_DEADLINE_MS, 30000);
    tn = put_u8(trap, tn, TF_MAX_ATTEMPTS, 3);
    tn = put(trap, tn, TF_LOGIN, "login: ", 7);
    tn = put_u8(trap, tn, TF_SEV_HANDSHAKE, PACK_SEV_HIGH);
    if (how == MK_UNKNOWN_TAG) tn = put(trap, tn, 0x7F, "future", 6);

    size_t n = PACK_HEADER_LEN;
    n = put(b, n, PT_PERSONA, per, (uint16_t)pn);
    if (how == MK_TWO_PERSONAS) n = put(b, n, PT_PERSONA, per, (uint16_t)pn);
    if (how != MK_NO_TRAP) n = put(b, n, PT_TRAP, trap, (uint16_t)tn);
    memcpy(b, "MSPK", 4);
    b[4] = PACK_FORMAT;
    b[5] = 0;
    b[6] = (uint8_t)((n - PACK_HEADER_LEN) & 0xFF);
    b[7] = (uint8_t)((n - PACK_HEADER_LEN) >> 8);
    return n;
}

static void test_handmade(void)
{
    uint8_t b[512];
    size_t n = make(b, MK_OK);
    CHECK(pack_parse(b, n, &p) == PACK_OK && p.n_traps == 1 && p.traps[0].sev_login == PACK_SEV_HIGH);
    n = make(b, MK_UNKNOWN_TAG);
    CHECK(pack_parse(b, n, &p) == PACK_OK);                          /* skipped, not fatal */
    n = make(b, MK_DUP_PORT);        CHECK(pack_parse(b, n, &p) == PACK_ERR_FIELD);
    n = make(b, MK_BAD_HOST);        CHECK(pack_parse(b, n, &p) == PACK_ERR_FIELD);
    n = make(b, MK_NO_TRAP);         CHECK(pack_parse(b, n, &p) == PACK_ERR_MISSING);
    n = make(b, MK_TWO_PERSONAS);    CHECK(pack_parse(b, n, &p) == PACK_ERR_FIELD);
    n = make(b, MK_BAD_ENGINE);      CHECK(pack_parse(b, n, &p) == PACK_ERR_FIELD);
    n = make(b, MK_NUL_IN_STR);      CHECK(pack_parse(b, n, &p) == PACK_ERR_FIELD);
    n = make(b, MK_RANGE_INVERTED);  CHECK(pack_parse(b, n, &p) == PACK_ERR_FIELD);
    n = make(b, MK_NTP_OK);
    CHECK(pack_parse(b, n, &p) == PACK_OK && strcmp(p.persona.ntp_host, "time.Example-1.org") == 0 &&
          p.persona.ntp_every_min.min == 60 && p.persona.ntp_every_min.max == 240);
    n = make(b, MK_NTP_FAST);        CHECK(pack_parse(b, n, &p) == PACK_ERR_FIELD);   /* < 15 min */
    n = make(b, MK_NTP_IP);          CHECK(pack_parse(b, n, &p) == PACK_ERR_FIELD);   /* IP literal */
    n = make(b, MK_NTP_NODOT);       CHECK(pack_parse(b, n, &p) == PACK_ERR_FIELD);   /* a LAN name */
    n = make(b, MK_NTP_DASH);        CHECK(pack_parse(b, n, &p) == PACK_ERR_FIELD);

    n = make(b, MK_OK);
    b[4] = 2;                        CHECK(pack_parse(b, n, &p) == PACK_ERR_HEADER);   /* format */
    n = make(b, MK_OK);
    b[0] = 'X';                      CHECK(pack_parse(b, n, &p) == PACK_ERR_HEADER);   /* magic */
    n = make(b, MK_OK);
    CHECK(pack_parse(b, n - 1, &p) == PACK_ERR_HEADER);              /* length mismatch */
    CHECK(pack_parse(NULL, 10, &p) == PACK_ERR_ARG);
    CHECK(pack_parse(b, 3, &p) == PACK_ERR_HEADER);
    CHECK(strcmp(pack_strerror(PACK_ERR_FIELD), "bad field") == 0);
}

/* Truncations and random byte flips of the real pack must never crash
 * (ASan/UBSan watch) and must either parse or be rejected. */
static void test_mutations(const uint8_t *blob, size_t len)
{
    static uint8_t m[65536 + PACK_HEADER_LEN];
    for (size_t cut = 0; cut < len; cut++) {
        memcpy(m, blob, len);
        m[6] = (uint8_t)((cut > PACK_HEADER_LEN ? cut - PACK_HEADER_LEN : 0) & 0xFF);
        m[7] = (uint8_t)((cut > PACK_HEADER_LEN ? cut - PACK_HEADER_LEN : 0) >> 8);
        (void)pack_parse(m, cut, &p);
    }
    unsigned seed = 12345;
    int parsed = 0, rejected = 0;
    for (int i = 0; i < 20000; i++) {
        memcpy(m, blob, len);
        const int flips = 1 + i % 4;
        for (int k = 0; k < flips; k++) {
            seed = seed * 1103515245u + 12345u;
            const size_t at = PACK_HEADER_LEN + (seed >> 8) % (len - PACK_HEADER_LEN);
            seed = seed * 1103515245u + 12345u;
            m[at] = (uint8_t)(seed >> 16);
        }
        const pack_err_t e = pack_parse(m, len, &p);
        if (e == PACK_OK) {
            parsed++;
            /* Whatever parsed must still respect the limits. */
            CHECK(p.n_traps >= 1 && p.n_traps <= PACK_MAX_TRAPS && p.n_creds <= PACK_MAX_CREDS);
            for (uint8_t t = 0; t < p.n_traps; t++) {
                CHECK(p.traps[t].n_ports >= 1 && p.traps[t].n_ports <= PACK_MAX_PORTS);
                CHECK(strlen(p.traps[t].login) <= PACK_STR_MAX);
            }
        } else {
            rejected++;
        }
    }
    CHECK(parsed > 0 && rejected > 0);
}

int main(int argc, char **argv)
{
    static uint8_t blob[70000];
    const size_t len = argc > 1 ? load(argv[1], blob, sizeof(blob)) : 0;
    CHECK(len > PACK_HEADER_LEN);
    if (len > PACK_HEADER_LEN) {
        test_real_pack(blob, len);
        test_mutations(blob, len);
    }
    test_handmade();
    printf("test_pack: %d/%d checks passed\n", checks - fails, checks);
    return fails != 0;
}
