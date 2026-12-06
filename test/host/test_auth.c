/* Host tests for components/auth/auth_core.c (home-mode login, D-11). */
#include <stdio.h>
#include <string.h>

#include "auth_core.h"

static int checks, failures;
#define CHECK(c) do { checks++; if (!(c)) { failures++; printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #c); } } while (0)

static void rng_xs(void *buf, size_t len, void *ctx)        /* xorshift32, deterministic */
{
    uint32_t *s = ctx;
    unsigned char *b = buf;
    for (size_t i = 0; i < len; i++) {
        *s ^= *s << 13; *s ^= *s >> 17; *s ^= *s << 5;
        b[i] = (unsigned char)(*s >> 24);
    }
}

static void rng_ff(void *buf, size_t len, void *ctx)        /* broken RNG: always 0xFF */
{
    (void)ctx;
    memset(buf, 0xFF, len);
}

static bool valid_token(const char *t)
{
    if (strlen(t) != AUTH_TOKEN_LEN) return false;
    for (size_t i = 0; i < AUTH_TOKEN_LEN; i++) {
        if (!((t[i] >= 'A' && t[i] <= 'Z') || (t[i] >= '0' && t[i] <= '9'))) return false;
    }
    return true;
}

static size_t mkpath(char *p, const char *tok)
{
    p[0] = '/';
    strcpy(p + 1, tok);
    return strlen(p);
}

int main(void)
{
    uint32_t seed = 0x12345678u;
    auth_core_t a;
    auth_core_init(&a, rng_xs, &seed);
    char tok[AUTH_TOKEN_LEN + 1], tok2[AUTH_TOKEN_LEN + 1], sid[AUTH_SID_LEN + 1], sid2[AUTH_SID_LEN + 1];
    char path[64];
    uint32_t gen, gen2;

    /* A token: 16 chars A-Z0-9, stable until used or expired. */
    CHECK(auth_core_token(&a, 100, tok, &gen) && valid_token(tok));
    CHECK(auth_core_token(&a, 200, tok2, &gen2) && strcmp(tok, tok2) == 0 && gen == gen2);

    /* Wrong paths never redeem and change nothing. */
    size_t n = mkpath(path, tok);
    CHECK(!auth_core_redeem(&a, path, n - 1, 300, sid));                 /* short */
    path[1] ^= 0x20;                                                     /* case flipped */
    CHECK(!auth_core_redeem(&a, path, n, 300, sid));
    path[1] ^= 0x20;
    char longer[80];
    snprintf(longer, sizeof(longer), "%s/", path);
    CHECK(!auth_core_redeem(&a, longer, strlen(longer), 300, sid));      /* trailing slash */
    CHECK(!auth_core_redeem(&a, path + 1, n - 1, 300, sid));             /* no leading slash */
    char other[64];
    snprintf(other, sizeof(other), "%s", path);
    other[AUTH_TOKEN_LEN] = other[AUTH_TOKEN_LEN] == 'A' ? 'B' : 'A';    /* last char differs */
    CHECK(!auth_core_redeem(&a, other, n, 300, sid));
    CHECK(!auth_core_redeem(&a, NULL, n, 300, sid));
    CHECK(auth_core_token(&a, 300, tok2, &gen2) && strcmp(tok, tok2) == 0 && gen == gen2);
    CHECK(!auth_core_session(&a, "", 0, 300));

    /* The right token: a session, and the token is burned. */
    CHECK(auth_core_redeem(&a, path, n, 300, sid) && strlen(sid) == AUTH_SID_LEN);
    for (size_t i = 0; i < AUTH_SID_LEN; i++) CHECK((sid[i] >= '0' && sid[i] <= '9') || (sid[i] >= 'a' && sid[i] <= 'f'));
    CHECK(!auth_core_redeem(&a, path, n, 301, sid2));                    /* single use */
    CHECK(auth_core_token(&a, 301, tok2, &gen2) && valid_token(tok2) && strcmp(tok, tok2) != 0 && gen2 != gen);
    CHECK(auth_core_session(&a, sid, AUTH_SID_LEN, 302));
    char badsid[AUTH_SID_LEN + 1];
    memcpy(badsid, sid, sizeof(badsid));
    badsid[0] = badsid[0] == 'a' ? 'b' : 'a';
    CHECK(!auth_core_session(&a, badsid, AUTH_SID_LEN, 303));
    CHECK(!auth_core_session(&a, sid, AUTH_SID_LEN - 1, 303));
    CHECK(auth_core_session(&a, sid, AUTH_SID_LEN, 303));                /* a wrong cookie doesn't end it */

    /* Idle timeout, refreshed by use. */
    CHECK(auth_core_session(&a, sid, AUTH_SID_LEN, 303 + AUTH_SESSION_IDLE_S - 1));
    CHECK(auth_core_session(&a, sid, AUTH_SID_LEN, 303 + 2 * AUTH_SESSION_IDLE_S - 2));
    CHECK(!auth_core_session(&a, sid, AUTH_SID_LEN, 303 + 3 * AUTH_SESSION_IDLE_S));
    CHECK(!auth_core_session(&a, sid, AUTH_SID_LEN, 303 + 3 * AUTH_SESSION_IDLE_S + 1));

    /* One session: a new login ends the old one. */
    uint32_t t = 5000;
    CHECK(auth_core_token(&a, t, tok, NULL));
    n = mkpath(path, tok);
    CHECK(auth_core_redeem(&a, path, n, t, sid));
    CHECK(auth_core_token(&a, t, tok, NULL));
    n = mkpath(path, tok);
    CHECK(auth_core_redeem(&a, path, n, t + 1, sid2) && strcmp(sid, sid2) != 0);
    CHECK(!auth_core_session(&a, sid, AUTH_SID_LEN, t + 2));
    CHECK(auth_core_session(&a, sid2, AUTH_SID_LEN, t + 2));

    /* ARP spoof (D-10): every session ends. */
    auth_core_end_sessions(&a);
    CHECK(!auth_core_session(&a, sid2, AUTH_SID_LEN, t + 3));

    /* Token expiry: an expired token never redeems; a new one replaces it. */
    t = 10000;
    CHECK(auth_core_token(&a, t, tok, &gen));
    n = mkpath(path, tok);
    CHECK(!auth_core_redeem(&a, path, n, t + AUTH_TOKEN_TTL_S, sid));
    CHECK(auth_core_token(&a, t + AUTH_TOKEN_TTL_S, tok2, &gen2) && strcmp(tok, tok2) != 0 && gen2 != gen);
    CHECK(!auth_core_redeem(&a, path, n, t + AUTH_TOKEN_TTL_S, sid));
    n = mkpath(path, tok2);
    CHECK(auth_core_redeem(&a, path, n, t + AUTH_TOKEN_TTL_S + AUTH_TOKEN_TTL_S - 1, sid));

    /* Uptime wrap: differences are unsigned. */
    t = 0xFFFFFF00u;
    CHECK(auth_core_token(&a, t, tok, NULL));
    n = mkpath(path, tok);
    CHECK(auth_core_redeem(&a, path, n, t + 0x200u, sid));               /* wrapped, 512 s later */
    CHECK(auth_core_session(&a, sid, AUTH_SID_LEN, t + 0x300u));

    /* Tokens look random: no two of 2000 alike, every symbol used. */
    static char seen[2000][AUTH_TOKEN_LEN + 1];
    int used[128] = { 0 };
    bool dup = false;
    for (int i = 0; i < 2000; i++) {
        CHECK(auth_core_token(&a, t, seen[i], NULL));
        n = mkpath(path, seen[i]);
        CHECK(auth_core_redeem(&a, path, n, t, sid));
        for (int k = 0; k < AUTH_TOKEN_LEN; k++) used[(unsigned char)seen[i][k]]++;
        for (int j = 0; j < i && !dup; j++) dup = strcmp(seen[i], seen[j]) == 0;
    }
    CHECK(!dup);
    int symbols = 0;
    for (int c = 0; c < 128; c++) symbols += used[c] > 0;
    CHECK(symbols == 36);

    /* A broken RNG: no token at all, never a predictable one. */
    auth_core_t b;
    auth_core_init(&b, rng_ff, NULL);
    CHECK(!auth_core_token(&b, 1, tok, &gen) && tok[0] == '\0');
    CHECK(!auth_core_redeem(&b, "/AAAAAAAAAAAAAAAA", 17, 1, sid));
    CHECK(!auth_core_redeem(&b, "/", 1, 1, sid));

    /* No RNG, NULLs. */
    auth_core_t c;
    auth_core_init(&c, NULL, NULL);
    CHECK(!auth_core_token(&c, 1, tok, NULL));
    CHECK(!auth_core_token(NULL, 1, tok, NULL));
    CHECK(!auth_core_session(NULL, sid, AUTH_SID_LEN, 1));
    auth_core_end_sessions(NULL);

    /* Revoke: the session ends and the token is replaced. */
    {
        auth_core_t r;
        uint32_t rs = 99;
        auth_core_init(&r, rng_xs, &rs);
        CHECK(auth_core_token(&r, 1, tok, &gen));
        n = mkpath(path, tok);
        CHECK(auth_core_redeem(&r, path, n, 1, sid));
        CHECK(auth_core_token(&r, 1, tok, &gen));
        auth_core_revoke(&r);
        CHECK(!auth_core_session(&r, sid, AUTH_SID_LEN, 2));
        CHECK(!auth_core_redeem(&r, path, n, 2, sid2));                 /* the drawn token is void */
        n = mkpath(path, tok);
        CHECK(!auth_core_redeem(&r, path, n, 2, sid2));
        CHECK(auth_core_token(&r, 2, tok2, &gen2) && strcmp(tok, tok2) != 0 && gen2 != gen);
        auth_core_revoke(NULL);
    }

    /* Frame check: who may claim the session's address. */
    {
        const uint8_t me[6] = { 0x36, 0xcc, 0xcf, 0xa8, 0xb8, 0x82 }, mitm[6] = { 0xac, 0x74, 0xb1, 1, 2, 3 };
        const uint8_t ipb[4] = { 192, 168, 1, 94 }, ipo[4] = { 192, 168, 1, 66 };
        uint32_t ip;
        memcpy(&ip, ipb, 4);
        uint8_t f[64];
        /* IPv4 from the session's address */
        memset(f, 0, sizeof(f));
        memcpy(f + 6, me, 6);
        f[12] = 0x08; f[13] = 0x00; f[14] = 0x45;
        memcpy(f + 14 + 12, ipb, 4);
        CHECK(!auth_core_frame_mismatch(f, 34, ip, me));
        memcpy(f + 6, mitm, 6);                                          /* relayed by another MAC */
        CHECK(auth_core_frame_mismatch(f, 34, ip, me));
        CHECK(!auth_core_frame_mismatch(f, 33, ip, me));                  /* too short */
        memcpy(f + 14 + 12, ipo, 4);                                   /* another host: not ours to judge */
        CHECK(!auth_core_frame_mismatch(f, 34, ip, me));
        memcpy(f + 14 + 12, ipb, 4);
        f[14] = 0x65;                                                    /* not IPv4 */
        CHECK(!auth_core_frame_mismatch(f, 34, ip, me));
        f[14] = 0x45;
        CHECK(!auth_core_frame_mismatch(f, 34, 0, me));                   /* no session */
        CHECK(!auth_core_frame_mismatch(NULL, 34, ip, me));
        /* ARP */
        memset(f, 0, sizeof(f));
        memcpy(f + 6, me, 6);
        f[12] = 0x08; f[13] = 0x06;
        const uint8_t hdr[6] = { 0, 1, 0x08, 0, 6, 4 };
        memcpy(f + 14, hdr, 6);
        f[14 + 7] = 2;                                                   /* reply */
        memcpy(f + 14 + 8, me, 6);
        memcpy(f + 14 + 14, ipb, 4);
        CHECK(!auth_core_frame_mismatch(f, 42, ip, me));
        memcpy(f + 14 + 8, mitm, 6);                                     /* poisoning: our peer's IP, another MAC */
        CHECK(auth_core_frame_mismatch(f, 42, ip, me));
        CHECK(!auth_core_frame_mismatch(f, 41, ip, me));
        memcpy(f + 14 + 8, me, 6);
        memcpy(f + 6, mitm, 6);                                          /* forged sender field, other frame source */
        CHECK(auth_core_frame_mismatch(f, 42, ip, me));
        memcpy(f + 6, me, 6);
        memcpy(f + 14 + 14, ipo, 4);
        memcpy(f + 14 + 8, mitm, 6);                                     /* about another host */
        CHECK(!auth_core_frame_mismatch(f, 42, ip, me));
        f[14 + 4] = 8;                                                   /* not Ethernet/IPv4 ARP */
        memcpy(f + 14 + 14, ipb, 4);
        CHECK(!auth_core_frame_mismatch(f, 42, ip, me));
        /* Other types */
        f[12] = 0x86; f[13] = 0xdd;
        CHECK(!auth_core_frame_mismatch(f, 64, ip, me));
    }

    printf("test_auth: %d checks, %d failures\n", checks, failures);
    return failures != 0;
}
