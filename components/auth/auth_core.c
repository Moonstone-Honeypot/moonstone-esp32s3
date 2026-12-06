#include "auth_core.h"

#include <string.h>

static const char ALPHABET[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";   /* QR alphanumeric mode */
#define ALPHA_N 36u
#define ACCEPT_BELOW 252u            /* 7 * 36: rejection sampling, no modulo bias */
#define MAX_DRAWS 8                  /* refills before giving up on a broken RNG */

/* Constant time for equal lengths; the length itself is not secret. */
static bool ct_equal(const char *a, const char *b, size_t n)
{
    unsigned char d = 0;
    for (size_t i = 0; i < n; i++) d |= (unsigned char)(a[i] ^ b[i]);
    return d == 0;
}

static bool mint_token(auth_core_t *a, uint32_t now_s)
{
    size_t got = 0;
    for (int draw = 0; draw < MAX_DRAWS && got < AUTH_TOKEN_LEN; draw++) {
        unsigned char r[32];
        a->rng(r, sizeof(r), a->rng_ctx);
        for (size_t i = 0; i < sizeof(r) && got < AUTH_TOKEN_LEN; i++) {
            if (r[i] < ACCEPT_BELOW) a->token[got++] = ALPHABET[r[i] % ALPHA_N];
        }
        memset(r, 0, sizeof(r));
    }
    a->token_gen++;
    if (got < AUTH_TOKEN_LEN) {
        memset(a->token, 0, sizeof(a->token));
        a->token_valid = false;
        return false;
    }
    a->token[AUTH_TOKEN_LEN] = '\0';
    a->token_valid = true;
    a->token_made_s = now_s;
    return true;
}

static void mint_sid(auth_core_t *a, uint32_t now_s)
{
    static const char HEX[] = "0123456789abcdef";
    unsigned char r[AUTH_SID_LEN / 2];
    a->rng(r, sizeof(r), a->rng_ctx);
    for (size_t i = 0; i < sizeof(r); i++) {
        a->sid[2 * i] = HEX[r[i] >> 4];
        a->sid[2 * i + 1] = HEX[r[i] & 15u];
    }
    memset(r, 0, sizeof(r));
    a->sid[AUTH_SID_LEN] = '\0';
    a->sid_valid = true;
    a->sid_seen_s = now_s;
}

void auth_core_init(auth_core_t *a, auth_rng_t rng, void *rng_ctx)
{
    if (a == NULL) return;
    memset(a, 0, sizeof(*a));
    a->rng = rng;
    a->rng_ctx = rng_ctx;
}

bool auth_core_token(auth_core_t *a, uint32_t now_s, char out[AUTH_TOKEN_LEN + 1], uint32_t *gen)
{
    if (a == NULL || a->rng == NULL || out == NULL) return false;
    if (!a->token_valid || now_s - a->token_made_s >= AUTH_TOKEN_TTL_S) (void)mint_token(a, now_s);
    if (gen != NULL) *gen = a->token_gen;
    if (!a->token_valid) {
        out[0] = '\0';
        return false;
    }
    memcpy(out, a->token, AUTH_TOKEN_LEN + 1);
    return true;
}

bool auth_core_redeem(auth_core_t *a, const char *path, size_t path_len, uint32_t now_s,
                      char sid_out[AUTH_SID_LEN + 1])
{
    if (a == NULL || a->rng == NULL || path == NULL || sid_out == NULL) return false;
    if (!a->token_valid || now_s - a->token_made_s >= AUTH_TOKEN_TTL_S) return false;
    if (path_len != AUTH_TOKEN_LEN + 1 || path[0] != '/') return false;
    if (!ct_equal(path + 1, a->token, AUTH_TOKEN_LEN)) return false;

    (void)mint_token(a, now_s);         /* burn: the old token never works again */
    mint_sid(a, now_s);                 /* one session: replaces any other */
    memcpy(sid_out, a->sid, AUTH_SID_LEN + 1);
    return true;
}

bool auth_core_session(auth_core_t *a, const char *sid, size_t sid_len, uint32_t now_s)
{
    if (a == NULL || sid == NULL || !a->sid_valid || sid_len != AUTH_SID_LEN) return false;
    if (now_s - a->sid_seen_s >= AUTH_SESSION_IDLE_S) {
        auth_core_end_sessions(a);
        return false;
    }
    if (!ct_equal(sid, a->sid, AUTH_SID_LEN)) return false;
    a->sid_seen_s = now_s;
    return true;
}

void auth_core_end_sessions(auth_core_t *a)
{
    if (a == NULL) return;
    memset(a->sid, 0, sizeof(a->sid));
    a->sid_valid = false;
}

void auth_core_revoke(auth_core_t *a)
{
    if (a == NULL) return;
    auth_core_end_sessions(a);
    memset(a->token, 0, sizeof(a->token));
    a->token_valid = false;
}

bool auth_core_frame_mismatch(const uint8_t *frame, size_t len, uint32_t ip, const uint8_t mac[6])
{
    if (frame == NULL || mac == NULL || ip == 0 || len < 14) return false;
    const uint16_t type = (uint16_t)((frame[12] << 8) | frame[13]);
    const uint8_t *eth_src = frame + 6;
    if (type == 0x0800) {                                   /* IPv4: source address at +12 */
        if (len < 14 + 20 || (frame[14] >> 4) != 4) return false;
        if (memcmp(frame + 14 + 12, &ip, 4) != 0) return false;
        return memcmp(eth_src, mac, 6) != 0;
    }
    if (type == 0x0806) {                                   /* ARP: sender MAC +8, sender IP +14 */
        if (len < 14 + 28) return false;
        const uint8_t *arp = frame + 14;
        if (arp[0] != 0 || arp[1] != 1 || arp[2] != 0x08 || arp[3] != 0 || arp[4] != 6 || arp[5] != 4) return false;
        if (memcmp(arp + 14, &ip, 4) != 0) return false;
        return memcmp(arp + 8, mac, 6) != 0 || memcmp(eth_src, mac, 6) != 0;
    }
    return false;
}
