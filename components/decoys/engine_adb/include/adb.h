#pragma once

/*
 * adb engine: an Android device's adbd over TCP (port 5555), the debug port
 * cheap TV boxes leave open and botnets (ADB.Miner, Trinity, ...) spread
 * through. Configured by the trap pack: device banner, auth mode, attempts.
 *
 *   auth none:  CNXN is answered with the device banner. Each OPEN (e.g.
 *               "shell:cd /data/local/tmp; wget ...; sh x.sh") is reported
 *               word for word. A shell command is answered from the pack's
 *               canned table (adb_shell_respond): fixed text only, "not
 *               found" for anything unknown, real exit codes (shell_v2
 *               framing when the client asks for it). Other services and an
 *               empty (interactive) shell: OKAY then CLSE. NOTHING is ever
 *               executed, read or looked up.
 *   auth token: CNXN gets an AUTH TOKEN challenge; signatures are refused
 *               with a new token; an offered RSA public key is reported (it
 *               can link attacks by the same actor) and never accepted.
 *
 * After limits.max_attempts OPENs / key offers the connection closes.
 * Pure C on the decoy_core handler API: host replay and fuzzing run it.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "decoy_core.h"
#include "pack.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ---- wire format (pure, exposed for tests) ------------------------------ */

#define ADB_CNXN 0x4e584e43u
#define ADB_AUTH 0x48545541u
#define ADB_OPEN 0x4e45504fu
#define ADB_OKAY 0x59414b4fu
#define ADB_CLSE 0x45534c43u
#define ADB_WRTE 0x45545257u
#define ADB_STLS 0x534c5453u

#define ADB_HDR_LEN      24
#define ADB_VERSION      0x01000000u  /* with payload checksums: what nmap's probe expects */
#define ADB_MAX_PAYLOAD  4096u        /* advertised in CNXN; nmap matches on it */

typedef struct {
    uint32_t command, arg0, arg1, data_length, data_check, magic;
} adb_hdr_t;

/** Decode a 24-byte header. False if the magic doesn't match the command. */
bool adb_hdr_decode(const uint8_t b[ADB_HDR_LEN], adb_hdr_t *h);

/** Build one message (header + payload) into out. Returns its length, 0 if it doesn't fit.
 *  payload may already sit at out + ADB_HDR_LEN (built in place): it isn't copied then. */
size_t adb_msg_build(uint8_t *out, size_t cap, uint32_t command, uint32_t arg0, uint32_t arg1,
                     const void *payload, size_t payload_len);

/* ---- canned shell (pure, exposed for tests) ------------------------------ */

#define ADB_SHELL_OUT_MAX 1024    /* one reply, all parts of a command chain (stack budget) */

/**
 * Answer a shell command line from the trap's canned table. The line is split
 * on ';', '&&', '||' and newlines; each part gets the longest table entry it
 * equals or starts with (entry + ' '), the built-in echo, or the not_found
 * template. {cmd}/{arg1} in outputs are the part's first two words, cleaned
 * to printable text. Returns bytes written to out; *exit_code is the last
 * part's (the entry's exit code, default 0; 127 not found).
 */
size_t adb_shell_respond(const pack_trap_t *t, const char *line, size_t len, char *out, size_t cap,
                         int *exit_code);

/* ---- engine ---------------------------------------------------------------- */

typedef enum { ADB_AUTH_NONE = 1, ADB_AUTH_TOKEN = 2 } adb_auth_mode_t;

typedef struct {
    const pack_trap_t *trap;
    uint32_t (*random)(void);
} adb_cfg_t;

bool adb_prepare(adb_cfg_t *cfg, const pack_trap_t *trap, uint32_t (*random)(void));

/** decoy_core session handler; ctx is a prepared adb_cfg_t. */
void adb_session(decoy_session_t *s, void *ctx);

#ifdef __cplusplus
}
#endif
