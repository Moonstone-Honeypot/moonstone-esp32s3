# adb-p281

An Android TV box with ADB over TCP left enabled on port 5555, the exposure
ADB.Miner, Trinity and similar botnets spread through: connect, run a shell
command that downloads and starts the payload.

- **Engine:** `adb-cnxn`, auth `none`
- **Behaviour:** CNXN gets the device banner. Every OPEN (`shell:...`,
  `sync:`, `tcp:...`) is recorded word for word. Shell commands are answered
  from the `responses` table (Android 7.1.2, armv7, uid shell), anything else
  `/system/bin/sh: X: not found`, with real exit codes (shell_v2 framing for
  modern clients). **Nothing is ever executed.** `adb shell` with no command
  (interactive) opens and closes. Non-ADB input: closed.
- **Extending:** add `{ cmd, out, exit }` entries for whatever bots ask; the
  longest matching entry wins, `{cmd}`/`{arg1}` are the first words.
- **Captured:** the client's own banner (`host::features=...` names the
  tool) and the commands, including the payload download URL.
- **Sources:** nmap `nmap-service-probes` adbConnect probe and matches
  (~lines 16932-16948); adb protocol: AOSP `adb/protocol.txt`.

## Tests

- `nmap-probe`: nmap's exact adbConnect bytes; the reply must match its regex.
- `botnet-shell`: CNXN, then an ADB.Miner-style `shell:` download chain (not found x2).
- `recon-v2`: a modern client (shell_v2) asking the CPU ABI: framed stdout + exit 0.
- `garbage`: not ADB: closed without a reply.
