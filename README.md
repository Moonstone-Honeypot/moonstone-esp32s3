# Moonstone

Home-network honeypot on a Waveshare **ESP32-S3-ePaper-1.54 (V2)**. Moonstone
poses as a vulnerable device. Any connection to its fake services is treated
as a likely intrusion: it sounds an alarm on the onboard speaker and shows
the detection on a status page.

ESP-IDF **v6.1.1**, plain C.

## What runs where

| Port | What |
|---|---|
| 22 | Fake Dropbear SSH: real key exchange, 3 password prompts, always `Permission denied` |
| 23, 2323 | Fake BusyBox telnet login (decoy) |
| 8080 | Real status UI (read-only). The e-paper QR code points here. |
| 80 | Fake lighttpd login page: form and Basic auth attempts, request lines recorded |
| 554 | Fake NVR RTSP (H264DVR): Digest/Basic logins classified against known defaults |
| 5555 | Fake open ADB (Android TV box): bot commands recorded word for word, never executed |

## Components

| Component | Purpose |
|---|---|
| `board` | Power rails. The audio rail (GPIO42: amp + codec + mic) is off except while the alarm beeps. |
| `storage` | NVS: boot count and total detections (flushed at most once a minute) |
| `netmgr` | Wi-Fi station, back-off reconnect, power save off, IP-changed callback, ARP MAC lookup |
| `epaper`, `display` | E-paper driver, QR code with the IP printed below |
| `detect` | Pure-C event ring (32); 60 s dedupe per source and kind (scan / login), plus a locked IDF wrapper |
| `packs` | Compiled persona pack (built by `tools/packc.py` from `packs/`), parsed at boot |
| `event` | Event schema v4: every field tagged private or shareable; bounded JSON writer |
| `decoys/decoy_core` | Listener framework, caps, and the lwIP handshake hook |
| `decoys/engine_http` | http-login engine: login page from the pack, form + Basic auth classified, request lines recorded |
| `decoys/engine_rtsp` | rtsp engine: OPTIONS answered, everything else 401; Digest logins matched against known defaults |
| `decoys/req_parse` | Shared HTTP/RTSP request parser, MD5 and Digest (pure C, fuzzed) |
| `decoys/engine_ssh` | ssh-login engine on wolfSSH; persistent host key, usernames kept, passwords classified then wiped |
| `decoys/engine_adb` | adb engine: device banner, bot `shell:` commands recorded (never executed) |
| `decoys/engine_banner` | banner engine (SSH): sends the banner, records the client's first line |
| `decoys/engine_line_login` | line-login engine (Telnet), configured by the trap pack; passwords classified then wiped |
| `alarm` | One beep per intrusion attempt (max 4 queued) on the **onboard speaker** (default), or log only. Logs `ALARM` either way. |
| `webui` | Port 8080: `/`, `/app.js`, `/api/status`, `/api/events`, `POST /api/clear` (testing) |
| `test/host` | Host unit tests and fuzz target (no board needed) |

### Detection pipeline

1. **Handshake.** An lwIP hook (`LWIP_HOOK_TCP_INPACKET_PCB`) sees the ACK
   that completes a TCP handshake on a decoy port. The PCB must be in
   SYN_RCVD and the ackno must equal our ISN+1, so a spoofed source can't
   trigger it. This also catches scanners that reset before `accept()`
   (`nmap -sT`). The hook only enqueues; a task reports to `detect`.
2. **Session.** One `select()` acceptor over all decoy ports hands admitted
   connections to a fixed pool of 12 worker tasks created at boot.
   - Global cap: 12 sessions. Per-source cap: 10. Over-cap connections are
     reset immediately.
   - Handlers never touch the socket. `decoy_recv`/`decoy_send` enforce
     the idle timeout, the hard deadline and the byte cap, and the core
     always closes the socket.
3. **Dedupe.** Activity from a source within 60 s of its last activity
   updates the open event (connections, ports, login attempts, last 3
   usernames).
4. **Alarm (testing mode).** Every attempt (each handshake and each login)
   gives one short beep. Bursts are capped at 4 queued beeps, so a flood
   doesn't beep for minutes.

Telnet decoy: BusyBox option negotiation, `<hostname> login:` (the DHCP hostname, e.g. `android-b074`), up to 3
attempts, always `Login incorrect`, never a shell. Caps are 4 KB and 30 s
per session. Passwords are read, wiped and never stored or logged.
Usernames are reduced to printable ASCII and capped at 32 bytes.

## Setup

### Wi-Fi credentials

```bash
cd ~/esp/moonstone-web
. ~/esp/esp-idf-v6.1.1/export.sh
idf.py menuconfig        # Component config -> Moonstone Wi-Fi -> SSID / password; S, Q
```

Or edit `CONFIG_MOONSTONE_WIFI_SSID` / `CONFIG_MOONSTONE_WIFI_PASSWORD` in `sdkconfig`
directly. That file is gitignored, so credentials never reach git. The
password is never logged.

### Alarm sound

**Default: onboard speaker on J2.** The path is I2S → ES8311 DAC → NS4150B
amp. The amp, codec and microphone share one rail (GPIO42 → Q6 → PAVCC →
A3V3), so the rail is switched on only for each beep session, about 340 ms
for one beep. The log reports every session:

```
speaker: 1 beep(s); audio rail (amp/codec/mic) was on for 338 ms, now OFF
```

**The microphone is never recorded.** The firmware creates no I2S RX
channel and never configures the codec→ESP data pin (GPIO16). The codec is
also set up playback-only: ADC output muted, ADC volume 0, no input
selected, PGA/modulator and ADC bias powered down. `make -C test/host
check-no-capture` fails the test run if capture code ever appears.

For silent testing: menuconfig → *Moonstone alarm* → *Log only*.

The board beeps once at power-up as a hardware check.

### Build and flash

```bash
idf.py build
idf.py -p /dev/ttyACM0 flash monitor     # Ctrl+] exits the monitor
```

Only one program can hold `/dev/ttyACM0`: close any monitor before flashing.

## Tests

### Host (no board)

```bash
make -C test/host all-tests  # mic-capture guard + unit tests + fuzz smoke
make -C test/host            # unit tests + pack validation + transcript replay (ASan/UBSan)
make -C test/host fuzz-smoke # fuzz target, gcc random driver (2M inputs)
make -C test/host fuzz       # libFuzzer, needs clang (sudo apt install clang)
```

### On device

Run these from a machine on the same LAN as the board. Traffic that is
routed or NAT'd on its way to the board (a VPN subnet route, for example)
shows up as coming from the router.

| Command | Expect |
|---|---|
| `telnet <ip> 23` and `telnet <ip> 2323` | `android-xxxx login:`, 3x `Login incorrect`. One `ALARM` (and beeps). Event on the page with your usernames. |
| `nmap -Pn -sT -p 23,2323 <ip>` | One event listing both ports, not two |
| `head -c 100000 /dev/urandom \| nc <ip> 23` | Connection reset after 4 KB; no crash |
| 500 rapid connections | One event; log shows `rejected N (per-source cap)`; no reboot; `/api/status` free_heap stable |
| Open `http://<ip>:8080/` on a phone | No detection |
| Username `<script>alert(1)</script>` | Shown literally on the page, not executed |

`nmap` run as root defaults to a SYN scan, which never completes a
handshake and is **not** detected this sprint. Use `-sT`.

## Clearing detections (testing)

The **Clear detections** button (top left of the page) calls
`POST /api/clear`, which needs the header `X-Moonstone-Action: clear`:

```bash
curl -X POST -H "X-Moonstone-Action: clear" http://<ip>:8080/api/clear
```

It clears the in-memory list. The all-boots total is kept. The endpoint is
unauthenticated, so anyone on the LAN, an intruder included, could wipe the
list. Turn it off for real use with menuconfig → *Moonstone web UI* →
*Allow clearing detections* (`CONFIG_MOONSTONE_WEBUI_ALLOW_CLEAR=n`). That
removes the endpoint and hides the button.

## Known limits (Sprint 1)

- Times are relative (device uptime). No wall clock yet.
- IPv4 only. The address type and hook already carry IPv6.
- Credentials are compiled into the firmware in plain text until flash
  encryption is enabled.

## License

GPL-3.0. See `LICENSE`.
