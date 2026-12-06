# telnet-busybox

Imitates the BusyBox `telnetd` found on cheap routers, NVRs, IP cameras and
Android TV boxes with Telnet left enabled. Mirai and its descendants (and,
more recently, LLM-assisted botnets such as TuxBot v3) brute-force it with
default credential lists.

- **Engine:** `line-login`
- **Behaviour:** option negotiation, `<hostname> login:` / `Password:`, three
  attempts, always `Login incorrect` (after 1.5 s), then close. Never a shell.
- **Captured:** usernames. Passwords are compared with
  `creds/known-defaults.yaml` on arrival (known default ID or `unknown`) and
  wiped; they are never stored, logged or shown.
- **Sources:** nmap `nmap-service-probes` BusyBox telnetd match (~line 4091).
  TODO: replace with a packet capture from a real device before release.

## Tests

- `tests/mirai-defaults.transcript` — a bot trying three default pairs.
- `tests/mirai-defaults.expect.yaml` — expected events.
