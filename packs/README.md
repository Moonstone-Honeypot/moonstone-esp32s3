# packs/: traps, personas and credential lists

Everything that describes *what Moonstone pretends to be* lives here, as
readable YAML. Firmware only contains the protocol **engines** that run it.

```
packs/
  README.md
  schema/
    trap.schema.json        # validates every trap.yaml
    persona.schema.json     # validates every persona.yaml
  creds/
    known-defaults.yaml     # default credentials with stable IDs
  traps/
    <trap-id>/
      trap.yaml             # one service: engine, ports, banners, prompts, rules
      README.md             # what real device it imitates, sources
      tests/
        *.transcript        # recorded attacker sessions
        *.expect.yaml       # events the replay must produce
  personas/
    <persona-id>/
      persona.yaml          # which traps, on which ports, plus passive signals
      README.md
  intel/                    # about OTHER devices on the LAN (S3 "who did it")
    vendors.yaml            # vendor names, Moonstone's own kind, IEEE org-name regex
    oui.generated.tsv       # MAC prefixes per vendor (tools/ouigen.py; committed)
    scanback.yaml           # ports scan-back tries, with hints
```

## Traps vs personas vs engines

| Layer | Lives in | Changes need | Example |
|---|---|---|---|
| **Engine** | `components/decoys/engine_*` (firmware) | firmware release, fuzzing | `line-login`: IAC filter, prompt, N attempts |
| **Trap** | `packs/traps/` | pack release | BusyBox Telnet: negotiation bytes, `login:` prompt |
| **Persona** | `packs/personas/` | pack release | Android TV box: ADB + Telnet + HTTP + RTSP, hostname `android-5c3a` |

- A new **device flavour** = a new trap or persona. No firmware change.
- A new **protocol** = a new engine (firmware) plus a trap that uses it.

## Rules for pack authors

1. **Data only.** No scripts, expressions or code in packs. Engines expose
   fixed parameters; packs fill them in. Unknown keys fail validation.
2. **Everything bounded.** Byte caps, timeouts and attempt counts are
   required fields, and the schema enforces maximums.
3. **Byte strings as hex** when they contain control bytes (`FF FD 21`).
   Plain text otherwise.
4. **Cite sources.** Each trap's README names the real device and firmware it
   imitates and where the banners came from (packet capture, nmap
   service-probes line, vendor docs).
5. **Ship tests.** At least one transcript per trap. The host replay must
   produce exactly the expected events. Exception: traps on engines whose
   traffic is encrypted (`ssh-login`) can't be replayed from a text
   transcript; their README lists the hardware test instead.
6. **Consistency.** A persona's passive signals (hostname, mDNS, SSDP, DHCP
   vendor class) must describe the same device its traps imitate.
7. **No attacker-controlled text in templates.** Spoken and displayed
   strings in packs are fixed text.

## Build and delivery

- **Now (S2):** `tools/packc` validates YAML against `schema/`, resolves
  persona → trap references, and emits one compact JSON blob into a separate
  `packs` flash partition. The device parses it at boot with fixed limits.
- **Later (Phase D):** the same blob is signed and delivered on its own update
  channel with its own rollback (D-14).

## LAN intel

`packs/intel/` describes other devices, not Moonstone. packc compiles it
into a separate blob (`intel.bin`, its own format: the OUI table is ~50 KB).
To add a vendor, add a line to `vendors.yaml` and regenerate the table:

```bash
curl -o /tmp/oui.csv https://standards-oui.ieee.org/oui/oui.csv
~/.espressif/python_env/idf6.1_py3.13_env/bin/python tools/ouigen.py --csv /tmp/oui.csv --packs packs
```

`kind` is what `{device_type}` may say (rule 8), so it comes from this
table only, never from a device's own banner or hostname.

## Adding a trap

1. Copy an existing trap directory.
2. Edit `trap.yaml`; pick an existing `engine`.
3. Record a transcript (`nc`, `nmap -sV`, or a real bot hit) into `tests/`.
4. `make -C test/host packs` — validates and replays.
5. Reference it from a persona.
