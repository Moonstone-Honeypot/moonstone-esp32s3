#!/usr/bin/env python3
"""Compare a replayed event (JSON from ./replay) with a trap's expect.yaml.

    replay_check.py <expect.yaml> <transcript> < event.json

Checks the fields expect.yaml names, aggregates its per-attempt credential
list the way detect_core does, and makes sure no password the transcript
sent appears anywhere in the event (D-08: passwords are never stored).
"""
import json
import sys

import yaml

SEV = {"low", "medium", "high"}


def passwords_from(transcript):
    """(passwords, usernames): '>' lines answering 'Password:' vs other prompts."""
    pws, users, want_pw = [], set(), False
    with open(transcript, encoding="utf-8") as f:
        for line in f:
            line = line.rstrip("\r\n")
            if line.startswith("< ") and "Password" in line:
                want_pw = True
            elif line.startswith("> "):
                (pws.append if want_pw else users.add)(line[2:])
                want_pw = False
    return pws, users


def main():
    exp_path, transcript = sys.argv[1], sys.argv[2]
    raw = sys.stdin.read()
    ev = json.loads(raw)
    exp = yaml.safe_load(open(exp_path, encoding="utf-8"))
    errors = []

    def eq(name, got, want):
        if got != want:
            errors.append(f"{name}: got {got!r}, want {want!r}")

    events = exp.get("events", [])
    if len(events) != 1:
        errors.append(f"expect.yaml must list exactly one event per transcript, has {len(events)}")
    else:
        x = events[0]
        eq("kind", ev.get("kind"), x.get("kind"))
        traps = [t.get("trap") for t in ev.get("targets", [])]
        if x.get("trap") not in traps:
            errors.append(f"trap: {x.get('trap')!r} not in event targets {traps}")
        if "client" in x and x["client"] not in ev.get("clients", []):
            errors.append(f"client: {x['client']!r} not in event clients {ev.get('clients')}")
        for key in ("persona", "severity", "connections", "login_attempts", "usernames"):
            if key in x:
                eq(key, ev.get(key), x[key])
        if "credentials" in x:
            known_ids, known, unknown = [], 0, 0
            for c in x["credentials"]:
                if c["class"] == "known_default":
                    known += 1
                    if c["id"] not in known_ids:
                        known_ids.append(c["id"])
                else:
                    unknown += 1
            got = ev.get("credentials", {})
            eq("credentials.known", got.get("known"), known)
            eq("credentials.unknown", got.get("unknown"), unknown)
            eq("credentials.known_ids", got.get("known_ids"), known_ids[:4])

    if exp.get("passwords_stored") is False:
        pws, users = passwords_from(transcript)
        for pw in pws:
            # A password that was also typed as a username legitimately shows up.
            if pw and pw not in users and f'"{pw}"' in raw:
                errors.append(f"password {pw!r} appears in the event")

    for e in errors:
        print(f"replay_check: {exp_path}: {e}", file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
