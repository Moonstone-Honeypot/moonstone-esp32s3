#!/usr/bin/env python3
"""voicegen: check packs/voice/announcements.yaml and turn it into a C table.

    voicegen.py --packs packs --ident components/detect/ident.c --out announce_table.h
    voicegen.py --packs packs --ident components/detect/ident.c --check

Rule 8: the sentences are fixed text plus allow-listed variables that the
firmware fills from its own tables. This tool rejects anything else, so a typo
in the file fails the build instead of reaching the speaker.
"""
import argparse
import os
import re
import sys

import yaml

KINDS = ("login", "scan", "arp_spoof", "identified", "session_spoof", "test")              # order = announce_kind_t
VARIANTS = ("default", "with_device", "no_ip", "with_vendor")      # order = announce_variant_t
VARS = {"service", "src_ip", "device_type", "vendor", "count"}
MAX_LEN = 160
SUFFIX_MAX = 60
# Longest expansions, for the length check (src_ip: "two hundred fifty five";
# count: up to 999,999 in words).
WORST = {"src_ip": 22, "count": 70}
TEXT_RE = re.compile(r"^[A-Za-z .,'!?\-{}_]+$")
NAME_RE = re.compile(r"^[A-Za-z .,'\-]*$")


class Bad(Exception):
    pass


def ident_classes(path):
    """The class names, in enum order, from ident.c's CLASSES table."""
    with open(path) as f:
        m = re.search(r"CLASSES\[\]\s*=\s*\{(.*?)\};", f.read(), re.S)
    if not m:
        raise Bad(f"{path}: CLASSES table not found")
    return re.findall(r'"([a-z_]+)"', m.group(1))


def trap_services(packs):
    out = set()
    base = os.path.join(packs, "traps")
    for d in sorted(os.listdir(base)):
        p = os.path.join(base, d, "trap.yaml")
        if os.path.isfile(p):
            with open(p) as f:
                svc = (yaml.safe_load(f) or {}).get("service")
            if svc:
                out.add(svc)
    return out


def intel_vendors(packs):
    """Every vendor name Moonstone's intel can produce: vendors.yaml names and
    any `vendor:` value in packs/intel/*.yaml (hints, probes, rules)."""
    out = set()

    def walk(x, in_vendors_list=False):
        if isinstance(x, dict):
            for k, v in x.items():
                if k == "vendor" and isinstance(v, str):
                    out.add(v)
                elif k == "name" and in_vendors_list and isinstance(v, str):
                    out.add(v)
                else:
                    walk(v, in_vendors_list or k == "vendors")
        elif isinstance(x, list):
            for v in x:
                walk(v, in_vendors_list)

    base = os.path.join(packs, "intel")
    for f in sorted(os.listdir(base)):
        if f.endswith(".yaml"):
            with open(os.path.join(base, f)) as fh:
                walk(yaml.safe_load(fh))
    return out


def check_name(where, s, allow_empty=False):
    if not isinstance(s, str) or (not s and not allow_empty):
        raise Bad(f"{where}: must be a non-empty string")
    if not NAME_RE.match(s) or len(s) > 40:
        raise Bad(f"{where}: letters, spaces and . , ' - only, at most 40 characters: {s!r}")
    return s


def check_sentence(where, s, names_max):
    if not isinstance(s, str) or not s.strip():
        raise Bad(f"{where}: must be a non-empty string")
    if any(c.isdigit() for c in s):
        raise Bad(f"{where}: write numbers as words: {s!r}")
    if not TEXT_RE.match(s):
        raise Bad(f"{where}: letters, spaces and . , ' ! ? - only: {s!r}")
    used = re.findall(r"\{([^{}]*)\}", s)
    for v in used:
        if v == "location":
            raise Bad(f"{where}: {{location}} needs the location setting, which doesn't exist yet")
        if v not in VARS:
            raise Bad(f"{where}: unknown variable {{{v}}}; allowed: " + ", ".join(sorted(VARS)))
    if re.sub(r"\{[a-z_]+\}", "", s).count("{") or re.sub(r"\{[a-z_]+\}", "", s).count("}"):
        raise Bad(f"{where}: stray brace: {s!r}")
    worst = len(re.sub(r"\{[a-z_]+\}", "", s)) + sum(WORST.get(v, names_max.get(v, 0)) for v in used)
    if worst > MAX_LEN:
        raise Bad(f"{where}: can reach {worst} characters when filled in (max {MAX_LEN})")
    return set(used)


def load(packs, ident_c):
    path = os.path.join(packs, "voice", "announcements.yaml")
    with open(path) as f:
        doc = yaml.safe_load(f)
    if not isinstance(doc, dict):
        raise Bad(f"{path}: not a mapping")
    extra = set(doc) - {"announcements", "services", "service_fallback", "device_types", "vendors", "suffix"}
    if extra:
        raise Bad(f"{path}: unknown keys: {sorted(extra)}")

    services = doc.get("services") or {}
    if not isinstance(services, dict):
        raise Bad("services: must be a mapping")
    for k, v in services.items():
        if not re.match(r"^[a-z0-9_-]{1,15}$", str(k)):
            raise Bad(f"services: bad service id {k!r}")
        check_name(f"services.{k}", v)
    missing = trap_services(packs) - set(services)
    if missing:
        raise Bad(f"services: no spoken name for {sorted(missing)} (used by packs/traps)")
    fallback = check_name("service_fallback", doc.get("service_fallback"))

    classes = ident_classes(ident_c)
    devices = doc.get("device_types") or {}
    if not isinstance(devices, dict):
        raise Bad("device_types: must be a mapping")
    for k, v in devices.items():
        if k not in classes or k == "unknown":
            raise Bad(f"device_types: {k!r} is not a device class; known: {', '.join(classes[1:])}")
        check_name(f"device_types.{k}", v, allow_empty=True)

    known_vendors = intel_vendors(packs)
    vendors = doc.get("vendors") or {}
    if not isinstance(vendors, dict):
        raise Bad("vendors: must be a mapping")
    for k, v in vendors.items():
        if not isinstance(k, str) or k not in known_vendors:
            raise Bad(f"vendors: {k!r} is not a vendor name in packs/intel/ (spelling must match exactly)")
        if len(k) > 32:
            raise Bad(f"vendors: {k!r} is longer than 32 characters")
        check_name(f"vendors.{k}", v)
        if not re.match(r"^(a|an) \S", v):
            raise Bad(f"vendors.{k}: start with its article, 'a ' or 'an ': {v!r}")

    suffix = doc.get("suffix")
    if suffix is not None:
        if check_sentence("suffix", suffix, {}):
            raise Bad("suffix: no variables")
        if len(suffix) > SUFFIX_MAX:
            raise Bad(f"suffix: at most {SUFFIX_MAX} characters")

    names_max = {"service": max([len(v) for v in services.values()] + [len(fallback)]),
                 "device_type": max([len(v) for v in devices.values()] + [0]),
                 "vendor": max([len(v) for v in vendors.values()] + [0])}
    ann = doc.get("announcements")
    if not isinstance(ann, dict):
        raise Bad("announcements: missing")
    extra = set(ann) - set(KINDS)
    if extra:
        raise Bad(f"announcements: unknown kinds {sorted(extra)}; known: {', '.join(KINDS)}")
    table = {}
    for kind in KINDS:
        t = ann.get(kind)
        need = {"identified": "with_device", "session_spoof": "no_ip", "test": "no_ip"}.get(kind, "default")
        if not isinstance(t, dict) or need not in t:
            raise Bad(f"announcements.{kind}: needs at least a '{need}' sentence")
        extra = set(t) - set(VARIANTS)
        if extra:
            raise Bad(f"announcements.{kind}: unknown variants {sorted(extra)}; known: {', '.join(VARIANTS)}")
        if kind not in ("arp_spoof", "session_spoof", "test") and "no_ip" in t:
            raise Bad(f"announcements.{kind}: 'no_ip' is only for arp_spoof and session_spoof (other alarms always have an address)")
        if kind in ("session_spoof", "test") and set(t) != {"no_ip"}:
            raise Bad(f"announcements.{kind}: only 'no_ip' (no address to say)")
        if kind == "identified" and "default" in t:
            raise Bad(f"announcements.{kind}: no 'default': an unidentified device gets no update")
        for var, s in t.items():
            used = check_sentence(f"announcements.{kind}.{var}", s, names_max)
            if "device_type" in used and var not in ("with_device", "with_vendor"):
                raise Bad(f"announcements.{kind}.{var}: {{device_type}} only in 'with_device' and 'with_vendor'")
            if "vendor" in used and var != "with_vendor":
                raise Bad(f"announcements.{kind}.{var}: {{vendor}} only in 'with_vendor'")
            if var == "with_vendor" and "vendor" not in used:
                raise Bad(f"announcements.{kind}.with_vendor: must say {{vendor}}")
            if var == "no_ip" and "src_ip" in used:
                raise Bad(f"announcements.{kind}.no_ip: there is no address to say")
            if kind in ("arp_spoof", "identified", "session_spoof", "test") and "service" in used:
                raise Bad(f"announcements.{kind}.{var}: {kind} has no {{service}}")
            if kind == "identified" and "count" in used:
                raise Bad(f"announcements.{kind}.{var}: an update has no {{count}}")
        table[kind] = [t.get(v) for v in VARIANTS]
    return table, services, fallback, classes, devices, vendors, suffix


def c_str(s):
    return "NULL" if s is None else '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def emit(table, services, fallback, classes, devices, vendors, suffix):
    o = ["/* Generated by tools/voicegen.py from packs/voice/announcements.yaml. Do not edit. */",
         "#pragma once", "",
         f"/* [kind][variant]: kinds {', '.join(KINDS)}; variants {', '.join(VARIANTS)} */",
         f"static const char *const ANNOUNCE_TPL[{len(KINDS)}][{len(VARIANTS)}] = {{"]
    for kind in KINDS:
        o.append("    { " + ", ".join(c_str(s) for s in table[kind]) + " },")
    o += ["};", "", "static const struct { const char *id; const char *spoken; } ANNOUNCE_SERVICES[] = {"]
    for k in sorted(services):
        o.append(f"    {{ {c_str(k)}, {c_str(services[k])} }},")
    o += ["};", f"#define ANNOUNCE_SERVICE_FALLBACK {c_str(fallback)}", "",
          "/* Indexed by ident_class_t (order of CLASSES in components/detect/ident.c); NULL = none */",
          f"#define ANNOUNCE_N_CLASSES {len(classes)}",
          "static const char *const ANNOUNCE_DEVICES[ANNOUNCE_N_CLASSES] = {"]
    for c in classes:
        v = devices.get(c)
        o.append(f"    {c_str(v if v else None)},   /* {c} */")
    o += ["};", "", "/* Vendor names from packs/intel/ (exact match) -> spoken name */",
          f"#define ANNOUNCE_N_VENDORS {len(vendors)}",
          "static const struct { const char *id; const char *spoken; } ANNOUNCE_VENDORS[ANNOUNCE_N_VENDORS + 1] = {"]
    for k in sorted(vendors):
        o.append(f"    {{ {c_str(k)}, {c_str(vendors[k])} }},")
    o += ["    { NULL, NULL },", "};", "",
          "/* Spoken after every announcement (NULL: none) */",
          f"#define ANNOUNCE_SUFFIX {c_str(suffix)}", ""]
    return "\n".join(o)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--packs", required=True)
    ap.add_argument("--ident", required=True, help="components/detect/ident.c (device class names)")
    ap.add_argument("--out")
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args()
    try:
        parts = load(a.packs, a.ident)
    except (Bad, OSError, yaml.YAMLError) as e:
        print(f"voicegen: packs/voice/announcements.yaml: {e}", file=sys.stderr)
        return 1
    if a.out:
        text = emit(*parts)
        old = open(a.out).read() if os.path.exists(a.out) else None
        if old != text:
            with open(a.out, "w") as f:
                f.write(text)
    print("voicegen: announcements OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
