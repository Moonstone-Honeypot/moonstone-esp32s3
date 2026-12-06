#!/usr/bin/env python3
"""packc: validate packs/ and compile one persona into the binary pack blob.

    packc.py --packs packs --persona android-tvbox --out build/packs.bin
    packc.py --packs packs --check            # validate every pack, no output
    packc.py --packs packs --intel-out build/intel.bin   # LAN intel (OUI, scan-back)

Validation is strict: every trap.yaml / persona.yaml must match its JSON
schema in packs/schema/ (unknown keys fail), persona -> trap references must
resolve, ports must not collide, credential IDs must be unique.

The blob format is documented in components/packs/include/pack.h; the tag
numbers below must match it. Needs PyYAML (present in the ESP-IDF Python env).
"""

import argparse
import json
import os
import re
import struct
import sys

import yaml

FORMAT = 1
ENGINES = {"line-login": 1, "banner": 2, "http-login": 3, "adb-cnxn": 4, "rtsp": 5, "ssh-banner": 6,
           "ssh-login": 7}
SEVERITY = {"low": 1, "medium": 2, "high": 3}
CREDS_MODE = {"ignore": 0, "classify": 1}

PT_PERSONA, PT_TRAP, PT_CRED = 0x01, 0x02, 0x03
PF_ID, PF_HOSTNAME, PF_DHCP_VENDOR, PF_DEVICE_TYPE, PF_CONNECT_DELAY, PF_JITTER, PF_NTP_HOST, PF_NTP_EVERY = range(0x10, 0x18)
(TF_ID, TF_ENGINE, TF_PORT, TF_MAX_BYTES, TF_IDLE_MS, TF_DEADLINE_MS, TF_MAX_ATTEMPTS,
 TF_NEGOTIATION, TF_BANNER, TF_LOGIN, TF_PASSWORD, TF_FAILURE, TF_FAILURE_DELAY,
 TF_SEV_HANDSHAKE, TF_SEV_LOGIN, TF_CREDENTIALS) = range(0x20, 0x30)
CF_ID, CF_USER, CF_PASS = 0x30, 0x31, 0x32
TF_SERVICE = 0x40
TF_HTTP_SERVER, TF_HTTP_AUTH, TF_HTTP_REALM, TF_HTTP_PAGE, TF_HTTP_USER_FIELD, TF_HTTP_PASS_FIELD, TF_HTTP_ERROR = range(0x41, 0x48)
HTTP_AUTH = {"form": 1, "basic": 2, "digest": 3}
TF_RTSP_PUBLIC = 0x48
TF_ADB_AUTH = 0x49
TF_ADB_RESPONSES, TF_ADB_NOT_FOUND = 0x4A, 0x4B
ADB_AUTH = {"none": 1, "token": 2}

# LAN intel blob (components/packs/include/intel.h)
INTEL_FORMAT = 2
IT_VENDOR, IT_OUI, IT_PORT, IT_TCPSIG, IT_MACPFX, IT_HINT, IT_PROBE, IT_RULE, IT_PARAM = range(1, 10)
INTEL_PORT_BANNER, INTEL_PORT_HTTP = 0x01, 0x02


class PackError(Exception):
    pass


# ---- minimal JSON Schema validator (the keywords packs/schema/ uses) --------

def _type_ok(v, t):
    if t == "object":
        return isinstance(v, dict)
    if t == "array":
        return isinstance(v, list)
    if t == "string":
        return isinstance(v, str)
    if t == "integer":
        return isinstance(v, int) and not isinstance(v, bool)
    if t == "boolean":
        return isinstance(v, bool)
    raise PackError(f"schema uses unsupported type {t!r}")


SUPPORTED = {"$schema", "$id", "title", "type", "enum", "const", "pattern", "minimum", "maximum",
             "maxLength", "minLength", "minItems", "maxItems", "uniqueItems", "items", "required",
             "properties", "additionalProperties", "$ref", "$defs"}


def validate(v, s, root, path="$"):
    unknown = set(s) - SUPPORTED
    if unknown:
        raise PackError(f"schema keyword(s) not supported by packc: {sorted(unknown)}")
    if "$ref" in s:
        ref = s["$ref"]
        if not ref.startswith("#/$defs/"):
            raise PackError(f"unsupported $ref {ref}")
        return validate(v, root["$defs"][ref[len("#/$defs/"):]], root, path)
    if "type" in s and not _type_ok(v, s["type"]):
        raise PackError(f"{path}: expected {s['type']}, got {type(v).__name__}")
    if "const" in s and v != s["const"]:
        raise PackError(f"{path}: must be {s['const']!r}")
    if "enum" in s and v not in s["enum"]:
        raise PackError(f"{path}: {v!r} not one of {s['enum']}")
    if isinstance(v, str):
        if "pattern" in s and not re.search(s["pattern"], v):
            raise PackError(f"{path}: {v!r} does not match {s['pattern']}")
        if "maxLength" in s and len(v) > s["maxLength"]:
            raise PackError(f"{path}: longer than {s['maxLength']}")
        if "minLength" in s and len(v) < s["minLength"]:
            raise PackError(f"{path}: shorter than {s['minLength']}")
    if isinstance(v, int) and not isinstance(v, bool):
        if "minimum" in s and v < s["minimum"]:
            raise PackError(f"{path}: {v} < {s['minimum']}")
        if "maximum" in s and v > s["maximum"]:
            raise PackError(f"{path}: {v} > {s['maximum']}")
    if isinstance(v, list):
        if "minItems" in s and len(v) < s["minItems"]:
            raise PackError(f"{path}: fewer than {s['minItems']} items")
        if "maxItems" in s and len(v) > s["maxItems"]:
            raise PackError(f"{path}: more than {s['maxItems']} items")
        if s.get("uniqueItems") and len({json.dumps(x, sort_keys=True) for x in v}) != len(v):
            raise PackError(f"{path}: items not unique")
        if "items" in s:
            for i, x in enumerate(v):
                validate(x, s["items"], root, f"{path}[{i}]")
    if isinstance(v, dict):
        for k in s.get("required", []):
            if k not in v:
                raise PackError(f"{path}: missing required key {k!r}")
        props = s.get("properties", {})
        for k, x in v.items():
            if k in props:
                validate(x, props[k], root, f"{path}.{k}")
            elif s.get("additionalProperties") is False:
                raise PackError(f"{path}: unknown key {k!r}")


# ---- loading -----------------------------------------------------------------

def load_yaml(path):
    with open(path, encoding="utf-8") as f:
        return yaml.safe_load(f)


def load_all(packs):
    schemas = {n: load_yaml(os.path.join(packs, "schema", f"{n}.schema.json")) for n in ("trap", "persona")}
    traps, personas = {}, {}
    for kind, store in (("traps", traps), ("personas", personas)):
        base = os.path.join(packs, kind)
        for d in sorted(os.listdir(base)):
            fname = os.path.join(base, d, f"{kind[:-1]}.yaml")
            if not os.path.isfile(fname):
                continue
            doc = load_yaml(fname)
            try:
                validate(doc, schemas[kind[:-1]], schemas[kind[:-1]])
            except PackError as e:
                raise PackError(f"{fname}: {e}") from None
            if doc["id"] != d:
                raise PackError(f"{fname}: id {doc['id']!r} must equal its directory name")
            store[d] = doc
    creds = load_creds(os.path.join(packs, "creds", "known-defaults.yaml"))
    for pid, p in personas.items():
        resolve(p, traps)       # check every persona, not only the one compiled
    return traps, personas, creds


def load_creds(path):
    doc = load_yaml(path)
    if doc.get("schema") != "moonstone/creds/v1" or not isinstance(doc.get("entries"), list):
        raise PackError(f"{path}: expected schema moonstone/creds/v1 with an entries list")
    seen_id, seen_pair, out = set(), set(), []
    for i, e in enumerate(doc["entries"]):
        where = f"{path}: entries[{i}]"
        if set(e) != {"id", "user", "pass"}:
            raise PackError(f"{where}: needs exactly id, user, pass")
        m = re.fullmatch(r"KD-(\d{4})", str(e["id"]))
        if not m or int(m.group(1)) == 0:
            raise PackError(f"{where}: id must be KD-0001..KD-9999")
        user, pw = str(e["user"]), str(e["pass"])
        for name, val in (("user", user), ("pass", pw)):
            if not (0 < len(val) <= 32) or not all(0x20 <= ord(c) <= 0x7E for c in val):
                raise PackError(f"{where}: {name} must be 1..32 printable ASCII chars")
        if e["id"] in seen_id:
            raise PackError(f"{where}: duplicate id {e['id']}")
        if (user, pw) in seen_pair:
            raise PackError(f"{where}: duplicate pair {user}/{pw}")
        seen_id.add(e["id"])
        seen_pair.add((user, pw))
        out.append((int(m.group(1)), user, pw))
    if len(out) > 64:
        raise PackError(f"{path}: more than 64 entries (PACK_MAX_CREDS)")
    return out


def resolve(persona, traps):
    """persona -> [(trap_doc, ports)], with collision and engine checks."""
    out, used = [], {}
    for ref in persona["traps"]:
        tid = ref["trap"]
        if tid not in traps:
            raise PackError(f"persona {persona['id']}: unknown trap {tid!r}")
        t = traps[tid]
        if t["engine"] not in ENGINES:
            raise PackError(f"trap {tid}: engine {t['engine']!r} has no firmware engine yet")
        ports = ref.get("ports", t["default_ports"])
        for p in ports:
            if p in used:
                raise PackError(f"persona {persona['id']}: port {p} used by {used[p]} and {tid}")
            used[p] = tid
        out.append((t, ports))
    if len(out) > 8:
        raise PackError(f"persona {persona['id']}: more than 8 traps (PACK_MAX_TRAPS)")
    return out


# ---- encoding ----------------------------------------------------------------

def rec(tag, value):
    if len(value) > 0xFFFF:
        raise PackError(f"record 0x{tag:02x} too long")
    return struct.pack("<BH", tag, len(value)) + value


def s(tag, text, cap):
    b = text.encode("utf-8")
    if len(b) > cap or b"\0" in b:
        raise PackError(f"string for tag 0x{tag:02x} longer than {cap} bytes: {text!r}")
    return rec(tag, b)


def u8(tag, v):
    return rec(tag, struct.pack("<B", v))


def u16(tag, v):
    return rec(tag, struct.pack("<H", v))


def rng(tag, pair):
    return rec(tag, struct.pack("<HH", pair[0], pair[1]))


def encode_persona(p):
    ident = p["identity"]
    body = s(PF_ID, p["id"], 32) + s(PF_HOSTNAME, ident["hostname"], 64)
    if ident.get("dhcp_vendor_class"):
        body += s(PF_DHCP_VENDOR, ident["dhcp_vendor_class"], 64)
    body += s(PF_DEVICE_TYPE, p["voice"]["device_type"], 32)
    timing = p.get("timing", {})
    for key, tag in (("connect_delay_ms", PF_CONNECT_DELAY), ("response_jitter_ms", PF_JITTER)):
        if key in timing:
            if timing[key][0] > timing[key][1]:
                raise PackError(f"persona {p['id']}: timing.{key} min > max")
            body += rng(tag, timing[key])
    # The wall clock syncs with the persona's own NTP host and interval (S4),
    # so it looks like the device it poses as. The first ntp job wins.
    for job in p.get("cover_traffic", {}).get("jobs", []):
        if job.get("engine") == "ntp":
            every = job.get("every_min", [60, 240])
            if every[0] > every[1] or every[0] < 15 or every[1] > 1440:
                raise PackError(f"persona {p['id']}: ntp every_min must be 15..1440, min <= max")
            body += s(PF_NTP_HOST, job["host"], 64) + rng(PF_NTP_EVERY, every)
            break
    return rec(PT_PERSONA, body)


def encode_trap(t, ports):
    lim, det, pr = t["limits"], t["detection"], t.get("prompts", {})
    body = s(TF_ID, t["id"], 32) + u8(TF_ENGINE, ENGINES[t["engine"]]) + s(TF_SERVICE, t["service"], 11)
    for p in ports:
        body += u16(TF_PORT, p)
    body += u16(TF_MAX_BYTES, lim["max_bytes"]) + u16(TF_IDLE_MS, lim["idle_timeout_ms"])
    body += u16(TF_DEADLINE_MS, lim["session_deadline_ms"])
    if "max_attempts" in lim:
        body += u8(TF_MAX_ATTEMPTS, lim["max_attempts"])
    if "negotiation" in t and t["negotiation"].get("hex"):
        body += rec(TF_NEGOTIATION, bytes.fromhex(t["negotiation"]["hex"]))
    for key, tag, cap in (("banner", TF_BANNER, 256), ("login", TF_LOGIN, 64),
                          ("password", TF_PASSWORD, 64), ("failure", TF_FAILURE, 64)):
        if key in pr:
            body += s(tag, pr[key], cap)
    if "failure_delay_ms" in pr:
        if pr["failure_delay_ms"][0] > pr["failure_delay_ms"][1]:
            raise PackError(f"trap {t['id']}: failure_delay_ms min > max")
        body += rng(TF_FAILURE_DELAY, pr["failure_delay_ms"])
    body += u8(TF_SEV_HANDSHAKE, SEVERITY[det["handshake"]])
    if "login_attempt" in det:
        body += u8(TF_SEV_LOGIN, SEVERITY[det["login_attempt"]])
    body += u8(TF_CREDENTIALS, CREDS_MODE[det.get("credentials", "ignore")])
    if t["engine"] == "line-login" and ("max_attempts" not in lim or not pr.get("login")):
        raise PackError(f"trap {t['id']}: line-login needs limits.max_attempts and prompts.login")
    if t["engine"] == "banner" and not pr.get("banner"):
        raise PackError(f"trap {t['id']}: banner engine needs prompts.banner")
    if t["engine"] == "http-login":
        h = t.get("http")
        if not h:
            raise PackError(f"trap {t['id']}: http-login needs an http section")
        if h["auth"] == "form" and not (h.get("user_field") and h.get("pass_field")):
            raise PackError(f"trap {t['id']}: form auth needs http.user_field and http.pass_field")
        if h["auth"] == "basic" and not h.get("realm"):
            raise PackError(f"trap {t['id']}: basic auth needs http.realm")
        body += s(TF_HTTP_SERVER, h["server"], 64) + u8(TF_HTTP_AUTH, HTTP_AUTH[h["auth"]])
        for key, tag, cap in (("realm", TF_HTTP_REALM, 64), ("user_field", TF_HTTP_USER_FIELD, 32),
                              ("pass_field", TF_HTTP_PASS_FIELD, 32), ("error", TF_HTTP_ERROR, 64)):
            if key in h:
                body += s(tag, h[key], cap)
        body += s(TF_HTTP_PAGE, h["page"], 4096)
    if t["engine"] == "rtsp":
        r = t.get("rtsp")
        if not r or "max_attempts" not in lim:
            raise PackError(f"trap {t['id']}: rtsp needs an rtsp section and limits.max_attempts")
        body += s(TF_HTTP_SERVER, r["server"], 64) + u8(TF_HTTP_AUTH, HTTP_AUTH[r["auth"]])
        body += s(TF_HTTP_REALM, r["realm"], 64) + s(TF_RTSP_PUBLIC, r["public"], 128)
    if t["engine"] == "adb-cnxn":
        a = t.get("adb")
        if not a or "max_attempts" not in lim:
            raise PackError(f"trap {t['id']}: adb-cnxn needs an adb section and limits.max_attempts")
        if "banner" in pr:
            raise PackError(f"trap {t['id']}: adb banner goes in adb.banner, not prompts.banner")
        body += s(TF_BANNER, a["banner"], 256) + u8(TF_ADB_AUTH, ADB_AUTH[a["auth"]])
        if "not_found" in a:
            body += s(TF_ADB_NOT_FOUND, a["not_found"], 64)
        if a.get("responses"):
            blob, seen = b"", set()
            for r in a["responses"]:
                c, o = r["cmd"].encode(), r["out"].encode()
                if r["cmd"] in seen:
                    raise PackError(f"trap {t['id']}: adb response for {r['cmd']!r} listed twice")
                if b"\0" in o:
                    raise PackError(f"trap {t['id']}: adb response for {r['cmd']!r} contains NUL")
                seen.add(r["cmd"])
                blob += struct.pack("<B", len(c)) + c + struct.pack("<H", len(o)) + o + struct.pack("<B", r.get("exit", 0))
            body += rec(TF_ADB_RESPONSES, blob)
    if t["engine"] == "ssh-login":
        b = pr.get("banner", "")
        if not (b.startswith("SSH-2.0-") and b.endswith("\r\n")) or "max_attempts" not in lim:
            raise PackError(f"trap {t['id']}: ssh-login needs prompts.banner 'SSH-2.0-...\\r\\n' "
                            "and limits.max_attempts")
    return rec(PT_TRAP, body)


def encode_cred(c):
    kid, user, pw = c
    return rec(PT_CRED, u16(CF_ID, kid) + s(CF_USER, user, 32) + s(CF_PASS, pw, 32))


def compile_persona(packs, persona_id):
    traps, personas, creds = load_all(packs)
    if persona_id not in personas:
        raise PackError(f"unknown persona {persona_id!r} (have: {', '.join(sorted(personas))})")
    persona = personas[persona_id]
    payload = encode_persona(persona)
    for t, ports in resolve(persona, traps):
        payload += encode_trap(t, ports)
    for c in creds:
        payload += encode_cred(c)
    if len(payload) > 0xFFFF:
        raise PackError("pack larger than 64 KB")
    return b"MSPK" + struct.pack("<BBH", FORMAT, 0, len(payload)) + payload


# ---- LAN intel ------------------------------------------------------------------
# Class / OS / evidence names are read from components/detect/ident.c (the
# C enums' single source of truth) and must equal packs/schema/intel.schema.json.

def _ident_names(packs):
    src = os.path.join(os.path.dirname(os.path.abspath(packs)), "components", "detect", "ident.c")
    with open(src, encoding="utf-8") as f:
        text = f.read()
    out = {}
    for name in ("CLASSES", "OSES", "EVS"):
        m = re.search(r"static const char \*const " + name + r"\[\] = \{(.*?)\};", text, re.S)
        if not m:
            raise PackError(f"ident.c: {name}[] not found")
        out[name] = re.findall(r'"([^"]*)"', m.group(1))
    return out["CLASSES"], out["OSES"], out["EVS"]


INTEL_SRCS = ["mdns_service", "model", "device_type", "os_text", "name", "manufacturer", "banner",
              "http_server", "http_title", "ssdp_server"]
INTEL_MATCH = ["prefix", "contains", "exact"]
INTEL_STRENGTH = {"low": 1, "medium": 2, "high": 3}
INTEL_FIELDS = {"vendor": 1, "model": 2, "friendly": 3, "device_type": 4, "os_text": 5, "require": 6}
INTEL_PARAMS = {"rtt_powersave_min_ms": 1, "rtt_powersave_spread_ms": 2}


def _printable(text, cap, where):
    if not (0 < len(text) <= cap) or not all(0x20 <= ord(c) <= 0x7E for c in text):
        raise PackError(f"{where}: must be 1..{cap} printable ASCII chars: {text!r}")
    return text.encode()


def _lp(text, cap, where, optional=False):
    """u8 length + bytes."""
    if optional and not text:
        return b"\x00"
    b = _printable(text, cap, where)
    return bytes([len(b)]) + b


def irec(tag, value):
    return struct.pack("<BI", tag, len(value)) + value


def compile_intel(packs):
    base = os.path.join(packs, "intel")
    classes, oses, evs = _ident_names(packs)
    with open(os.path.join(packs, "schema", "intel.schema.json"), encoding="utf-8") as f:
        schema = json.load(f)
    defs = schema["$defs"]
    if (defs["class"]["enum"] != classes[1:] or defs["os"]["enum"] != oses[1:] or defs["evidence"]["enum"] != evs
            or defs["hints"]["properties"]["hints"]["items"]["properties"]["source"]["enum"] != INTEL_SRCS):
        raise PackError("intel.schema.json enums differ from components/detect/ident.c / packc")

    def doc(name, d):
        v = load_yaml(os.path.join(base, name))
        validate(v, defs[d], schema, f"intel/{name}")
        return v

    def cos(e):
        return bytes([classes.index(e.get("class", "unknown")), oses.index(e.get("os", "unknown")),
                      INTEL_STRENGTH.get(e.get("strength"), 0)])

    vdoc = doc("vendors.yaml", "vendors")
    names, payload, pfx = {}, b"", {}
    for i, v in enumerate(vdoc["vendors"]):
        where = f"intel/vendors.yaml: vendors[{i}]"
        if "match" not in v and "prefixes" not in v:
            raise PackError(f"{where}: needs match, prefixes or both")
        if v["name"] in names:
            raise PackError(f"{where}: duplicate name {v['name']!r}")
        names[v["name"]] = len(names)
        payload += irec(IT_VENDOR, bytes([classes.index(v.get("class", "unknown"))]) + _printable(v["name"], 24, where))
        for p in v.get("prefixes", []):
            b = bytes.fromhex(p.replace(":", ""))
            if b[0] & 0x01 or b in pfx:
                raise PackError(f"{where}: multicast or duplicate prefix {p}")
            pfx[b] = names[v["name"]]

    oui = {}
    with open(os.path.join(base, "oui.generated.tsv"), encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            m = re.fullmatch(r"([0-9A-F]{6})\t(.+)", line)
            if not m or m.group(2) not in names:
                raise PackError(f"intel/oui.generated.tsv:{n}: bad line or unknown vendor (rerun tools/ouigen.py)")
            prefix = bytes.fromhex(m.group(1))
            if prefix[0] & 0x03:
                continue        # multicast / locally administered bit: never matched by firmware
            if prefix in oui:
                raise PackError(f"intel/oui.generated.tsv:{n}: duplicate prefix")
            oui[prefix] = names[m.group(2)]
    payload += irec(IT_OUI, b"".join(p + bytes([oui[p]]) for p in sorted(oui)))
    payload += irec(IT_MACPFX, b"".join(p + bytes([pfx[p]]) for p in sorted(pfx)))

    sdoc = doc("scanback.yaml", "scanback")
    seen = set()
    for i, e in enumerate(sdoc["ports"]):
        where = f"intel/scanback.yaml: ports[{i}]"
        if e["port"] in seen:
            raise PackError(f"{where}: duplicate port")
        if ("class" in e or "os" in e) != ("strength" in e):
            raise PackError(f"{where}: class/os and strength go together")
        seen.add(e["port"])
        flags = (INTEL_PORT_BANNER if e.get("banner") else 0) | (INTEL_PORT_HTTP if e.get("http") else 0)
        payload += irec(IT_PORT, struct.pack("<HB", e["port"], flags) + cos(e) + _printable(e["hint"], 24, where))

    tdoc = doc("tcpsig.yaml", "tcpsig")
    for i, r in enumerate(tdoc["rules"]):
        where = f"intel/tcpsig.yaml: rules[{i}]"
        layout, wins = r.get("layout"), r.get("win", [])
        lay = (layout or "").encode()
        body = struct.pack("<BBBB", r.get("ittl", 0), 1 if layout is None else 0, oses.index(r.get("os", "unknown")),
                           len(wins))
        body += b"".join(struct.pack("<H", w) for w in wins) + bytes([len(lay)]) + lay
        payload += irec(IT_TCPSIG, body + _printable(r["label"], 32, where))

    hdoc = doc("hints.yaml", "hints")
    for i, h in enumerate(hdoc["hints"]):
        where = f"intel/hints.yaml: hints[{i}]"
        if "vendor" not in h and ("strength" not in h or ("class" not in h and "os" not in h)):
            raise PackError(f"{where}: needs a vendor, or class/os with a strength")
        if ("class" in h or "os" in h) != ("strength" in h):
            raise PackError(f"{where}: class/os and strength go together")
        body = bytes([INTEL_SRCS.index(h["source"]), INTEL_MATCH.index(h.get("match", "prefix"))]) + cos(h)
        body += _lp(h.get("vendor", ""), 24, where, optional=True) + _printable(h["pattern"].lower(), 40, where)
        payload += irec(IT_HINT, body)

    pdoc = doc("probes.yaml", "probes")
    ids = set()
    for i, p in enumerate(pdoc["probes"]):
        where = f"intel/probes.yaml: probes[{i}]"
        if p["id"] in ids:
            raise PackError(f"{where}: duplicate id")
        ids.add(p["id"])
        if any(c in p["path"] for c in " %\\"):
            raise PackError(f"{where}: path must not contain space, % or \\")
        body = struct.pack("<HB", p["port"], 1 if p["format"] == "json" else 2) + cos(p)
        body += _lp(p["id"], 15, where) + _lp(p.get("vendor", ""), 24, where, optional=True) + _lp(p["path"], 64, where)
        body += bytes([len(p["fields"])])
        for f in p["fields"]:
            body += bytes([INTEL_FIELDS[f["target"]]]) + _lp(f["key"], 40, where)
        payload += irec(IT_PROBE, body)

    rdoc = doc("rules.yaml", "rules")
    for k, v in rdoc.get("params", {}).items():
        payload += irec(IT_PARAM, struct.pack("<BH", INTEL_PARAMS[k], v))
    for i, r in enumerate(rdoc["rules"]):
        where = f"intel/rules.yaml: rules[{i}]"
        all_ = sum(1 << evs.index(e) for e in r["all"])
        none = sum(1 << evs.index(e) for e in r.get("none", []))
        if all_ & none:
            raise PackError(f"{where}: a code is in both all and none")
        if "class" not in r and "os" not in r:
            raise PackError(f"{where}: needs class or os")
        payload += irec(IT_RULE, struct.pack("<II", all_, none) + cos(r))

    blob = b"MSIN" + struct.pack("<BBHI", INTEL_FORMAT, 0, 0, len(payload)) + payload
    return blob, len(names), len(oui), len(seen)


def write_atomic(path, blob):
    with open(path + ".tmp", "wb") as f:
        f.write(blob)
    os.replace(path + ".tmp", path)


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--packs", required=True)
    ap.add_argument("--persona")
    ap.add_argument("--out")
    ap.add_argument("--intel-out", help="compile packs/intel/ (vendors, OUI, scan-back) to this file")
    ap.add_argument("--check", action="store_true", help="validate all packs, write nothing")
    a = ap.parse_args()
    try:
        if a.intel_out or a.check:
            blob, nv, no, np = compile_intel(a.packs)
            if a.intel_out:
                write_atomic(a.intel_out, blob)
                print(f"packc: intel -> {a.intel_out} ({nv} vendors, {no} prefixes, {np} scan-back ports, "
                      f"{len(blob)} bytes)")
                if not a.persona:
                    return 0
        if a.check:
            traps, personas, creds = load_all(a.packs)
            print(f"packc: OK ({len(traps)} traps, {len(personas)} personas, {len(creds)} known defaults, "
                  f"intel {nv} vendors)")
            return 0
        if not (a.persona and a.out):
            ap.error("--persona and --out are required unless --check")
        blob = compile_persona(a.packs, a.persona)
        tmp = a.out + ".tmp"
        with open(tmp, "wb") as f:
            f.write(blob)
        os.replace(tmp, a.out)
        print(f"packc: {a.persona} -> {a.out} ({len(blob)} bytes)")
        return 0
    except (PackError, OSError, yaml.YAMLError, KeyError) as e:
        print(f"packc: error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
