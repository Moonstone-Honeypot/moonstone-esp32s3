"use strict";

/* Everything in /api/events comes from attackers (usernames, request lines,
 * device text). It is only ever inserted with textContent / createElement,
 * never innerHTML, so "<script>" in a username renders as the literal text. */

const POLL_MS = 3000;
const MAX_NAME = 40;     /* display truncation for usernames */

/* ---- small helpers ---- */

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined && text !== null) e.textContent = String(text);
  return e;
}

function trunc(s, n) {
  s = String(s);
  return s.length > n ? s.slice(0, n - 1) + "…" : s;
}

function setText(id, v) {
  document.getElementById(id).textContent = String(v);
}

function ago(s) {
  s = Math.max(0, Math.floor(s));
  if (s < 60) return s + " s ago";
  if (s < 3600) return Math.floor(s / 60) + " min ago";
  if (s < 86400) return Math.floor(s / 3600) + " h ago";
  return Math.floor(s / 86400) + " d ago";
}

/* A device time (UTC ISO 8601) in this browser's local time. */
function localTime(iso, seconds) {
  const t = new Date(iso);
  if (isNaN(t)) return null;
  const opt = { hour: "2-digit", minute: "2-digit" };
  if (seconds) opt.second = "2-digit";
  const time = t.toLocaleTimeString([], opt);
  return t.toDateString() === new Date().toDateString() ? time
    : t.toLocaleDateString([], { month: "short", day: "numeric" }) + ", " + time;
}

function when(iso, agoS) {
  const t = iso ? localTime(iso, false) : null;
  return t ? t + " (" + ago(agoS) + ")" : ago(agoS);
}

function dur(s) {
  const d = Math.floor(s / 86400), h = Math.floor(s % 86400 / 3600), m = Math.floor(s % 3600 / 60);
  return (d ? d + " d " : "") + (d || h ? h + " h " : "") + m + " min";
}

let toastTimer = 0;
function toast(text, bad) {
  const t = document.getElementById("toast");
  t.textContent = text;
  t.className = bad ? "bad" : "";
  t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { t.hidden = true; }, bad ? 6000 : 2500);
}

/* ---- pages (#/detections, #/settings[/group], #/system) ---- */

let pendingScroll = true;          /* scroll to a settings group once its section exists */

function route() {
  const parts = (location.hash || "#/detections").slice(2).split("/");
  const page = ["detections", "settings", "system"].includes(parts[0]) ? parts[0] : "detections";
  for (const p of document.querySelectorAll(".page")) p.hidden = p.id !== "p-" + page;
  for (const a of document.querySelectorAll(".side a")) {
    a.classList.toggle("on", a.getAttribute("href") === "#/" + parts.join("/") ||
      (a.dataset.page === page && parts.length === 1));
  }
  if (page === "settings" && parts[1]) {
    const g = document.getElementById("g-" + parts[1]);
    if (g) g.scrollIntoView({ block: "start" });
    pendingScroll = !g;
  } else {
    window.scrollTo(0, 0);
    pendingScroll = false;
  }
}
window.addEventListener("hashchange", route);

/* ---- detections ---- */

function users(e) {
  if (e.kind === "arp_spoof") {
    const a = e.arp || {};
    const who = a.target === "session" ? "the device logged in to this dashboard " : "the gateway ";
    return "claims to be " + who + a.claimed_ip + " (its real MAC is " + a.expected_mac + ")";
  }
  if (e.kind === "scan") {
    if (!e.clients || !e.clients.length) return "";
    let s = e.clients.map(c => JSON.stringify(trunc(c, MAX_NAME))).join(" ");
    if (e.clients_more) s += " +" + e.clients_more + " more";
    return s;
  }
  let s = e.usernames.map(u => JSON.stringify(trunc(u, MAX_NAME))).join(" ");
  if (e.usernames_more) s += " +" + e.usernames_more + " more";
  return s;
}

/* Classification only: passwords themselves are never stored (D-08). */
function passwords(e) {
  const c = e.credentials;
  if (e.kind !== "login" || !c || (!c.known && !c.unknown)) return "";
  const parts = [];
  if (c.known) parts.push(c.known + " known default (" + c.known_ids.join(" ") + ")");
  if (c.unknown) parts.push(c.unknown + " unknown");
  return parts.join(", ");
}

/* Who did it (scan-back, D-24). Our own codes (class, OS, evidence, flags)
 * and device-supplied text (vendor hints, model, friendly name) alike are
 * inserted with textContent; device text is also JSON-quoted. Never spoken. */
const CLASS_NAMES = {
  tv: "TV", streamer: "streaming device", console: "game console", phone_tablet: "phone or tablet",
  computer: "computer", vm: "virtual machine", printer: "printer", camera: "camera", nas: "NAS",
  router: "router", iot: "smart-home device", unknown: "device",
};

const OS_NAMES = {
  windows: "Windows", linux: "Linux", macos: "Mac", android: "Android", ios: "iOS",
  tizen: "Tizen", webos: "webOS",
};

function q(v) {
  return JSON.stringify(trunc(v, 120));
}

function has(list, v) {
  return Array.isArray(list) && list.includes(v);
}

/* Fixed templates; the only variables are the vendor, model and class. */
function guidance(id) {
  if (id.device_class === "phone_tablet" && has(id.flags, "private_mac")) {
    return "A phone or tablet using a private address. These change each time it reconnects. " +
      "Turn off Wi-Fi on each phone and tablet, one at a time, until the alert stops.";
  }
  if (id.device_class === "vm") return "A virtual machine. Check your server or virtualization host.";
  const what = CLASS_NAMES[id.device_class] || "device";
  if (id.confidence === "high") {
    return (id.vendor ? id.vendor + " " : "") + what + (id.model ? " (" + id.model + ")" : "") +
      ". Unplug it to confirm.";
  }
  if (id.confidence === "medium" || id.confidence === "low") {
    /* Below high the vendor is often only the network chip's maker (Intel in
     * a Dell laptop), so a single known OS leads and the vendor goes last. */
    const os = OS_NAMES[id.os_class];
    const words = os ? os + " " + what + (id.vendor ? " (" + id.vendor + ")" : "")
                     : (id.vendor ? id.vendor + " " : "") + what;
    return "Probably " + (/^[aeiou]/i.test(words) ? "an " : "a ") + words + ". Unplug it to confirm.";
  }
  return "Not identified yet.";
}

function presence(p) {
  if (!p) return "presence: -";
  let s = "presence: " + (p.online ? "online" : "offline") + ", last ARP " + ago(p.last_seen_ago_s);
  if (!p.online && p.answered_arp) s += " (looks like you found it)";
  if (p.ip_now_other_mac) s += ", its IP now answers from another MAC";
  return s;
}

function host(e) {
  const id = e.ident || { state: "none" };
  const lines = [];
  const spoof = e.kind === "arp_spoof";
  const early = id.state === "passive" || id.state === "waiting" || id.state === "no_ip" ||
    id.state === "ip_conflict" || (id.state === "pending" && id.device_class !== undefined);
  if (early) {
    /* MAC + SYN only (nothing sent yet): SYN scan (never scanned back,
     * rule 10), or the scan waits for the source to go quiet (D-24). */
    const p = e.presence || {};
    lines.push(guidance(id));
    if (id.state === "no_ip") {
      lines.push("its own IP is not confirmed yet (only its MAC may answer for it); from its MAC only");
    } else if (id.state === "ip_conflict") {
      lines.push("its IP also answers from another MAC: not scanned back; from MAC + SYN only");
    } else if (id.state === "passive" && spoof) {
      lines.push("scanned back less than 30 min ago (see its other rows); from MAC + SYN only");
    } else if (id.state === "passive") {
      lines.push("not scanned back (SYN scan, no completed connection); from MAC + SYN only");
    } else if (id.state === "waiting") {
      lines.push("scan-back waiting for the source to go quiet" +
        (p.scan_waiting_s != null ? " (quiet " + p.quiet_s + " s, waiting " + p.scan_waiting_s + " s)" : "") +
        "; so far from MAC + SYN only");
    } else {
      lines.push("scan-back running; so far from MAC + SYN only");
    }
    lines.push("class: " + id.device_class + ", os: " + id.os_class + ", confidence: " + id.confidence);
    lines.push("vendor: " + (id.vendor ? q(id.vendor) : "-") + (id.syn_label ? "  syn: " + q(id.syn_label) : ""));
    lines.push("evidence: " + ((id.evidence || []).join(" ") || "-"));
    lines.push("flags: " + ((id.flags || []).join(" ") || "-"));
  } else if (id.state !== "done") {
    lines.push("scan-back: " + id.state);
  } else {
    lines.push(guidance(id));
    lines.push("class: " + id.device_class + ", os: " + id.os_class + ", confidence: " + id.confidence);
    lines.push("vendor: " + (id.vendor ? q(id.vendor) : "-") + "  model: " + (id.model ? q(id.model) : "-"));
    lines.push("name: " + (id.friendly_name ? q(id.friendly_name) : "-"));
    if (id.syn_label) lines.push("syn: " + q(id.syn_label));
    lines.push("evidence: " + ((id.evidence || []).join(" ") || "-"));
    lines.push("flags: " + ((id.flags || []).join(" ") || "-"));
    const pt = id.ports || {};
    lines.push("ports: open " + ((pt.open || []).join(", ") || "none") + "; " + pt.refused + " refused, " +
      pt.timeout + " no answer of " + pt.tried);
    const pg = id.ping || {};
    lines.push("ping: " + pg.replies + "/" + pg.sent + (pg.replies ? ", ttl " + pg.ttl + ", rtt " + pg.rtt_min_ms +
      "-" + pg.rtt_max_ms + " ms" : ""));
    const sc = id.scan || {};
    lines.push("scan: " + ago(sc.ago_s) + ", " + sc.duration_ms + " ms, " + sc.packets + " packets, scans " + sc.scans);
  }
  lines.push(presence(e.presence));
  return lines.join("\n");
}

function plural(n, one, many) {
  return n + " " + (n === 1 ? one : many || one + "s");
}

function kindName(e) {
  if (e.kind === "arp_spoof") return (e.arp || {}).target === "session" ? "Session spoof" : "ARP spoof";
  return e.kind === "login" ? "Login" : "Scan";
}

function services(e) {
  if (e.kind === "arp_spoof") return [(e.arp || {}).target === "session" ? "ARP (dashboard session)" : "ARP (gateway)"];
  return e.targets.map(t => t.service + " " + t.port);
}

/* One short "what is it" line under the address. */
function whoLine(e) {
  const id = e.ident || {};
  if (id.device_class && id.device_class !== "unknown" && id.confidence && id.confidence !== "none") {
    const what = CLASS_NAMES[id.device_class] || id.device_class;
    return (id.vendor ? id.vendor + " " : "") + what + (id.model ? " (" + id.model + ")" : "");
  }
  if (id.vendor) return id.vendor;
  return e.mac || "";
}

function activity(e) {
  if (e.kind === "arp_spoof") {
    const n = (e.arp || {}).packets || 0;
    return plural(n, "spoofed ARP packet");
  }
  if (e.kind === "login") return plural(e.login_attempts, "login attempt");
  const parts = [];
  if (e.connections) parts.push(plural(e.connections, "connection"));
  if (e.probes) parts.push(plural(e.probes, "SYN probe"));
  return parts.join(", ") || "-";
}

const SEV_DOT = { critical: "alarm", high: "alarm", medium: "medium" };

function matches(e, q) {
  if (!q) return true;
  const hay = [e.src, e.mac, kindName(e), whoLine(e), services(e).join(" "), (e.usernames || []).join(" "),
    (e.clients || []).join(" "), e.severity].join(" ").toLowerCase();
  return q.split(/\s+/).every(w => hay.includes(w));
}

const expanded = new Set();

function detailRow(e) {
  const tr = el("tr", "detail");
  const td = el("td");
  td.colSpan = 5;
  const dl = el("dl", "kv");
  const add = (k, v) => {
    if (v === undefined || v === null || v === "") return;
    dl.append(el("dt", null, k), el("dd", null, v));
  };
  add("Severity", e.severity);
  add("First seen", e.first_time ? localTime(e.first_time, true) + " (" + ago(e.first_ago_s) + ")" : ago(e.first_ago_s));
  add("Last seen", e.last_time ? localTime(e.last_time, true) + " (" + ago(e.last_ago_s) + ")" : ago(e.last_ago_s));
  add("Source", (e.src || "not known yet") + (e.src_port && e.kind !== "arp_spoof" ? " port " + e.src_port : ""));
  add("MAC", e.mac);
  add("Service", services(e).join(", "));
  add("Activity", activity(e));
  add(e.kind === "login" ? "Usernames" : e.kind === "scan" ? "Requests" : "Claim", users(e));
  add("Passwords", passwords(e));
  add("Identification", host(e));
  td.append(dl);
  tr.append(td);
  return tr;
}

function eventRows(e) {
  const tr = el("tr");
  const src = el("td");
  src.append(el("div", "b", e.src || "unknown source"));
  const who = whoLine(e);
  if (who) src.append(el("div", "s", who));
  src.append(el("div", "s narrow", services(e).join(", ") + " · " + activity(e)));
  const tags = el("div");
  tags.append(el("span", "tag" + (e.kind === "arp_spoof" ? " red" : ""), kindName(e)));
  if (e.credentials && e.credentials.known) tags.append(el("span", "tag blue", "Known default password"));
  const p = e.presence;
  if (p && !p.online && p.answered_arp) tags.append(el("span", "tag", "Offline: found it?"));
  src.append(tags);

  const svc = el("td", "wide");
  for (const s of services(e)) svc.append(el("div", null, s));

  const act = el("td", "wide");
  act.append(el("div", null, activity(e)));
  const u = users(e);
  if (u && e.kind !== "arp_spoof") act.append(el("div", "s", trunc(u, 90)));

  const seen = el("td");
  const line = el("div");
  line.append(el("span", "dot " + (SEV_DOT[e.severity] || "")), document.createTextNode(when(e.last_time, e.last_ago_s)));
  seen.append(line, el("div", "m", e.severity));

  const more = el("td");
  const btn = el("button", "more", "•••");
  btn.type = "button";
  btn.title = "Details";
  btn.setAttribute("aria-expanded", expanded.has(e.id) ? "true" : "false");
  btn.addEventListener("click", () => {
    if (expanded.has(e.id)) expanded.delete(e.id); else expanded.add(e.id);
    renderEvents();
  });
  more.append(btn);

  tr.append(src, svc, act, seen, more);
  return expanded.has(e.id) ? [tr, detailRow(e)] : [tr];
}

let lastEvents = [];

function renderEvents() {
  const q = document.getElementById("q").value.trim().toLowerCase();
  const list = lastEvents.filter(e => matches(e, q));
  const n = lastEvents.length;
  setText("count", q ? list.length + " of " + plural(n, "detection") : plural(n, "detection"));
  setText("navcount", n || "");
  const body = document.getElementById("events");
  if (!list.length) {
    const tr = el("tr");
    const td = el("td", "empty", n ? "No detections match." : "All quiet. Nothing has touched a decoy since the last clear.");
    td.colSpan = 5;
    tr.append(td);
    body.replaceChildren(tr);
    return;
  }
  body.replaceChildren(...list.flatMap(eventRows));
}
document.getElementById("q").addEventListener("input", renderEvents);

/* ---- system ---- */

function clockText(c) {
  if (!c) return "-";
  if (!c.synced) return "not set yet (times are relative to boot); asking " + c.servers.map(s => s.name).join(", then ");
  const from = c.servers.filter(s => s.reachable).map(s => s.name);
  return c.local + " (" + c.tz + "); synced " + ago(c.last_sync_ago_s) +
    (from.length ? " from " + from.join(" and ") : "") + ", every " + c.interval_min + " min";
}

function gatewayText(g) {
  if (!g) return "not watched";
  if (g.state === "down") return "not connected";
  return g.ip + " " + (g.mac || "(MAC not learned)") + ", " +
    ({ ok: "watched", learning: "learning its MAC", conflict: "several MACs answer for it, not learned" }[g.state] || g.state) +
    (g.remembered ? ", remembered" : "") + (g.pinned ? ", pinned" : "") +
    (g.spoofers ? ", " + g.spoofers + " spoofer(s)" : "");
}

/* Spoken alarm: state and timings, never the sentence. */
function voiceText(v) {
  if (!v) return null;
  let s = v.voice + ", " + (v.state === "speaking" ? "speaking" : "idle") + "; self-test " + v.selftest +
    "; level " + v.level.peak + (v.level.boost_db ? " + " + v.level.boost_db + " dB boost" : "") +
    "; " + v.spoken + " announcement(s), " + v.cancelled + " cut short by a newer alarm";
  const l = v.last;
  if (l) {
    s += ". Last: " + l.kind + ", " + (l.rc === 0 ? "ok" : l.cancelled ? "cut short" : "error " + l.rc) +
      ", " + l.audio_ms + " ms of speech made in " + l.synth_ms + " ms" + (l.oov ? ", " + l.oov + " unknown word(s)" : "");
  }
  return s;
}

function renderSystem(st) {
  setText("unit", st.hostname || "-");
  setText("footip", st.ip || "not connected");
  setText("footver", "Firmware " + st.version);
  const rows = [
    ["IP address", st.ip || "not connected"],
    ["Disguise", st.persona ? st.persona + " (" + st.hostname + ")" : "none (pack not loaded)"],
    ["Decoy ports", st.decoy_ports.length ? st.decoy_ports.join(", ") : "none"],
    ["Gateway", gatewayText(st.gateway)],
    ["Clock", clockText(st.clock)],
    ["Uptime", dur(st.uptime_s)],
    ["Firmware", st.version],
    ["Voice", voiceText(st.voice)],
    ["Last detection", st.last_detection_ago_s === null ? "never" : ago(st.last_detection_ago_s)],
    ["Detections (all boots)", st.total_detections],
  ];
  const dl = document.getElementById("sys");
  dl.replaceChildren(...rows.filter(r => r[1] !== null).flatMap(([k, v]) => [el("dt", null, k), el("dd", null, v)]));
}

/* ---- polling ---- */

async function refresh() {
  try {
    const [sr, er] = await Promise.all([
      fetch("/api/status", { cache: "no-store" }),
      fetch("/api/events", { cache: "no-store" }),
    ]);
    if (!sr.ok || !er.ok) throw new Error("HTTP " + sr.status + "/" + er.status);
    const st = await sr.json(), ev = await er.json();
    renderSystem(st);
    lastEvents = ev.events;
    renderEvents();
  } catch (e) {
    toast("Can't reach Moonstone: " + e.message + ". If the session ended, scan the QR code again.", true);
  }
}

/* ---- settings ----
 * Loaded once and after each change, not on every poll, so a field being
 * edited isn't overwritten. One change or action per POST; the firmware
 * validates it and answers {"ok":true} or {"error":"..."}. */

const GROUPS = [
  { id: "alarm", title: "Alarm and voice", lead: "How Moonstone sounds the alarm." },
  { id: "place", title: "Location and time", lead: "Where this unit is and which clock it shows." },
  { id: "protect", title: "Protection", lead: "What Moonstone watches. Turning these off makes it see less." },
  { id: "maint", title: "Maintenance", lead: "" },
];

const HELP = {
  speaker: ["alarm", "Beep and speak through the speaker. Off: detections are only logged."],
  voice: ["alarm", "Say what happened after the beep. Off: beep only."],
  volume: ["alarm", "Level 4 is the factory level."],
  location: ["place", "A name for where this unit sits, for example \"Living room\"."],
  tz: ["place", "Used for the clock on the screen and for times here."],
  scanback: ["protect", "After an alarm, look up what the source device is (read-only, never logs in)."],
  arpwatch: ["protect", "Alarm when another device pretends to be your router."],
};

const ACTION_GROUP = { test_alarm: "alarm", accept_gateway: "protect", clear: "maint", reboot: "maint", factory_reset: "maint" };
const ACTION_HELP = {
  test_alarm: "Beep and speak a test sentence.",
  accept_gateway: "Use after replacing your router: learn its MAC again.",
  clear: "Remove all detections from the list.",
  reboot: "Restart Moonstone. You will need to scan the QR code again.",
  factory_reset: "Erase settings, the router baseline and the SSH key, then restart.",
};

async function post(path, fields) {
  const r = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams(fields).toString(),
  });
  let j = {};
  try { j = await r.json(); } catch (e) { /* empty or not JSON */ }
  if (!r.ok || !j.ok) throw new Error(j.error || "HTTP " + r.status);
}

async function change(key, value, label) {
  try {
    await post("/api/settings", { key: key, value: value });
    toast(label + ": saved");
  } catch (e) {
    toast(label + ": " + e.message, true);
  }
  setTimeout(loadSettings, 400);          /* the settings task applies it */
}

function row(name, help, ...controls) {
  const r = el("div", controls[0].tagName === "INPUT" && controls[0].type === "text" ? "row wrap" : "row");
  const left = el("div");
  left.append(el("div", "name", name));
  if (help) left.append(el("div", "help", help));
  const ctl = el("div", "ctl");
  ctl.append(...controls);
  r.append(left, ctl);
  return r;
}

const SERVICE_NAMES = { telnet: "Telnet", ssh: "SSH", http: "Web login page", rtsp: "Camera stream, RTSP",
  adb: "Android debug, ADB" };

function trapName(label) {
  const m = /^Trap: (\S+) (\(.*\))$/.exec(label);
  return m ? (SERVICE_NAMES[m[1]] || m[1]) + " " + m[2] : label.replace(/^Trap: /, "");
}

function settingRow(s) {
  const isTrap = s.key.startsWith("trap.");
  const name = isTrap ? "Trap: " + trapName(s.label) : s.label;
  const notes = [];
  if (HELP[s.key]) notes.push(HELP[s.key][1]);
  if (isTrap) notes.push(s.locked ? "Always on: it " + s.locked + "." : "Applies after a reboot.");
  const help = notes.join(" ");
  if (s.type === "bool") {
    const box = el("input", "switch");
    box.type = "checkbox";
    box.checked = s.value;
    box.disabled = !!(s.locked && s.value);
    box.setAttribute("aria-label", name);
    box.addEventListener("change", () => change(s.key, box.checked ? "1" : "0", name));
    return row(name, help, box);
  }
  if (s.type === "int" || s.type === "choice") {
    const sel = el("select");
    const opts = s.type === "int"
      ? Array.from({ length: s.max - s.min + 1 }, (_, i) => ({ id: String(s.min + i), label: String(s.min + i) }))
      : s.options;
    for (const o of opts) {
      const op = el("option", null, o.label);
      op.value = o.id;
      op.selected = String(s.value) === o.id;
      sel.append(op);
    }
    sel.setAttribute("aria-label", name);
    sel.addEventListener("change", () => change(s.key, sel.value, name));
    return row(name, help, sel);
  }
  const text = el("input");
  text.type = "text";
  text.maxLength = s.max;
  text.value = s.value;
  text.setAttribute("aria-label", name);
  const save = el("button", "btn", "Save");
  save.type = "button";
  save.addEventListener("click", () => change(s.key, text.value, name));
  text.addEventListener("keydown", (ev) => { if (ev.key === "Enter") save.click(); });
  return row(name, help, text, save);
}

function actionRow(a) {
  const cls = a.do === "test_alarm" ? "btn primary" : a.do === "factory_reset" ? "btn danger" : "btn";
  const BTN = { test_alarm: "Test alarm", accept_gateway: "Accept", clear: "Clear", reboot: "Reboot", factory_reset: "Reset" };
  const b = el("button", cls, BTN[a.do] || "Run");
  b.type = "button";
  b.addEventListener("click", async () => {
    if (a.confirm && !window.confirm(a.confirm)) return;
    if (a.do === "reboot" && !window.confirm("Restart Moonstone?")) return;
    b.disabled = true;
    try {
      await post("/api/action", { do: a.do });
      toast(a.do === "reboot" || a.do === "factory_reset" ? "Restarting. Scan the new QR code in a moment." : a.label + ": done");
    } catch (e) {
      toast(a.label + ": " + e.message, true);
    } finally {
      b.disabled = false;
      refresh();
    }
  });
  return row(a.label.replace(/ \(.*\)$/, ""), ACTION_HELP[a.do] || "", b);
}

async function loadSettings() {
  try {
    const r = await fetch("/api/settings", { cache: "no-store" });
    if (!r.ok) throw new Error("HTTP " + r.status);
    const j = await r.json();
    const box = {};
    const out = [];
    for (const g of GROUPS) {
      const sec = el("section");
      sec.id = "g-" + g.id;
      sec.append(el("h2", null, g.title));
      if (g.lead) sec.append(el("p", "lead", g.lead));
      box[g.id] = el("div", "rows");
      sec.append(box[g.id]);
      out.push(sec);
    }
    for (const s of j.settings) {
      const g = s.key.startsWith("trap.") ? "protect" : (HELP[s.key] || ["maint"])[0];
      box[g].append(settingRow(s));
    }
    for (const a of j.actions) box[ACTION_GROUP[a.do] || "maint"].append(actionRow(a));
    document.getElementById("groups").replaceChildren(...out);
    if (pendingScroll) route();
  } catch (e) {
    toast("Settings: " + e.message, true);
  }
}

route();
refresh();
loadSettings();
setInterval(refresh, POLL_MS);
