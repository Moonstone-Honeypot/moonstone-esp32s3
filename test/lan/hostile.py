#!/usr/bin/env python3
"""Hostile LAN responders for scan-back v2 (D-24).

Runs on a Linux PC on the board's LAN, plays a device that answers the board's
scan-back with nasty data, then sets off an alarm (telnet login) so the board
scans this PC, and prints the resulting "ident" object.

    python3 test/lan/hostile.py --board <board ip> --iface <lan iface> MODE

MODE:
  script   UPnP friendlyName / modelName carry <script> markup
  other    SSDP LOCATION names another host (must be flagged, never fetched)
  big      1 MB XML description (must be cut at the fetch cap, no crash)
  drip     description sent 1 byte/s (must hit the deadline, stay in budget)
  badloc   LOCATION with port 0, a long path, a hostname: never fetched

Needs UDP 1900 and TCP 9080 free on this PC. Uses /api/clear to reset the
board's scan-back rate limit (testing build only).
"""
import argparse
import json
import socket
import struct
import fcntl
import threading
import time

HTTP_PORT = 9080


def iface_ip(iface):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    packed = fcntl.ioctl(s.fileno(), 0x8915, struct.pack("256s", iface.encode()[:15]))  # SIOCGIFADDR
    return socket.inet_ntoa(packed[20:24])


def description(mode):
    if mode == "script":
        return ("<?xml version=\"1.0\"?><root><device>"
                "<deviceType>urn:schemas-upnp-org:device:MediaRenderer:1</deviceType>"
                "<friendlyName>&lt;script&gt;alert(1)&lt;/script&gt;<![CDATA[<img src=x onerror=alert(2)>]]></friendlyName>"
                "<manufacturer>Samsung Electronics</manufacturer>"
                "<modelName>\"><script>alert(3)</script></modelName>"
                "<serialNumber>MUST-NOT-APPEAR-123</serialNumber>"
                "<UDN>uuid:must-not-appear</UDN></device></root>").encode()
    if mode in ("big", "drip"):
        pad = b"<x>" + b"A" * (1 << 20) + b"</x>"
        return b"<?xml version=\"1.0\"?><root>" + pad + b"<modelName>after-the-cap</modelName></root>"
    return b"<root/>"


def http_server(mode, ip, iface, stop):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, iface.encode())
    srv.bind((ip, HTTP_PORT))
    srv.listen(8)
    srv.settimeout(0.5)
    while not stop.is_set():
        try:
            c, peer = srv.accept()
        except socket.timeout:
            continue
        threading.Thread(target=serve, args=(c, peer, mode), daemon=True).start()
    srv.close()


def serve(c, peer, mode):
    try:
        c.settimeout(15)
        req = c.recv(2048)
        line = req.split(b"\r\n", 1)[0].decode("latin-1", "replace")
        print(f"  http from {peer[0]}: {line!r}")
        body = description(mode)
        head = (f"HTTP/1.1 200 OK\r\nServer: Hostile/1.0 <b>\r\nContent-Type: text/xml\r\n"
                f"Content-Length: {len(body)}\r\n\r\n").encode()
        if mode == "drip":
            c.sendall(head)
            for i in range(len(body)):
                c.send(body[i:i + 1])
                time.sleep(1)
        else:
            c.sendall(head + body)
    except OSError as e:
        print(f"  http: {e.__class__.__name__} (board gave up: expected for big/drip)")
    finally:
        c.close()


def ssdp_server(mode, ip, iface, stop):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, iface.encode())
    s.bind(("0.0.0.0", 1900))
    s.settimeout(0.5)
    loc = {
        "other": "http://192.0.2.1:9080/desc.xml",
        "badloc": f"http://{ip}:0/" + "a" * 300,
    }.get(mode, f"http://{ip}:{HTTP_PORT}/desc.xml")
    while not stop.is_set():
        try:
            data, peer = s.recvfrom(2048)
        except socket.timeout:
            continue
        if not data.startswith(b"M-SEARCH"):
            continue
        print(f"  ssdp M-SEARCH from {peer[0]}:{peer[1]} -> LOCATION {loc[:60]}")
        resp = (f"HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nLOCATION: {loc}\r\n"
                "SERVER: Linux/5.4 UPnP/1.0 <script>x</script>\r\nST: upnp:rootdevice\r\n"
                "USN: uuid:must-not-appear::upnp:rootdevice\r\n\r\n").encode()
        s.sendto(resp, peer)
    s.close()


def api(board, iface, path, method="GET"):
    # Bound to the LAN interface: the default route to the board may differ.
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, iface.encode())
    s.settimeout(5)
    s.connect((board, 8080))
    extra = "X-Moonstone-Action: clear\r\nContent-Length: 0\r\n" if method == "POST" else ""
    s.sendall(f"{method} {path} HTTP/1.1\r\nHost: {board}\r\nConnection: close\r\n{extra}\r\n".encode())
    data = b""
    while True:
        d = s.recv(65536)
        if not d:
            break
        data += d
        head, sep, body = data.partition(b"\r\n\r\n")
        if sep:
            m = [l for l in head.split(b"\r\n") if l.lower().startswith(b"content-length:")]
            if m and len(body) >= int(m[0].split(b":")[1]):
                break
            if b"chunked" in head.lower() and body.endswith(b"0\r\n\r\n"):
                break
    s.close()
    head, _, body = data.partition(b"\r\n\r\n")
    if b"chunked" in head.lower():
        out = b""
        while body:
            size_line, _, rest = body.partition(b"\r\n")
            n = int(size_line.split(b";")[0], 16)
            if n == 0:
                break
            out += rest[:n]
            body = rest[n + 2:]
        body = out
    return body


def login(board, iface):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, iface.encode())
    s.settimeout(5)
    s.connect((board, 23))
    time.sleep(1)
    s.recv(4096)
    s.sendall(b"hostiletest\r\n")
    time.sleep(1)
    s.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--board", required=True)
    ap.add_argument("--iface", required=True)
    ap.add_argument("--wait", type=float, default=60.0, help="seconds to wait for the scan (it waits ~30 s for quiet)")
    ap.add_argument("mode", choices=["script", "other", "big", "drip", "badloc"])
    a = ap.parse_args()
    ip = iface_ip(a.iface)
    stop = threading.Event()
    threading.Thread(target=http_server, args=(a.mode, ip, a.iface, stop), daemon=True).start()
    threading.Thread(target=ssdp_server, args=(a.mode, ip, a.iface, stop), daemon=True).start()
    time.sleep(0.3)
    api(a.board, a.iface, "/api/clear", "POST")
    t0 = time.time()
    login(a.board, a.iface)
    ident = None
    while time.time() - t0 < a.wait:
        time.sleep(1)
        body = api(a.board, a.iface, "/api/events")
        if b"<" in body or b">" in body:
            print("FAIL: unescaped < or > in /api/events")
        events = json.loads(body)
        events = events.get("events", events) if isinstance(events, dict) else events
        for e in events:
            if e.get("src") == ip and e.get("ident", {}).get("state") == "done":
                ident = e["ident"]
        if ident:
            break
    stop.set()
    raw = json.dumps(ident)
    print(json.dumps(ident, indent=1))
    bad = [s for s in ("MUST-NOT-APPEAR", "must-not-appear", "after-the-cap") if s in raw]
    print("FAIL: leaked " + ", ".join(bad) if bad else ("FAIL: no result" if ident is None else "OK: nothing leaked"))
    if ident:
        print(f"duration {ident['scan']['duration_ms']} ms, {ident['scan']['packets']} packets, flags {ident['flags']}")


if __name__ == "__main__":
    main()
