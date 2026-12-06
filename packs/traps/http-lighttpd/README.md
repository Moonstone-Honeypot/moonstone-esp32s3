# http-lighttpd

A generic embedded web admin page on lighttpd, the kind cheap NVRs, routers
and media boxes expose on port 80. No real vendor's branding is copied.

- **Engine:** `http-login`
- **Behaviour:** every GET shows the login page (title "Login", the unit's
  hostname as heading). A POST to the form or any request with an
  `Authorization: Basic` header is a login attempt: always
  "Invalid username or password." after a short delay. Other methods get
  501, malformed requests 400. One request per connection.
- **Captured:** the request line (scanner paths, exploit URLs), usernames;
  passwords classified against `creds/known-defaults.yaml`, never stored.
- **Sources:** nmap `nmap-service-probes` lighttpd match (~line 9770).
  TODO: compare headers and error pages with a real lighttpd 1.4.59.

## Tests

- `browser-get`: a browser opening `/`.
- `form-login`: the login form posted with admin/admin (KD-0003).
- `basic-auth`: a bot sending `Authorization: Basic` root:xc3511 (KD-0001).
- `exploit-path`: a Mirai-style command-injection URL, recorded as text.
- `garbage`: binary junk: 400, recorded sanitised.
