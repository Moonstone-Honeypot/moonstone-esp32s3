# rtsp-h264dvr

The RTSP service of a Xiongmai-style NVR/DVR ("H264DVR"), the firmware family
behind many cheap camera recorders and media boxes, and a favourite botnet
target.

- **Engine:** `rtsp`
- **Behaviour:** OPTIONS answers with the method list; everything else needs
  authentication (401 with a Digest challenge, fresh nonce per connection).
  Several requests per connection; after 3 credential tries it closes.
- **Captured:** request lines (stream paths scanners guess), usernames.
  Digest: the password never crosses the wire; each known default with that
  username is tried against the response, so `admin/admin` is still KD-0003.
  Basic: the password is classified and wiped. Never stored (D-08).
- **Sources:** nmap `nmap-service-probes` H264DVR match (~line 12375).
  TODO: confirm the realm and header order against a real device capture.

## Tests

- `nmap-options`: nmap's RTSPRequest probe (`OPTIONS / RTSP/1.0`).
- `vlc-digest-default`: OPTIONS, DESCRIBE (401), DESCRIBE with Digest admin/admin (KD-0003).
- `digest-unknown`: a Digest login with a password not in the list.
- `basic-auth`: DESCRIBE with Basic root:xc3511 (KD-0001).
- `garbage`: binary junk: 400.
