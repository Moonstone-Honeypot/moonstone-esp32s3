# android-tvbox

The home default persona (DECISIONS.md D-07). Imitates a budget Android
TV/media box: the device class most often shipped with ADB and Telnet open,
and named in recent IoT botnet research as a likely host for self-propagating
malware.

- **Traps:** Telnet now; ADB, HTTP, RTSP and SSH (banner only) in S2.
- **The development persona** (D-07): features are built against this one
  persona first; the pipeline must keep adding personas a data change.
- **Passive signals:** hostname, DHCP vendor class, mDNS and SSDP must all
  describe the same box. Fill in mDNS/SSDP from a capture of a real device.
