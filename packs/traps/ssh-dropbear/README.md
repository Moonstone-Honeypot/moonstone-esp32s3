# ssh-dropbear

Imitates the Dropbear SSH server that embedded Linux devices (routers, NVRs,
Android TV boxes with debugging left on) commonly run.

- **Engine:** `ssh-login` (wolfSSH; DECISIONS.md D-08)
- **Behaviour:** sends `SSH-2.0-dropbear_2020.81`, completes a real key
  exchange with the unit's persistent ECDSA host key (the client shows its
  fingerprint prompt), asks for a password up to 3 times, always fails
  (`Permission denied`), disconnects. Never a shell.
- **Captured:** usernames; each password classified against
  `creds/known-defaults.yaml` (known default ID or `unknown`), never stored.
- **Sources:** nmap `nmap-service-probes` Dropbear match (~line 3651).
  TODO: confirm the version string and KEXINIT algorithm lists against a
  capture from a real device (nmap `ssh2-enum-algos` can tell them apart).

## Tests

Encrypted traffic: no text transcript. Hardware test (2026-11-28):

```bash
ssh -o PreferredAuthentications=password root@<ip>   # fingerprint prompt, then 3x password
nmap -sV -p 22 <ip>                                  # Dropbear sshd 2020.81
```

Expect `Permission denied (publickey,password)` after three tries, one login
event with the username, and password classes (e.g. KD-0001) but no
password text anywhere (serial log, API, page).
