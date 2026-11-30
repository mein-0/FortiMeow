hi hackers.

The FortiGate HA heartbeat link trusts whoever talks to it. The secondary listens on TCP 703 and executes a `cmdforha` record from anyone claiming to be the primary. No hello, no serial, no checksum, no HA password. Stand on the HA segment, spoof the primary's 169.254.0.1, send a user, a vdom and a command, and it runs as super_admin.

7.2.14 added a control-character filter that only guards the internal 0x18 path. The 0x000a cmdforha path ignores it, so the fixed build still executes an ESC command. 8.0.2 keeps the same type and moves to seq 0x42 with a raw CLI string. Same trust, new framing.

`set encryption enable` and an HA password do not help. `set authentication enable` does, on both builds. Authentication was optional, off by default, and the sensitive path never asked for it.

Fortinet shipped this as FG-IR-26-273 / CVE-2026-126259, scoped to FGSP + standalone-config-sync or autoscale. The lab was plain FGCP A-P, and the fixed build still executed.

PoCs in `poc/`, captures in `pcaps/`, hashes in `SHA256SUMS`. Lab only. Do not aim this at anything you do not own.

![](img/09_alias_pwned_me1n_enc.png)

happy hack!
