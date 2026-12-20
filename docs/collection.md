# What Scouter collects

[← Back to the README](../README.md) · [All guides](README.md)

Every sensor Scouter runs, where its data comes from, and what each one flags. Linux equivalents are noted where the platforms differ.

## What it collects

| Source | How | What you see |
|--------|-----|--------------|
| Processes + args + tree | `ps` | Every process as a node, full command line & parsed arguments, user, cpu/mem, and parent→child edges. |
| Network connections | `lsof` | Listening ports (inbound exposure) and established outbound connections, each linked to its owning process. |
| Persistence | `crontab`, `/etc/cron*`, and LaunchAgent/LaunchDaemon plists | Each cron entry / launchd job as a node, with an edge to the process it launches. |
| Persistence surface | `sfltool dumpbtm`, `systemextensionsctl`, `kmutil`, `profiles` | The autostart surfaces a plist walk misses — Background Task Management (Login Items + `SMAppService` agents/daemons), system extensions (Endpoint Security / network), third-party kernel extensions, and configuration profiles. Baseline-diff: a *newly-appearing* item is flagged once (✚ `persist` nodes). |
| Privacy permissions (TCC) | user + system `TCC.db` (read-only) | Tracks which apps hold sensitive grants — Accessibility, Full Disk Access, Screen Recording, Input Monitoring, Endpoint Security client, Camera/Mic, … — and flags a *newly-allowed* one (🛡 `tcc` nodes). Needs Full Disk Access on the Terminal running the agent. |
| Remote access | `disabled*.plist`, `RemoteManagement.plist`, `VNCSettings.txt`, `~/.ssh/authorized_keys` | Flags when an inbound remote-access service is *newly enabled* — Remote Login (SSH), Screen Sharing, Remote Management (ARD), VNC — and when a new SSH `authorized_keys` entry (passwordless backdoor) appears (📡 `access` nodes). The auth collector logs remote *logins*; this catches the door being *opened*. |
| Accounts & privilege | `dscl`, admin/wheel groups, `/etc/sudoers` | Flags a *new local user* (especially a hidden uid<500 account with a login shell, or a second uid-0), a new admin/wheel group member, or a new NOPASSWD sudoers rule (★ `account` nodes). Reads accounts/groups as the current user; `sudoers` needs `sudo`. |
| Security posture | `socketfilterfw`, `csrutil`, `spctl`, `fdesetup` | Surfaces disabled defenses — SIP (high), Gatekeeper (high), firewall (low, off by default), FileVault (info) — as ⚙ `config` nodes. Standing findings (shown until fixed or triaged closed); full posture is always in `meta.config`. |
| Shell history | `~/.zsh_history`, `~/.bash_history`, session files | Flags *newly-seen* suspicious one-liners — `curl … \| sh`, base64 decode, reverse shells, Gatekeeper-strip, defense-disable, keychain dump, history wiping — as `$` `shell` nodes. Own history as the current user; all users under `sudo`. |
| Real-time events (ESF) *(sudo)* | Apple's `eslogger` (Endpoint Security) | Live exec/exit + file create/rename/unlink stream. A short-lived process that execs and exits between snapshots — the classic `curl \| sh` stager the poll misses — is surfaced as a first-class scored `process` node; new files landing in persistence/exec-drop dirs surface as `file` nodes. Everything is recorded to the `exec_events` / `file_events` history tables for hunting. See [Real-time events](#real-time-events-endpoint-security). |
| Custom detections | the Detections tab (`rules.json`) | Your own rules: live rules match each snapshot node and flag it with your severity + MITRE; SQL detections run a read-only query over history and fire as 🎯 `detection` nodes when it returns rows. See [Detection engineering](detection.md#detection-engineering). |
| Code signatures | `codesign` / `spctl` | Flags unsigned, ad-hoc, or tampered binaries (core OS paths are assumed Apple-signed for speed). |
| File hashes | `hashlib` (local) | MD5 + SHA-256 of every process binary, computed once and cached, with one-click VirusTotal links. |
| Threat intel *(opt-in)* | VirusTotal API | Reputation for newly-seen process hashes and public IPs; URLs/domains link out to VirusTotal & URLScan.io. |
| Threat-intel feeds | STIX/TAXII + open IOC lists | Offline matching of process/connection/download/file indicators against pulled feeds (abuse.ch, DigitalSide, ET, Tor, …). No data leaves; works with VT off. Toggle per-feed in the sidebar. |
| Downloaded files | `~/Downloads` watcher | New downloads (detected via the macOS quarantine xattr) are hashed and VT-checked; the source app and download URL are shown. Appears as ⬡ `download` nodes. |
| Authentication | `last` / `who` + unified log | Login sessions (user, source: console/SSH/screen-share host, time), plus sudo / SSH / failed-auth events. Baselines each user's normal sources/hours/methods and flags outliers. Appears as 🔑 `auth` nodes. |
| File integrity | filesystem walk + hashing | Baselines on-disk files (hash only, no VT) then diffs for new/changed files, VT-checking the executable/suspicious ones. Skips system paths, caches, dev junk, app bundles. Flagged ones appear as ⬠ `file` nodes. |

### On Linux

The Linux agent collects the same categories from Linux sources:

| Area | macOS source | Linux source |
|---|---|---|
| Processes and parent tree | `ps` | `/proc/<pid>` |
| Network connections | `lsof -i` | `/proc/net/*` plus inode-to-pid mapping |
| Binary integrity | `codesign` / `spctl` | dpkg `.list` / `.md5sums` (packaged, unpackaged, modified) |
| Persistence | cron, launchd, BTM, extensions, profiles | cron, systemd units and timers, XDG autostart, `ld.so.preload` |
| Accounts and privilege | `dscl`, admin/wheel, sudoers | `/etc/passwd`, sudo group, sudoers |
| Remote access | SSH/ARD/VNC settings, `authorized_keys` | sshd, `authorized_keys`, VNC/xrdp |
| Security posture | firewall, SIP, Gatekeeper, FileVault | ufw, AppArmor, Secure Boot, LUKS |
| Authentication | `last`/`who` and the unified log | `last`/`wtmp` and `journalctl` |
| Downloads | `com.apple.quarantine` xattr | `user.xdg.origin.url` xattr |
| DNS lookups | mDNSResponder unified log | a local resolver's query log (dnsmasq, Pi-hole, unbound) |
| Real-time events | Endpoint Security (`eslogger`) | netlink process connector and inotify |

TCC privacy permissions are macOS-only, and [Shirudo kernel integrity](#shirudo-kernel-integrity-linux)
is Linux-only. Shell history, file integrity, threat intelligence, GeoIP,
the history database and detection rules work the same on both.

The DNS collector always names its source. When a host exposes no DNS source it reports
`source: "none"`, so an empty table is never mistaken for a quiet host. Turn it off with `--no-dns`.

## Downloaded files

The agent watches your Downloads folder (configurable with `--downloads-dir`). It uses
the macOS quarantine xattr (`com.apple.quarantine`) to tell genuine downloads from files
you merely placed there, and reads `kMDItemWhereFroms` for the source URL and the app
that fetched it. Each download is hashed locally and — if VirusTotal is enabled — its
SHA-256 is auto-checked (downloads count as newly-identified, so a >10-vendor hit raises a
high alert just like any process). Downloads jump to the front of the VT queue so a fresh
download is checked quickly even when many other lookups are pending. Partial downloads
(`.crdownload`, `.part`, …) are ignored. Downloads appear as ⬡ `download` nodes (with the source
URL linked to VirusTotal/URLScan), nest in the Tree under the app that fetched them (when
that app is running), are recorded in the `downloads` history table, and support triage like any
other alert.

## Authentication

The agent watches who authenticates, from where, and how, and learns each user's normal
behavior to flag deviations. Sources: `last` / `who` (login sessions — console, terminal,
and remote SSH / screen-share hosts) and the unified log (`sudo`, `sshd`, and
failed-auth events — much richer with `sudo`, since message bodies are otherwise `<private>`).

A baseline of each user's normal `(source, login-hour, method)` and who-uses-`sudo` is
seeded instantly from your `last` history and persisted in `auth_baseline`, so it knows
"normal" from the first run. Outliers become 🔑 `auth` nodes / alerts:

- Login from a never-before-seen source, first login for a user, or a login at an
  unusual hour.
- SSH from a new source, first sudo by a user, or sudo running a suspicious command.
- Brute force handling: failed attempts are recorded as info-only (they're far too noisy
  to alert on) — but a successful authentication right after a burst of failures is raised as
  a high "possible successful brute-force." Everything (including failures) is queryable in
  the Hunt tab (`auth_events`).

Runs on its own cadence (`--auth-interval`, default 45 s) so it never slows the live snapshot.
Best with `sudo`. Disable with `--no-auth`, or `--no-auth-log` to keep only `last`/`who`.

## File integrity monitor

A lightweight FIM: on first run it hashes the files in scope and records them as a
baseline — with *no* VirusTotal calls (so it doesn't blow your quota on day one; yes, that
means pre-existing malware is baselined as "known", which is the standard FIM trade-off). Then,
every `--fs-interval` (default 15 min), it diffs for new or changed files, hashes them, and
VT-checks the executable/suspicious ones (Mach-O, scripts, installers, …) at a priority just
behind downloads. Validly code-signed new files (Apple/notarized/Developer-ID) skip VT, so a
signed app update doesn't flood the queue.

- Smart scope (default): user-writable, non-system locations — home dirs, `/Applications`,
  `/tmp`, `/Users/Shared`, `/opt`, `/usr/local` — skipping `/System`, `~/Library/Caches`,
  `node_modules`, Xcode/dev dirs, app bundles, external `/Volumes`, etc. Override with `--fs-root`.
- The baseline is persisted (`files` table) and resumable across restarts. Flagged new
  files become ⬠ `file` alerts; *all* new-file hashes are recorded for hunting (`files` table).
- Full Disk Access: reading protected folders (`~/Documents`, `~/Desktop`, …) requires giving
  Full Disk Access to your terminal (System Settings → Privacy & Security → Full Disk Access).
  Without it the scan silently skips what it can't read. Tune with `--fs-max-mb` / `--fs-vt-all`;
  disable with `--no-fs-scan`.

## Persistence & extension surface

The cron/launchd collector only walks plists, which misses the way most modern macOS
software (and malware) actually persists. This monitor covers the rest of the surface, all via
user-runnable tooling (no root needed):

- Background Task Management (`sfltool dumpbtm`) — Login Items and `SMAppService`-registered
  agents/daemons, the unified registry that plain plist-walking can't see — `T1547.015` / `T1543`.
- System extensions (`systemextensionsctl list`) — Endpoint Security and network
  extensions, which can observe/suppress security events or intercept all traffic. A new ES client
  is exactly the signal you want for EDR/AV tampering or masquerade — `T1547.006`.
- Third-party kernel extensions (`kmutil showloaded`) — kexts run in the kernel and are a
  classic rootkit vector — `T1547.006`.
- Configuration profiles (`profiles show`) — rogue MDM/profile installs that push control,
  trust certs, or install launch items — `T1547`.

It works as a baseline-diff (like the FIM): the first run silently records what's already
present to `persist-baseline.json`; after that, only a *newly-appearing* item is flagged once
(severity by category) and kept as a ✚ `persist` node for ~24h, grouped under Persistence &
extensions in the Tree. Tune with `--persist-interval`; disable with `--no-persist`.

## Privacy permissions (TCC)

macOS records every sensitive permission an app holds — Accessibility, Full Disk Access, Screen
Recording, Input Monitoring, Endpoint Security client, Camera, Microphone, Apple Events — in the
TCC databases (`~/Library/Application Support/com.apple.TCC/TCC.db` and the system one under
`/Library`). These are exactly the permissions malware self-grants: Accessibility for keystroke
injection and UI control, Full Disk Access to read other apps' data and other TCC databases, Input
Monitoring for keylogging, Screen Recording for surveillance, an ES client to tamper with security
tooling. This monitor reads both databases read-only and baseline-diffs them: existing
grants are recorded silently on the first run (`tcc-baseline.json`), then a *newly-allowed* grant
for a sensitive service is flagged once (🛡 `tcc` node, ~24h, under Privacy permissions in the
Tree) — scored by service, escalated when the grantee is an absolute-path binary rather than a
registered bundle id, or runs from a suspicious location.

> Full Disk Access required. Reading `TCC.db` is itself a TCC-protected operation, so the
> Terminal (or iTerm/VS Code terminal) you launch `python3 agent.py` from must have Full Disk
> Access (System Settings → Privacy & Security → Full Disk Access). Without it the read is denied
> and the startup banner / `meta.tcc.status` reports `noaccess`. Tune with `--tcc-interval`;
> disable with `--no-tcc`. On macOS 27.3 and later, a Full Disk Access grant limited to chosen folders gives the
> service no access at all: Choose **Bypass System Protections** (see [Installation](installation.md)). On macOS 27
> each user's `TCC.db` is no longer in `~/Library/Application Support/com.apple.TCC/`, and no app can read the new
> place, so per-user grants aren't watched. `meta.tcc.coverage` says what was read (`full`, `partial`, `blocked` or
> `unknown`) and lists what wasn't: `blocked` by macOS, `failed` (damaged, or the system's own is missing) and
> `unsupported` (macOS 27, where there is nothing to grant). The installer, `--service-status`, the Sensor Health
> card and the fleet report all go by it. Allowed permission types Scouter doesn't know yet, such as 27.3's System & App
> Protection Override, are listed in `meta.tcc.unrecognized`.

## Remote access (services + SSH keys)

The authentication collector tells you about remote *logins*; this one tells you the *door was
opened* and a *key was cut*. It watches two things, baseline-diffed:

- Service enablement — whether Remote Login (SSH), Screen Sharing, Remote Management
  (ARD), or VNC is enabled, read from the world-readable launchd `disabled*.plist` (a label
  set to *not disabled* = explicitly turned on), plus the `RemoteManagement.plist` / `VNCSettings.txt`
  config files. A service that flips from off to on is flagged (`T1021.*`).
- SSH `authorized_keys` — every key in `~/.ssh/authorized_keys` (and `authorized_keys2`); a
  newly-added entry is a passwordless backdoor (`T1098.004`, high). Run as the current user it
  reads your own keys; run with `sudo` it scans every user's keys (and `/var/root`'s). A key
  for root or one with a forced `command=` scores higher.

A 📡 `access` node is created for each newly-enabled service / new key, grouped under Remote
access & SSH keys in the Tree; `meta.raccess` lists what's currently enabled and the key count.
Tune with `--remote-access-interval`; disable with `--no-remote-access`.

## Accounts & privilege

Rogue account creation and privilege escalation are classic post-exploitation steps. This
monitor baseline-diffs the local-account and privilege surface (via `dscl`, so accounts and group
membership read as the current user — no root needed):

- New local users — flagged by risk: a normal new account (uid≥500) is medium; a hidden
  account (uid<500) with a login shell is high (`T1564.002`, a stealth backdoor); a second
  uid-0 account is near-max (`T1136.001`). A new daemon account (uid<500, `/usr/bin/false`) is
  low, so OS updates don't spam.
- Admin / wheel membership — a user newly added to the admin (`T1098`) or wheel
  (`T1548.003`) group.
- Sudoers — new NOPASSWD or custom rules in `/etc/sudoers` + `/etc/sudoers.d/*`
  (`T1548.003`). These files are root-only, so run the agent with `sudo` to include them;
  otherwise `meta.accounts.sudoers` reports `noaccess` and the rest still works.

Each new account / member / rule becomes a ★ `account` node under Accounts & privilege in the
Tree. Tune with `--accounts-interval`; disable with `--no-accounts`.

## Security posture

A handful of macOS protections are prime targets for attackers to switch off. Unlike the other
collectors (which detect *changes*), this one reports the *current* state every scan, since a
weakened protection is worth surfacing for as long as it persists:

- System Integrity Protection (SIP) disabled (`csrutil status`) — high (`T1562.001`). Very
  abnormal; required to load kexts or modify protected system files.
- Gatekeeper disabled (`spctl --status`) — high (`T1553.001`). Lets unsigned / unnotarized
  code run without prompting.
- Application Firewall disabled (`socketfilterfw`) — low (`T1562.004`). It's off by default
  on macOS, so this is informational unless your environment standardises on it.
- FileVault off (`fdesetup status`) — informational (data-at-rest encryption).

These appear as ⚙ `config` nodes under Security posture in the Tree; the full posture (including
healthy values) is always in `meta.config`. Because they're standing findings, triage-close the
ones that are intended (e.g. firewall off by policy) and they drop out of the counts. Tune with
`--posture-interval`; disable with `--no-posture`.

## Programs in memory (Linux)

Linux keeps a copy of every file it reads in memory, and programs run from that copy. A family of kernel bugs lets any
user change the copy of a file they may only read: Dirty Pipe, Copy Fail, Dirty Frag and Dirty Wrap (CVE-2026-145930).
The published exploits rewrite a setuid program such as `su` in memory and run it as root. The file on disk never
changes, so its hash, package check and timestamps stay clean.

The Linux agent compares the two copies. A normal read returns the one in memory, and a direct read returns the disk.
It covers root's setuid and setgid programs and a list of files that root runs or trusts (`/etc/passwd`, the PAM, cron
and login-shell files, `sshd`, the C library and loader, `systemd`, common shells and `runc`). New programs join within
the hour. Setuid programs are looked for up to three folders deep in `/usr/bin`, `/usr/sbin`, `/usr/lib`, `/usr/libexec`,
`/usr/local` and `/opt`. It only reads.

- **When:** Every 60 seconds (`--memory-check-interval`), and right after any setuid program runs.
- **What you get:** A critical detection (`T1068`) when a difference shows three times on a file nobody is writing. It
  names the file, the place, and the bytes on both sides. It ends only when a check finds both copies
  equal, and stays visible for 6 hours after that. A file that is gone or can't be read keeps its finding open.
- **What else causes it:** Failing memory or a failing disk, usually as a single changed byte.
- **What to do:** `sync; echo 3 > /proc/sys/vm/drop_caches` as root reloads the files from disk. Then update the kernel
  and treat the computer as compromised.
- **What it can't see:** The check runs after the fact, so it doesn't stop the exploit. It needs root. It covers ext2,
  ext3, ext4, xfs and btrfs. Files that are compressed, encrypted or stored inline, and disks that journal file data,
  can't be read directly. Those files, files over 64 MB, and files on network or other filesystems are counted as
  "can't be compared" on the Sensor Health card, never as clean. So is a folder with more than 40,000 files, which isn't
  searched to the end, a file or folder that returns an error, and a file with an open finding that can't be followed up. With any such gap the sensor reports partial coverage, here and on a managing server. Files inside containers aren't compared. An attacker who is already root can restore the
  memory or stop the agent.

Three more signs cover the same attack:

- **A root shell with an ordinary user's group**, started by that user's program (high). `sudo` and `su` set the group
  too. The published exploit doesn't.
- **The exploit's setup commands**: A bond device made in a throwaway `unshare` namespace, and `aa-exec` around
  `unshare` (high).
- **Whether this kernel is open to Dirty Wrap** (medium). The agent reads the kernel version and the kernel package's
  change log, since distributions add fixes without changing the version. When neither shows the fix, it says so. A
  distribution that fixed the bug without naming the CVE there will still be listed, and so will a live-patched kernel. `install tls /bin/false` in
  `/etc/modprobe.d` counts as a mitigation once the module isn't loaded. `blacklist tls` doesn't.

Disable the comparison with `--no-memory-check`.

## Shirudo kernel integrity (Linux)

[Shirudo](https://github.com/shirudo-dev/shirudo) locks down a Linux kernel so it refuses BPF programs,
kernel modules and other kernel changes that aren't signed by the host's operator. It anchors that
trust chain in the TPM, and it can load signed "upatches", small BPF programs that block a known
kernel vulnerability until the kernel itself is patched.

When Shirudo is installed, the Linux agent reads its status every 5 minutes. It runs the runtime
binary (`/run/shirudo/runtime/usr/bin/shirudo status --json`), which needs root. On a host without
Shirudo the collector stays silent, and nothing is added to the sensor list.

What you get:

- **A Sensor Health card and details panel.** These show Shirudo's verdict, whether the LSM is
  attached, the TPM chain and keyring checks, non-zero refusal counters, loaded upatches and a log of
  recent changes.
- **Findings.** Each verdict other than `ok` becomes a finding: `tampered` is critical, `lsm-off` is
  high, and `degraded`, `init-pending` and `reboot-pending` are lower. A failed integrity check (such
  as a keyring swap or a TPM chain that doesn't match the event log) is high. A rise in a refusal
  counter (a BPF load signed with the wrong key, an unsigned module, `kexec`, `/dev/mem`, tampering
  with Shirudo's own files and others) is a finding mapped to ATT&CK `T1014`, `T1542`, `T1547.006` or
  `T1562.001`. Counters reset every boot, so the agent compares against a baseline taken at the start
  of each boot. An upatch that disappears is also reported.
- **Probe counters raise no finding.** systemd probes for BPF support at boot and at every login,
  and recent libbpf probes before it loads anything. Each refused probe moves `LoadNotLoader`,
  `MapCreate` or `BpfCommand`, so those three are shown in the panel but never alert. An attacker's
  plain unsigned BPF load lands in `LoadNotLoader` too, and is refused all the same.
- **Upatch mitigations on vulnerability findings.** Shirudo doesn't say which CVE an upatch covers.
  List that yourself in `shirudo-mitigations.json` next to the agent (see
  `linux/shirudo-mitigations.example.json`). A vulnerability whose CVE is covered by a loaded upatch
  gets a "Mitigated by upatch" tag. The finding stays open, because the package is still vulnerable
  until you update it.
- **`/api/shirudo`.** Returns the full status, findings and change log. A managing server can read it.

> Note: This is host-reported status. Scouter shows what Shirudo on the host says about itself and
> doesn't verify a TPM quote, so a fully compromised kernel could report a clean status. Scouter
> never labels the status "attested". Scouter's processes are protected from its own response
> actions, and Shirudo's processes are too.

Tune with `--shirudo-interval`; disable with `--no-shirudo`.

## Shell history

Attacker activity often leaves fingerprints in shell history. This baseline-diffs `~/.zsh_history`,
`~/.bash_history`, and the per-session history files (own history as the current user; all users
under `sudo`), and flags a *newly-seen* command matching a suspicious rule — reverse shells
(`/dev/tcp`, `nc -e`, `bash -i`), defense-disabling (`csrutil disable`, `spctl --master-disable`),
keychain dumps, Gatekeeper-quarantine stripping, `curl … | sh`, base64 decoding, history wiping,
`osascript`/inline interpreters, and launchd loads. Each becomes a `$` `shell` node under Shell
history in the Tree.

> Note: zsh/bash only flush history on logout / shell exit, so a command may not appear until the
> session ends. The first match wins per command, scored by the highest-signal rule it hits;
> common-but-loud commands (e.g. a Homebrew `curl … | bash` install) are medium and are easy to
> triage-close. Tune with `--shell-history-interval`; disable with `--no-shell-history`.

## Real-time events (Endpoint Security)

Every other collector polls — `ps` every few seconds, the FIM every 15 minutes — which leaves a
blind spot: a process that execs and exits between snapshots is never seen, and that's exactly the
shape of a real intrusion (a `curl … | sh` stager lives milliseconds). This collector closes it by
tapping Apple's Endpoint Security subsystem through the built-in `eslogger` CLI (macOS 13+,
root only — so run under `sudo`), consuming a *live* event stream with no kernel extension and no
entitlement of our own:

- exec / exit — every process execution is recorded to the `exec_events` history table (a full
  execution log for hunting). A short-lived exec — one that exits faster than the poll could catch
  it (`--esf-ephemeral-secs`, default 8s) — is surfaced as a first-class `process` node: it runs
  through the *same* `score_process` heuristics and the same built-in / custom detections as any
  polled process, so an ephemeral `bash -c 'curl … | sh'` still raises the `curl | sh` detection even
  though it's already gone. Long-lived processes are left to the poller (no duplication), and trusted
  Apple platform binaries are skipped. The node is badged ⚡ real-time with its measured lifetime,
  and parented to its still-live parent process in the graph.
- create / rename / unlink — file events in watched locations (LaunchAgents/LaunchDaemons, `/tmp`,
  `/Users/Shared`, `~/.ssh`, and interesting file types) are recorded to `file_events` for hunting.
  To keep the alert queue clean, only the high-signal drops raise a `file` alert *between* FIM
  scans — a new launch item in a folder launchd loads from (`T1543`) or a new SSH key file (`T1098`). A script/executable
  merely landing in a writable dir is weak on its own (dev machines do it constantly) and is caught
  with real weight if/when it actually executes (the exec path above), so it's recorded but not
  alerted. (The system-wide firehose is filtered to these locations so the history DB stays small;
  deletions are logged for anti-forensics hunting.)

Both streams are visible in the Hunt tab (canned *Process executions (real-time / ESF)* and *File
events in watched dirs* queries, plus find-an-exec-by-path). Events are batched to the DB (one commit
every 2s, not per event) so a build storm can't thrash SQLite. Tune the ephemeral cutoff with
`--esf-ephemeral-secs`; disable the whole collector with `--no-esf`. When run without `sudo` (or on a
Mac without `eslogger`) it disables itself and the startup banner / `meta.esf` says why.

If the `eslogger` stream stops or fails to start while the collector is enabled, Scouter restarts it
with backoff and counts each restart; events dropped because the write buffer filled are counted too.
A stream that keeps failing is reported as a **blind spot** — never as healthy, and never as "off",
which is reserved for collectors you disabled. When the host reports to a managing server, the restart and dropped-event counts are reported
alongside each sensor.

### Real-time events on Linux

Linux has two real-time sources, reported as **two separate sensors** so one can't hide the other
going dark:

- **Real-time process events:** exec/exit from the kernel's netlink process connector. Needs root;
  without `sudo` this sensor is a **blind spot** (with the reason shown), not "ok".
- **Real-time file events:** inotify watches on persistence and drop directories. Works as your user
  for directories you can read. If only some can be watched, the sensor shows **partial** coverage
  and names the unwatched directories, retrying them every five minutes. If none can be watched, the
  watcher is rebuilt with backoff rather than reported live.

Both restart themselves when their stream breaks and count restarts and dropped events. Disable both
with `--no-realtime`.

---

[← Back to the README](../README.md) · [All guides](README.md)
