# Installation & options

[← Back to the README](../README.md) · [All guides](README.md)

Running Scouter by hand, installing it as a background service on macOS and Linux, every command-line option, the files it keeps, moving it to another machine, and how updates work.

## Quick start

```bash
cd scouter
python3 agent.py
```

Your browser opens to `http://localhost:28787/`, and the terminal shows a one-time code to type there
(see [Signing in](#signing-in-to-the-console)). Nothing to install — it uses only Python 3 (already on
macOS) and your browser.

For full system visibility (all users' processes, every socket owner, and system
LaunchDaemons), run it with `sudo`:

```bash
sudo python3 agent.py
```

Without `sudo` you still get a complete view of your own processes, sockets, and
jobs — the header shows which mode you're in.

For always-on protection that survives reboots, install it as a
[background service](#run-as-a-background-service-recommended) instead.

To enable VirusTotal enrichment, just run the agent and paste a free API key into the
VirusTotal row at the top of the Threat Intel Feeds panel (left sidebar) → Save. No
relaunch, no environment variable — the key is stored in your macOS Keychain (see
[Threat intelligence](threat-intelligence.md#threat-intelligence-virustotal--urlscanio)).

```bash
sudo python3 agent.py        # full-system view (recommended); add the VT key in the GUI
```

If you'd rather use the environment variable, `VT_API_KEY` still works as a read-only fallback
(note that `sudo` strips env vars, so use `export VT_API_KEY=… && sudo -E python3 agent.py`).
The startup banner prints `VirusTotal: on …` once a key is present.

## Run as a background service (recommended)

For always-on protection, install Scouter as a background service. It runs as root, so every
sensor has full visibility; it starts at boot, before anyone logs in; and it restarts itself if it
ever stops. There is no terminal to keep open.

```bash
./install.command                          # asks, then installs the service
sudo python3 agent.py --install-service    # or directly; add --port to bake it in
```

Then open `http://localhost:28787/`, or type `scouter`, which opens the running service. The console asks
for a one-time code: `sudo scouter` shows one, and so does the installer when it finishes.
→ [Signing in](#signing-in-to-the-console)

**Coming from 1.18.4 or older?** The console was on port 8787 by default. Installing again moves it to 28787, and the
installer tells you. A port you chose yourself stays. Change your bookmarks and SSH tunnels, and pair the browser extension again. To keep the old port, add
`--port 8787`. A service that is updated from a managing server keeps its port. Scouter moved because the ARTEX attack
framework uses 8787 for its own console.

What the installer does, and why:

- **Runs a root-owned copy**, at `/Library/Application Support/Scouter/agent`, never your checkout.
  A root service executing code you can edit without a password would be a privilege escalation.
  Only committed code is installed; reinstalling upgrades the service, and never rolls back a
  service that is already newer.
- **Carries over your state and secrets** — baselines, rules, history, quarantine, and every stored
  API key — so nothing re-alerts as new. The service reads secrets from a root-only file rather than
  a keychain, because a login keychain is locked at boot.
- **Hands over** from an agent you started by hand, after asking.
- **Checks that every sensor actually has access** before calling the install done.
- **Adds a `scouter` command** in `/usr/local/bin` that runs the root-owned copy. It leaves another program of
  that name alone, and adds nothing if other users could change that folder.

**Full Disk Access.** Real-time Endpoint Security events and the privacy databases need Full Disk
Access, and macOS lets only you — or an MDM — grant it; no installer can. When it's missing, the
installer opens the right pane of System Settings with **Scouter Agent** already revealed in
Finder, waits for you, then restarts the service and checks again.

**macOS 27.3 and later.** When you add an app to Full Disk Access, macOS now asks how much to allow. The
recommended button, **Choose Folders**, limits the app to a few protected folders (it offered Desktop, Documents,
Downloads and Library in testing); the whole-disk grant is behind **Bypass System Protections**, followed by three
boxes to tick, **Turn On Full Disk Access** and your password. Choose **Bypass System Protections**. Tested on 27.3:

- **Choose Folders gives the Scouter service nothing.** With Documents and Downloads chosen, the service could read
  neither of them, nor the privacy databases, Mail or Safari, and Endpoint Security stopped. A folder grant seems
  to apply to your user account, not to a background service running as root. macOS then lists Scouter Agent under
  **Files & Folders** ("2 protected folders"), and its switch under Full Disk Access stays off. To fix it, remove
  it from Files & Folders with **−**, then add it again with **+** in Full Disk Access and choose **Bypass System
  Protections**.
- **Grants made before 27.3 are kept** as they were (Apple's words: "All app permissions previously granted by users
  will remain in effect"). An agent that already had Full Disk Access kept it through the upgrade and through a
  reinstall of the service.
- **The link the installer opens lands on Privacy & Security**, partway down the list, not on Full Disk Access.
  Scroll down to Full Disk Access and use **+**. Finder still shows where the launcher is.
- **Scouter tells you when it lacks the grant.** macOS has no call that says whether an app holds Full Disk Access,
  so every five minutes the agent tries the places only Full Disk Access opens: the privacy database and each
  user's Mail, Safari and Messages. (Desktop, Documents and Downloads say nothing: Without any grant the service
  could still list them.) Sensor Health has a **Full Disk Access** card (whole disk or not granted) and, when it's
  not granted, the steps for your macOS version, including the Files & Folders case.
- **Each user's privacy database moved.** On macOS 27 the per-user `TCC.db` is no longer in
  `~/Library/Application Support/com.apple.TCC/`, even with Full Disk Access. Grants recorded per user (camera,
  microphone, automation, Files & Folders) aren't watched there, because no app can read the new place; grants in the
  system database, Full Disk Access among them, still are. The installer, `--service-status`, the Privacy grants card
  and the fleet report say so on every Mac with macOS 27. There is nothing to grant or fix.
- **Not yet confirmed on 27.3:** whether MDM profiles grant the whole disk as before (one security vendor reports
  they are unaffected), and whether dragging an app into the list still works. Apple has said entitlements for
  backup and assistive apps are coming; none has been announced for security tools.

The grant goes to Scouter Agent — a small signed launcher in `launcher/` — rather than to Python.
macOS charges a process's access to whichever process is *responsible* for it, and without the
launcher that was the Python interpreter, so granting it meant granting every Python script that
interpreter runs. The launcher stays running as the agent's parent, which makes it the responsible
process, so the grant covers the Scouter service and nothing else. If you granted Full Disk Access
to Python for an earlier version, you can remove Python from that list.

The launcher is deliberately inflexible, because a program holding Full Disk Access that ran
whatever it was given would be a way around macOS's privacy controls. It runs only as root, only
ever runs `agent.py` from its own install (its arguments are passed to the agent as flags, never run),
takes the interpreter from a root-owned file, and refuses to start if its install, the agent, or any
directory above them could be modified by anyone other than root.

The installer can also write an MDM profile that grants Full Disk Access with nobody
clicking anything:
`/Library/Application Support/Scouter/Scouter-FullDiskAccess.mobileconfig`. It only takes effect
when delivered through MDM — double-clicking the file does nothing.

**Signing the launcher.** The repository ships Scouter Agent ad-hoc signed, which gives it an
identity tied to that exact build: rebuilding it means granting Full Disk Access again and
regenerating the MDM profile. Before deploying to other people's machines, sign it with an Apple
Developer ID, which gives it a stable identity that survives rebuilds:

```bash
launcher/build.sh                                                     # ad-hoc (as shipped)
SIGN_IDENTITY="Developer ID Application: Your Name (TEAMID)" launcher/build.sh
```

It is about 250 lines of C in `launcher/scouter-launcher.c`, so what holds Full Disk Access on your
Mac is small enough to read.

**Deploying to a fleet (MDM).** For more than a handful of Macs, build an installer package and push
it — with the Full Disk Access profile — through Jamf Pro, Kandji, Intune, Mosyle, or any MDM.
`packaging/build-pkg.sh` builds the `.pkg` (unsigned for testing, Developer ID signed + notarized for
production); [`packaging/README.md`](../packaging/README.md) is the step-by-step guide for each MDM, plus
the one-time signing and notarization setup.

Managing the service:

```bash
sudo python3 agent.py --service-status      # running? is any sensor still limited?
sudo python3 agent.py --restart-service     # e.g. after granting Full Disk Access
sudo python3 agent.py --uninstall-service   # stop and remove it; data is kept (--purge deletes it)
```

Uninstalling always lifts host isolation, since it would otherwise outlive the agent; refuses to
leave other containment actions in place unless you pass `--force`; and never deletes quarantined
files, which are yours. Logs go to `/Library/Logs/Scouter/agent.log` and rotate automatically.

## Signing in to the console

The console shows what every program and person on the computer does, and once armed it can act as root. Being on the
same computer isn't proof that you may do that, because any program there can open the same address. So the console
asks for a one-time code that only an administrator can get:

1. Open `http://localhost:28787/`.
2. Run the command the page shows in a terminal. With the service installed that is usually:

   ```bash
   sudo scouter
   ```

3. Type the code it prints. It works once, for 2 minutes.

| | Viewing | Changes |
|---|---|---|
| Covers | Everything you can read in the console, hunts and lookups | Modes, response actions, settings, closing alerts, Velociraptor queries |
| Lasts | 7 days, in this browser | 15 minutes after your last change, in the open page |

When the 15 minutes are over, the next change asks for a new code and then goes through. **Sign out** in the header
ends the session, and so does restarting or updating the agent.

- **The long form** works everywhere, also after an update that was pushed to the machine. The page shows it with
  the right path: `sudo python3 "/Library/Application Support/Scouter/agent/agent.py" --sign-in` on macOS, and
  `sudo python3 /opt/scouter/agent/agent.py --sign-in` on Linux. It finds the installed
  service's port itself. Add `--port` for an agent you started on another one.
- **An agent you start in a terminal** prints a code there, good for 10 minutes. If you started it without `sudo`,
  `python3 agent.py --sign-in` needs no `sudo` either.
- **On a server** you reach through an SSH tunnel (`ssh -L 28787:localhost:28787 server`), run the command on the server.
- **On a managed machine** you sign in to look. Changes stay with the managing server, unless a break-glass window is
  open. `--break-glass` prints a code as well.
- **Use `localhost`, not `127.0.0.1`.** The old address sends you to the new one. If another program on the computer
  has taken `localhost`'s IPv6 address for this port, the agent warns you and uses `127.0.0.1` instead.
- **Wrong codes** don't pause signing in, so a program can't use them to keep you out. Five within 10 minutes send a
  desktop notification, in case one is guessing. If a program floods the console with connections, a page or a code may
  need a second try. The managing server and `sudo scouter` don't use that port, so they keep working. Every
  sign-in is written to `response-audit.log` with the name of whoever ran the command.
- **Nothing was set up before an update?** Nothing needs to be. The first visit afterwards asks for a code.

`--no-sign-in` turns this off for an agent that runs as an ordinary user. It is ignored when Scouter runs as root,
because then every program on the computer could use root's powers through the console.

This doesn't protect against malware that already runs as you. It could watch your screen or keyboard while you type a
code, or take the viewing key out of your browser's own files and read the console until it expires. **Sign out** ends it
earlier. The key for changes is never stored.

## Linux

The Linux agent lives in [`linux/`](../linux/) and is run the same way. It targets the
**Debian/Ubuntu family** (Ubuntu, Debian, Linux Mint, Pop!_OS) and expects `systemd`, the `/proc`
filesystem and `dpkg` for package integrity. Other distributions may work but aren't the supported
target yet. It needs Python 3.8 or later, standard library only.

```bash
cd linux
python3 agent.py            # your own processes, sockets and jobs
sudo python3 agent.py       # full-system view (all processes, every socket, system units)
```

### Run as a background service on Linux

```bash
sudo python3 agent.py --install-service    # add --port to bake it into the unit
```

The installer works like the macOS one:

- **Runs a root-owned copy**, never your checkout: its data is in `/opt/scouter/agent` and its code in
  `/opt/scouter/src`, a clone that signed updates are applied to. Only committed code is installed; reinstalling
  upgrades the service and never rolls back a newer one.
- **Can be updated by a managing server** when you install it from a clone of this repository. A service
  installed with 1.17.3 or earlier has to be reinstalled once to get there: pull, then run the command above.
- **Carries over your state and secrets** (baselines, rules, history, quarantine and API keys from
  your desktop keyring) so nothing re-alerts as new. The service reads secrets from a root-only file,
  because a user's Secret Service keyring only exists inside their login session. A token given to the
  installer goes into that store, never into the unit file, which anyone can read with `systemctl cat`.
- **Hands over** from an agent you started by hand, after asking.
- **Checks that every sensor has access** before calling the install done.
- **Adds a `scouter` command** in `/usr/local/bin`, as on macOS. `sudo scouter` shows a
  [sign-in code](#signing-in-to-the-console) for the console.
- **Prefers a post-quantum-ready Python** when the current one has a classical TLS library, as on
  macOS. `--keep-python` keeps the current one.

The unit deliberately has no `ProtectSystem`/`ProtectHome` sandboxing: the agent's job is to see the
whole host, and sandboxing it would blind the sensors. On a non-systemd init, run
`python3 agent.py --daemon` under your own supervisor.

```bash
sudo python3 agent.py --service-status      # running? restarts? is any sensor still limited?
sudo python3 agent.py --restart-service
sudo python3 agent.py --uninstall-service   # stop and remove it; data is kept (--purge deletes it)
journalctl -u scouter-agent -f              # logs (the journal rotates them)
```

Uninstalling refuses to leave containment actions in place unless you pass `--force`, and never
deletes quarantined files. Updates pushed by a managing server are verified and applied as described
in [release signing](release-signing.md): the signature is checked against the installed release
signer, the new version runs on probation after the restart, and it rolls back automatically if it
doesn't come up healthy.

## Launch from anywhere (optional)

You don't have to `cd` into this folder every time:

- Double-click `Launch Mac Scouter.command` in Finder — it runs the agent from
  its own folder and elevates to root for you, or, if the background service is installed, simply
  opens it. Copy it to your Desktop or drag it
  into the Dock if you like.
- Installing the background service adds a `scouter` command. Without the service, you can
  add one to your PATH so you can launch the agent from any
  terminal. Run the optional installer once (double-click it, or `./install.command`);
  it asks before changing anything and falls back to a per-user location if
  `/usr/local/bin` isn't writable:

  ```bash
  ./install.command            # adds "scouter" to your PATH
  scouter                      # launch the agent from anywhere (prompts for sudo)
  ./install.command --uninstall   # remove it again
  ```

  The startup banner also prints this tip until `scouter` is on your PATH. The
  launcher and installer all locate their own folder, so they work
  wherever you put the repo — no paths to edit.

You can also restart the running agent from the ↻ Restart button in the web UI
(top-right) — it reloads the latest code without returning to the terminal.

## Options

The table below covers the common options; run `python3 agent.py --help` for the complete,
always-current list. For a one-page reference to all of Scouter's external interfaces — the CLI, the
web console, and the SIEM/SOAR and chat integration outputs — see
[`docs/INTERFACES.md`](INTERFACES.md).

| Flag | Default | Meaning |
|------|---------|---------|
| `--port N` | `28787` | Port to serve on (localhost only). Without it, commands use the installed service's own port, and installing again keeps a port you chose. |
| `--service-port` | — | Print the installed service's port, then exit. |
| `--sign-in` | — | Show a one-time [sign-in code](#signing-in-to-the-console) for the agent running on that port, then exit. |
| `--no-sign-in` | off | Let every program on this computer use the console without a code. Ignored when running as root. |
| `--watch-interval N` | `30` | Check the machine at least every N seconds when no console page is open, so automatic response and alerting keep working (`0` = only while a page or a managing server asks). |
| `--interval N` | `3` | Minimum seconds between recomputed snapshots. |
| `--no-open` | off | Don't auto-open the browser. |
| `--version` | — | Print the agent's version (e.g. `Mac Scouter 0.1.0`) and exit. |
| `--no-update-check` | off | Don't check GitHub for a newer release on launch (for air-gapped / privacy-sensitive hosts). |
| `--allow-unverified-update` | off | Apply updates pushed by a managing server even without a signed release (also `SCOUTER_ALLOW_UNVERIFIED_UPDATE=1`; only `1`/`true`/`yes`/`on` enable it). Only for a trusted, manually-mirrored source — see [release signing](release-signing.md). |
| `--no-sig` | off | Skip code-signature checks (faster; also avoids the OS's Apple signature lookups). |
| `--no-hash` | off | Skip local MD5/SHA256 hashing of process binaries. |
| `--vt-rpm N` | `4` | VirusTotal lookups per minute (free tier ≈ 4/min). |
| `--vt-daily-cap N` | `480` | *Fallback* daily API-call cap, used only if VT's real quota can't be fetched (the live limit normally comes from your VT license). |
| `--vt-scan-baseline` | off | Also auto-look-up the startup baseline, not just newly-seen items. |
| `--vt-ip-mode {signal,all}` | `signal` | IP lookup policy. `signal` (default) only checks a public IP that already matches another signal — a suspicious connection, an IOC feed hit, or a flagged owning process — so routine browsing IPs don't burn quota. `all` checks every newly-seen public IP (best for Enterprise/high-quota keys). Also switchable live in the VirusTotal row of the Threat Intel Feeds panel; the GUI choice (persisted to `vt-settings.json`) wins over this flag. |
| `--vt-ip-exclude SUBSTR` | — | Skip VT IP lookups for processes whose exe path contains `SUBSTR` (repeatable). |
| `VT_API_KEY` (env) | unset | Optional read-only fallback for the VirusTotal key (preferred: enter it in the Threat Intel Feeds panel, stored in the Keychain). |
| `--no-db` | off | Disable the historical SQLite database (no recording, no Hunt tab data). |
| `--db-interval N` | `15` | Minimum seconds between writes to the history DB. |
| `--db-max-mb N` | auto | Hard cap on DB size in MB (`0`/auto = 50% of total disk). |
| `--no-downloads` | off | Don't watch the Downloads folder for new files to hash / VT-check. |
| `--downloads-dir DIR` | `~/Downloads` | Folder to watch for downloads (repeatable). |
| `--no-auth` | off | Disable authentication telemetry (login sessions + auth-log outliers). |
| `--auth-interval N` | `45` | Seconds between auth-telemetry collection passes. |
| `--no-auth-log` | off | Skip the unified-log auth events (sudo/SSH/failures); keep `last`/`who` only. |
| `--no-fs-scan` | off | Disable the file integrity monitor (baseline + new-file diffing). |
| `--fs-root DIR` | smart scope | Root to scan (repeatable; default = user-writable, non-system locations). |
| `--fs-interval N` | `900` | Seconds between new-file diff scans after the baseline (15 min). |
| `--fs-max-mb N` | `256` | Skip hashing files larger than this many MB. |
| `--fs-vt-all` | off | VT-check *all* new files, not just executable/interesting types (uses more quota). |
| `--no-ioc` | off | Disable offline STIX/TAXII + IOC feed matching. |
| `--ioc-interval N` | `21600` | Seconds between threat-intel feed refreshes (6h). |
| `--no-persist` | off | Disable persistence-surface monitoring (BTM, system/kernel extensions, profiles). |
| `--persist-interval N` | `600` | Seconds between persistence-surface diff scans. |
| `--no-tcc` | off | Disable TCC privacy-permission monitoring. |
| `--tcc-interval N` | `300` | Seconds between TCC permission scans. |
| `--no-remote-access` | off | Disable remote-access monitoring (SSH/Screen Sharing/ARD/VNC enablement + `authorized_keys`). |
| `--remote-access-interval N` | `300` | Seconds between remote-access scans. |
| `--no-accounts` | off | Disable local-account & privilege monitoring (new users, admin/wheel, sudoers). |
| `--accounts-interval N` | `600` | Seconds between account/privilege scans. |
| `--no-posture` | off | Disable security-posture checks (firewall / SIP / Gatekeeper / FileVault). |
| `--posture-interval N` | `600` | Seconds between security-posture scans. |
| `--no-memory-check` | off | Linux: Don't compare programs in memory with the disk (see [Programs in memory](collection.md#programs-in-memory-linux)). |
| `--memory-check-interval N` | `60` | Linux: Seconds between those checks. Setuid programs are also checked as they run. |
| `--no-shell-history` | off | Disable shell-history scanning for suspicious commands. |
| `--shell-history-interval N` | `300` | Seconds between shell-history scans. |
| `--no-esf` | off | Disable real-time Endpoint Security events (`eslogger`; needs `sudo`, macOS 13+). |
| `--esf-ephemeral-secs N` | `8` | An exec that exits faster than this is surfaced as an ephemeral process the poll missed. |
| `--no-incidents` | off | Disable alert→incident correlation (the Incidents case view). |
| `--no-rules` | off | Disable custom detection rules (the Detections tab — node rules + SQL detections). |
| `--rules-interval N` | `300` | Seconds between SQL-detection evaluations. |

Press Ctrl-C to stop the agent.

## Versioning & updates

Each agent carries its own semantic version (`agent.py --version` → `Mac Scouter 0.1.0` / `Linux Scouter 0.1.0`), shown as a pill in the header and reported by `GET /api/health`, which answers without a sign-in. **Mac and Linux version independently** — a change to one doesn't force a release of the other — and `1.0` is reserved for the first public release.

### Update check on launch

On startup each agent does a best-effort check for a newer release and, if one exists, shows a dismissible banner in the header with the release name, notes, and a link. It is deliberately conservative:

- **Read-only.** It only ever contacts `api.github.com`, sends nothing about your host, and **never downloads or runs anything** — you update by choice, the same way you installed.
- **Cached** for 24h so launches don't hammer the API, and it **fails silent** when offline, rate-limited, or unreachable.
- Turn it off entirely with `--no-update-check` (air-gapped / privacy). `GET /api/update` returns the current version + update status.

### Cutting a release (maintainers)

The check reads GitHub Releases, so publishing one is all it takes:

1. Bump `__version__` at the top of that platform's agent (`agent.py` for Mac, `linux/agent.py` for Linux).
2. Tag and publish a GitHub release named **`<platform>-v<version>`** — e.g. `mac-v0.2.0` or `linux-v0.2.0`. The per-platform tag prefix is what lets the two agents advertise updates independently from a single repo.
3. Put the changelog in the release **body** — that text is what the in-app banner shows as the release notes.

The agent finds the newest release matching its own prefix, compares it to `__version__`, and surfaces it (drafts and pre-releases are ignored). The repository it queries is set by `REPO_SLUG` near the top of each agent.

## Files

| File | Purpose |
|------|---------|
| `agent.py` | Python 3 (stdlib-only) collector + heuristics + localhost server — the endpoint sensor. Run this on every host. |
| `index.html` | The self-contained graph UI (vanilla JS, no dependencies). Served by the agent. |
| `attack-data.json` | Bundled MITRE ATT&CK dataset (techniques, tactics, threat groups) for the ATT&CK tab. Ships with the tool. |
| `mtv-history.db` | *(generated)* SQLite history for threat hunting. Delete it to reset; `--no-db` to disable. |
| `triage.json` | *(generated)* Persisted alert triage state (investigating / closed + sub-status). |
| `ai-analyses.json` | *(generated)* Persisted per-alert AI analyses, reused at closure. Delete to reset. |
| `incidents.db` | *(generated)* Correlated-incident cases: stable id, case triage, notes and the evidence of each member. Delete it and `incidents.json` to reset. |
| `incidents.json` | Cases from Scouter 1.18.3 and earlier. Read once after the upgrade, then left as it is, so you can go back to the older version. |
| `geoip-db.idx` | *(generated)* Search index of the location database (about 65 MB). Rebuilt when missing. |
| `vt-cache.json` | *(generated)* Cached VirusTotal verdicts so they survive restarts. Delete to force re-lookups. |
| `vt-usage.json` | *(generated)* Per-day VirusTotal API-call counts (for the daily-cap tracking). |
| `ioc-feeds.json` | *(generated)* Per-feed on/off state and any `url`/`collection` overrides. Never holds API keys. |
| `ioc-cache.json` | *(generated)* Cached threat-intel indicators for instant, offline warm starts. Delete to re-fetch. |
| `ioc-secrets.json` | *(generated, only as a Keychain fallback)* `0600` file holding feed API keys when the macOS Keychain is unavailable. Normally absent — keys live in the Keychain. |
| `persist-baseline.json` | *(generated)* Baseline of known persistence items (BTM/extensions/profiles); delete to re-baseline. |
| `tcc-baseline.json` | *(generated)* Baseline of known TCC privacy grants; delete to re-baseline. |
| `access-baseline.json` | *(generated)* Baseline of enabled remote services + known SSH keys; delete to re-baseline. |
| `account-baseline.json` | *(generated)* Baseline of local users / admin-wheel members / sudoers rules; delete to re-baseline. |
| `shell-baseline.json` | *(generated)* Baseline of seen shell-history commands; delete to re-baseline. |
| `rules.json` | *(generated)* Your custom detection rules (Detections tab). Copy it to carry your detections to another Mac. |
| `export-settings.json` | *(generated)* Alert-export config (webhook URL, JSONL path, threshold). The auth value is Keychain-only, never here. |
| `alerts.jsonl` | *(generated)* Newline-delimited JSON alert stream, when the JSONL sink is enabled. Tail it with a log shipper. |

## Portability — moving to another Mac

The endpoint agent is just `agent.py` + `index.html` — stdlib-only Python 3, no dependencies, no
build step. To set it up on another Mac, copy those two files (and `README.md` if you like) and
run `python3 agent.py` (Python 3 ships with macOS / the Xcode Command Line Tools). Set
`VT_API_KEY` there for VirusTotal.

Scouter can also report to a compatible managing server you run, if you have one:

```bash
sudo python3 agent.py --mesh-url https://<server>:<port> --mesh-token -
```

The `-` makes Scouter ask for the enrollment token. A token written on the command line shows in `ps` to every
user of the machine while the agent runs, and stays in your shell history. Use an `https://` address: over plain
`http://` anyone on the network path can read the host's data and credentials and send it commands.

Nothing about the managing server lives on the endpoint.

Don't copy the generated files (`mtv-history.db`, `triage.json`, `vt-cache.json`,
`vt-usage.json`, `ioc-feeds.json`, `ioc-cache.json`, `ioc-secrets.json`, `persist-baseline.json`, `tcc-baseline.json`, `access-baseline.json`, `account-baseline.json`, `shell-baseline.json`) — they're machine-specific runtime state,
and the auth/VT baselines should be learned fresh on the new host. The `.gitignore` already excludes them, so a `git clone` or a zip
of the folder carries only the code. Feed API keys live in your login Keychain (per-machine
by design, never in a copyable file) — just re-enter them in the sidebar on the new Mac.

---

[← Back to the README](../README.md) · [All guides](README.md)
