# Hunting & DFIR

[← Back to the README](../README.md) · [All guides](README.md)

The history database, auto-hunt, decoding attacker payloads, Velociraptor and the on-host compromise assessment.

## History & threat hunting

When enabled (the default), the agent records telemetry to a local SQLite database
(`mtv-history.db`, stdlib `sqlite3`, no dependencies) so you can hunt over time. It uses
a compact entity model: one row per distinct process, connection, job, and binary
hash, each with `first_seen` / `last_seen` / `times_seen`. The DB therefore grows with
*distinct activity*, not with the clock, and stays small.

| Table | One row per… | Useful columns |
|-------|--------------|----------------|
| `processes` | distinct (pid, ppid, exe, cmdline) | `name`, `exe`, `cmdline`, `ppid_name`, `user`, `severity`, `max_score`, `*_seen` |
| `connections` | distinct (pid, proto, addrs, state, direction) | `proc_name`, `exe`, `direction` (outbound/listen), `raddr`, `rport`, `lport`, `public`, `severity` |
| `jobs` | distinct cron/launchd entry | `label`, `kind`, `program`, `schedule`, `owner`, `severity` |
| `hashes` | distinct SHA-256 | `sha256`, `md5`, `exe` |
| `downloads` | distinct downloaded file | `name`, `path`, `source_app`, `source_url`, `sha256`, `severity` |
| `alerts` | distinct flagged node (persists triage) | `node_id`, `type`, `label`, `severity` (peak), `score`, `reasons`, `triage_status`, `triage_substatus`, `*_seen` |
| `auth_events` | distinct auth event | `ts`, `etype` (login/ssh/sudo/auth), `user`, `source`, `method`, `success`, `severity`, `message` |
| `auth_baseline` | learned-normal auth fact | `fact` (e.g. `src\|user\|host`, `hour\|user\|14`, `sudo\|user`), `count`, `*_seen` (never pruned) |
| `files` | on-disk file (FIM baseline) | `path`, `sha256`, `md5`, `size`, `mtime`, `baseline` (1=startup baseline, 0=new), `severity` (not pruned) |
| `exec_events` | real-time exec (ESF) | `ts`, `pid`, `ppid`, `exe`, `cmdline`, `uid`, `signing_id`, `platform` (1=Apple) |
| `file_events` | real-time file event in a watched dir (ESF) | `ts`, `event` (create/rename/unlink), `path`, `actor`, `actor_pid` |

The parent of each process is denormalised onto the row (`ppid_name`) and each connection
carries its owning `proc_name`/`exe`, so the common hunts are single-table queries —
parent→child lineage, outbound connections from a process, "has this IP / hash /
host ever appeared", listening ports, fresh persistence, etc. The Hunt tab ships
these as canned queries plus a read-only SQL box (only a single `SELECT`/`WITH` is
allowed; the connection is opened read-only; results are capped at 1000 rows). You can also
open `mtv-history.db` directly with the `sqlite3` CLI or any SQLite tool.

Size cap: the DB is capped at 50% of total disk (override with `--db-max-mb`).
When it would exceed the cap, the oldest observations (by `last_seen`) are pruned first.
Disable the whole subsystem with `--no-db`.

Maintenance — `dedupe-alerts.py`: a one-time cleanup for databases written by older builds,
where a repeatedly re-flagged node (e.g. a chatty ESF `exec:` alert) accumulated the *same*
detection hundreds of times, bloating a single `alerts` row to hundreds of KB. Current builds
dedupe at write time, but rows already stored stay bloated until they age out. The script
collapses duplicate `rule_hits` (by rule id) and `reasons` (by text) in place and `VACUUM`s —
it never drops an alert, changes triage, or touches any other table. Stop the agent first
(it refuses `--apply` while the write-ahead log is active):

```bash
python3 dedupe-alerts.py           # dry run — reports what it would reclaim
# stop the agent, then:
python3 dedupe-alerts.py --apply   # rewrite + VACUUM
```

## Auto-hunt — a validated alert becomes a question about everything else

Closing an alert as **Malicious** is a statement: this indicator is bad. The follow-up is always the
same — where else has this hash run, who else talked to this address, what else came from this
domain — and it is exactly what gets skipped at 2am. So it happens by itself.

The moment an alert is closed as Malicious (by an analyst at the endpoint, or by the console over the
write relay), the agent pulls the indicators out of that alert and runs them against its own history:

| Indicator | Where it looks |
|---|---|
| SHA-256 / MD5 | `hashes`, `files`, `downloads` — the binary on disk, anywhere it landed |
| Remote address | `connections`, `conn_events` — every process that ever talked to it |
| Download domain | `downloads` — anything else that arrived from there |
| Path on disk | `processes`, `exec_events`, `connections`, `jobs` — what ran it, what it called, what persists it |

Results land in the agent's own auto-hunt list (`/api/auto-hunts`, kept to the most recent 200).

**Only validation triggers it.** A detection firing is not validation — it is the thing being
validated. Auto-hunting every alert would be a self-inflicted load test that teaches everyone to
ignore the results. A bulk close as Malicious hunts the first ten, so closing 500 alerts does not
become 3,000 queries.

**What is and is not an indicator.** Hashes, remote addresses, download domains and the binary's own
path. Not a process name, not a port: hunting those returns the whole machine and buries the two rows
that mattered. Values are charset-checked before use (a malformed hash is dropped, not queried) and
quoted values are escaped, because indicators come from attacker-influenced telemetry.

## Encoded payloads, decoded — and re-checked

Attackers wrap the interesting part of a command so neither a person nor a naive rule can read it:
base64, hex, percent-encoding, gzip, UTF-16, often layered. Scouter unwraps what it finds in a
command line, a job's program, a shell command, an auth message or a URL, up to four layers deep, and
then **hands the decoded text back to the detection rules**.

That second look is the point. A rule that matches `curl … | bash` cannot see it through base64, but
it matches the moment the text is decoded — so an alert that looked like noise becomes a high-severity
detection with its own reason: *"Decoded base64 payload matches: Download piped into a shell."* Layered
wrapping is reported as what it is, e.g. `base64 → base64`, because that nesting is itself a signal.

The alert detail shows a **Decoded payload** panel: each layer, where it came from, how big it was,
and any detection that matched inside it.

**Decoded content alone never raises severity.** A base64 config value, a bearer token or a
percent-encoded URL is decoded, shown, and left exactly as it was. Only a detection matching *inside*
the decoded text moves the alert, and the reason line names the rule that did it.

Guards, since this is attacker-controlled input: 64 KB per layer, four layers, decompression bounded by
output size (a 200 MB gzip bomb costs about 5 MB of memory and is truncated), results cached per source
string so a long-lived process is decoded once, and nothing is ever executed — only decoded and matched.

### CyberChef, locally (optional)

[CyberChef](https://github.com/gchq/CyberChef) is Apache-2.0 (Crown Copyright) and runs entirely in the
browser, but its release is a ~79 MB zip, so Scouter does not ship it. Point Scouter at a copy and it is
served from loopback:

```
python3 agent.py --cyberchef ~/tools/CyberChef        # a folder or a single .html build
```

or drop it at `vendor/cyberchef/` next to `agent.py` and it is found automatically. Every decoded layer
then carries a **CyberChef ↗** link that opens your local copy with the original blob loaded and the
matching recipe pre-filled (`From_Base64`, `From_Hex`, `URL_Decode`, `Gunzip`, …).

Give it a folder of its own. The console answers every account on this computer, so the other files in that
folder can be opened through it too. Links that lead out of the folder are refused.

With no local copy, the link offers the public instance at `gchq.github.io` instead, behind a confirm
that says plainly what that means: the input rides in the URL fragment, which browsers do not send to
the server, but you are running someone else's JavaScript over your customer's data. Serving it locally
keeps that question from arising.

### Copy buttons

Every monospace block in the alert detail — command lines, paths, decoded output, queries — and every
value that looks like an artefact (IP, hash, path, domain, URL) carries a one-click copy button, since
the next step after reading an alert is almost always pasting it somewhere.

## Deep DFIR — Velociraptor

When the scouter spots something worth a deeper look, Scouter reaches for
[Velociraptor](https://docs.velociraptor.app/) — the open-source DFIR platform — two ways, both from
the Hunt tab and neither needing a manual install: run a single VQL query **inside Scouter's own UI**
and read the rows right here, or spin up the full standalone Velociraptor GUI for a deeper session.

### VQL from the Hunt tab (no GUI needed)

Two large buttons at the top of the Hunt tab choose the kind of hunt: **SQL** searches the history
Scouter has recorded, **Velociraptor** queries this machine live. The one in use is filled, and the
workspace below carries its color and its name. Results always belong to the query you ran last:
A slower, earlier one can't replace them, and changing the mode clears them. Choose **Velociraptor** and you get a VQL console
without leaving Scouter: a row of canned queries, a query box, and **▶ Run VQL on This Mac**. The
query runs *headlessly* — `velociraptor query`, no server and no separate GUI — on the machine in
front of you, and the rows come back inline in Scouter's own results table, the same place a SQL hunt
lands.

**Ask in plain English.** The **🤖 Generate VQL** button turns a natural-language question ("list
processes with a connection to a public IP", "recently modified launch agents") into a VQL query
using your configured AI model. It only *drafts* the query into the box — AI-written VQL is never run
for you; you read it and click Run. Because VQL can execute programs, this path is disabled on a
`--no-response` (locked) agent, and every query it runs is written to the response audit log.

### The full Velociraptor GUI

For a deeper session, Scouter can also spin up a local, standalone Velociraptor instance and hand you
straight into its own web GUI. It lives in the same Hunt tab, as a chip at the top right
of the page.

Zero-setup path: if no `velociraptor` binary is found, the Hunt-tab chip reads ⬇ Get
Velociraptor. Click it (you'll get a confirm), and Scouter downloads the official binary for your
CPU architecture straight from the GitHub release into a local `vendor/` folder, with a live progress
percent. The download is locked to GitHub's release hosts over HTTPS, lands `chmod +x`, and its SHA-256
is recorded. Once it's in place the chip flips to 🦖 Launch Velociraptor.

Launch: click 🦖 Launch Velociraptor. Scouter runs `velociraptor gui` ("Instant
Velociraptor" — server + client + GUI in one process) and Velociraptor opens its own browser tab at
`https://127.0.0.1:8889`. The chip then shows live state (starting → running); clicking it
re-opens the GUI, and the ✕ on the chip stops the instance from inside Scouter.

Login: the `gui` mode uses Basic auth with a default admin user — username `admin`, password
`password` (fine for localhost-only personal use; change it with `velociraptor user add`). Because a
persistent datastore is used by default (`vr-data/` next to `agent.py`), your users, config, and
collected data survive restarts.

It's a clean, arms-length integration: Velociraptor runs as a separate process — it is never
linked into Scouter. We only locate (or download) the binary, start/stop it, and link to its
localhost GUI (so none of its terms reach this app). The subprocess is torn down when Scouter
exits — on Ctrl-C and on `kill`/SIGTERM — so nothing is orphaned.

Prefer to manage it yourself? Install the binary from
<https://docs.velociraptor.app/downloads/>, make it executable, and point Scouter at it — this
takes precedence over the downloaded copy:

```bash
export VELOCIRAPTOR_BIN=/path/to/velociraptor      # or pass --vr-bin
python3 agent.py
```

| Flag | Meaning |
|------|---------|
| `--vr-bin PATH`   | path to the `velociraptor` binary (else `$VELOCIRAPTOR_BIN`, else `vendor/`, else `PATH`) |
| `--vr-url URL`    | GUI URL to link to (default `https://127.0.0.1:8889`) |
| `--vr-arg ARG`    | extra argument passed to `velociraptor gui` (repeatable) |
| `--vr-version VER`| pin the version the pill downloads (e.g. `0.76.6`); default = latest release |
| `--vr-datastore DIR`| persistent datastore (default `vr-data/` next to `agent.py`; `''` = per-run temp) |
| `--no-vr`         | disable the integration entirely (hides the pill) |

Notes: the GUI is HTTPS with a self-signed cert, so the browser shows a one-time warning; running
Scouter (and thus Velociraptor) as root gives full collection power. Velociraptor is open source
under AGPL-3.0 (© its authors / Rapid7) — running the stock binary locally for personal use carries no
distribution obligations.

### Bundling for distribution

Personal local use needs none of the below — Scouter just *invokes* a separately installed
Velociraptor, which is mere aggregation. The obligations only kick in if you redistribute
(share, publish, or ship a package that *includes* the Velociraptor binary). In that case:

- [ ] Keep Velociraptor a separate file. Ship it alongside Scouter (or have your installer
      download it); never link, embed, or merge its code into `agent.py`/`index.html`. The arms-length
      subprocess boundary is what keeps AGPL from reaching Scouter's own code.
- [ ] Include Velociraptor's license. Ship the unmodified `LICENSE` (AGPL-3.0) and copyright notice
      with the binary.
- [ ] Offer its source. AGPL requires the *corresponding source* of the exact version you ship —
      either include it or provide a written offer/link to the matching tag at
      <https://github.com/Velocidex/velociraptor>. Pin the version so the link actually matches.
- [ ] If you modified Velociraptor (custom build/patches): publish *those* changes' source under
      AGPL too, and — because of the "A" in AGPL — make the source available to anyone who uses that
      modified version over a network. (Shipping the stock binary avoids this entirely.)
- [ ] Respect the name/trademark. "Velociraptor" is Rapid7's mark — don't rebrand the tool or imply
      endorsement; refer to it as launching *Velociraptor*, not as a Scouter feature.
- [ ] Don't bundle per-machine artifacts. The generated files (`mtv-history.db`, `triage.json`,
      `vt-cache.json`, `vt-usage.json`, `*-baseline.json`, `ioc-*.json`) are local state — they're
      gitignored and must not ship in a distribution.
- [ ] State the licenses. Scouter and Velociraptor are distinct works under their own terms;
      make that clear in your package's NOTICE/README.

Not legal advice — but follow the list and a personal-use bundle is well within bounds. When in doubt,
read the `LICENSE` in the exact release you ship and Rapid7's current Velociraptor licensing notes.

## Compromise assessment

A one-time, read-only sweep for what an attacker leaves behind *before anyone was watching*. It
lives in the Hunt tab, in **Velociraptor** mode, and runs through Velociraptor on this host
only. No fleet or server is needed.

What it looks for:

- **Persistence that survived:** LaunchAgents, Login Items and BTM, cron, systemd units and timers,
  udev/rc/motd hooks, `ld.so.preload`, kernel modules, `authorized_keys`, and login or shell hooks.
- **Credential theft that already happened:** PAM backdoors, sshd or libkeyutils tampering, NOPASSWD
  sudoers rules, extra uid-0 accounts and Full Disk Access grants.
- **Integrity:** Rogue configuration profiles or MDM enrollment, and system and kernel extensions.
- **Network and C2:** Listeners beyond loopback, established connections to public infrastructure,
  C2-default ports, tunneling and RMM agents, processes running from temp or hidden paths, and
  hosts-file or resolver tampering.

It's honest by construction. An empty check is reported as **clean**, a query that can't read what
it needs (Full Disk Access for TCC, root for `/etc/shadow`) is **could not run**, and output in a
shape the filter doesn't recognize is shown in full with a note rather than risk a false all-clear.
Runs are asynchronous with live progress and are recorded in the response audit log. The assessment
is disabled under `--no-response` and needs Velociraptor (one-click install from the Hunt tab).

---

[← Back to the README](../README.md) · [All guides](README.md)
