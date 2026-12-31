# Detection & scoring

[← Back to the README](../README.md) · [All guides](README.md)

How Scouter scores what it sees, the built-in ATT&CK detections, and how to write, tune and quiet your own.

## How findings are scored

Every node gets a 0–100 suspicion score → an info / low / medium / high
severity, and each contributing reason carries an ATT&CK technique ID. A few examples:

- Executable running from `/tmp`, `~/Downloads`, `/Users/Shared`, or a hidden dir — `T1564.001`
- Unsigned / ad-hoc / signature-invalid binary — `T1553`
- An interpreter (`bash`, `python`, `osascript`…) or net tool (`curl`, `nc`…) with an outbound connection — `T1059` / `T1071`
- A listener exposed on a non-loopback address / uncommon port — `T1571` *(informational
  unless the owning process has another detection — a listening port on an otherwise-clean,
  signed process is normal)*
- A cron/launchd job that pipes `curl | sh`, decodes base64, or runs an inline one-liner — `T1059` / `T1140`
- A LaunchAgent/Daemon recently added (plist modified in the last 7 days) — `T1543`
- A `com.apple.*` job living outside `/System` (label masquerade) — `T1036.005`
- Auth: login from a never-before-seen source / first login for a user (`T1078`), SSH from a new source (`T1021.004`), first/suspicious sudo (`T1548.003`), or a successful auth right after a burst of failures — likely brute-force (`T1110`)
- Persistence surface: a newly-registered Login Item / launch agent via BTM (`T1547.015` / `T1543`), a new system extension — especially Endpoint Security/network (`T1547.006`), a new third-party kernel extension (`T1547.006`), or a new configuration profile (`T1547`); a BTM item launching from `/tmp`, `/Users/Shared`, or a hidden dir escalates further
- Privacy permissions (TCC): an app newly allowed a sensitive permission — Accessibility / Full Disk Access (`T1548`), Input Monitoring (`T1056.001`), Screen Recording (`T1113`), Endpoint Security client (`T1547.006`), Camera/Mic (`T1125`/`T1123`), Apple Events automation (`T1559.001`); a grant to an absolute-path client (rather than a registered bundle id), especially from `/tmp` or a hidden dir, escalates further
- Remote access: an inbound remote-access service newly enabled — Remote Login (SSH) (`T1021.004`), Screen Sharing (`T1021.001`), Remote Management / ARD (`T1021`), VNC (`T1021.005`) — or a new SSH `authorized_keys` entry (`T1098.004`); a key for root, or one carrying a forced `command=`, escalates further
- Accounts & privilege: a new local account (`T1136.001`), with a hidden uid<500 + login shell (`T1564.002`) or a second uid-0 scored highest; a new admin (`T1098`) or wheel member, or a new NOPASSWD sudoers rule (`T1548.003`)
- Security posture: SIP disabled (`T1562.001`, high) or Gatekeeper disabled (`T1553.001`, high) — both abnormal and attacker-driven; firewall disabled (`T1562.004`, low — off by default on macOS); FileVault off (info)
- Shell history: a newly-seen suspicious command — reverse shell / defense-disable (`T1562.001`, high), keychain dump (`T1555.001`), Gatekeeper-strip (`T1553.001`) or account creation (`T1136.001`), `curl … | sh` (`T1059.004`), base64 decode (`T1140`), history wiping (`T1070.003`), `osascript`/inline interpreters (`T1059.x`)
- VirusTotal: >10 vendors flag a process hash or public IP as malicious — escalated to high (`T1204.002` / `T1071`)
- …unless >30% of those file detections look like PUA/PUP (adware / bundlers / "potentially
  unwanted") — capped at medium. (HackTool/RiskWare names — common for offensive-security
  tools like Mimikatz — are deliberately *not* treated as PUA, so those stay high.)
- Threat-intel feed match (offline): a hash/IP/domain/URL listed on an enabled feed escalates
  to the feed's severity — `high` → 90, `medium` → 50, `low` → 25 — independent of VirusTotal.

Apple-signed/system items are dampened so the graph isn't a sea of red — the colored
nodes are the ones worth a look. On macOS, "Apple-signed" (`signature.category` `apple`) means Apple's own code, checked
by macOS. Apps from other developers, including App Store apps, are `developer-id`, and are dampened less.

## Detection engineering

Detection comes in three layers: the always-on built-in ATT&CK behavioral rules (below), your
own custom rules (this section), and the threat-intel feeds.

### Built-in ATT&CK detections (always on)

The agent ships a continuously curated library of 100+ built-in behavioral detections mapped to
MITRE ATT&CK. They match the *technique* — the command-line / process behavior, lineage and rarity —
rather than any one tool's byte-for-byte command line. They're evaluated against every process / listener / connection each snapshot (same
engine as custom rules), flag the node with a `Detection: <name>` reason + ATT&CK tag, and have
read-only logic (code-maintained, can't be edited away) — though you can change any built-in's
severity (or reset it) from its detail pane in the Built-in detections · ATT&CK list.
Among them, two connection-peer detections flag traffic to/from anonymization infrastructure by
ASN/org (consumer privacy-VPN providers → medium; VPN/proxy-exit hosting like M247 / DataCamp /
Choopa → low); these require Geo/ASN enrichment, and Tor exits are best caught via the Tor exit-list
IOC feed. Coverage spans, e.g.: reverse shells & `curl | sh` (`T1059.004`), base64-to-shell
(`T1140`), AppleScript credential prompts (`T1056.002`), keychain dumps / LaZagne / cloud-cred &
SSH-key access (`T1555`/`T1552`), SIP/Gatekeeper/firewall disable & EDR tampering & root-CA install
(`T1562`/`T1553`), quarantine stripping, log/history clearing (`T1070`), screen capture (`T1113`),
tunneling tools — cloudflared/ngrok/dev-tunnel/`ssh -R` (`T1572`), Tor/rclone/mitmproxy, nmap &
packet sniffing (`T1046`/`T1040`), security-software & VM/sandbox discovery (`T1518`/`T1497`),
root-enable / admin-add / user create-or-delete (`T1078.003`/`T1136`/`T1531`), and backdoor-port
listeners (`T1571`). These complement the dedicated collectors (persistence, accounts, posture,
TCC, remote access) which catch the *artifact* side of the same techniques.

Beyond those and the threat-intel feeds, you can author your own detections in the UI — no code
edits — from the Detections tab. Custom rules persist to `rules.json` (hot-reloaded; changes
apply on the next snapshot) and come in two flavours.

Click any rule (custom or built-in) to view its full logic in the right-hand panel — the
conditions (`field op value`, with the ALL/ANY match mode) for live rules, or the query for SQL
rules — read-only, no need to open the editor. Each rule also carries a "Why this detection
exists" explanation (its rationale + methodology + FP notes): every built-in ships with one by
default, and the custom-rule editor has an Explanation / methodology field for the engineer to
document intent — so an analyst reviewing a hit understands *why* it fires, not just the raw logic. Every rule has a Duplicate action: duplicating a
built-in turns it into an editable custom copy so you can tune the logic (built-ins themselves
stay read-only and always-on), and duplicating any rule gives you a fresh custom rule pre-filled
with its logic — the quickest way to build a tightly-scoped detection from an existing one.

On first run the tab is seeded with a small starter library you can edit, toggle, or delete:
three high-precision rules ship enabled (reverse shell in a command line, `curl … | sh`, and a
listener on a known-backdoor port), plus a few disabled templates (AppleScript-runs-shell,
hidden-dir executable, and SQL templates for "connected to an IP", beaconing, and recent
persistence). The enabled ones are tuned to not fire on normal activity.

### Behavioural detections — lineage, rarity and multi-stage chains

String matching catches commodity tooling; it does not catch someone who simply types something
else, and it degrades badly against AI-generated malware, which is polymorphic and string-unique by
construction. So the built-ins go beyond matching a command line:

- **Lineage.** Every process node carries `ppid_name` and an `ancestry` chain
  (`launchd > sshd > bash`), so a rule can say *"a shell whose ancestor is a browser"* — the
  drive-by / malicious-document chain — or *"a shell spawned by nginx"*, which is the webshell
  signature and one of the highest-fidelity detections that exists. Renaming the payload doesn't
  help; the lineage is the tell. `ancestry` is a plain string, so your own rules can match it with
  `contains` or `regex` too.
- **Rarity.** Process nodes carry `exe_novel`, `exe_times_seen` and `exe_age_days`; public
  connections carry `raddr_novel` and `asn_novel`. Novelty is the one signal an adversary can't
  fake — they can rename the binary and rewrite its arguments, but the first time it runs here is
  still the first time. Rarity is deliberately used as a *multiplier*, never on its own: a new
  binary in `/usr/bin` is a software update, a new binary in `/tmp` is a dropper.
- **Multi-stage chains.** Always-on SQL detections run over the history database every few minutes
  and correlate events *across time and tables*: a downloaded file that later executed; a freshly
  dropped binary that phoned home within ten minutes; a discovery burst followed by credential
  access; credential access followed by egress; persistence created right after a flagged
  execution; a remote login that immediately starts pulling tooling. Each individual step looks
  ordinary — the **sequence** is the intrusion.

### Detections beyond processes

Most endpoint rules — everywhere, not just here — look at command lines. But a lot of what an
attacker does leaves no command line to inspect: a privacy permission gets granted, an account
appears, a scheduled job points somewhere odd, a security control turns off. Scouter's collectors
were already recording all of that; rules now fire on it:

- **Privacy grants (TCC)** — input monitoring, Accessibility, Full Disk Access, screen recording,
  microphone and camera held by a **raw executable path** instead of a registered app bundle. Real
  apps arrive as signed bundles; a loose binary with the keyboard is a keylogger.
- **Accounts** — a hidden local account, or any non-root account carrying **uid 0** (a full root
  backdoor wearing an innocuous name).
- **Scheduled jobs** — persistence pointing at a temp/cache/Downloads path, a job that downloads
  and pipes into a shell, or a job named after a system component whose program isn't one.
- **Host state** — a security control reported disabled, or an inbound remote-access service on.

These matter for evasion, not just coverage: a command line is attacker-controlled text that can be
reworded, but a system-attested fact can't be. To evade "uid == 0" you have to *not have uid 0* —
which means not doing the thing.

### Second paths — why one rule per technique isn't enough

A command line is text the attacker writes, so a rule that matches it is one rewrite away from
missing. The fix isn't a better regex; it's a **second, independent detection** that watches the
same technique through a different sensor — one that still fires when the first is evaded.

The real-time file sensor provides that for persistence and destruction. A command-line rule catches
`echo … >> ~/.zshrc`; a file rule catches *that file changing* no matter how it happened — a
different tool, a compiled binary, an editor. Likewise, ransomware doesn't look like a command line,
it looks like a storm of file rewrites, so Scouter watches for the storm.

Techniques with two or more independent paths are marked **depth 4** in the ATT&CK matrix, and that
now includes launch-agent persistence, shell-profile persistence, data destruction, ransomware,
SSH, C2, screen capture, account creation, malicious-file execution and defence tampering.

One honest limit: file *reads* are not captured (the real-time sensor watches creates, renames and
deletes — subscribing to every file open would cost far more than it's worth). So credential-theft
techniques that only read a file still rest on their command-line rule. Those are marked depth 2,
which is the point of the grade: you can see which detections would survive a determined attacker
and which wouldn't.

### Beaconing — finding C2 by its rhythm

Malware has to check in, and that check-in is periodic. Periodicity is something an implant can't
hide by renaming itself or encrypting its traffic, which makes it one of the few signals that works
against tooling you've never seen before.

Scouter records an outbound connection **when it appears** — not on every scan. A socket held open
is logged once (it has no cadence to measure); a beacon that reconnects on a timer leaves one row
per beat. That keeps the log small enough to be free, while capturing exactly the timing a beacon
detector needs. The log is capped and aged out on its own schedule (14 days, 200k rows), separate
from the main history budget.

A scheduled detection then scores each destination by the regularity of its intervals — beacons up
to about 30% jitter are caught, which covers the usual C2 defaults. Three gates keep it quiet:

- the destination must be **new to this host** (first seen within 14 days), which removes the
  legitimate pollers that beacon perfectly — Slack, Dropbox, update checkers;
- it must be contacted by **fewer than three executables**, which removes shared CDNs;
- it needs at least **8 beats over 30 minutes**.

Thresholds are tunable if your environment wants them looser or tighter.

### AI-surface detections

AI tooling is a genuinely new attack surface, and it is under-covered everywhere. Scouter watches:

- **Agents as an execution vector** — Claude Code, Codex, Cursor, aider and friends run shell
  commands with your full privileges, so a prompt-injected agent is remote code execution that
  looks exactly like normal development. Alerts are scoped to genuinely dangerous child actions, so
  ordinary agent work (builds, installs, tests) stays quiet.
- **MCP / tool-config tampering** — an MCP server runs locally with your privileges; silently
  registering one is the AI-era equivalent of a malicious package. Writes alert, reads don't.
- **AI API key theft** — these keys sit in plaintext in `.env` files and tool configs and are
  rarely rotated.
- **Exfiltration to model APIs** — a new egress channel that looks benign (TLS to a reputable
  domain). Only *file uploads* alert; ordinary API calls don't.
- **Exposed local model runtimes** — Ollama and friends bound to a wildcard interface instead of
  loopback, which exposes an unauthenticated model server to the network.

### Live rules (per node)

A live rule is a set of field conditions evaluated against every graph node each snapshot. When
it matches, the node's severity is floored to your chosen level and a MITRE-tagged reason is
added — exactly like the IOC-feed elevation — so the hit flows into Alerts / Tree / triage /
notifications for free, and the node's detail panel shows a "Matched detections" section.

- Node type — restrict to `process`, `remote`, `file`, `auth`, … or `any`.
- Fields — the same names shown in the detail panel: `name`, `exe`, `cmdline`, `user`, `pid`,
  `signature.category`, `raddr`, `rport`, `path`, … (dotted paths supported; the editor lists
  suggested fields per type, and any node field works).
- Operators — `eq`, `ne`, `contains`, `icontains`, `startswith`, `endswith`, `regex`, `gt`,
  `lt`, `ge`, `le`, `in`, `exists`.
- Match — `all` (AND) or `any` (OR) of the conditions.
- Long fields — a `regex` condition reads at most the first and last 32 KB of a field, each by itself: `^` and `$`
  mean the field's real start and end, and a pattern can't match across the part left out. A
  command line longer than 64 KB is noted as a low finding of its own, so padding a command to push something out of
  view shows up. The other operators read the whole field. Built-in patterns are written so a gap can't run past
  another start of the word before it, which keeps them fast on long, repetitive text; `tests/test_rule_speed.py`
  checks every one.

Example — *AppleScript spawning a shell* (high, `T1059.002`): node type `process`, conditions
`name eq osascript` and `cmdline icontains "do shell script"`. A rule can only *raise* a node's
severity, never suppress it. Use Test against live snapshot in the editor to see exactly which
current nodes a rule matches before enabling it.

### SQL detections (over history)

A SQL detection is a saved read-only `SELECT`/`WITH` against the history tables (same engine and
guard-rails as the Hunt tab — single statement, no writes, 1000-row cap). It's evaluated every
`--rules-interval`; whenever it returns rows it raises a 🎯 `detection` node at your severity, whose
detail shows the query, the match count, and a sample of matched rows. This covers
historical / aggregate / cross-entity logic that per-node rules can't — e.g. "any process that
*ever* connected to `1.2.3.4`", or a `GROUP BY … HAVING count(*) > N`. Use Test against history
to preview the rows it would fire on.

Everything is local and read-only: rules only score/annotate nodes — they never act on the
system — and SQL detections inherit the Hunt tab's read-only single-`SELECT` sandbox. Disable the
whole subsystem with `--no-rules`.

### Low-signal auto-triage (quieting the noise floor)

Most low/medium alerts aren't detections at all — they're the always-on scoring heuristics doing
their job (an unsigned helper binary, a new listening port, a middling reputation score). Useful as
context, noisy as a queue. Scouter auto-triages them:

- A **low-signal** alert — low or medium severity with **no detection rule behind it** — is
  automatically closed as `Auto-closed`. It's still recorded and still searchable; it just doesn't
  sit in the open queue. Pick **Closed** on the Alerts tab to see them.
- Anything a rule fired on is **never** auto-closed — built-in *and* custom detections
  always stay in the open queue, as does anything high or critical.
- It only ever touches alerts you have never triaged, so it can't override your decisions, and the
  closure is non-silencing: the same thing recurring later is evaluated fresh (unlike a Benign /
  False-Positive closure, which silences by signature).

**They come back when they matter.** Open an investigation and the surrounding noise is pulled in
automatically: any auto-closed low-signal alert on that host that fired within **an hour either side**
of the investigation's creation is added to it as a member and reopened to *Investigating*. So the
quiet stuff stays quiet until there's a reason to care — and then it's already attached to the case,
which is exactly when that context is worth reading.

This works for investigations created on the host.

### What is left out on purpose

Some everyday activity looks like an attack to a simple rule. These are built in, so nobody has to suppress them:

- **Text that isn't run.** A command line can carry a whole file (`cat > notes.md <<EOF …`). Rules skip that text unless a
  shell runs it, it goes somewhere the system starts it from, or it is a reverse shell in another language. When the
  command may run the file under a name that isn't spelled out (`bash /tmp/a*`, `bash $F`), rules keep the text. The
  alert still shows the full command line.
- **Programs under another name.** On macOS the name must lead back to the same file, or the program must be signed by a
  developer registered with Apple. A system program under a made-up name is still flagged, if it has already exited.
- **Many new files at once.** From the fourth new script in one folder tree in a day, they share one alert. A file with a
  threat-intel or VirusTotal match, or a double extension, keeps its own. If VirusTotal answers after the scan, the file
  leaves the shared alert and gets its own then, even if the shared one was closed. A file that changes again is still
  one file. Closing the shared alert covers only the files in
  it: later ones start a new alert.
- **Folders that only look like launch folders.** `LaunchAgents` inside a project or a package being built is never loaded.

### Suppressing alerts

Detections *raise* severity; suppressions do the opposite — they silence alerts matching a
key/value pattern so a known-benign thing stops firing. They work for every alert type (process,
remote, file, download, job, auth, TCC, persistence, detection, …).

Create one straight off an alert: open it and click 🔕 in the detail header. You get a checklist
of that alert's key/value pairs (e.g. `raddr = 1.1.1.1`, `exe = /usr/bin/ssh`, `cmdline contains -R`) —
tick the ones to match on (multiple = ALL must match), tune the operator/value if you like, choose
the scope (this type, or any type), and a live preview tells you how many current alerts it would
silence before you commit. Manage them anytime via 🔕 Suppressions in the Detections tab —
enable/disable, see how many times each has fired (with sample labels), and delete.

Apps that update themselves run from a new folder each time (`…/Versions/158.0.1/…`), so a suppression pinned to the full
path stops matching at the next update. Where updaters are known to keep versions side by side, the checklist offers a
pattern that matches any version instead: `Application Support/<app>`, `<name>.framework/Versions` and Homebrew on macOS,
`~/.config/<app>`, `~/.local/share/<app>` and Homebrew on Linux. The version has to be one, such as `158.0.1`: a date like
`2026.01` or a number with other words after it isn't. Closing an alert as benign covers newer versions in the same places,
on macOS only when the same registered developer (or Apple) signed both. Everywhere else a closure covers that exact path,
and never a different finding on it. Suppressions made before 1.18.4 keep
the exact path they were created with, so recreate one if it has stopped matching.

Mechanics: a matching live node is dropped to `info`, which is exactly how the whole tool already
distinguishes "alert" from "routine" — so a suppression silences it everywhere at once: the
alerts queue, severity counts, notifications, history, response recommendations, and auto-response
(deterministic *and* the in-the-loop AI). Suppressions also apply to historical / inactive alerts
in the queue (a matching stored alert is dropped on serve), so silencing a short-lived daemon like
`contactsd` — whose flagged instances have already exited — clears its lingering alerts too. The
live preview counts against both live and historical open alerts, so it reflects the queue you see. It's applied after detection scoring, so a suppression
is the final word — it overrides even a high-severity built-in detection or IOC/VT floor (operator
authority). Suppression is never silent: the original severity is preserved (`base_severity`), the
node stays visible in the Tree with a 🔕 banner, and every suppression carries a reason + hit count, so
it's fully auditable. Rules persist to `suppressions.json` (hot-reloaded, gitignored, per-machine).

To review or undo what you've silenced on a Mac, pick **Suppressed** on the Alerts tab, next to
**Closed**: It lists the suppressed items at their original severity, and each row has an
Un-suppress button that deletes the matching rule so those alerts fire again. Suppressed items are
excluded from the active severity counts, so they never inflate your queue.

---

[← Back to the README](../README.md) · [All guides](README.md)
