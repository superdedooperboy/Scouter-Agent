# Using the console

[← Back to the README](../README.md) · [All guides](README.md)

Finding your way around the web console: signing in, tab groups, the graph, metrics, incident correlation and the ATT&CK coverage matrix.

## Signing in

The console asks for a one-time code before it shows anything: run the command on the page (usually `sudo scouter`) and
type the code it prints. Viewing lasts 7 days in that browser. Changes ask for a new code after the page is opened, or
after 15 minutes without one. **Sign out** is in the header. → [The details](installation.md#signing-in-to-the-console)

## Tab groups

The console's tabs sit in groups. Pick a group in the top row and its tabs open in a row underneath;
each group remembers the tab you last used and shows the total of its tabs' badges. The console opens on
**Overview**.

| Group | Tabs |
|---|---|
| Overview | Single tab, the home page |
| Detection & Response | Alerts, Investigations, Event Timeline, Process Tree, Authentications, Node Graph |
| DE&TH (Detection Engineering & Threat Hunting) | Hunt, Detections, Response Actions, ATT&CK Coverage |
| Exposure Management | Vulnerabilities, AI Surface, PQC Coverage |
| Threat Intelligence | Adversary Overlap, Indicators, Exploited Now, Briefings, Threat Group Graph |
| Sensor Health, Metrics | Single tabs |

Search (⌘K) jumps to any tab, alert or node. "Go to" finds tabs by their current names and by their
old ones (Response, ATT&CK, Sensors, Threat Groups).

**On a phone** (up to 600 px wide, or a landscape phone) the console switches to its own layout: a
bottom tab bar (**Home** is the Overview), alerts as cards with a severity stripe, details as full-screen sheets, larger touch
targets and pinch-to-zoom on the graphs.

## Overview

One page that says how this host is doing. Every tile opens the tab behind it. A tile tells "none" from "not known": It says so when
something is off, still loading or couldn't be read.

| Tile | What it shows |
|---|---|
| Active alerts by first seen | Alerts still open or being investigated, by when they were first seen: The last 24 hours, 7 days or 30 days |
| Sensor health | How many sensors are healthy, and how many need a look |
| Active alerts | The six most severe, by the severity shown in the alerts table, then by score. Click one to open it on the Alerts tab. **Review queue** opens every active alert |
| Investigations | Open investigations. Click one to open it expanded |
| Host protection | Firewall, disk encryption, automatic login, remote access, and what the system offers: System Integrity Protection, Gatekeeper and Full Disk Access on a Mac, AppArmor, Secure Boot and Dirty Wrap on Linux |
| Vulnerabilities | Known vulnerabilities in installed software by severity, the ones known to be exploited, and updates waiting |
| Sign-ins, last 7 days | Successful and failed sign-ins, from the network and on this computer, and the latest four |
| Techniques in active alerts | The ATT&CK techniques the active alerts show most |
| AI and quantum readiness | AI agents, MCP servers, identities, and findings from AI Surface and PQC Coverage |
| Response and decoys | Posture, automatic response, active containments, decoys and threat feeds |

Alerts, sensors and response follow the live snapshot. Vulnerabilities, sign-ins and investigations are read when you open
the page and every five minutes while it stays open. If one of them can't be read, its tile keeps the last numbers, says when
they were read, and tries again after a minute. Sign-in counts cover up to 20,000 sign-ins. With more than that, the tile
and the Authentications tab say from when they count. Opening the page doesn't start a scan or contact anything outside the host
that you haven't turned on.

## Sensor health

Every telemetry source as a row, in groups, with its state: Healthy, Limited, Degraded, Blind or Off. Open a row for what it
covers and what to do about it. **Filter sensors** narrows the list by name.

## Using the visualizer

**Light or dark, or whatever your system is set to.** Scouter follows your OS appearance by
default — a Mac set to Light opens light, one set to Dark opens dark, with nothing to configure.
To pin one regardless, use **Appearance → Theme** in the left rail. The choice is remembered in that browser and applied before the page
paints, so there is no flash of the wrong theme.

Search everything (⌘K / Ctrl-K). Press `⌘K` (or click the 🔍 Search pill in the header) to
open a command palette that jumps to anything: live processes & connections (matched on name,
command line, remote IP, path), historical alerts, ATT&CK techniques (by id or name), threat
groups, plus a live search of the history database (processes, outbound connections, downloads,
files, hashes — including things no longer present on the host). Results are grouped and ranked
(prefix > word-boundary > substring); use `↑`/`↓` to move, `↵` to open, `esc` to close. Opening a
result navigates you there — focusing a live node in the graph, opening an alert, jumping to a
technique or group, or running a scoped Hunt query for a history hit.

- Node Graph tab — force-directed graph. Shape = type (● process, ■ remote, ▲ listener,
  ◆ job, ⬡ download, 🔑 auth, ⬠ new file); color = severity. Drag nodes, scroll to zoom, drag
  the background to pan, ⤢ to fit. New nodes pulse in; gone nodes disappear — it updates live
  every few seconds.
- Process Tree tab — the process hierarchy as a collapsible outline (parent → child), with
  each process's monitored events nested underneath it: the cron/launchd job that
  launched it, its listening ports, and its outbound connections. Rows are colored by
  severity; by default it prunes to branches that contain something flagged (ancestors
  are shown dimmed for context), and it honors the same left-sidebar filters.
  Collapse all folds away the nested event leaves while keeping the whole process
  tree visible; Expand all restores them. Show all (in the toolbar) reveals every
  process, and Hide routine puts the flagged-only filter back. A separate 🔑 Authentication
  section at the top lists login sessions + flagged auth events (info sessions appear only with
  *Show all*). Click any row to inspect it.
- Alerts tab — a sortable table of everything flagged, with a First seen (UTC) timestamp,
  and the evidence that raised it: The command and what started it, the address, the file or the account, then the reason in
  words. ATT&CK techniques are in the details panel. Closed alerts show the reason; open one for its
  evidence. Click a row to open its full detail in the right-hand panel (it stays on the Alerts tab). The row above the table picks which alerts you see, with a count for each:
  Active (open and investigating), Open, Investigating, Closed and, on a Mac, Suppressed. The severity shown is the alert's own, or
  the higher one that a vulnerability in the running software raises it to (the table then shows the original beside it). The counts
  and the severity buttons on the left go by the severity shown. When the alert was raised by a detection rule, the panel's
  Matched detections section shows each rule's explanation / methodology inline — so an
  analyst gets the *why* at triage time without leaving the alert (this travels with the alert, so
  it's there for historical/inactive ones too). Each row (and the details panel) has a triage control:
  - Several at once — tick rows to change them together. Only rows you can see are changed: An alert that leaves the view, through a
    filter, a new sort order or a status change, is unselected, and the page says which. The box in the header selects the rows shown.
    **Select all N matching alerts** is a separate choice and takes in the ones further down. If the list changes while a menu
    or dialog is open, nothing is sent until you confirm again. Investigations work the same way.
  - Open again — an alert that you reopen stays open. Scouter doesn't close it again as low-signal, or because it matches
    another alert that was closed.
  - Investigating — keeps the alert active but marks it as being worked. *Any action taken on a
    still-default (open) alert auto-promotes it to Investigating*, so the status never lags the work.
  - Close with a sub-status — Benign / Malicious / False Positive / Unknown / Security Testing.
    Closing opens a small dialog to capture a note/reasoning (why you closed it); the note is saved
    with the alert and shown in the detail panel (and on hover in the table). Closing removes the
    item from the Alerts queue, the graph, the severity counts, and notifications — but the
    Tree keeps it untouched. Pick **Closed** above the table to review closed alerts (and re-open one by
    setting it back to *Investigating*).
    The page loads a closed alert's evidence when you open it, so a history of 100,000 alerts stays light.
  - Per-alert action audit log. Each alert detail has a collapsible Action audit log
    (hidden by default) recording every status change and response action — manual *and* automated —
    each stamped in UTC to the millisecond, and (for automated actions) with the reasoning
    behind it. Backed by `alert-lifecycle.json`.
  - Per-alert metrics. The detail also shows TTD / TTI / TTR / TTC chips (see the
    [Metrics tab](#metrics-ttd--tti--ttr--ttc) below).
  - Alerts persist even after their node goes away. An open or investigating alert stays
    in the queue when its live node disappears (e.g. the process exits) — it's just marked
    ⊘ inactive with a *last seen* badge, so transient activity isn't lost. (Only *closed*
    alerts drop out of the default view.) Everything is stored in the history DB's `alerts` table
    (keeping the peak severity/reasons) and in `triage.json`, so it survives restarts.
  - Bulk triage. Tick the row checkboxes (or the header select-all) and use the
    "Set selected to…" menu to change status across all selected alerts at once (a bulk close
    captures one shared note). Picking another view clears the selection, so a bulk change only reaches alerts you can see.
    Large changes are sent in parts of up to 5,000 alerts. An alert counts as changed, and leaves the selection, only when
    the agent confirms that it saved the change. If something fails, the page says how many alerts are not confirmed and keeps them selected.
    The Closed view says when the closed alerts are still loading, couldn't be read, or were last read some time ago.
    VirusTotal verdicts are cached to `vt-cache.json`, so a
    re-launch re-flags things like a malicious download at the same severity it had before.
- Hunt tab — two buttons choose **SQL** (the recorded history) or **Velociraptor** (this machine, live).
  In SQL mode, run threat hunts against the historical database (see
  [Hunting & DFIR](hunting-and-dfir.md#history--threat-hunting)):
  canned queries (flagged processes, outbound connections, parent→child, listening ports,
  cron/launchd jobs, find an IP/host/hash) plus a read-only SQL box (⌘/Ctrl+Enter to run).
  Click any result row to drill into it in the right-hand panel — the full record (every
  column, long fields like `message`/`command`/`source_url` shown untruncated) plus an
  Indicators section that auto-extracts hashes, public IPs, and URLs/domains from the
  row and links each out to VirusTotal and URLScan.io (same view as the Alerts detail).
- Event Timeline tab — a single chronological feed across the whole history database, newest first
  and grouped by day. It unifies eight event streams — generated alerts, flagged processes,
  outbound network connections, auth events, persistence jobs, downloads, and the
  real-time exec / file streams — into one time-ordered lane, each row color-coded by type
  with a severity dot. Toggle any stream on/off with the type chips, set a minimum severity floor
  (exec/file are high-volume and off by default), and scope to a time window (last hour → all
  time). Click any row to inspect it in the right pane — the event's fields plus auto-extracted
  indicators (hashes, public IPs, URLs, each linked to VirusTotal / URLScan.io), and a ↗ Focus in
  graph pivot when the underlying node is still live on the host. It's read-only, built entirely on
  the Hunt SQL engine, so it reflects exactly what's in the history DB.
- Detections tab — author your own detections (live node rules + SQL detections) with an
  inline editor and a live "Test" preview. See [Detection engineering](detection.md#detection-engineering).
- Incidents tab — related alerts correlated into cases (see [Incident correlation](#incident-correlation-cases)).
  The tab badge shows how many multi-alert incidents are live; each card expands to its members,
  ATT&CK techniques, and shared indicators, with one-click case triage (Investigating / Close ·
  Malicious·Benign·FP; the box next to it also applies the change to every member alert). A correlated alert also shows a
  🔗 part of an N-alert incident chip in its detail panel.
- Sensors tab — telemetry-coverage health for every collector at a glance, so you know your
  blind spots before they cost you an alert. Each source (real-time ESF, persistence, TCC, remote
  access, accounts, posture, shell history, signatures, hashing, VirusTotal, IOC feeds, geo, the rule
  engine, the history DB, incident correlation) gets a card colored Healthy / Limited / Degraded / Blind spot /
  Off, with a live stat and a plain-English note. A top strip tallies the states and a banner
  calls out whether you're running with `sudo` (root-only sensors like ESF go blind without it;
  host-inventory sensors see only your account). The tab badge shows the count of degraded + blind
  sensors (red when any are blind). Example: without `sudo`, ESF shows as a blind spot, unreadable TCC
  databases and a disabled firewall show as degraded. Limited means a sensor works as far as the system allows and
  there is nothing to fix: from macOS 27, each user's own privacy grants can't be read by any app.
- Metrics tab — response-performance metrics in aggregate (see below).
- ATT&CK tab — a coverage matrix of what Scouter detects vs. what's actually fired, with a
  threat-group overlay (see [ATT&CK coverage matrix](#attck-coverage-matrix)).
- Threat Intelligence tabs — Adversary Overlap, Indicators (lookup, retro-hunt, sightings), Exploited
  Now and Briefings, all built from data the agent already holds (see
  [Threat Intelligence](threat-intelligence.md#threat-intelligence)).
- Threat Groups tab — a group-overlap graph of threat actors by shared TTPs (see
  [Threat Groups explorer](threat-intelligence.md#threat-groups-explorer)).
- Details panel — click any node for its full command line, arguments, signature
  status, MD5/SHA-256 hashes (with VirusTotal links + copy), VirusTotal verdict
  (malicious/total, or queued/baseline/not-found), any URLs/domains linked out to
  VirusTotal & URLScan.io, relationships (parent, children, connections, the job that
  launched it), and every reason it was flagged. Click the ✕ in the panel header to
  deselect/close it without hunting the node back down in the graph.
  - Process lineage. For any alert tied to a process, the panel draws a scoped process
    tree — the alert's process (highlighted) with its ancestry walked up to the top of the
    user-space tree and its descendants indented beneath — so you see the full lineage
    (who spawned it, what it spawned) right in the alert, without pivoting to the global Tree.
    Reconstructed client-side from the snapshot, so it's instant; click any row to jump to
    that process's detail and walk the tree. A non-process alert (a connection, a dropped file)
    anchors to its owning process, so you can see *what ran it*.
- Controls — search (pid / name / command / host / port), a minimum-severity slider,
  "only flagged + neighbors" (the default, which hides routine OS noise), per-type
  toggles, and Pause / Refresh / Freeze. Click a Severity count (high / med / low)
  to instantly filter the graph and Alerts table to just that level.
  > "Where are my apps?" Every running process *is* collected — but the graph only ever
  > shows alerts (flagged items) + their neighbors, so the force-layout stays fast and readable
  > (routine `info`-level processes like Signal, Photos, Messages are never drawn there). To see
  > the full inventory, open the Process Tree tab and click Show all — that's a Process-Tree-only
  > toggle and does not affect the graph. (Clicking an alert/relationship still pins that one
  > node into the graph without flooding it.)
- Notifications — pick a threshold under Notifications (High only, Medium & above,
  Low & above, or Everything) to get a desktop alert + in-app toast whenever a new item
  appears or an existing one escalates across that threshold. Click an alert to jump straight
  to the node. Your choice is remembered between sessions; the first scan after loading is a
  baseline so you aren't flooded on startup, and a burst of >3 new items is coalesced into a
  single summary. **Clicking a notification — browser or native — opens Scouter and jumps
  straight to that alert's details**, after you sign in if you need to (it works for closed/historical alerts too, not just live
  nodes).
  - Deliver via lets you choose macOS notification (native), Browser, or Both.
    The default macOS path posts a real Notification Center banner *through the agent*
    (`osascript`), which works reliably even when the browser's own Web-Notification banners
    don't (a common issue on Safari / with `http://localhost` / when a browser's system-
    notification setting is off). If native banners don't appear, enable notifications for
    Script Editor / terminal-notifier (and turn off Do Not Disturb / Focus) in System
    Settings → Notifications. The in-app toasts always show regardless.
  - **Click-to-open on native macOS banners needs [`terminal-notifier`](https://github.com/julienXX/terminal-notifier)**
    — `brew install terminal-notifier`. macOS's built-in `osascript` banners can't carry a click
    action, so without it a native banner still appears but clicking it does nothing; with it,
    clicking jumps straight to the alert. The agent auto-detects it (including under `sudo`, whose
    `secure_path` normally hides Homebrew's `bin`), so no PATH setup is needed. **Browser**
    notifications are always click-to-open regardless. (On Linux, native banners use `notify-send`,
    whose click-to-open works wherever the desktop's notification daemon supports actions.)
  - 📱 Mobile devices (ntfy) — push alerts to your phone, tablet, and Apple Watch. A Mac banner
    can't reach those devices, so we publish to [ntfy](https://ntfy.sh) — an open-source push service
    with iOS (iPhone / iPad / Apple Watch) and Android apps. Pick the option, set a server (default
    `https://ntfy.sh`, or your own self-hosted instance) and a long random topic, Save, then
    Send test; subscribe each device's ntfy app to that same topic and they all receive the alert.
    Alerts carry severity → ntfy priority/emoji, so a high-severity finding arrives as an urgent
    notification. The notification carries just *severity + a short label* (open the Mac UI for detail),
    and auto-response actions push here too. Note this is the one place alert content leaves the
    Mac — to the ntfy server, then your devices — so use a self-hosted server (and an optional
    access token, stored in your Keychain) if you want it to stay on your own infrastructure.
    Public-server topics are effectively a shared secret: make them long and random.
- Expand the right panel. Anything open in the right-hand inspector (an alert/node detail, a
  Hunt finding, a detection) has a ⤢ button in its header that expands the panel to full width
  for easier reading of busy data; click it again to restore the split view.

### Metrics (TTD / TTI / TTR / TTC)

Scouter tracks four response-performance metrics per alert, shown both on each alert (chips in
the detail pane) and in aggregate on the Metrics tab (count, median, average, min, max):

| Metric | Measures |
|---|---|
| TTD — Time to Detect | threat landing on the host (process exec / file written) → alert generated |
| TTI — Time to Investigate | alert generated → first status change |
| TTR — Time to Remediate | alert generated → first containment action (manual *or* automated) |
| TTC — Time to Close | alert generated → status set to any *Closed* state |

Lifecycle timestamps are captured in UTC (millisecond precision) in `alert-lifecycle.json` as alerts
are generated, triaged, and acted on, and feed both the per-alert chips and the aggregate dashboard.
The aggregate is a rolling baseline that builds over time (it persists and grows with every alert).

> Pre-existing artifacts. TTD measures landing → alert, so an artifact that was *already on the
> host when monitoring started* (e.g. a process that had been running for hours before the agent
> launched) would show an inflated TTD that reflects its age, not detection latency. Those alerts are
> flagged pre-existing (marked on the per-alert chip) and excluded from the TTD baseline so the
> aggregate stays meaningful. TTI/TTR/TTC only populate once an alert is triaged or acted on.

## Incident correlation (cases)

A single intrusion doesn't fire one alert — it fires a chain (download → exec → persistence → C2 →
a TCC grant), and triaging those as six unrelated rows loses the story. Scouter clusters related
alerts into incidents so you work the *case*, not the fragments.

Two alerts join the same incident when they share either:

- a root process ancestor — walking each alert's owning process up the parent tree (stopping below
  `launchd`, so unrelated chains don't all collapse into pid 1); or
- a strong indicator — the same SHA-256/MD5 hash, public IP, or file path. (Deliberately
  *not* generic fields like `exe`/name — a shared `/bin/bash` would over-merge everything.)

Clustering is a connected-components pass over the current alerts, so a download that dropped a binary,
the process that ran it, its C2 connection, and the launch agent it wrote all land in one incident —
even though no single field ties all four together directly.

Incidents are a persisted case object (`incidents.db`): each is reconciled across snapshots by
member overlap, so it keeps a stable id — and its shared status / substatus / note — as members
come and go. The Incidents tab lists them (highest-severity, largest first) with a live tab badge
counting the multi-alert cases; each card shows its members (click to inspect), the union of ATT&CK
techniques, and the shared indicators. Case triage is one click — *Investigating*, or *Close* with a
sub-status. The box next to it, on by default, applies any of these changes to every member alert at once. If an investigation
has gained alerts since its card was drawn, nothing is changed: Scouter shows what is new and asks again, and the
agent itself refuses the change if one joins at the last moment. An alert you add or remove counts at once. The
investigation and its alerts change together: If any part can't be saved, nothing is changed and you can try again. In
the rare case that Scouter can't tell whether a change was saved, it says so and asks you to check. Saving the same note
again doesn't add it twice. If you choose another status before the first is saved, the last one stays. A title holds
120 characters, a closing note 1,000 and a case note 4,000: A longer one is refused, not cut, and stays where you typed it. A
case note you are still writing stays in its box while the list updates, until you save it or reload the page. A
correlated alert also shows
a 🔗 part of an N-alert incident chip in its own detail panel. Disable with `--no-incidents`.

If the investigations database can't be used, Sensor Health shows Investigation correlation as a blind spot with the
reason, and changes to investigations are refused until it works again. A refused change is not kept, so it can't turn up
later, and a note that you send again is added only once. A case that can't be read is left in the
database as it is and listed on the Investigations tab. Up to 1.18.3, cases were in `incidents.json`. Scouter takes
them over at the first start and again after an older version ran: it compares each case with its copy from the last
import, adds new notes and activity, and logs any change both versions made to the same field. A case the older
version reopened counts as active from the time it was reopened. If this version's copy of a case can't be read, the
older version's change to it waits, and is added once when the case is readable again. The same goes for a case whose
copy from the last import can't be read; it is listed as "import copy". While a change waits, the case isn't
closed for its age, so its title and evidence from this version stay. If `incidents.json` is there but can't be read,
for example after a disk error or a write that didn't finish, it is listed as "older version's file", no case taken
over from it is closed for its age, and Scouter tries again every five minutes and at each start. If it is missing
while changes in it still wait, those cases are kept and it is listed the same way until it is back; with nothing
waiting, a missing file counts as removed. An open case with no time
recorded is never closed for its age.

## ATT&CK coverage matrix

The ATT&CK tab lays out the full MITRE ATT&CK Enterprise matrix — every technique in its tactic
column — and colors each cell by state:

- Observed (fired) — this technique has actually appeared in an alert on *this* host (count shown).
- Covered, not fired — Scouter has a detection for it (a built-in ATT&CK rule, a collector, or
  one of your custom rules) but it hasn't been seen.
- Not covered — no detection maps to it (your visible gaps).

Sub-technique coverage rolls up into the parent cell (with a "+N sub covered" hint), and clicking any
technique opens a detail pane showing exactly which detections cover it (rule-backed ones link
straight to the Detections tab), its fired count ("view alerts →" pivots to the Hunt tab for the
matching alerts), its sub-technique breakdown, and which real-world threat groups use it.

macOS-relevant scope. ATT&CK Enterprise spans Windows, Linux, cloud, containers, and network gear —
most of which a macOS endpoint tool has no business detecting, so the raw "X / 492" denominator makes
coverage look worse than it is. The matrix defaults to a macOS-only view (denominator = techniques
ATT&CK tags for macOS, plus everything Scouter detects) with a "macOS only" toggle to expand to the
full enterprise matrix. This requires platform tags in the dataset: run `python3
enrich-attack-platforms.py` once (downloads the ATT&CK STIX and adds `x_mitre_platforms` to
`attack-data.json`), then restart the agent. Until you do, the tab shows the full matrix.

Adversary overlay (threat-group gap analysis). Pick a threat group from the dropdown and the matrix
overlays that actor's known TTPs: their techniques are highlighted, everything else dims, and cells they
use but you don't detect are marked as gaps — with a one-line summary (*"APT28: uses 93
techniques · you detect N · K gaps"*). It's a direct answer to "how covered am I against this actor?"
The group and technique data is bundled locally (`attack-data.json`), so it's fully offline.

Navigator export. The ⤓ Navigator layer button downloads your coverage as a standard MITRE
ATT&CK Navigator layer (`mac-scouter-attack-coverage.json`) — load it into
[ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) to share or overlay against other
layers. Observed techniques score highest; covered-but-not-fired are shaded below them.

---

[← Back to the README](../README.md) · [All guides](README.md)
