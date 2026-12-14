# Automatic response

[← Back to the README](../README.md) · [All guides](README.md)

Containment and remediation: the response postures, the response plan, auto-response, AI in the loop, and what happens on restart.

## Automatic response (containment / remediation)

Scouter is read-only by default, but can optionally take containment and remediation actions.
There are three postures, shown by the animated mode pill in the header (each with its own
emblem); switch with a click:

| Mode | Emblem | Posture | Actions |
|------|--------|---------|---------|
| 🛰️ Scouting *(default)* | scouter | read-only | none |
| 🛡️ Defensive | guard/block | reversible containment | Suspend a process · Block IP · Disable a launchd job · Quarantine a file · Isolate the host · Forensics (VR) — all reversible / non-destructive, each with Undo |
| 💥 Counter-Offensive | energy blast | irreversible eradication *(+ all Defensive)* | Kill a process · Delete a file |

Host network isolation (the mode panel, under *Host isolation*) is the big-hammer containment: it
cuts the Mac off the network — all traffic blocked except loopback, so the Scouter UI keeps working
but the host can't beacon, spread, or reach the internet. It loads a macOS `pf` ruleset (`set skip on
lo0` + `block all`, plus an optional operator allowlist of IPs to keep reachable — e.g. a management
host or your ntfy server). Fully reversible: *Lift isolation* restores the system default `pf`
ruleset and `pf`'s prior on/off state. If the default ruleset can't be reloaded (for example a syntax
error in `/etc/pf.conf`), the host is **still isolated** — Scouter says so, keeps the isolation state,
and reports the lift as failed rather than claiming success; fix `/etc/pf.conf` and lift again. It
needs Defensive mode + `sudo` (macOS only), is confirmed
before it fires, notified, and audited; the header mode pill shows a 🛡isolated badge while active,
and the state survives an agent restart. (Note: while isolated, ntfy push won't reach your devices
unless you allowlist the server.)

Actions appear contextually on the node you select: process nodes offer Suspend/Kill/Forensics,
remote nodes offer Block-IP, file/download nodes offer Quarantine/Delete, launchd job nodes offer
Disable. Buttons you can't use yet are greyed with the reason (e.g. "requires Counter-Offensive mode").
The same buttons also appear on Hunt findings — click a Hunt result row and Scouter detects
its actionable indicators (pid, remote IP, file path, launchd plist) and offers the relevant actions
right there, so you can hunt and contain in one place.

Live artifact status everywhere. Whenever you select an artifact — a Hunt result row, a
graph node, or an Alert (including historical ones) — an Artifact status section reports
the indicator's *current* state, so you can tell at a glance what's still live and what's already
been dealt with (e.g. search a hash that returned three files, delete two, and the rows now read
"not on disk" vs "present on disk"; or open a historical alert for a process you killed and see "not
running"). It cross-references the live filesystem/process state and the response ledger, is
read-only (works even in Scouting Mode), and is cached so it doesn't flicker as the view refreshes.
The badge colors are consistent across artifact types:

- 🟢 green = neutralized / gone — file not on disk, IP blocked, process not running, job file absent
- 🟡 yellow = actively contained by Scouter (reversible) — quarantined, suspended, disabled
- 🟠 orange = still live / uncontained — file present, IP not blocked, process running, job present

Recommended response (advisory). For a flagged process / remote / file / launchd-job, the detail
pane also shows a Recommended response — a deterministic, reversible-first suggestion (suspend,
block-IP, quarantine, or disable — never an irreversible one) with a short rationale and a
corroboration-based confidence (high when ≥2 of {high-severity, IOC-feed hit, VT-malicious} agree).
It's purely advisory: Apply routes through the normal mode-gating + confirmation (and prompts you to
arm a mode if you're still in Scouting). The recommendation is computed by a single policy function
server-side, so it's auditable and consistent — and it's the same engine that will drive optional
dry-run auto-response later.

How each native action works: Suspend = `SIGSTOP`/`SIGCONT`; Kill = `SIGTERM`→`SIGKILL`; Block-IP =
a host blackhole route (drops traffic to just that IP; never touches your firewall config);
Disable = `launchctl bootout`/`bootstrap`; Quarantine = hash-then-move into a locked `quarantine/`
folder (restore moves it back); Delete = hash-for-evidence then remove; Isolate-host = load a `pf`
ruleset that blocks all traffic except loopback (+ optional IP allowlist), Lift restores the default
`pf` config and prior on/off state.

Velociraptor-backed, abstracted: Forensics (VR) runs `velociraptor query` headlessly
(no GUI) and shows the results inline in Scouter — so VR power feels native. Heavier
VR remediations plug into the same registry the same way.

Arming — UI only, no startup flags. Launch the agent normally; it starts in Scouting (read-only).
Click the mode pill to arm Defensive (one confirm) or Counter-Offensive (type `ARM` to confirm).
Nothing can act until you deliberately arm it. To hard-lock to read-only (e.g. shared machines),
launch with `--no-response` — then the armed modes show 🔒 locked and can't be selected.

Guardrails (always on):

- Protected targets — refuses to touch PID 0/1, `kernel_task`, `launchd`, `WindowServer`,
  `loginwindow`, other critical daemons, or Scouter itself; refuses to quarantine/delete files
  under `/System`, `/usr`, `/bin`, `/sbin`, `/Applications`, …; refuses to block loopback.
- Root-aware — acting on other users' processes, blocking IPs, or disabling system LaunchDaemons
  needs `sudo`; you get a clear message otherwise.
- Confirm on destructive — irreversible actions (Kill, Delete) require explicit confirmation.
- Evidence first — the target's identity (and file SHA-256) is captured *before* the action runs.
- Append-only audit log — every action, mode change, and *blocked* attempt is written to
  `response-audit.log` (JSONL: time, mode, euid, action, target, result).
- Reversibility ledger — reversible containments are tracked in `response-state.json` and surfaced
  with Undo in the mode panel; process containments self-prune when the PID dies.

The response artifacts (`response-audit.log`, `response-state.json`, `quarantine/`) are gitignored,
per-machine local files.

### Response plan — ATT&CK workflows + per-detection overrides

For each flagged artifact, Scouter resolves a deterministic, ordered response plan by
precedence:

1. Per-detection override — a custom action workflow you attach to a specific detection (built-in
   *or* custom), which overrides everything below whenever that detection fires.
2. ATT&CK tactic workflow — the alert's technique maps to an enterprise tactic (Execution,
   Persistence, Command and Control, Exfiltration, Impact, …), and each tactic has an editable,
   ordered workflow. Ships with sensible, all-reversible defaults.
3. Built-in default — the per-type reversible recommendation (`recommend_response`).

Only the steps that apply to the alert's artifact fire (a `block-IP` step is skipped on a process,
etc.). Edit both layers in the Response tab; the detail pane shows the resolved plan (with a
source badge) plus a one-click Run per step and a *Customize for this detection* shortcut.
Everything still routes through mode-gating + confirmation — plans never bypass arming, and only
reversible steps ever auto-run; destructive ones (kill / delete) stay manual and confirmed.

### Auto-response — Off / Dry-run / Live

Auto-response has three levels. It walks each alert's resolved response plan (above) and acts on
the reversible, high-confidence steps only — it can *never* auto-kill or auto-delete (destructive
plan steps stay manual + confirmed):

- Off *(default)* — no automation.
- Dry-run — at every check of the machine, logs what it _would_ do (reversible + high-confidence, deduped per
  artifact) to `response-audit.log` (`would-…`) and a review feed in the mode panel — never acts.
  Run this first to watch the would-be decisions against ground truth and judge precision before
  trusting any autonomy. The mode pill shows a `⊘dry` marker.
- Live — actually performs the recommended reversible containment automatically (suspend /
  block-IP / quarantine / disable), then fires a notification and lands it in the Containment ledger
  with Undo. The mode pill shows a red `⚡live` marker, and each action is logged (`auto-act`).

Both work without the console being open: the agent checks the machine every few seconds while a page is open, and at
least every 30 seconds otherwise (`--watch-interval`).

Live is wrapped in deliberate safety:

- Two-key enable — Live can only be turned on when you're *already* in Defensive/Counter-Offensive
  mode and you type `LIVE` to confirm. Dropping back to Scouting automatically downgrades it to
  dry-run.
- Circuit breaker — if it performs more than 5 actions in 10 minutes, it trips itself back to
  dry-run and notifies you (stops any false-positive storm or runaway rule cold). The panel shows the
  current count.
- Reversible-only, deduped, all guardrails apply, every action notified + undoable + audited.

Toggle any level in the mode panel (or start dry-run with `--auto-response dry-run`); everything is
disabled entirely under `--no-response`.

> Recommended path: run dry-run until the would-be actions consistently match what you'd have done
> yourself, *then* consider Live.

### AI in-the-loop — autonomous second stage

Beyond the deterministic auto-response, you can put your AI fully in the loop so it isn't just
advisory. The model runs as a second stage: the deterministic policy acts first (fast), then —
on its own worker thread, off the snapshot path — the AI reviews each alert and may take an
additional reversible action. If it judges a containment a false positive it can suggest undoing it, but that stays
your decision.
It has the same three levels (Off / Dry-run / Live) in the mode panel, gated behind an armed mode
+ a reachable model + a typed `LIVE` confirm, and bounded by the same circuit breaker.

Safety is structural, not just policy:

- Reversible-only, always. The AI can `concur`, `act` (apply the one proposed reversible action),
  `undo` (suggest releasing an existing containment), or `hold` — and nothing else. It can never kill or delete.
- It can't release anything. An alert contains text that the program it is about can write, so a suggested undo
  changes nothing in any mode. In Live it sends you a notification, and the decision feed shows an Undo button.
- The AI never names an action or target. Those are computed deterministically and handed to it as
  a fixed menu; its reply is parsed as strict JSON and any deviation fails safe to `hold`. So
  attacker-controlled telemetry (process names, command lines) can't widen what executes — this is the
  prompt-injection boundary, enforced in code.
- Everything the AI thinks is visible. Every decision and its full reasoning is written to each
  alert's audit log (a `🤖 AI` row in the alert detail) *and* to `ai-audit.log` (full prompt +
  reply), plus a live decision feed in the mode panel. Nothing the AI does is silent.

> Run AI dry-run first: the AI reviews every alert and logs the action it *would* take (and why)
> without touching anything, so you can judge its calls before granting it Live autonomy.

### On restart — your launch posture is a choice

How the tool comes back after a restart is a per-user setting ("On restart" in the mode panel),
saved to `response-settings.json`:

- Start in Scouting *(default)* — every launch is read-only. A prior armed posture is not
  auto-resumed; you arm again when you want to. The safe default, so experimenting with
  Counter-Offensive once never leaves a machine that silently boots hot forever.
- Restore last posture *(opt-in)* — the app comes back in your last session's mode and resumes
  any Live auto-response / in-the-loop AI, without re-arming. Choosing it asks for confirmation
  (the host can reboot straight into autonomously acting), and a `⚠ RESTORED ARMED` startup banner
  makes a hot relaunch obvious.

Your armament + automation levels (mode, deterministic auto, AI auto) are always recorded so "Restore"
has something to resume. `--no-response` still hard-locks to Scouting and ignores all of this; a
`--launch-policy {scouting,restore}` flag overrides the saved choice for one launch, and explicit
`--auto-response` / `--ai-auto` flags override the restored levels.

---

[← Back to the README](../README.md) · [All guides](README.md)
