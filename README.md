<p align="center">
  <img src="docs/scouter.svg" alt="Scouter" width="150" height="150">
</p>

<h1 align="center">Scouter</h1>

<p align="center"><em>Size Up Your Threats</em></p>

<p align="center">
  <a href="https://github.com/superdedooperboy/Scouter-Agent/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/superdedooperboy/Scouter-Agent?display_name=release&amp;style=flat-square&amp;label=latest&amp;color=ff3b3b"></a>
  <img alt="Platforms: macOS and Linux" src="https://img.shields.io/badge/platform-macOS_%7C_Linux-2b2f3a?style=flat-square">
  <img alt="Dependencies: none, Python standard library only" src="https://img.shields.io/badge/dependencies-0_(Python_stdlib_only)-3776ab?style=flat-square">
  <a href="docs/detection.md"><img alt="MITRE ATT&amp;CK: 80+ techniques" src="https://img.shields.io/badge/MITRE_ATT%26CK-80%2B_techniques-c8102e?style=flat-square"></a>
  <img alt="License: Apache 2.0" src="https://img.shields.io/badge/license-Apache_2.0-ff3b3b?style=flat-square">
</p>

<p align="center">
  <a href="https://github.com/superdedooperboy/Scouter-Agent/actions/workflows/ci.yml"><img alt="Tests" src="https://img.shields.io/github/actions/workflow/status/superdedooperboy/Scouter-Agent/ci.yml?branch=main&amp;style=flat-square&amp;label=tests"></a>
  <a href="https://github.com/superdedooperboy/Scouter-Agent/actions/workflows/codeql.yml"><img alt="CodeQL" src="https://github.com/superdedooperboy/Scouter-Agent/actions/workflows/codeql.yml/badge.svg"></a>
  <a href="https://securityscorecards.dev/viewer/?uri=github.com/superdedooperboy/Scouter-Agent"><img alt="OpenSSF Scorecard" src="https://api.securityscorecards.dev/projects/github.com/superdedooperboy/Scouter-Agent/badge"></a>
  <a href="https://www.bestpractices.dev/projects/17083"><img alt="OpenSSF Best Practices" src="https://www.bestpractices.dev/projects/17083/badge"></a>
  <img alt="Power level: over 9000" src="https://img.shields.io/badge/power_level-over_9000-f5a623?style=flat-square">

Assess threats to your machine like a true Saiyan. How else will you know when you're facing a power level that's OVER 9000?!

Scouter is a lightweight, dependency-free (pure Python 3 standard library) EDR/XDR toolkit for
**macOS and Linux**. It runs on the host you're watching: a local, read-only sensor that snapshots
the live system, scores findings with heuristics tagged to MITRE ATT&CK techniques, and draws
everything as an interactive, real-time graph of processes, their network connections and the jobs
that persist them. A web console on `localhost` holds the alert queue, investigations, hunting,
threat intelligence and opt-in, reversible response.

Think of it as a magnifying glass for "what is running on this host right now, what is it talking to,
and what looks out of place?"

## What it does

- **Sees the host.** Processes and their lineage, network connections, persistence (launchd, cron,
  systemd, login items, extensions), accounts, remote access, security posture, shell history, DNS
  and real-time exec and file events. → [What Scouter collects](docs/collection.md)
- **Detects and scores.** Built-in ATT&CK detections, behavioral chains, beaconing, decoded payloads,
  and your own live and SQL rules, with low-signal auto-triage to keep the queue quiet.
  → [Detection & scoring](docs/detection.md)
- **Enriches.** VirusTotal and URLScan.io, offline IOC feeds (STIX/TAXII), geo/ASN, adversary
  overlap and retro-hunting over the host's own history.
  → [Threat intelligence & enrichment](docs/threat-intelligence.md)
- **Hunts.** A local SQLite history with canned and SQL hunts, auto-hunt, Velociraptor VQL and an
  on-host compromise assessment. → [Hunting & DFIR](docs/hunting-and-dfir.md)
- **Responds, if you let it.** Read-only by default. Arm it and it can suspend, block, quarantine or
  isolate, each reversible with an undo. → [Automatic response](docs/response.md)
- **Watches AI.** Agent CLIs, local models, MCP servers, what agents can reach, and autonomous
  offensive AI frameworks. → [AI security](docs/ai-security.md)
- **Finds exposure.** Vulnerable software, public exploits, internet exposure and quantum
  readiness. → [Exposure management](docs/exposure-management.md)
- **Stops ClickFix.** A paste-and-run guard and a companion browser extension.
  → [Browser defense](docs/browser-defense.md)
- **Sets traps.** Per-host bait credentials that nothing legitimate ever uses.
  → [Deception](docs/deception.md)
- **Reports out.** SIEM/SOAR webhooks, JSONL, and Slack, Teams, Discord, Google Chat and Mattermost
  alerts. → [Integrations](docs/integrations.md)

## Platforms

Scouter has a **separate, platform-native agent per OS**, with the same console and OS-specific
collectors:

- **macOS** (13 or later for real-time events): The repository root, `agent.py` and `index.html`.
- **Linux** (Debian/Ubuntu family, systemd): [`linux/`](linux/), rebuilt on Linux primitives
  (`/proc`, systemd, dpkg, journald, netlink) in place of the macOS ones.

## Quick start

Nothing to install: Scouter needs only Python 3 and a browser.

**macOS**

```bash
cd scouter
sudo python3 agent.py        # full-system view; drop sudo to see only your own processes
```

**Linux**

```bash
cd scouter/linux
sudo python3 agent.py
```

Your browser opens to `http://localhost:28787/` and asks for a one-time code, which the terminal shows. The
header shows whether you're running with full visibility. Press Ctrl-C to stop the agent.
→ [Signing in](docs/installation.md#signing-in-to-the-console)

### Run it as a background service (recommended)

For always-on protection, install Scouter as a service. It runs as root from a root-owned copy,
starts at boot and restarts itself if it stops.

```bash
sudo python3 agent.py --install-service     # launchd on macOS, systemd on Linux
sudo scouter                                # a one-time code for signing in to the console
sudo python3 agent.py --service-status      # running? is any sensor still limited?
sudo python3 agent.py --uninstall-service   # data is kept (--purge deletes it)
```

On macOS, real-time events and the privacy databases need Full Disk Access. The installer walks you
through granting it to the small signed **Scouter Agent** launcher (not to Python), and can write an
MDM profile for fleets. On macOS 27.3 and later, choose **Bypass System Protections** when macOS asks how much to
allow: **Choose Folders** gives the Scouter service no access at all, and Sensor Health says so. → [Installation & options](docs/installation.md)

### Add threat intelligence (optional)

Paste a free VirusTotal API key into the **Threat Intel Feeds** panel in the console's left sidebar
and click Save. Keys are stored in the macOS Keychain or your Linux keyring, never in a plaintext
file. abuse.ch's ThreatFox and URLhaus feeds need a free key from [auth.abuse.ch](https://auth.abuse.ch/).
→ [Threat intelligence & enrichment](docs/threat-intelligence.md)

### Verify a release

Releases from 1.17.3 on carry a SHA-256 checksum and a Sigstore bundle. To check a download (needs
[cosign](https://docs.sigstore.dev/cosign/system_config/installation/) 2.4 or later):

```bash
TAG=mac-v1.18.5
F=scouter-agent-$TAG.tar.gz
shasum -a 256 -c "$F.sha256"
cosign verify-blob --new-bundle-format --bundle "$F.sigstore.json" \
  --certificate-identity "https://github.com/superdedooperboy/Scouter-Agent/.github/workflows/release-provenance.yml@refs/tags/$TAG" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "$F"
```

`Verified OK` means the file is exactly what this repository's release workflow built from that tag.
The agent checks GitHub for newer releases on launch (read-only; `--no-update-check` turns it off).
→ [Release signing](docs/release-signing.md)

## Guides

| Guide | What's in it |
|---|---|
| [Installation & options](docs/installation.md) | The background service, signing in, MDM deployment, every option, files, updates |
| [What Scouter collects](docs/collection.md) | Every sensor and its source, on macOS and Linux |
| [Detection & scoring](docs/detection.md) | Scoring, built-in ATT&CK detections, custom rules, auto-triage, suppression |
| [Threat intelligence & enrichment](docs/threat-intelligence.md) | VirusTotal, IOC feeds, geo/ASN, the Threat Intelligence views, the Threat Group Graph |
| [Hunting & DFIR](docs/hunting-and-dfir.md) | History database, auto-hunt, decoded payloads, Velociraptor, compromise assessment |
| [Automatic response](docs/response.md) | Response postures, the response plan, auto-response, AI in the loop |
| [Using the console](docs/console.md) | Tab groups, the graph, metrics, incidents, ATT&CK coverage |
| [Integrations](docs/integrations.md) | SIEM/SOAR export and chat alerts |
| [AI security](docs/ai-security.md) | AI Surface, Agent Access Audit, offensive AI frameworks, AI assist |
| [Exposure management](docs/exposure-management.md) | Vulnerabilities, external attack surface, quantum readiness |
| [Browser defense](docs/browser-defense.md) | ClickFix guard, browser extension, domain blocking |
| [Deception (decoys)](docs/deception.md) | Per-host bait credentials |
| [Privacy & safety](docs/privacy-and-safety.md) | What Scouter touches and what can leave the host |
| [Interfaces](docs/INTERFACES.md) | The CLI, web console and integration outputs on one page |

Looking for a section that used to be in this README? The [section map](docs/README.md#where-did-it-go)
links each one to its new home.

## Privacy & safety

- **Read-only by default.** In Scouting mode (the default) Scouter only runs read-only inspection
  tools and reads files. Response actions run only after you arm Defensive or Counter-Offensive mode,
  and `--no-response` locks them off.
- **Local by default.** The console only answers on this computer, and only after you sign in with a
  one-time code that needs administrator rights. Web pages and other programs can't use it. Telemetry
  stays on the host.
- **You control what leaves.** Anything that sends host data off the machine is off until you
  configure it: VirusTotal (hashes and public IPs, never file contents), AI models, alert export and
  reporting to a managing server. Threat-intel feeds, vulnerability data and the update check are on
  by default, but they only download. Quantum-readiness probes ask servers this host already talks
  to which key exchanges they support (`--no-pqc-probe` stops them).
- **A triage tool, not a managed EDR.** Findings are leads for a human to judge, not verdicts.

→ [Privacy & safety](docs/privacy-and-safety.md)

## Contributing, security and license

Contributions are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md) and the
[Code of Conduct](CODE_OF_CONDUCT.md). Contributors sign the [CLA](CLA.md). To report a
vulnerability, follow [SECURITY.md](SECURITY.md). Release notes are in [CHANGELOG.md](CHANGELOG.md).

Scouter is licensed under the [Apache License 2.0](LICENSE). Third-party notices are in [NOTICE](NOTICE).
