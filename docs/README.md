# Scouter guides

[← Back to the README](../README.md)

Each guide covers both agents. Where Linux works differently, the guide says so.

| Guide | What's in it |
|---|---|
| [Installation & options](installation.md) | Running by hand, the background service on macOS and Linux, MDM deployment, every option, files, updates |
| [What Scouter collects](collection.md) | Every sensor and its source: processes, network, persistence, TCC, accounts, posture, shell history, real-time events, DNS |
| [Detection & scoring](detection.md) | How findings are scored, the built-in ATT&CK detections, behavioral chains, beaconing, custom rules, auto-triage, suppression |
| [Threat intelligence & enrichment](threat-intelligence.md) | VirusTotal and URLScan.io, offline IOC feeds, geo/ASN, Adversary Overlap, Indicators, retro-hunt, Exploited Now, Briefings, the Threat Group Graph |
| [Hunting & DFIR](hunting-and-dfir.md) | The history database, auto-hunt, decoded payloads, CyberChef, Velociraptor, compromise assessment |
| [Automatic response](response.md) | Response postures, the response plan, auto-response, AI in the loop, behavior on restart |
| [Using the console](console.md) | Tab groups, the graph, metrics, incident correlation, the ATT&CK coverage matrix |
| [Integrations](integrations.md) | SIEM/SOAR and webhook export, JSONL, chat alerts |
| [AI security](ai-security.md) | AI Surface, Agent Access Audit, offensive AI frameworks, the AI audit log, AI assist |
| [Exposure management](exposure-management.md) | Vulnerabilities, public exploits, external attack surface, quantum readiness and CBOM export |
| [Browser defense](browser-defense.md) | The ClickFix guard, the Scouter Browser Defense extension, domain blocking |
| [Deception (decoys)](deception.md) | Per-host bait credentials and the alerts they raise |
| [Privacy & safety](privacy-and-safety.md) | What Scouter touches, what can leave the host, how the console is protected |
| [Interfaces](INTERFACES.md) | One-page reference to the CLI, web console, and integration outputs |
| [Release signing](release-signing.md) | Verified self-update, verifying a downloaded release, maintainer key setup |

## Where did it go?

These sections used to be in the README. Each one moved to a guide with its heading unchanged, so the
link below goes straight to it.

| Former README section | Now in |
|---|---|
| Quick start | [installation.md](installation.md#quick-start) |
| ↳ Run as a background service (recommended) | [installation.md](installation.md#run-as-a-background-service-recommended) |
| ↳ Launch from anywhere (optional) | [installation.md](installation.md#launch-from-anywhere-optional) |
| ↳ Options | [installation.md](installation.md#options) |
| What it collects | [collection.md](collection.md#what-it-collects) |
| How findings are scored | [detection.md](detection.md#how-findings-are-scored) |
| Threat intelligence (VirusTotal & URLScan.io) | [threat-intelligence.md](threat-intelligence.md#threat-intelligence-virustotal--urlscanio) |
| ↳ Offline threat-intel feeds (STIX/TAXII + IOC lists) | [threat-intelligence.md](threat-intelligence.md#offline-threat-intel-feeds-stixtaxii--ioc-lists) |
| ↳ Geo / ASN enrichment (offline ipinfo database) | [threat-intelligence.md](threat-intelligence.md#geo--asn-enrichment-offline-ipinfo-database) |
| ↳ Downloaded files | [collection.md](collection.md#downloaded-files) |
| ↳ Authentication | [collection.md](collection.md#authentication) |
| ↳ File integrity monitor | [collection.md](collection.md#file-integrity-monitor) |
| ↳ Persistence & extension surface | [collection.md](collection.md#persistence--extension-surface) |
| ↳ Privacy permissions (TCC) | [collection.md](collection.md#privacy-permissions-tcc) |
| ↳ Remote access (services + SSH keys) | [collection.md](collection.md#remote-access-services--ssh-keys) |
| ↳ Accounts & privilege | [collection.md](collection.md#accounts--privilege) |
| ↳ Security posture | [collection.md](collection.md#security-posture) |
| ↳ Shell history | [collection.md](collection.md#shell-history) |
| ↳ Real-time events (Endpoint Security) | [collection.md](collection.md#real-time-events-endpoint-security) |
| ↳ Decoys (deception) | [deception.md](deception.md#decoys-deception) |
| Detection engineering | [detection.md](detection.md#detection-engineering) |
| ↳ Built-in ATT&CK detections (always on) | [detection.md](detection.md#built-in-attck-detections-always-on) |
| ↳ Behavioural detections — lineage, rarity and multi-stage chains | [detection.md](detection.md#behavioural-detections--lineage-rarity-and-multi-stage-chains) |
| ↳ Detections beyond processes | [detection.md](detection.md#detections-beyond-processes) |
| ↳ Second paths — why one rule per technique isn't enough | [detection.md](detection.md#second-paths--why-one-rule-per-technique-isnt-enough) |
| ↳ Beaconing — finding C2 by its rhythm | [detection.md](detection.md#beaconing--finding-c2-by-its-rhythm) |
| ↳ AI-surface detections | [detection.md](detection.md#ai-surface-detections) |
| ↳ Live rules (per node) | [detection.md](detection.md#live-rules-per-node) |
| ↳ SQL detections (over history) | [detection.md](detection.md#sql-detections-over-history) |
| ↳ Low-signal auto-triage (quieting the noise floor) | [detection.md](detection.md#low-signal-auto-triage-quieting-the-noise-floor) |
| ↳ Suppressing alerts | [detection.md](detection.md#suppressing-alerts) |
| Encoded payloads, decoded — and re-checked | [hunting-and-dfir.md](hunting-and-dfir.md#encoded-payloads-decoded--and-re-checked) |
| ↳ CyberChef, locally (optional) | [hunting-and-dfir.md](hunting-and-dfir.md#cyberchef-locally-optional) |
| ↳ Copy buttons | [hunting-and-dfir.md](hunting-and-dfir.md#copy-buttons) |
| Deep DFIR — Velociraptor | [hunting-and-dfir.md](hunting-and-dfir.md#deep-dfir--velociraptor) |
| ↳ VQL from the Hunt tab (no GUI needed) | [hunting-and-dfir.md](hunting-and-dfir.md#vql-from-the-hunt-tab-no-gui-needed) |
| ↳ The full Velociraptor GUI | [hunting-and-dfir.md](hunting-and-dfir.md#the-full-velociraptor-gui) |
| ↳ Bundling for distribution | [hunting-and-dfir.md](hunting-and-dfir.md#bundling-for-distribution) |
| Automatic response (containment / remediation) | [response.md](response.md#automatic-response-containment--remediation) |
| ↳ Response plan — ATT&CK workflows + per-detection overrides | [response.md](response.md#response-plan--attck-workflows--per-detection-overrides) |
| ↳ Auto-response — Off / Dry-run / Live | [response.md](response.md#auto-response--off--dry-run--live) |
| ↳ AI in-the-loop — autonomous second stage | [response.md](response.md#ai-in-the-loop--autonomous-second-stage) |
| ↳ On restart — your launch posture is a choice | [response.md](response.md#on-restart--your-launch-posture-is-a-choice) |
| AI assist (optional, advisory) | [ai-security.md](ai-security.md#ai-assist-optional-advisory) |
| Using the visualizer | [console.md](console.md#using-the-visualizer) |
| ↳ Metrics (TTD / TTI / TTR / TTC) | [console.md](console.md#metrics-ttd--tti--ttr--ttc) |
| Incident correlation (cases) | [console.md](console.md#incident-correlation-cases) |
| Alert export (SIEM / SOAR) | [integrations.md](integrations.md#alert-export-siem--soar) |
| Chat alerts (Slack, Teams, Discord, Google Chat, Mattermost) | [integrations.md](integrations.md#chat-alerts-slack-teams-discord-google-chat-mattermost) |
| Auto-hunt — a validated alert becomes a question about everything else | [hunting-and-dfir.md](hunting-and-dfir.md#auto-hunt--a-validated-alert-becomes-a-question-about-everything-else) |
| ATT&CK coverage matrix | [console.md](console.md#attck-coverage-matrix) |
| Threat Intelligence | [threat-intelligence.md](threat-intelligence.md#threat-intelligence) |
| Threat Groups explorer | [threat-intelligence.md](threat-intelligence.md#threat-groups-explorer) |
| History & threat hunting | [hunting-and-dfir.md](hunting-and-dfir.md#history--threat-hunting) |
| Versioning & updates | [installation.md](installation.md#versioning--updates) |
| ↳ Update check on launch | [installation.md](installation.md#update-check-on-launch) |
| ↳ Cutting a release (maintainers) | [installation.md](installation.md#cutting-a-release-maintainers) |
| Files | [installation.md](installation.md#files) |
| Portability — moving to another Mac | [installation.md](installation.md#portability--moving-to-another-mac) |
| Safety & scope | [privacy-and-safety.md](privacy-and-safety.md#safety--scope) |
