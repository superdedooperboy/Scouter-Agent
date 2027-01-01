# Privacy & safety

[← Back to the README](../README.md) · [All guides](README.md)

What Scouter does and doesn't touch, what can leave the host, and how the local console is protected.

## Safety & scope

- Read-only by default. In Scouting Mode (the default) it only runs read-only inspection
  tools (`ps`, `lsof`, `codesign`, `spctl`, `last`/`who`, `log show`, `sfltool dumpbtm`,
  `systemextensionsctl list`, `kmutil showloaded`, `profiles show`, `eslogger` — a read-only
  Endpoint Security *observer*, under `sudo`), hashes files locally, and reads
  cron/plist files, the `TCC.db` databases (opened read-only / immutable), the launchd
  `disabled*.plist` files, SSH `authorized_keys`, shell-history files, enumerates local
  accounts/groups via `dscl`, and queries defense state
  (`socketfilterfw`/`csrutil`/`spctl`/`fdesetup`, all read-only). It installs nothing, kills nothing,
  and changes nothing. Automatic response is strictly opt-in — write actions never run until you
  deliberately arm Defensive or Counter-Offensive mode in the UI (the default is read-only
  Scouting; `--no-response` hard-locks it). See [Automatic response](response.md#automatic-response-containment--remediation).
- Localhost UI; raw telemetry stays on the host. The server only listens on this computer (`127.0.0.1` and `::1`) and
  never serves your telemetry off the machine. The history database and triage state are
  plain local files (`mtv-history.db`, `triage.json`) next to `agent.py`. (Note:
  `codesign`/`spctl` may trigger macOS's *own* Apple signature checks — use `--no-sig` to
  avoid even that.) Reporting to a managing server (`--mesh-url`) is opt-in and does not ship your
  raw telemetry: the agent sends only a compact snapshot (counts + top alerts + posture)
  periodically, and answers on-demand read-only relay queries; hunts run locally and return only
  matching rows — the authoritative data never leaves the endpoint.
- The console needs a sign-in. Listening only on this computer keeps *remote* machines out, but any program on it,
  under any user, could still connect, and so could a web page in your browser (by cross-origin requests or DNS
  rebinding). So reading needs a key and changing anything needs a second one, and both come from a one-time code
  that only an administrator can ask the agent for. The keys are sent in headers another site's page can't send, and
  are never written to disk by the agent; a restart ends every session. Every request must also name a loopback host,
  and no other site can embed the console. What answers without a sign-in: the empty page, whether the agent is up,
  which version it is and whether it has full visibility, and the browser extension's routes with the extension's own
  key. → [Signing in](installation.md#signing-in-to-the-console)
- Every external call that sends host data is opt-in and off by default — VirusTotal, geo/ASN
  (ipinfo), AI models, alert export (your SIEM/webhook), and reporting to a compatible managing
  server. Some downloads are on by default and send nothing about the host: the threat-intel
  feeds (below), vulnerability data (KEV, OSV, the initial-access catalog) and the update check.
  Quantum-readiness probes ask servers this host already talks to which key exchanges they
  support, and stop there (`--no-pqc-probe` turns them off). MCP supply-chain lookups send a public
  package name and version to npm or PyPI (publish time, provenance attestation, publisher), ask the
  MCP Registry for trusted publishers' names, and read a remote MCP server's certificate; private
  packages are never looked up (`--no-supply-chain-lookups` turns them off). The MCP code scan reads
  package files locally; its code excerpts stay on the host and are never sent to a managing server. A managing
  server can read the MCP policy itself: the allowlist's lines, who set it, and its revision. The most common is VirusTotal enrichment: when `VT_API_KEY` is
  set, the agent sends the SHA-256 of newly-seen binaries and newly-seen public
  IPs to VirusTotal (a third party) to fetch reputation. It's off unless you provide a
  key, it queries only new items, and it never uploads file *contents* — just hashes.
  The hyperlinks (VirusTotal/URLScan) only navigate your browser when you click
  them; nothing is auto-submitted, and URLScan scans are never initiated.
- Threat-intel feeds are inbound-only. The feed subsystem *downloads* indicator lists
  from the publishers and matches them locally — it never sends your hashes/IPs/domains
  anywhere (the opposite trade-off from VT). The only outbound traffic is fetching the
  lists themselves; disable it entirely with `--no-ioc`. (Key-gated feeds you opt into,
  like a TAXII server, authenticate to that server but still receive, not send, IOCs.)
- Feed API keys are stored in the macOS Keychain (encrypted at rest, ACL-scoped), written
  via `security` over stdin so they never hit `ps`/argv, never written to plaintext config, and
  never sent to the browser. A `0600` file is used only if the Keychain is unavailable.
- No kernel extension / Endpoint Security entitlement is needed — it uses only
  built-in user-space tools, which is why plain `sudo` (not a special entitlement)
  unlocks the full-system view.
- This is a triage and awareness tool, not a replacement for a managed EDR. It
  surfaces *signals* (unusual locations, unsigned code, odd connections, fresh
  persistence) for a human to judge — treat findings as leads, not verdicts.

### On Linux

The same rules hold on Linux: read-only against the system in Scouting Mode, loopback-only console,
and no outbound telemetry unless you turn on a feature that needs it. Secrets live in your desktop
keyring (Secret Service) when you run the agent by hand, and in a root-only file when it runs as a
service.

---

[← Back to the README](../README.md) · [All guides](README.md)
