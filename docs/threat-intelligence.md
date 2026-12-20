# Threat intelligence & enrichment

[← Back to the README](../README.md) · [All guides](README.md)

VirusTotal and URLScan.io enrichment, offline IOC feeds, geo/ASN, the Threat Intelligence views and the Threat Group Graph.

## Threat intelligence (VirusTotal & URLScan.io)

The investigation aids come in two layers:

Always on, fully local — just hyperlinks + hashes. Every process shows its
MD5 and SHA-256 (hashed locally, never uploaded), each linking to its VirusTotal
entry. Public IPs link to their VirusTotal IP page. Any URL found in a command
line is broken down to its base domain and linked to both VirusTotal and
URLScan.io. These are *links only* — clicking is a manual, deliberate action, and
nothing is submitted or scanned on your behalf.

Opt-in auto-reputation (add a VirusTotal API key). VirusTotal lives at the top of the
Threat Intel Feeds panel (left sidebar) — paste a free
[VirusTotal API key](https://www.virustotal.com/gui/my-apikey) into its key field and hit Save
(no relaunch, no env var). The key is stored in your macOS Keychain (same secure flow as the IOC
feed keys — never in plaintext config, never sent to the browser); `VT_API_KEY` still works as a
read-only fallback if you prefer. Once a key is present, the agent looks up reputation and applies the
severity rules above automatically. To respect both your privacy and the free-tier rate limits, it
queries only newly-identified items:

- On startup it records the hashes and public IPs already present as a baseline.
  Those are linked but not auto-queried (use the Scan now button in the details
  panel, or `--vt-scan-baseline`, if you want them checked).
- After that, any new or changed process binary is queued for a lookup — cached and
  never re-queried.
- Public IPs are gated by the IP-lookup mode (VirusTotal row of the Threat Intel Feeds
  panel, or `--vt-ip-mode`). The default “only on another signal” checks a new public IP
  only when it already matches another signal — a suspicious connection, an IOC feed hit, or a
  flagged owning process — so routine browsing IPs don’t drain your quota. Switch the row to
  “all public IPs” (good for Enterprise/high-quota keys) to check every newly-seen IP, the
  way earlier versions did. Either way, results are cached and never re-queried, and IPs reached
  only by excluded high-fan-out processes (e.g. browser helpers) are always skipped.
- Lookups are rate-limited (`--vt-rpm`, default 4/min) and bounded by your daily API
  quota. The agent reads your real quota directly from VirusTotal (`overall_quotas`),
  so the limit reflects your actual license tier (free = 500/day, premium higher) and the
  used count reflects *all* calls on your account — including ones made by other tools or the
  website — using VT's own daily reset (00:00 UTC). It re-syncs every ~30 min and bridges with
  a local counter in between. If VT's quota endpoint is unreachable it falls back to a local
  count (keyed to the UTC day) against `--vt-daily-cap` (default 480).
- The header VT pill shows `used / allowed` today and the queue depth — click it to open the
  queue manager, which shows your daily usage (and hourly/monthly if your tier has them),
  how many calls are left, what's pending/in-flight, and warns when the queue would exceed your
  remaining quota. From there you can cancel an item, move it to the front, or
  cancel all — handy for saving calls when you're near the limit. When the quota is reached,
  queueing *and* the worker pause until it resets (or you can cancel the backlog). Manual *Scan
  now* and new downloads jump to the front automatically.
- Browser traffic is excluded. Processes that fan out to huge numbers of IPs —
  Google Chrome Helper by default — are skipped for IP lookups so they don't exhaust
  the rate limit; those endpoints show *"skipped — browser traffic"* (with a Scan now
  override). An IP is still looked up if *any* non-excluded process also talks to it. Add
  more with `--vt-ip-exclude "Firefox"` (repeatable), or edit `VT_IP_EXCLUDE_PROCS` in `agent.py`.

URLScan.io is link-only — the tool never submits a scan.

### Offline threat-intel feeds (STIX/TAXII + IOC lists)

Separate from VirusTotal, the agent can pull open threat-intelligence feeds and match
their indicators locally. The privacy trade-off is the opposite of VT's: instead of
sending *your* hashes/IPs out for each lookup, the agent downloads the publisher's
indicator list and matches against it on the machine. Nothing about your Mac leaves,
matching is an instant set lookup, and it works with VirusTotal off. Feeds refresh on a
timer (`--ioc-interval`, default 6h) and are cached to `ioc-cache.json` for instant, offline
warm starts. Disable the whole subsystem with `--no-ioc`.

A hit folds into a node's score just like a VT verdict (`high` → 90, `medium` → 50,
`low` → 25) and adds a *"Threat-intel match — listed on …"* reason; it can even elevate an
otherwise-quiet new file (FIM) into a flagged node. Matches show in the node detail panel and
flow into Alerts/notifications like any other finding.

Feeds are checked before VirusTotal — and save your quota. For every binary, IP, download
and new file, the agent matches the local feeds *first*. If a feed already has a confident
(medium/high) verdict, the VirusTotal lookup for that item is skipped — no point spending a
rate-limited, data-leaking API call on something a free offline list already confirmed. Items
with no feed hit (or only a low-severity/anonymizer hit like a Tor exit) still fall through to VT
for enrichment. A pre-existing cached VT verdict is always shown regardless.

Polling. Enabled feeds are re-pulled on a timer (`--ioc-interval`, default 6h): a background
loop wakes every 60 s and refreshes any feed older than the interval. First launch fetches
everything immediately; restarts respect the cached age (a fresh `ioc-cache.json` isn't re-pulled
needlessly). Hit the ↻ button in the sidebar to force a refresh now.

Toggle feeds in the sidebar under Threat Intel Feeds (a collapsed, expandable section:
per-feed on/off, live indicator counts, last-update, and a ↻ refresh-now button). Toggles and
any `url`/`collection` overrides persist to `ioc-feeds.json`.

API keys: entered in the GUI, stored in the macOS Keychain. Feeds that need a key (OTX,
Custom TAXII) show a masked key field right in the sidebar — paste the key and hit Save;
Clear removes it. Keys are handled with security in mind:

- Stored in your login Keychain (encrypted at rest, unlocked with your login, ACL-scoped to
  the `security` binary) via the built-in `security` CLI — no extra dependencies. If the
  Keychain is somehow unavailable, it falls back to a `0600` file (`ioc-secrets.json`,
  readable only by your user) and the UI tells you which backend is in use.
- Never written to the command line. The key is handed to `security` over stdin, so it never
  appears in `ps`/argv — important here, since this very tool reads `ps`.
- Never stored in plaintext config and never sent to the browser. `ioc-feeds.json` only ever
  holds on/off + URL overrides; the UI is told *whether* a key is set, never the key itself. When
  you Save a key it travels in the request body (not the URL), over `127.0.0.1` only.
- A key already in an environment variable (e.g. `OTX_API_KEY`) is shown as read-only —
  unset the variable if you'd rather manage it in the Keychain.
- If you'd previously put a plaintext `api_key` in `ioc-feeds.json`, it's migrated into the
  Keychain and stripped from the file automatically on the next start.

| Feed | Indicators | Format | Key | Default |
|------|-----------|--------|-----|---------|
| Feodo Tracker (abuse.ch) | botnet C2 IPs | plaintext | — | on |
| SSLBL Botnet C2 (abuse.ch) | C2 IPs | plaintext | — | on |
| ThreatFox (abuse.ch) | IPs, domains, URLs, hashes (+ malware family) | JSON API | free abuse.ch Auth-Key | on |
| URLhaus (abuse.ch) | malware URLs + hosts | CSV | free abuse.ch Auth-Key | on |
| DigitalSide OSINT | IPs / domains / hashes | lists | — | on |
| Agentic attack indicators (ThreatDefence) | AI-agent intrusion IPs, domains, URLs, hashes | CSV | — | on |
| DigitalSide OSINT — STIX 2.1 | mixed | STIX 2.1 bundle | — | off |
| Emerging Threats | compromised IPs | plaintext | — | off |
| CINS Army | poor-reputation IPs | plaintext | — | off |
| Spamhaus DROP | hijacked netblocks (CIDR) | plaintext | — | off |
| Tor exit nodes | anonymized egress IPs | plaintext | — | off |
| AlienVault OTX | pulses (IPs/domains/URLs/hashes) | TAXII 2.x | GUI / `OTX_API_KEY` | off |
| Custom TAXII 2.1 | your collection | TAXII 2.1 | GUI / `TAXII_API_KEY` | off |
| Custom STIX 2.x | your bundle URL | STIX 2.x | configurable | off |

Native STIX 2.x bundles (indicator `pattern` SDOs and cyber-observables) and TAXII 2.1
collections are parsed with the standard library — no `stix2`/`taxii2-client` dependency, so
the tool stays portable. Point the *Custom TAXII / Custom STIX* slots at any server or bundle
by setting their `url` (and `collection`/`api_key`) in `ioc-feeds.json`. The broader IP feeds
(Tor, Spamhaus, CINS, ET) default off because they're noisier; they score `medium`/`low`
and you triage them like anything else.

#### Add your own feeds

Beyond the built-in catalog, you can add any number of your own feeds from the sidebar — no
file editing required. Under Threat Intel Feeds, click ➕ Add custom feed and fill in:

- Name and Severity (`high`/`medium`/`low` — drives the score on a match)
- Feed URL (`http(s)://` only)
- Format: `plaintext list` · `hash list` · `CIDR ranges` · `STIX 2.x bundle` · `TAXII 2.1 collection`
- Indicator type(s): `ip` / `domain` / `url` / `hash` / `package` (a TAXII collection id field
  appears for TAXII; a requires API key toggle enables the same secure Bearer-key flow as the
  built-ins)

A `package` feed is a plaintext list of npm or PyPI packages, one per line, matched against the
code behind every MCP server (the package and its whole dependency tree). Any of these spellings
works, and `#` starts a comment:

```text
npm:evil-mcp                  # any version
npm:@scope/evil-mcp@1.2.3     # one version
pypi:evil_mcp==0.4            # PyPI names are compared in their normalized form
pkg:npm/%40scope/evil-mcp@1.2.3
evil-mcp                      # no ecosystem: npm and PyPI
```

A match raises *MCP server on a threat-intel list* at the feed's severity. `hash` indicators
are also checked against MCP scripts, binaries and container images.

Custom feeds use the same parsers, matching, scoring, VirusTotal-skip, and cache as the
catalog feeds — they're first-class. They show inline edit / remove links (built-in feeds
can't be removed), and persist to `ioc-custom-feeds.json` (on/off + non-secret spec; any API
key still lives in the Keychain). Specs are validated on save *and* on load, so a hand-edited or
stale entry can't inject an unsupported format. Removing a feed purges its cached indicators and
deletes any stored key.

> Feed URLs are restricted to `http(s)://`. Because Scouter is localhost-only and
> operator-driven, private/localhost URLs are allowed on purpose (e.g. an internal TAXII
> server) — the fetch happens server-side, so only point feeds at sources you trust.

> Note: abuse.ch's *bulk/API downloads* increasingly want a free Auth-Key; the
> recent-export URLs used here currently work without one. If a feed starts returning an auth
> error, store your key via the sidebar key field (it goes to the Keychain, not the config).

### Geo / ASN enrichment (offline ipinfo database)

Every public IP in an alert can be annotated with where it is and who owns it — country,
ASN, and AS organization (the "ISP") — using an offline [ipinfo.io](https://ipinfo.io)
database. Open the Geo / ASN Enrichment sidebar panel, paste a free ipinfo token, and the
agent downloads a snapshot of the whole database, then resolves IPs entirely locally.

This mirrors the threat-intel-feeds privacy model: the IPs your Mac talks to are never sent to
ipinfo (unlike their live API or VirusTotal's IP endpoint) — only the periodic database
download itself touches ipinfo. Lookups are a range search in an index file on disk, so they work with
VirusTotal off and cost no quota. The result appears in the remote-node detail pane as a
Geolocation & ASN card (flag, country, ASN/org, org domain) and as `location` / `network`
fields.

Two tiers, selectable in the panel:

- Free *(default)* — ipinfo's free Country + ASN database: country, continent, ASN,
  AS name, AS domain. Needs a free signup token; data is © ipinfo.io, CC BY-SA 4.0.
- Paid — point it at a richer ipinfo CSV you subscribe to (adds city / region / lat-lng /
  precise ISP). Same plumbing; just switch the tier and use your subscription token.

The token is stored in the macOS Keychain via the same `SecretStore` as the VirusTotal /
feed keys (never in a config file, never sent to the browser). The database is cached to
`geoip-db.csv.gz` for an instant offline warm start and refreshed daily. Flags: `--no-geo`,
`--geo-tier {free,paid}`, `--geo-interval` (seconds, default `86400`).

> The CSV is parsed off its header row, so any ipinfo dataset with `start_ip`/`end_ip` (or a
> CIDR column) loads without code changes — both tiers, and IPv4 + IPv6.

## Threat Intelligence

The Threat Intelligence group puts the intel Scouter already holds next to what this host has
actually done: the bundled ATT&CK groups, the cached IOC feeds, the KEV and initial-access catalogs,
the curated advisories and the host's own history. None of these views fetches anything, and nothing
about the host leaves it.

- Adversary Overlap — ranks known groups by how much of this host's recent alerts (7, 30 or 90 days)
  their ATT&CK techniques explain. Rare techniques count for more than common ones (T1059 is used by
  most groups, so it says little), a parent-only match counts half, and a group needs two matching
  techniques. Alerts closed as benign, a false positive or security testing are left out. This is a
  lead for hunting, not attribution: a benign host still overlaps someone. Each group shows why it
  matched, with links to the alerts, and hunt leads (its other techniques, the blind ones first).
- Group readiness — for any group, its techniques that apply to this platform split into seen here,
  detected, telemetry only and blind, with a readiness score and buttons to overlay it on the ATT&CK
  matrix or select it in the group graph.
- Indicators — look up an IP, domain, URL or file hash (defanged forms like `evil[.]com` work)
  against the cached feeds and this host's stored connections, DNS, downloads, hashes and alerts.
  Below it: every alert that carried a threat-intel match, and each feed's size and freshness.
- Retro-hunt — when a feed updates (and at least daily), the stored DNS lookups and answers,
  connections, downloads and executable hashes from the last 30 days are re-checked against it. An
  indicator listed after the host saw it raises "Past contact with a threat-intel indicator" for a
  medium- or high-severity feed, unless the live path already alerted on it; low-severity matches are
  recorded only. Findings persist across restarts and are raised once. `--no-retro-hunt` turns it off.
- Exploited Now — CVEs added in the last 7–90 days to KEV or the initial-access catalog, tagged
  affected / installed (by name; version not checked) / handled / not seen, with ransomware use,
  public-exploit and due-date markers and a one-click hunt for each.
- Briefings — the curated advisories as short briefings; "Check this host" runs every hunt against the
  stored history and says whether anything turned up.

All of these views are served from local endpoints (`/api/ti-adversary`, `/api/ti-group`,
`/api/ti-sightings`, `/api/ti-lookup`, `/api/ti-retrohunt` and `/api/ti-exploited`). Indicator
lookups never leave the host.

### Agentic attack indicators

The **Agentic attack indicators (ThreatDefence)** feed is on by default. It's built from the
[ThreatDefence/agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections)
`indicators.csv` (MIT License): C2, payload and staging hosts, URLs and file hashes from
AI-agent-driven intrusions. Only high- and medium-confidence indicators are kept (about 240), scored
at medium. A framework's own service hosts and out-of-band testing domains are left out of the feed
on purpose. A lookup of one of those means the tool is installed, not that this host was attacked,
so each gets its own finding instead (see [AI security](ai-security.md#offensive-ai-frameworks)).

## Threat Groups explorer

The Threat Groups tab is a threat-intel component (no host data involved) for exploring how MITRE
ATT&CK threat actors relate to one another by their shared TTPs, on the same bundled ATT&CK dataset
Scouter uses everywhere else. It draws a force-directed
graph of the ~170 MITRE groups: each node is an actor (sized/colored by how many techniques it uses),
and an edge connects two actors whose technique sets are similar. Pan by dragging, zoom with the
wheel, and drag individual nodes.

- Similarity metric — Jaccard (shared / total distinct), Overlap coefficient (shared /
  smaller set), or raw Shared count, with a threshold slider to tune edge density.
- Include malware/tools — folds each actor's software (S-codes) into the similarity signal, not just
  techniques.
- Click a group for its detail (aliases, description, techniques, software, and a ranked "most
  similar groups" list). Click a second to enter compare mode — the exact techniques two actors
  share, with Jaccard/overlap stats and the count unique to each.

Ingesting actors from your own feeds (STIX/TAXII). Beyond the built-in MITRE set, any STIX 2.x
bundle or TAXII 2.1 collection you enable in the Threat Intel Feeds panel is mined for
`intrusion-set` / `threat-actor` objects and the techniques (and malware/tools) they use — so
external threat actors appear in the graph alongside the MITRE groups, drawn with a dashed amber
ring and deduped by name across feeds. It piggybacks on the existing feed plumbing (same fetch,
config, and Keychain-stored keys); a feed that carries no actor data simply contributes none. An actor
needs a name and at least one resolvable technique to show up.

---

[← Back to the README](../README.md) · [All guides](README.md)
