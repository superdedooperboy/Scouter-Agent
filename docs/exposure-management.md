# Exposure management

[← Back to the README](../README.md) · [All guides](README.md)

What on this host an attacker could use: vulnerable software, public exploits, internet exposure, and quantum-readiness of the host's cryptography.

## Vulnerabilities

The **Vulnerabilities** tab (Exposure Management) and `GET /api/vulns` show what on this host is
vulnerable, entirely locally. Nothing about the software inventory leaves the machine.

- **OS update currency:** On macOS, the OS version and build, pending Apple updates (security,
  recommended and restart-required are flagged) and the XProtect data version. On Linux, the distro
  and kernel, pending package updates from a simulated `apt-get -s upgrade` against the cached lists
  (the `*-security` ones flagged) and whether a reboot is required.
- **Software inventory:** Apps and Homebrew formulae on macOS, dpkg packages on Linux, plus global
  pip and npm packages on both.
- **Advisory matching:** A JSON advisory feed (`--vuln-feed-url`) and offline
  [OSV](https://osv.dev) data for language packages (`--vuln-osv auto|off|LIST`). The OSV archive is
  downloaded per ecosystem and matched locally against only what's installed.
- **Known exploited (KEV):** CISA's Known Exploited Vulnerabilities catalog. A known-exploited CVE
  is at least high; a ransomware-linked one is at least critical.
- **Public exploits:** The [VulnCheck Initial Access
  Community](https://github.com/vulncheck-oss/initial-access-community) feed lists CVEs with a working,
  public initial-access exploit. A finding with one is at least high. Installed software with a public
  exploit is listed separately because the version isn't confirmed, and each match runs a hunt
  against the history database to show whether it's actually running.

Findings are ranked **vulnerable and live** first (⚡): software with a running process. A new
finding at or above `--vuln-alert-severity` (default `critical`) raises an alert; a vulnerable and
running `high` always does. `off` keeps everything on the tab without alerting.

Vulnerabilities also re-prioritize alerts. When an alert fires on a process whose binary belongs to
vulnerable software, the alert carries the CVEs and gets an **effective severity**: the worse of its
own and the vulnerability's, with the KEV floors above. The base severity is kept and still drives
auto-response, so a vulnerability never creates an alert or triggers containment on its own.

**Hunting from recent CVEs.** CVEs added to KEV or the initial-access catalog in the last 14 days
become ready-to-run hunts in the Hunt tab ("Hunt from recent KEV") and a **Hunt for this** button
on each finding. [Exploited Now](threat-intelligence.md#threat-intelligence) covers a 7 to 90 day
window with relevance tags.

### External attack surface

What does the internet see of this host? With a [Shodan](https://www.shodan.io) API key (or the
keyless InternetDB "Lite" mode), the Vulnerabilities tab shows the host's public IP, its open ports
and the CVEs Shodan associates with them. An internet-exposed CVE with a public initial-access
exploit is marked ⚡ and listed first. It's off until you turn it on in the console, and refreshes every
12 hours (`--shodan-interval`).

### Vulnerability options

| Flag | Default | Meaning |
|---|---|---|
| `--no-vuln` | off | Turn off vulnerability scanning. |
| `--vuln-interval N` | `86400` | Seconds between scans (they're slow, so daily by default). |
| `--vuln-feed-url URL` | — | JSON advisory feed to match the inventory against. Without one, only a small, clearly labeled example set applies. |
| `--vuln-osv auto\|off\|LIST` | `auto` | OSV matching for language packages, e.g. `pypi,npm`. |
| `--vuln-alert-severity critical\|high\|off` | `critical` | Lowest severity of a new finding that raises an alert. |
| `--no-initial-access` | off | Turn off the public-exploit feed. |
| `--shodan-interval N` | `43200` | Seconds between external attack-surface refreshes. |

## Quantum readiness (PQC Coverage)

Traffic recorded today can be decrypted once a large enough quantum computer exists ("harvest now,
decrypt later"). The fix is post-quantum key exchange (ML-KEM). The **PQC Coverage** tab shows how much
of this host's traffic is protected and what to change, against the migration deadlines from NIST, OMB
M-26-15, the UK NCSC and the EU.

NIST published a new [transition schedule](https://csrc.nist.gov/projects/crypto-transitions/timelines) on
December 30, 2026, and Scouter follows it:

| Algorithms | Now | What changes |
|---|---|---|
| DSA, RSA under 2048 bits, P-192, Diffie-Hellman under 2048 bits, IKE groups 22, 23 and 24 | Disallowed | |
| P-256, Ed25519 and the other curves under 384 bits | Deprecated | Disallowed after 2027 |
| RSA of 2048 bits and more, P-384, P-521, Ed448, larger Diffie-Hellman groups | Acceptable | Deprecated after 2028, planned to be disallowed after 2032 |
| ML-KEM, ML-DSA, SLH-DSA, alone or in a hybrid | Approved | |

NIST's schedule doesn't list X25519, X448 or the brainpool curves. Scouter holds them to the same date as P-256.
(NIST lists a few binary curves separately, with later dates; Scouter treats them like P-256 too.)

- **Summary strip:** Destinations protected, destinations harvestable today, the host's own
  listeners, the SSH client's verdict and the next deadline.
- **What to do:** Prioritized findings, each naming its fix and the deadline it helps meet.
- **Traffic map:** Every outbound destination from the last 7 days, checked from both ends. The server
  side comes from a handshake probe and the client side from the crypto stack the program uses. Each
  destination is **protected** (both sides agree a post-quantum method), **harvestable**, unknown or
  pending. OpenSSH's older method, `sntrup761`, counts as protected and is labeled **not NIST-approved**,
  because it isn't a NIST standard. SSH and
  VPN rank first, then internal hosts, then volume. Plaintext HTTP, FTP and Telnet are listed as
  unencrypted.
- **Host crypto inventory:** Crypto libraries (system, Homebrew, MacPorts and bundled copies on macOS;
  OpenSSL, GnuTLS and NSS on Linux), runtimes (Python, Node.js, Java, curl, running Go programs), SSH
  client and server settings, key types, certificates, VPN configurations and disk encryption. Key
  material and private keys are never read.

**The probes.** A TLS probe sends a TLS 1.3 ClientHello offering only post-quantum groups. A server
that supports one replies naming it, and the probe stops there: no keys are exchanged and nothing is
authenticated. An SSH probe reads the key-exchange list the server sends before login, then
disconnects. Results are cached for a week per server, at most 20 probes run per cycle, and probing
stops while the host is isolated.

### Findings and the downgrade alert

The PQC findings are posture, not alerts. Medium: an own SSH or TLS listener reachable off-host with
classical-only key exchange, outbound SSH negotiating classical key exchange, a WireGuard tunnel without
a PresharedKey or another VPN without ML-KEM, VPN or SSH settings that allow a Diffie-Hellman group NIST
disallows, DSA keys set up for SSH, a certificate whose key NIST disallows, a P-256 or Ed25519
certificate served off-host and valid past 2027, and Apple's `AllowPQTLSFallback` turned on. Low: a
program whose crypto stack can't do ML-KEM talking to external servers, pre-standard Kyber, any other
certificate that outlives NIST's date for its key (2027 for the smaller curves, 2028 for RSA, P-384 and
P-521), SSH keys on Ed25519 or P-256, TLS 1.2-only listeners, and an SSH client that prefers classical key
exchange. (macOS 26 ships that way: `/etc/ssh/crypto.conf` puts `ecdh-sha2-nistp256` first.) For
information: smaller-curve certificates that expire in time, and SSH that uses `sntrup761`.

Scouter reads only the type of an SSH key. Keys in `known_hosts` belong to other hosts, so they raise nothing.

One thing does alert: **a post-quantum downgrade** (low, `b-pqc-downgrade`, T1600). It fires when
post-quantum algorithms are removed from SSH or OpenSSL configuration, when the SSH client stops
preferring them, or when `AllowPQTLSFallback` is turned on. It stays live until the change is undone.

### Crypto bill of materials (CBOM)

**Export CBOM** on the PQC Coverage tab downloads the host's crypto inventory as a CycloneDX 1.6 CBOM
(`scouter-cbom-<host>-<date>.cdx.json`), the format OMB M-26-15 asks agencies to inventory in. Each
algorithm carries its NIST quantum security level so other CBOM tools can rank it, and its place on
NIST's schedule (`scouter:pqc:nist-status` and `nist-change`). Outbound
destinations are left out unless you tick the checkbox; think before sharing a file that lists the
servers this host talks to. Also available at `GET /api/cbom`.

### The agent's own TLS

Sensor Health shows the TLS library the agent itself uses for feeds, VirusTotal and update checks,
and whether it supports post-quantum key exchange. `--install-service` prefers a root-owned Python
built against OpenSSL 3.5 or later when the current one is classical; `--keep-python` keeps the
current one.

### PQC options

| Flag | Default | Meaning |
|---|---|---|
| `--no-pqc` | off | Turn off quantum-readiness checks. |
| `--no-pqc-probe` | off | No outbound probes; the agent still probes its own listeners over loopback. |

A `pqc-catalog.json` next to the agent overrides the built-in catalog of which crypto stacks
negotiate post-quantum key exchange by default, and of the deadlines. A deadline missing from that file
keeps its built-in date.

---

[← Back to the README](../README.md) · [All guides](README.md)
