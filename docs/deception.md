# Deception (decoys)

[← Back to the README](../README.md) · [All guides](README.md)

Bait credentials planted on each host, and the alerts raised when one is used or touched.

## Decoys (deception)

Scouter plants **decoys** — bait credentials that no real user or service has a reason to use. Any use
of one is an intrusion signal rather than a judgement call, which is what makes them worth having:
nothing legitimate authenticates with a name that exists nowhere.

Each host gets its own set, generated at install time — its own file names, its own contents and its
own bait username — because the code is public and a fixed layout would be trivial to recognise:

| Decoy | Looks like |
|---|---|
| `~/.aws/credentials-<env>` | an extra AWS profile |
| `~/.ssh/id_rsa_<env>` | a spare private key |
| `~/.kube/config-<env>` | a cluster config with a service user |
| `~/.pgpass-<svc>` | database credentials |
| `~/.ssh/config.<env>` | a saved host entry with a username |

Two things raise alerts:

- **A bait credential is used** — critical. The login logs Scouter already reads are matched against the
  bait names; a failed SSH attempt for a user that does not exist is exactly the signal
  (T1078, T1110, T1021).
- **A decoy is deleted or edited** — medium. Nothing legitimate touches these files, though a user
  tidying up can cause it (T1070.004).

Rules the planting follows: only ever *new* files (an existing file is never touched), never inside a
synced folder (iCloud, Dropbox, OneDrive, Google Drive), owned by the user whose home they sit in and
mode `0600`, with backdated timestamps. Scouter hides its own decoys from the graph, and the registry
that maps them lives in a root-only `decoys.json`.

**On by default.** Turn them off for a host with `--no-decoys` or from the **Decoys** panel in the left
pane. Turning them off removes what was planted, and `--uninstall-service` removes them too.

### On Linux

Decoys work the same way on Linux. The decoy set is generated per host at install time, and the
registry lives in a root-only `decoys.json`. When the host reports to a managing server, each agent
also recognizes bait planted on *other* hosts, so the alert reads "taken on web-01, used here"
(T1078, T1110, T1021). Decoys can be turned off per host with `--no-decoys`, from the **Decoys**
panel, or centrally by a managing server; turning them off removes what was planted.

---

[← Back to the README](../README.md) · [All guides](README.md)
