# Release signing & the verified self-update path

Scouter agents can self-update when the fleet operator pushes an `update` command from the Mesh. The
agent re-execs into the new code — on most deployments as **root** — so that path must not trust
whatever a remote happens to serve: the agent **verifies the fetched commit is signed by a pinned
release key before it changes a single live file**, applies it as a **staged** change, and **rolls it
back** if the new version can't prove it is healthy.

This document is the operator's setup for making that verification pass — i.e. for turning on signed
releases as the production update path — and a description of what the agent does on an update.

## What the agent does on an update (1.17.2+)

1. **One update at a time.** The agent takes a lock scoped to its checkout and shared across processes
   (`.scouter-update.lock` in the checkout). It refuses — without touching git — while another update
   is running, while a previous update is still on health probation, or while a previous rollback is
   in progress or has failed.
2. **Capture the trust anchor first.** The installed `release-signers` file is copied aside *before*
   anything is fetched, so a candidate can never ship its own signer and vouch for itself.
3. **Fetch only** (`git fetch`, optionally from a Mesh-provided HTTPS repo). The working tree, `HEAD`
   and branch are untouched; the candidate must be a fast-forward of the running commit.
4. **Verify** the fetched commit with `git verify-commit` against the captured anchor. It exits `0`
   only for a good signature from a key that file trusts. The crypto is git's own — no third-party
   Python is imported (the agents are standard-library only). On failure nothing is applied.
5. **Save the rollback record, then activate.** `update-stage.json` (previous and new commit, the Mesh
   command id) is written and flushed to disk — including a sync of the checkout directory — *before*
   the fast-forward. If it can't be saved durably, the update is refused.
6. **Health probation.** After the re-exec the agent probes its own `/api/health` (5 probes, 20 s apart).
   The first healthy probe while running the new commit confirms the update; the outcome is kept in the
   record as `healthy` and reported to the Mesh, which marks the command done only on this matching,
   durable evidence.
7. **Rollback** happens when no probe is ever healthy, or when the agent restarts more than
   `UPDATE_MAX_BOOTS` (3) times on probation. The decision is saved (`rolling_back`) *before* any
   `git reset`; the restore is confirmed (`HEAD` must equal the previous commit) before it counts; a
   restore that fails is kept as `rollback_failed` and retried at the next start — never reported as
   done. A rollback is deferred, never guessed, when the state it would rely on can't be saved.

Canary / fleet-gated (ring) rollout is intentionally **not** part of this change; this is the per-host
verification + rollback core.

### What you can see

- **Update state** is reported on the agent's `/api/health` (`update_state`) and on every Mesh check-in:
  `probation`, `protected` (passed its health check, outcome not yet saved), `healthy`, `rolling_back`,
  `rollback_failed`, or `rolled_back`. A completed outcome stays reported for 7 days or until the next
  update.
- **In the Mesh console**, an update command stays pending through probation and ends `done` (verified
  healthy), `failed` (rolled back, or the rollback failed), or **`unverified`** (no matching outcome
  arrived). Hosts still running **1.17.1 or earlier** can't report the outcome, so their updates —
  including the upgrade *to* 1.17.2 — always end `unverified`; check those hosts' version afterwards.

### Files the update path creates

- `update-stage.json` and `.scouter-update.lock` in the checkout (both git-ignored).
- A private directory `<system temp>/scouter-update-witness-<uid>/` (mode `0700`) holding a small
  "health witness" when a healthy result couldn't be saved in the checkout. The agent refuses to use
  that directory if anyone else can access it.

### Durability on unusual filesystems

The update path flushes every save to disk and syncs the containing directory. On a filesystem that
can't sync a directory, saves are treated as **not durable** — rollbacks are deferred rather than risk
acting on state a power loss could undo. If you accept that risk, set
`SCOUTER_BEST_EFFORT_DURABILITY=1` (only `1`/`true`/`yes`/`on` enable it); the agent logs a warning.

### Known limitation (1.17.2)

If an update passes its health check but storage fails so completely that neither the result nor the
witness can be saved, the restart counter can later roll that healthy update back once storage
recovers. This only ever reverts to the previous, already-trusted signed release. A redesign that
removes the case is planned.

## Fail-closed by default

If **no `release-signers` file is present**, an update **cannot be verified and is refused**. This is
deliberate: an unsigned remote must not be able to replace a root daemon. Two consequences:

- **Set up signing (below) so fleet auto-update keeps working.** Until a signed release ships the
  `release-signers` file, agents running this code will refuse mesh-pushed updates.
- There is a documented escape hatch for an **air-gapped / manually-mirrored** deployment that cannot
  carry a signer file: start the agent with `--allow-unverified-update` (or set
  `SCOUTER_ALLOW_UNVERIFIED_UPDATE=1`). Only use it for a source you fully trust; it restores the old
  "trust the remote" behavior. Only an explicit `1`/`true`/`yes`/`on` enables it — `0`, `false` or an
  empty value leave verification **on**.

## One-time setup (maintainer)

### 1. Create a release signing key

Use a dedicated SSH key, kept off CI logs and ideally in hardware or a secrets manager:

```bash
ssh-keygen -t ed25519 -C "scouter-release" -f scouter-release-ed25519
```

### 2. Ship the pinned public key as `release-signers`

Add a file named **`release-signers`** at the repo root (next to `agent.py`). It is an SSH
*allowed-signers* file — one principal per line:

```text
lonnie.best@bestcyber.co ssh-ed25519 AAAAC3NzaC1lZDI1... scouter-release
```

**The principal (first field) MUST be the email your release commits are committed with.**
`git verify-commit` looks the signing key up under the *committer email*, so a label there
(`scouter-release`) verifies only if that is literally the committer email — it isn't, and the check
fails closed. Confirm the email with `git log -1 --pretty=%ce` and use exactly that. The trailing word
is a free-form comment and is ignored.

Commit it. Because it lives in the signed tree, a later release can't swap the key without a commit
signed by the **current** key.

> The Mac agent resolves `release-signers` next to the root `agent.py`; the Linux agent resolves it next
> to `linux/agent.py`. Ship the file in **both** places — `release-signers` at the repo root **and**
> `linux/release-signers` — so whichever layout a host is deployed in carries the signer beside its
> agent. Both copies are identical and both sit inside the signed tree.

### 3. Sign release commits

Configure git to sign with the release key and point verification at the allowed-signers file:

```bash
git config gpg.format ssh
git config user.signingkey ~/.ssh/scouter_release.pub   # the PUBLIC key; the private half signs via ssh-agent
git config gpg.ssh.allowedSignersFile "$(pwd)/release-signers"
git config commit.gpgsign true
git config tag.gpgsign true
```

Load the key once per session so signing is non-interactive (macOS caches the passphrase in the
keychain):

```bash
ssh-add --apple-use-keychain ~/.ssh/scouter_release
```

Then sign the release commit (and tag):

```bash
git commit -S ...            # or: git commit --amend -S --no-edit
git tag -s mac-v1.18.0 -m "Scouter 1.18.0"
git verify-commit HEAD       # should print a Good signature line and exit 0
```

In CI, import the key into the agent's SSH agent (or use `git config` with a file path) and sign the
release commit on the release branch. Keep this separate from the cosign / SLSA signing already in CI —
that signs *published artifacts*; this signs the *git commit* the agents fast-forward to.

### 4. Verify the round-trip

On a test checkout at the signed commit:

```bash
git -c gpg.format=ssh -c gpg.ssh.allowedSignersFile=release-signers verify-commit HEAD && echo VERIFIED
```

Once that prints `VERIFIED`, fleet `update` commands apply only signed releases, and a broken one rolls
itself back. The agents run the same check themselves; you can reproduce it exactly with:

```bash
python3 -c "import agent, os; d=os.getcwd(); print(agent._release_verify_commit(d, 'HEAD', os.path.join(d, 'release-signers')))"
```

### Never merge with GitHub's merge button

Agents only fast-forward to a commit signed with the release key. GitHub's **Merge**, **Squash** and
**Rebase** buttons all create a *new* commit signed with GitHub's own key, not the release key, so
agents would correctly refuse it and the fleet would stop updating. This includes Dependabot PRs. Instead,
bring the change into a signed commit locally, let CI pass on it, and fast-forward `main` to that exact
commit. GitHub marks the PR as merged on its own when its head commit lands on `main`.

## Publishing a release (maintainer)

1. Sign the release commit and both tags (step 3 above), then push `main` and the tags.
2. The `mac-v<ver>` tag starts **Release provenance + signing**. It builds the source tarball, signs it,
   verifies the signature against the tarball, and attaches everything to a **draft** release.
3. When that run is green, add the notes and publish the draft:

   ```bash
   gh release edit mac-v1.18.0 --title "Scouter 1.18.0" --notes-file notes.md --draft=false --latest
   ```

Nothing is attached after publishing, so this works with GitHub's immutable releases. To test signing
without creating a release, run the workflow by hand on an existing `mac-v` tag (1.17.3 or later, the
first to contain it): it signs and verifies, and keeps the files as a workflow artifact.

## Verifying a downloaded release

Releases from 1.17.3 on carry the source tarball, its SHA-256 checksum, and a Sigstore bundle
(`.sigstore.json`) made by this repository's release workflow. To check a download (needs
[cosign](https://docs.sigstore.dev/cosign/system_config/installation/) 2.4 or later):

```bash
TAG=mac-v1.17.3
F=scouter-agent-$TAG.tar.gz
shasum -a 256 -c "$F.sha256"
cosign verify-blob --new-bundle-format --bundle "$F.sigstore.json" \
  --certificate-identity "https://github.com/superdedooperboy/Scouter-Agent/.github/workflows/release-provenance.yml@refs/tags/$TAG" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "$F"
```

`Verified OK` means the file is exactly what this repository's release workflow built from that tag.
GitHub also keeps a build-provenance attestation for the tarball: `gh attestation verify "$F" --repo
superdedooperboy/Scouter-Agent`. Releases before 1.17.3 carry a `.cosign.bundle` in cosign's older format
instead.

## Rotating the key

Add the new public key line to `release-signers` **and** keep the old one until every agent has updated
past the rotation; sign the rotating commit with the **old** key so deployed agents accept it, then
drop the old line in a later signed release.
