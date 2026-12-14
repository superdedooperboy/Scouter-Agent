"""Signed-release update path + staged rollback (code-review finding #3).

A fleet-pushed update used to be a bare `git pull --ff-only` + re-exec. Now the agent (1) refuses to
apply a pulled commit that isn't signed by a PINNED release key, and (2) applies it as a staged change
that rolls back automatically if the new version can't come up cleanly. These pin that logic without a
real git repo by stubbing the `run()` helper where the crypto / reset happens.
"""
import errno
import json
import os
import stat
import tempfile
import time
import unittest

import agent


class _Run:
    """Swap in for agent.run; a STATEFUL git: `reset --hard X` moves HEAD to X only when it succeeds, so a
    rollback is judged on what git actually did (round 3), not on an assumed success."""
    def __init__(self, verify_rc=0, reset_rc=0, head="NEWSHA"):
        self.verify_rc, self.reset_rc, self.head = verify_rc, reset_rc, head
        self.calls = []

    def __call__(self, cmd, **kw):
        self.calls.append(cmd)
        if "verify-commit" in cmd:
            return (self.verify_rc, "", "ok" if self.verify_rc == 0 else "bad")
        if "reset" in cmd:
            if self.reset_rc == 0:
                self.head = cmd[-1]
            return (self.reset_rc, "", "" if self.reset_rc == 0 else "fatal: could not reset")
        if "rev-parse" in cmd and "HEAD" in cmd:
            return (0, self.head, "")
        return (0, "", "")


class ReleaseVerifyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self._orig_run = agent.run

    def tearDown(self):
        agent.run = self._orig_run

    def test_no_signer_file_fails_closed(self):
        agent.run = _Run(verify_rc=0)
        ok, detail = agent.release_verify_head(self.tmp, allow_unverified=False)
        self.assertFalse(ok)                                 # unverifiable → refuse by default
        self.assertIn("pinned release signer", detail)

    def test_no_signer_file_allowed_with_optin(self):
        agent.run = _Run(verify_rc=0)
        ok, _ = agent.release_verify_head(self.tmp, allow_unverified=True)
        self.assertTrue(ok)                                  # explicit escape hatch

    def test_signed_commit_passes(self):
        with open(os.path.join(self.tmp, agent.RELEASE_SIGNERS_FILE), "w") as _f:
            _f.write("signer ssh-ed25519 AAAA...\n")
        agent.run = _Run(verify_rc=0)
        ok, detail = agent.release_verify_head(self.tmp)
        self.assertTrue(ok)
        self.assertIn("verified", detail)

    def test_unsigned_commit_rejected(self):
        with open(os.path.join(self.tmp, agent.RELEASE_SIGNERS_FILE), "w") as _f:
            _f.write("signer ssh-ed25519 AAAA...\n")
        agent.run = _Run(verify_rc=1)                        # git verify-commit non-zero
        ok, detail = agent.release_verify_head(self.tmp)
        self.assertFalse(ok)
        self.assertIn("not signed by a pinned release key", detail)


class StagedRollbackTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self._orig_run = agent.run
        self._orig = {k: getattr(agent, k) for k in
                      ("_write_stage_record", "staged_update_clear", "_write_health_witness")}
        self._orig_fsync_dir = agent._fsync_dir
        agent._STAGE_VERIFIED.clear()

    def tearDown(self):
        agent.run = self._orig_run
        for k, v in self._orig.items():
            setattr(agent, k, v)
        agent._clear_health_witness(self.tmp)          # never leave a witness in the shared temp dir
        agent._fsync_dir = self._orig_fsync_dir
        agent._STAGE_VERIFIED.clear()

    def _marker(self):
        with open(agent._update_stage_path(self.tmp)) as f:
            return json.load(f)

    def test_begin_writes_marker(self):
        agent.staged_update_begin(self.tmp, "PREV", "NEW", "9.9.9")
        m = self._marker()
        self.assertEqual((m["prev_sha"], m["new_sha"], m["boots"]), ("PREV", "NEW", 0))

    def test_mark_healthy_commits(self):
        agent.run = _RunSha(head="NEW")                          # publication re-checks HEAD (round 9)
        agent.staged_update_begin(self.tmp, "PREV", "NEW", None)
        agent.staged_update_mark_healthy(self.tmp)
        self.assertEqual(agent.staged_update_state(self.tmp)["state"], "healthy")   # terminal outcome retained (round 5)
        self.assertEqual(agent.staged_update_confirm_or_rollback(self.tmp)["action"], "confirmed")  # no probation

    def test_boots_accumulate_then_rollback(self):
        agent.run = _Run(reset_rc=0)
        agent.staged_update_begin(self.tmp, "PREVSHA", "NEWSHA", None)
        # Each boot without confirming increments the counter; it stays "watching" until the cap.
        for _ in range(agent.UPDATE_MAX_BOOTS):
            r = agent.staged_update_confirm_or_rollback(self.tmp)
            self.assertEqual(r["action"], "watching")
        # The next boot exceeds the cap → roll back to prev_sha and clear the marker.
        r = agent.staged_update_confirm_or_rollback(self.tmp)
        self.assertEqual(r["action"], "rolled_back")
        self.assertTrue(r["ok"])
        self.assertEqual(r["prev_sha"], "PREVSHA")
        self.assertEqual(agent.staged_update_state(self.tmp)["state"], "rolled_back")   # completed rollback kept as a note (round 4)
        self.assertTrue(any("reset" in c and "PREVSHA" in c for c in agent.run.calls))

    def test_healthy_before_cap_prevents_rollback(self):
        agent.run = _RunSha(head="NEW")                          # publication re-checks HEAD (round 9)
        agent.staged_update_begin(self.tmp, "PREV", "NEW", None)
        agent.staged_update_confirm_or_rollback(self.tmp)   # boot 1, watching
        agent.staged_update_mark_healthy(self.tmp)           # came up clean → commit
        self.assertEqual(agent.staged_update_confirm_or_rollback(self.tmp)["action"], "confirmed")  # never re-probated

    # --- rollback-record atomicity + bounded health probation (finding #3 re-review) ---
    def test_begin_is_atomic_and_returns_true(self):
        self.assertTrue(agent.staged_update_begin(self.tmp, "PREV", "NEW", None))
        self.assertTrue(os.path.exists(agent._update_stage_path(self.tmp)))

    def test_begin_returns_false_when_unwritable(self):
        # begin() that cannot DURABLY persist the marker returns False so the caller refuses to activate
        # the update — the write failure is surfaced, not silently swallowed.
        bad = os.path.join(self.tmp, "does-not-exist")     # not a directory → mkstemp(dir=bad) fails
        self.assertFalse(agent.staged_update_begin(bad, "PREV", "NEW", None))

    def test_clear_removes_marker(self):
        agent.staged_update_begin(self.tmp, "PREV", "NEW", None)
        agent.staged_update_clear(self.tmp)
        self.assertFalse(os.path.exists(agent._update_stage_path(self.tmp)))

    def test_force_rollback_resets_and_reexecs(self):
        agent.run = _RunSha(head="NEWSHA")
        agent.staged_update_begin(self.tmp, "PREVSHA", "NEWSHA", None)
        hit = []
        self.assertTrue(agent.staged_update_force_rollback(self.tmp, reexec_cb=lambda: hit.append(1))["ok"])
        self.assertEqual(agent.staged_update_state(self.tmp)["state"], "rolled_back")   # completed rollback kept as a note (round 4)
        self.assertTrue(any("reset" in c and "PREVSHA" in c for c in agent.run.calls))
        self.assertEqual(hit, [1])                                                   # re-exec into restored code

    def test_health_watch_confirms_on_first_healthy(self):
        agent.run = _RunSha(head="NEWSHA")
        agent.staged_update_begin(self.tmp, "PREVSHA", "NEWSHA", None)
        agent.staged_update_health_watch(self.tmp, "NEWSHA", health_ok=lambda: True,
                                         probes=1, interval=0)
        self.assertEqual(agent.staged_update_state(self.tmp)["state"], "healthy")   # terminal outcome retained (round 5)

    # --- round 3: a failed rollback must never look like success; one probe per attempt ---
    def test_failed_reset_keeps_record_and_does_not_reexec(self):
        agent.run = _RunSha(head="NEWSHA", reset_rc=1)          # git reset fails
        agent.staged_update_begin(self.tmp, "PREVSHA", "NEWSHA", None)
        hit = []
        res = agent.staged_update_force_rollback(self.tmp, reexec_cb=lambda: hit.append(1))
        self.assertFalse(res["ok"])                              # reported as a failure
        self.assertIn("reset failed", res["detail"])
        self.assertTrue(os.path.exists(agent._update_stage_path(self.tmp)))   # recovery record KEPT
        self.assertEqual(hit, [])                                # never re-exec as if it had worked
        st = agent.staged_update_state(self.tmp)
        self.assertEqual(st["state"], "rollback_failed")         # surfaced for health / the fleet view
        self.assertEqual(st["rollback_attempts"], 1)

    def test_reset_ok_but_head_unchanged_is_a_failure(self):
        class _StuckHead(_RunSha):
            def __call__(self, cmd, **kw):
                if "reset" in cmd:
                    self.calls.append(cmd)
                    return (0, "", "")                           # git claims success but HEAD never moves
                return super().__call__(cmd, **kw)
        agent.run = _StuckHead(head="NEWSHA")
        agent.staged_update_begin(self.tmp, "PREVSHA", "NEWSHA", None)
        res = agent.staged_update_force_rollback(self.tmp)
        self.assertFalse(res["ok"])
        self.assertTrue(os.path.exists(agent._update_stage_path(self.tmp)))

    def test_boot_rollback_failure_is_reported_and_retried(self):
        agent.run = _Run(reset_rc=1)
        agent.staged_update_begin(self.tmp, "PREVSHA", "NEWSHA", None)
        for _ in range(agent.UPDATE_MAX_BOOTS):
            agent.staged_update_confirm_or_rollback(self.tmp)
        r = agent.staged_update_confirm_or_rollback(self.tmp)
        self.assertEqual(r["action"], "rollback_failed")         # not "rolled_back"
        self.assertTrue(os.path.exists(agent._update_stage_path(self.tmp)))
        agent.run.reset_rc = 0                                   # the fault clears…
        r = agent.staged_update_confirm_or_rollback(self.tmp)    # …next boot retries the restore
        self.assertEqual(r["action"], "rolled_back")
        self.assertEqual(agent.staged_update_state(self.tmp)["state"], "rolled_back")   # completed rollback kept as a note (round 4)

    def test_healthy_probe_is_not_reprobed(self):
        # A healthy probe followed by a transient miss must still confirm: the update is judged on ONE
        # probe per attempt, not re-probed inside the confirm step (round 3).
        agent.run = _RunSha(head="NEWSHA")
        agent.staged_update_begin(self.tmp, "PREVSHA", "NEWSHA", None)
        answers = iter([True, False, False, False])
        calls = []
        def probe():
            calls.append(1)
            return next(answers)
        res = agent.staged_update_health_watch(self.tmp, "NEWSHA", health_ok=probe, probes=3, interval=0)
        self.assertEqual(res["action"], "confirmed")
        self.assertEqual(len(calls), 1)                          # exactly one probe for the attempt
        self.assertEqual(agent.staged_update_state(self.tmp)["state"], "healthy")   # terminal outcome retained (round 5)

    def test_health_watch_never_healthy_with_failed_reset_keeps_record(self):
        agent.run = _RunSha(head="NEWSHA", reset_rc=1)
        agent.staged_update_begin(self.tmp, "PREVSHA", "NEWSHA", None)
        hit = []
        res = agent.staged_update_health_watch(self.tmp, "NEWSHA", health_ok=lambda: False,
                                               probes=2, interval=0, reexec_cb=lambda: hit.append(1))
        self.assertEqual(res["action"], "rollback_failed")
        self.assertTrue(os.path.exists(agent._update_stage_path(self.tmp)))
        self.assertEqual(hit, [])

    # --- round 4: startup honors recorded recovery states before counting boots ---
    def test_healthy_but_marker_stuck_is_never_rolled_back(self):
        # Auditor's repro: a healthy probe, marker removal fails, then many restarts. The confirmation is
        # recorded as state "healthy", so startup finalizes it and never counts a boot or resets.
        agent.run = _RunSha(head="NEWSHA")
        agent.staged_update_begin(self.tmp, "PREVSHA", "NEWSHA", None)
        orig_clear = agent.staged_update_clear
        try:
            agent.staged_update_clear = lambda d: False          # marker removal keeps failing
            res = agent.staged_update_health_watch(self.tmp, "NEWSHA", health_ok=lambda: True,
                                                   probes=1, interval=0)
            self.assertEqual(res["action"], "confirmed")         # the confirmation itself is durable
            for _ in range(agent.UPDATE_MAX_BOOTS + 3):
                r = agent.staged_update_confirm_or_rollback(self.tmp)
                self.assertEqual(r["action"], "confirmed")       # finalized, never "watching"
        finally:
            agent.staged_update_clear = orig_clear
        self.assertFalse(any("reset" in c for c in agent.run.calls))   # the healthy update was never reset
        self.assertEqual(agent.staged_update_state(self.tmp)["state"], "healthy")

    def test_rollback_failed_retries_restore_below_boot_limit(self):
        # Auditor's repro: an active rollback_failed record below the boot limit must retry the RESTORE
        # on the next start — not re-enter probation where the candidate could be confirmed.
        agent.run = _RunSha(head="NEWSHA", reset_rc=1)
        agent.staged_update_begin(self.tmp, "PREVSHA", "NEWSHA", None)
        agent.staged_update_force_rollback(self.tmp)            # fails → rollback_failed, boots still 0
        self.assertEqual(agent.staged_update_state(self.tmp)["boots"], 0)
        agent.run.reset_rc = 0
        r = agent.staged_update_confirm_or_rollback(self.tmp)
        self.assertEqual(r["action"], "rolled_back")             # restore retried at once
        self.assertEqual(agent.run.head, "PREVSHA")

    def test_rollback_failed_never_starts_probation(self):
        agent.run = _RunSha(head="NEWSHA", reset_rc=1)
        agent.staged_update_begin(self.tmp, "PREVSHA", "NEWSHA", None)
        agent.staged_update_force_rollback(self.tmp)
        for _ in range(3):
            r = agent.staged_update_confirm_or_rollback(self.tmp)
            self.assertEqual(r["action"], "rollback_failed")     # retried each start, never "watching"
        self.assertEqual(agent.staged_update_state(self.tmp)["rollback_attempts"], 4)

    def test_completed_rollback_is_kept_as_a_note(self):
        agent.run = _RunSha(head="NEWSHA")
        agent.staged_update_begin(self.tmp, "PREVSHA", "NEWSHA", None)
        self.assertTrue(agent.staged_update_force_rollback(self.tmp)["ok"])
        st = agent.staged_update_state(self.tmp)
        self.assertEqual((st["state"], st["new_sha"]), ("rolled_back", "NEWSHA"))   # reported to the fleet
        r = agent.staged_update_confirm_or_rollback(self.tmp)
        self.assertEqual(r["action"], "rolled_back_earlier")     # no probation, no boot counting
        self.assertEqual(agent.staged_update_state(self.tmp)["boots"], 0)
        agent.staged_update_begin(self.tmp, "PREVSHA", "NEW2", None)   # the next update replaces it
        self.assertEqual(agent.staged_update_state(self.tmp)["state"], "probation")

    # --- round 5: terminal outcomes are retained as command-keyed evidence ---
    def test_record_carries_command_id_and_full_commit(self):
        full = "f" * 40
        agent.staged_update_begin(self.tmp, "PREVSHA", full, None, command_id="cmd-42")
        st = agent.staged_update_state(self.tmp)
        self.assertEqual((st["command_id"], st["new_sha"], st["state"]), ("cmd-42", full, "probation"))

    def test_confirmed_update_keeps_its_evidence(self):
        agent.run = _RunSha(head="NEWSHA")
        agent.staged_update_begin(self.tmp, "PREVSHA", "NEWSHA", None, command_id="cmd-7")
        agent.staged_update_health_watch(self.tmp, "NEWSHA", health_ok=lambda: True, probes=1, interval=0)
        st = agent.staged_update_state(self.tmp)                 # NOT deleted: the Mesh needs it
        self.assertEqual((st["state"], st["command_id"], st["new_sha"]), ("healthy", "cmd-7", "NEWSHA"))

    def test_healthy_write_failure_falls_back_safely(self):
        agent.run = _RunSha(head="NEWSHA")                       # publication re-checks HEAD (round 9)
        agent.staged_update_begin(self.tmp, "PREVSHA", "NEWSHA", None)
        orig = agent._write_stage_record
        try:
            agent._write_stage_record = lambda d, rec: False     # can't publish the outcome…
            self.assertEqual(agent.staged_update_mark_healthy(self.tmp), "protected")
        finally:
            agent._write_stage_record = orig
        # …so it is PROTECTED, not published (round 7): a witness outside the checkout keeps it from being
        # rolled back, and the record is KEPT so the outcome can still be published later.
        self.assertEqual(agent.staged_update_state(self.tmp)["state"], "protected")   # visible as unpublished
        self.assertIsNotNone(agent._read_health_witness(self.tmp))

    def test_unwritable_rollback_note_keeps_prior_record(self):
        # Auditor (round 5): after a SUCCESSFUL reset, a failed write of the rolled_back note must not
        # delete the prior record — that would erase the evidence separating recovery from an upgrade.
        agent.run = _RunSha(head="NEWSHA")
        agent.staged_update_begin(self.tmp, "PREVSHA", "NEWSHA", None, command_id="cmd-9")
        orig = agent._write_stage_record
        try:
            # Only the rolled_back NOTE fails; the rollback decision itself is persisted first (round 11).
            agent._write_stage_record = lambda d, rec: False if rec.get("state") == "rolled_back" else orig(d, rec)
            self.assertTrue(agent.staged_update_force_rollback(self.tmp)["ok"])   # git restored prev
        finally:
            agent._write_stage_record = orig
        st = agent.staged_update_state(self.tmp)
        self.assertEqual((st["state"], st["command_id"]), ("rolling_back", "cmd-9"))   # prior record kept
        # Next start: HEAD is already prev → the outcome is recorded instead of probating the old code.
        r = agent.staged_update_confirm_or_rollback(self.tmp)
        self.assertEqual(r["action"], "rolled_back_earlier")
        st = agent.staged_update_state(self.tmp)
        self.assertEqual((st["state"], st["command_id"]), ("rolled_back", "cmd-9"))

    # --- round 6: a healthy decision survives total failure to record it; ownership is checked ---
    def test_outcome_and_marker_removal_both_fail_never_rolls_back(self):
        # Auditor's repro: saving the outcome AND removing the marker both fail (boot-count writes still
        # work). The healthy decision is preserved in a witness outside the checkout, so later startups
        # confirm instead of exhausting the boot budget and rolling back.
        agent.run = _RunSha(head="NEWSHA")
        agent.staged_update_begin(self.tmp, "PREVSHA", "NEWSHA", None, command_id="cmd-h")
        real_write = self._orig["_write_stage_record"]
        agent._write_stage_record = lambda d, rec: False if rec.get("state") == "healthy" else real_write(d, rec)
        agent.staged_update_clear = lambda d: False
        res = agent.staged_update_health_watch(self.tmp, "NEWSHA", health_ok=lambda: True,
                                               probes=1, interval=0, command_id="cmd-h")
        self.assertEqual(res["action"], "healthy_protected")           # protected, NOT reported published
        self.assertEqual(agent.staged_update_state(self.tmp)["state"], "protected")   # visible, not published
        for _ in range(agent.UPDATE_MAX_BOOTS + 3):
            r = agent.staged_update_confirm_or_rollback(self.tmp)
            self.assertEqual(r["action"], "protected")                 # never "watching", never rolled back,
            #                                                            and never "confirmed" while unpublished
        self.assertFalse(any("reset" in c for c in agent.run.calls))
        agent._write_stage_record = real_write                          # I/O recovers
        agent.staged_update_confirm_or_rollback(self.tmp)
        self.assertEqual(agent.staged_update_state(self.tmp)["state"], "healthy")   # outcome finally recorded
        self.assertIsNone(agent._read_health_witness(self.tmp))         # witness retired

    def test_no_write_works_at_all_never_rolls_back(self):
        # If NOTHING can be written, the boot counter can't advance either — so still no rollback.
        agent.run = _RunSha(head="NEWSHA")
        agent.staged_update_begin(self.tmp, "PREVSHA", "NEWSHA", None, command_id="cmd-x")
        agent._write_stage_record = lambda d, rec: False
        agent.staged_update_clear = lambda d: False
        agent._write_health_witness = lambda d, st, **kw: False
        res = agent.staged_update_health_watch(self.tmp, "NEWSHA", health_ok=lambda: True, probes=1,
                                               interval=0, command_id="cmd-x", record_retries=2)
        self.assertEqual(res["action"], "healthy_unconfirmed")
        for _ in range(agent.UPDATE_MAX_BOOTS + 3):
            agent.staged_update_confirm_or_rollback(self.tmp)
        self.assertFalse(any("reset" in c for c in agent.run.calls))

    def test_planted_witness_is_ignored(self):
        agent.staged_update_begin(self.tmp, "PREVSHA", "NEWSHA", None, command_id="cmd-p")
        with open(agent._health_witness_path(self.tmp), "w") as f:
            json.dump({"checkout": os.path.abspath(self.tmp), "new_sha": "NEWSHA", "command_id": "cmd-p"}, f)
        os.chmod(agent._health_witness_path(self.tmp), 0o666)           # writable by anyone → not trusted
        self.assertIsNone(agent._read_health_witness(self.tmp))

    def test_watcher_never_acts_on_another_updates_record(self):
        agent.run = _RunSha(head="NEWSHA")
        agent.staged_update_begin(self.tmp, "PREVSHA", "NEWSHA", None, command_id="cmd-B")
        res = agent.staged_update_health_watch(self.tmp, "NEWSHA", health_ok=lambda: False,
                                               probes=2, interval=0, command_id="cmd-A")
        self.assertEqual(res["action"], "superseded")
        self.assertFalse(any("reset" in c for c in agent.run.calls))    # never rolled back cmd-B's update
        self.assertEqual(agent.staged_update_state(self.tmp)["command_id"], "cmd-B")

    def test_rollback_requires_ownership_and_never_undoes_a_confirmed_update(self):
        agent.run = _RunSha(head="NEWSHA")
        agent.staged_update_begin(self.tmp, "PREVSHA", "NEWSHA", None, command_id="cmd-B")
        res = agent.staged_update_force_rollback(self.tmp, command_id="cmd-A")
        self.assertFalse(res["ok"])
        self.assertIn("superseded", res["detail"])
        agent.staged_update_mark_healthy(self.tmp, "NEWSHA", None, command_id="cmd-B")
        res = agent.staged_update_force_rollback(self.tmp, command_id="cmd-B")
        self.assertFalse(res["ok"])
        self.assertIn("already confirmed healthy", res["detail"])
        self.assertFalse(any("reset" in c for c in agent.run.calls))

    def test_mark_healthy_refuses_another_updates_record(self):
        agent.run = _RunSha(head="NEWSHA")
        agent.staged_update_begin(self.tmp, "PREVSHA", "NEWSHA", None, command_id="cmd-B")
        self.assertFalse(agent.staged_update_mark_healthy(self.tmp, "NEWSHA", None, command_id="cmd-A"))
        self.assertEqual(agent.staged_update_state(self.tmp)["state"], "probation")

    # --- round 7: durable state before an automatic rollback; protection is not publication ---
    def _at_boot_limit(self, cmd):
        agent.staged_update_begin(self.tmp, "PREVSHA", "NEWSHA", None, command_id=cmd)
        st = agent._read_stage_record(self.tmp)
        st["boots"] = agent.UPDATE_MAX_BOOTS                        # saved count already AT the limit
        agent._write_stage_record(self.tmp, st)

    def test_at_boot_limit_with_storage_failing_never_rolls_back(self):
        # Auditor's repro (round 7): saved count already at the limit; outcome write, marker removal and
        # witness write all fail. Startup must not roll back on an increment it could not persist.
        agent.run = _RunSha(head="NEWSHA")
        self._at_boot_limit("cmd-L")
        agent._write_stage_record = lambda d, rec: False
        agent.staged_update_clear = lambda d: False
        agent._write_health_witness = lambda d, st, **kw: False
        res = agent.staged_update_health_watch(self.tmp, "NEWSHA", health_ok=lambda: True, probes=1,
                                               interval=0, command_id="cmd-L", record_retries=2)
        self.assertEqual(res["action"], "healthy_unconfirmed")
        r = agent.staged_update_confirm_or_rollback(self.tmp)
        self.assertEqual(r["action"], "watching")                      # NOT rolled back
        self.assertIn("rollback_deferred", r)
        self.assertFalse(any("reset" in c for c in agent.run.calls))

    def test_at_boot_limit_with_durable_state_still_rolls_back(self):
        # The boundary itself still works: a durable increment past the limit with no healthy decision
        # rolls back as before.
        agent.run = _RunSha(head="NEWSHA")
        self._at_boot_limit("cmd-L")
        r = agent.staged_update_confirm_or_rollback(self.tmp)
        self.assertEqual(r["action"], "rolled_back")
        self.assertEqual(agent.run.head, "PREVSHA")

    def test_protected_outcome_keeps_retrying_until_published(self):
        # Auditor's repro (round 7): the witness saves but the checkout write and marker removal fail.
        # That is protection, not publication — the watcher keeps retrying and publishes once I/O recovers.
        agent.run = _RunSha(head="NEWSHA")
        agent.staged_update_begin(self.tmp, "PREVSHA", "NEWSHA", None, command_id="cmd-R")
        real_write = self._orig["_write_stage_record"]
        attempts = {"n": 0}

        def flaky(d, rec):
            if rec.get("state") == "healthy":
                attempts["n"] += 1
                if attempts["n"] < 4:
                    return False                                       # first three publications fail
            return real_write(d, rec)
        agent._write_stage_record = flaky
        agent.staged_update_clear = lambda d: False
        res = agent.staged_update_health_watch(self.tmp, "NEWSHA", health_ok=lambda: True, probes=1,
                                               interval=0, command_id="cmd-R", record_retries=10)
        self.assertEqual(res["action"], "confirmed")                   # only once actually PUBLISHED
        self.assertEqual(attempts["n"], 4)                             # it kept retrying after the witness
        st = agent.staged_update_state(self.tmp)
        self.assertEqual((st["state"], st["command_id"]), ("healthy", "cmd-R"))
        self.assertIsNone(agent._read_health_witness(self.tmp))        # witness retired on publication

    def test_never_published_reports_protected_not_confirmed(self):
        agent.run = _RunSha(head="NEWSHA")
        agent.staged_update_begin(self.tmp, "PREVSHA", "NEWSHA", None, command_id="cmd-P")
        real_write = self._orig["_write_stage_record"]
        agent._write_stage_record = lambda d, rec: False if rec.get("state") == "healthy" else real_write(d, rec)
        agent.staged_update_clear = lambda d: False
        res = agent.staged_update_health_watch(self.tmp, "NEWSHA", health_ok=lambda: True, probes=1,
                                               interval=0, command_id="cmd-P", record_retries=3)
        self.assertEqual(res["action"], "healthy_protected")
        self.assertEqual(agent.staged_update_state(self.tmp)["state"], "protected")   # honest: not published

    def test_startup_is_busy_while_another_process_holds_the_checkout_lock(self):
        agent.staged_update_begin(self.tmp, "PREVSHA", "NEWSHA", None, command_id="cmd-Z")
        orig_wait = agent.UPDATE_STARTUP_LOCK_SECS
        agent.UPDATE_STARTUP_LOCK_SECS = 0.2                            # don't make the suite wait 30 s
        try:
            with _HeldByAnotherProcess(self.tmp):
                r = agent.staged_update_confirm_or_rollback(self.tmp)
        finally:
            agent.UPDATE_STARTUP_LOCK_SECS = orig_wait
        self.assertEqual(r["action"], "busy")
        self.assertEqual(agent.staged_update_state(self.tmp)["boots"], 0)   # nothing counted

    # --- round 8 ---
    def _probation_with_witness(self, cmd="cmd-W"):
        agent.staged_update_begin(self.tmp, "PREVSHA", "NEWSHA", None, command_id=cmd)
        self.assertTrue(agent._write_health_witness(self.tmp, agent._read_stage_record(self.tmp), locked=True))

    def test_active_rollback_respects_a_health_witness(self):
        # P1 repro: the record still says probation, but a witness shows the update was decided healthy.
        # A second process's active rollback must not reach git reset.
        agent.run = _RunSha(head="NEWSHA")
        self._probation_with_witness()
        res = agent.staged_update_force_rollback(self.tmp, command_id="cmd-W")
        self.assertFalse(res["ok"])
        self.assertIn("health witness", res["detail"])
        self.assertFalse(any("reset" in c for c in agent.run.calls))
        self.assertEqual(agent.staged_update_state(self.tmp)["state"], "healthy")   # published instead

    def test_active_rollback_respects_witness_even_when_publication_fails(self):
        agent.run = _RunSha(head="NEWSHA")
        self._probation_with_witness()
        real_write = self._orig["_write_stage_record"]
        agent._write_stage_record = lambda d, rec: False if rec.get("state") == "healthy" else real_write(d, rec)
        res = agent.staged_update_force_rollback(self.tmp, command_id="cmd-W")
        self.assertFalse(res["ok"])
        self.assertFalse(any("reset" in c for c in agent.run.calls))
        self.assertEqual(agent.staged_update_state(self.tmp)["state"], "protected")

    def test_failed_rollback_retry_respects_a_health_witness(self):
        agent.run = _RunSha(head="NEWSHA")
        self._probation_with_witness()
        # The witness was recorded BEFORE the rollback was decided (and failed) — the real path stamps
        # the decision revision, so this earlier healthy decision is still honored (round 10).
        agent._record_rollback_failure(self.tmp, agent._read_stage_record(self.tmp), "git reset failed")
        r = agent.staged_update_confirm_or_rollback(self.tmp)
        self.assertEqual(r["action"], "confirmed")
        self.assertFalse(any("reset" in c for c in agent.run.calls))

    def test_startup_reports_protected_when_publication_fails(self):
        # P2 repro: a matching witness, but saving the healthy record fails → "protected", not "confirmed".
        agent.run = _RunSha(head="NEWSHA")
        self._probation_with_witness()
        real_write = self._orig["_write_stage_record"]
        agent._write_stage_record = lambda d, rec: False if rec.get("state") == "healthy" else real_write(d, rec)
        r = agent.staged_update_confirm_or_rollback(self.tmp)
        self.assertEqual((r["action"], r["command_id"], r["new_sha"]), ("protected", "cmd-W", "NEWSHA"))

    def test_publication_only_retry_publishes_once_storage_recovers(self):
        agent.run = _RunSha(head="NEWSHA")
        self._probation_with_witness()
        real_write = self._orig["_write_stage_record"]
        n = {"healthy_writes": 0}

        def flaky(d, rec):
            if rec.get("state") == "healthy":
                n["healthy_writes"] += 1
                if n["healthy_writes"] < 3:
                    return False
            return real_write(d, rec)
        agent._write_stage_record = flaky
        res = agent.staged_update_publish_retry(self.tmp, "NEWSHA", command_id="cmd-W", interval=0,
                                                max_interval=0, horizon=60)
        self.assertEqual(res["action"], "confirmed")
        self.assertEqual(agent.staged_update_state(self.tmp)["state"], "healthy")
        self.assertFalse(any("reset" in c for c in agent.run.calls))       # publication only — no rollback

    def test_publication_only_retry_gives_up_protected_not_confirmed(self):
        self._probation_with_witness()
        real_write = self._orig["_write_stage_record"]
        agent._write_stage_record = lambda d, rec: False if rec.get("state") == "healthy" else real_write(d, rec)
        res = agent.staged_update_publish_retry(self.tmp, "NEWSHA", command_id="cmd-W", interval=0,
                                                max_interval=0, horizon=0)
        self.assertEqual(res["action"], "protected")

    def test_watcher_hands_off_to_publication_retry(self):
        agent.run = _RunSha(head="NEWSHA")
        agent.staged_update_begin(self.tmp, "PREVSHA", "NEWSHA", None, command_id="cmd-H")
        real_write = self._orig["_write_stage_record"]
        n = {"k": 0}

        def flaky(d, rec):
            if rec.get("state") == "healthy":
                n["k"] += 1
                if n["k"] <= 3:
                    return False                                   # the watcher's own attempts all fail
            return real_write(d, rec)
        agent._write_stage_record = flaky
        orig_retry = agent.staged_update_publish_retry
        agent.staged_update_publish_retry = lambda d, sha, command_id=None, **kw: orig_retry(
            d, sha, command_id=command_id, interval=0, max_interval=0, horizon=60, **kw)
        try:
            res = agent.staged_update_watch_then_publish(self.tmp, "NEWSHA", lambda: True, None,
                                                         command_id="cmd-H", probes=1, interval=0,
                                                         record_retries=2)
        finally:
            agent.staged_update_publish_retry = orig_retry
        self.assertEqual(res["action"], "confirmed")
        self.assertEqual(agent.staged_update_state(self.tmp)["state"], "healthy")

    def _make_lock_unavailable(self):
        os.makedirs(os.path.join(self.tmp, agent.UPDATE_LOCK_FILE))   # a directory: the lock can't be opened

    def test_startup_changes_nothing_without_the_lock(self):
        # P2 (lock) repro: the lock file can't be opened. Startup must not touch git or the record.
        agent.run = _RunSha(head="NEWSHA")
        agent.staged_update_begin(self.tmp, "PREVSHA", "NEWSHA", None, command_id="cmd-U")
        st = agent._read_stage_record(self.tmp)
        st["boots"] = agent.UPDATE_MAX_BOOTS
        agent._write_stage_record(self.tmp, st)
        self._make_lock_unavailable()
        before = open(agent._update_stage_path(self.tmp)).read()
        r = agent.staged_update_confirm_or_rollback(self.tmp)
        self.assertEqual(r["action"], "lock_unavailable")
        self.assertFalse(any("reset" in c for c in agent.run.calls))
        self.assertEqual(open(agent._update_stage_path(self.tmp)).read(), before)   # record untouched

    def test_active_rollback_changes_nothing_without_the_lock(self):
        agent.run = _RunSha(head="NEWSHA")
        agent.staged_update_begin(self.tmp, "PREVSHA", "NEWSHA", None, command_id="cmd-U")
        self._make_lock_unavailable()
        res = agent.staged_update_force_rollback(self.tmp, command_id="cmd-U")
        self.assertFalse(res["ok"])
        self.assertIn("lock unavailable", res["detail"])
        self.assertFalse(any("reset" in c for c in agent.run.calls))
        self.assertEqual(agent.staged_update_state(self.tmp)["state"], "probation")

    def test_healthy_without_the_lock_only_writes_the_witness(self):
        agent.run = _RunSha(head="NEWSHA")
        agent.staged_update_begin(self.tmp, "PREVSHA", "NEWSHA", None, command_id="cmd-U")
        self._make_lock_unavailable()
        self.assertEqual(agent.staged_update_mark_healthy(self.tmp, "NEWSHA", None, command_id="cmd-U"),
                         "protected")
        self.assertEqual(agent._read_stage_record(self.tmp).get("state", "probation"), "probation")   # record unchanged
        self.assertIsNotNone(agent._read_health_witness(self.tmp))

    # --- round 9 ---
    def _witnessed(self, cmd="cmd-9"):
        agent.staged_update_begin(self.tmp, "PREVSHA", "NEWSHA", None, command_id=cmd)
        self.assertTrue(agent._write_health_witness(self.tmp, agent._read_stage_record(self.tmp), locked=True))

    def test_head_read_failure_never_bypasses_a_witness_in_active_rollback(self):
        # P1 repro: valid witness + transient `git rev-parse HEAD` failure must DEFER, not reset.
        agent.run = _HeadUnreadable()
        self._witnessed()
        res = agent.staged_update_force_rollback(self.tmp, command_id="cmd-9")
        self.assertFalse(res["ok"])
        self.assertIn("HEAD could not be read", res["detail"])
        self.assertFalse(any("reset" in c for c in agent.run.calls))
        self.assertEqual(agent._read_stage_record(self.tmp).get("state", "probation"), "probation")

    def test_head_read_failure_defers_the_watchers_rollback(self):
        agent.run = _HeadUnreadable()
        self._witnessed()
        res = agent.staged_update_force_rollback(self.tmp, expected_sha="NEWSHA", command_id="cmd-9")
        self.assertTrue(res.get("busy"))                               # the watcher maps this to rollback_deferred
        self.assertFalse(any("reset" in c for c in agent.run.calls))

    def test_head_read_failure_at_boot_limit_is_protected_not_counted(self):
        agent.run = _HeadUnreadable()
        self._witnessed()
        st = agent._read_stage_record(self.tmp)
        st["boots"] = agent.UPDATE_MAX_BOOTS
        agent._write_stage_record(self.tmp, st)
        r = agent.staged_update_confirm_or_rollback(self.tmp)
        self.assertEqual(r["action"], "protected")
        self.assertEqual(agent._read_stage_record(self.tmp)["boots"], agent.UPDATE_MAX_BOOTS)   # not counted
        self.assertFalse(any("reset" in c for c in agent.run.calls))

    def test_head_read_failure_defers_a_failed_rollback_retry(self):
        agent.run = _HeadUnreadable()
        self._witnessed()
        # The witness was recorded BEFORE the rollback was decided (and failed) — the real path stamps
        # the decision revision, so this earlier healthy decision is still honored (round 10).
        agent._record_rollback_failure(self.tmp, agent._read_stage_record(self.tmp), "git reset failed")
        r = agent.staged_update_confirm_or_rollback(self.tmp)
        self.assertEqual(r["action"], "rollback_deferred")
        self.assertFalse(any("reset" in c for c in agent.run.calls))

    def test_late_health_result_never_overwrites_a_completed_rollback(self):
        # P1 repro: process A decided healthy (publication pending); process B then completed a rollback.
        # A's late publication must leave `rolled_back` intact — the Mesh must not report success.
        agent.run = _RunSha(head="NEWSHA")
        self._witnessed("cmd-L")
        snapshot = agent._read_stage_record(self.tmp)
        agent.run.head = "PREVSHA"                                     # B restored the previous commit …
        agent._record_rollback_done(self.tmp, snapshot, "restored PREVSHA")   # … and recorded it
        self.assertEqual(agent._republish_healthy(self.tmp, snapshot, "NEWSHA", "cmd-L"), "rolled_back")
        self.assertEqual(agent.staged_update_mark_healthy(self.tmp, None, None, command_id="cmd-L"), "")
        res = agent.staged_update_publish_retry(self.tmp, "NEWSHA", command_id="cmd-L", snapshot=snapshot,
                                                interval=0, max_interval=0, horizon=60)
        self.assertEqual(res["action"], "rolled_back")
        self.assertEqual(agent.staged_update_state(self.tmp)["state"], "rolled_back")   # preserved
        self.assertIsNone(agent._read_health_witness(self.tmp))       # stale witness retired

    def test_publication_stops_when_head_moved(self):
        agent.run = _RunSha(head="NEWSHA")
        self._witnessed("cmd-M")
        snapshot = agent._read_stage_record(self.tmp)
        agent.run.head = "SOMETHINGELSE"
        self.assertEqual(agent._republish_healthy(self.tmp, snapshot, "NEWSHA", "cmd-M"), "head_moved")
        self.assertEqual(agent._read_stage_record(self.tmp).get("state", "probation"), "probation")

    def test_snapshot_survives_the_handoff_and_confirmed_means_saved(self):
        # P2 repro: the marker was dropped as a fallback; storage recovers only AFTER the short retry window.
        # The extended retry must recreate the record from the snapshot and confirm only once it re-reads it.
        agent.run = _RunSha(head="NEWSHA")
        agent.staged_update_begin(self.tmp, "PREVSHA", "NEWSHA", None, command_id="cmd-S")
        real_write = self._orig["_write_stage_record"]
        n = {"k": 0}

        def flaky(d, rec):
            if rec.get("state") == "healthy":
                n["k"] += 1
                if n["k"] < 3:
                    return False                                       # the watcher's attempts fail
            return real_write(d, rec)
        agent._write_stage_record = flaky
        agent._write_health_witness = lambda d, st, **kw: False              # forces the marker-removal fallback
        orig_retry = agent.staged_update_publish_retry
        agent.staged_update_publish_retry = lambda d, sha, command_id=None, **kw: orig_retry(
            d, sha, command_id=command_id, interval=0, max_interval=0, horizon=60, **kw)
        try:
            res = agent.staged_update_watch_then_publish(self.tmp, "NEWSHA", lambda: True, None,
                                                         command_id="cmd-S", probes=1, interval=0,
                                                         record_retries=1)
        finally:
            agent.staged_update_publish_retry = orig_retry
        self.assertEqual(res["action"], "confirmed")
        st = agent.staged_update_state(self.tmp)
        self.assertEqual((st["state"], st["command_id"], st["new_sha"]), ("healthy", "cmd-S", "NEWSHA"))

    def test_no_record_and_no_snapshot_is_never_confirmed(self):
        agent.run = _RunSha(head="NEWSHA")
        res = agent.staged_update_publish_retry(self.tmp, "NEWSHA", command_id="cmd-N", snapshot=None,
                                                interval=0, max_interval=0, horizon=60)
        self.assertEqual(res["action"], "unpublished")

    # --- round 10: a late retry can never turn rollback_failed into healthy ---
    def _rollback_decided_and_failed(self, cmd="cmd-F"):
        agent.staged_update_begin(self.tmp, "PREVSHA", "NEWSHA", None, command_id=cmd)
        agent._record_rollback_failure(self.tmp, agent._read_stage_record(self.tmp), "git reset failed")
        st = agent._read_stage_record(self.tmp)
        self.assertEqual(st["state"], "rollback_failed")
        self.assertEqual(st["rollback_decided_rev"], st["rev"])
        return st

    def test_late_retry_without_the_lock_cannot_turn_rollback_failed_into_healthy(self):
        # Auditor's repro (round 10): rollback decided and failed; a late publication retry runs while the
        # lock can't be opened; then the lock becomes available and the agent restarts.
        agent.run = _RunSha(head="NEWSHA")
        self._rollback_decided_and_failed()
        os.makedirs(os.path.join(self.tmp, agent.UPDATE_LOCK_FILE))        # lock unavailable
        self.assertEqual(agent._republish_healthy(self.tmp, None, "NEWSHA", "cmd-F"), "")
        self.assertIsNone(agent._read_health_witness(self.tmp))            # NO witness for a rollback record
        os.rmdir(os.path.join(self.tmp, agent.UPDATE_LOCK_FILE))           # lock available again
        r = agent.staged_update_confirm_or_rollback(self.tmp)
        self.assertEqual(r["action"], "rolled_back")                       # the restore is retried …
        self.assertTrue(any("reset" in c for c in agent.run.calls))
        self.assertEqual(agent.staged_update_state(self.tmp)["state"], "rolled_back")   # … never "healthy"

    def test_witness_created_after_the_rollback_decision_is_ignored(self):
        # Defense in depth: even a witness that slipped in AFTER the decision (here written by hand from
        # the decision's revision) can't override it — startup retries the restore.
        agent.run = _RunSha(head="NEWSHA")
        st = self._rollback_decided_and_failed()
        late = dict(st, state="probation")                                 # forged as if from probation …
        late.pop("rollback_failed", None)
        self.assertTrue(agent._write_health_witness(self.tmp, late))       # … but derived at rev >= decision
        self.assertGreaterEqual(agent._read_health_witness(self.tmp)["source_rev"], st["rollback_decided_rev"])
        r = agent.staged_update_confirm_or_rollback(self.tmp)
        self.assertEqual(r["action"], "rolled_back")
        self.assertTrue(any("reset" in c for c in agent.run.calls))

    def test_witness_without_ordering_never_overrides_a_rollback(self):
        agent.run = _RunSha(head="NEWSHA")
        self._rollback_decided_and_failed()
        with open(agent._health_witness_path(self.tmp), "w") as f:        # an older-format witness
            json.dump({"checkout": os.path.abspath(self.tmp), "new_sha": "NEWSHA", "command_id": "cmd-F"}, f)
        os.chmod(agent._health_witness_path(self.tmp), 0o600)
        self.assertIsNotNone(agent._read_health_witness(self.tmp))
        r = agent.staged_update_confirm_or_rollback(self.tmp)
        self.assertEqual(r["action"], "rolled_back")

    def test_witness_writer_refuses_rollback_records(self):
        st = self._rollback_decided_and_failed()
        self.assertFalse(agent._write_health_witness(self.tmp, st))
        self.assertFalse(agent._write_health_witness(self.tmp, dict(st, state="rolled_back")))
        self.assertIsNone(agent._read_health_witness(self.tmp))

    def test_record_revision_increases_on_every_write(self):
        agent.staged_update_begin(self.tmp, "PREVSHA", "NEWSHA", None)
        r1 = agent._read_stage_record(self.tmp)["rev"]
        agent._write_stage_record(self.tmp, agent._read_stage_record(self.tmp))
        self.assertEqual(agent._read_stage_record(self.tmp)["rev"], r1 + 1)

    # --- round 11: a rollback IN PROGRESS can never turn into healthy ---
    def test_health_retry_during_an_in_flight_reset_cannot_override_the_rollback(self):
        # Auditor's regression (round 11): pause the reset, run the health retry (as another process that
        # cannot open the checkout lock), let the reset FAIL, then restart.
        agent.staged_update_begin(self.tmp, "PREVSHA", "NEWSHA", None, command_id="cmd-I")
        snapshot = agent._read_stage_record(self.tmp)
        seen = {}

        def health_retry_while_reset_runs():
            seen["state_during_reset"] = agent._read_stage_record(self.tmp)["state"]
            real_lock = agent._CheckoutLock
            agent._CheckoutLock = _LockUnavailable              # the retrying process can't open the lock
            try:
                seen["republish"] = agent._republish_healthy(self.tmp, snapshot, "NEWSHA", "cmd-I")
                seen["mark"] = agent.staged_update_mark_healthy(self.tmp, "NEWSHA", None, command_id="cmd-I")
            finally:
                agent._CheckoutLock = real_lock
            seen["witness"] = agent._read_health_witness(self.tmp)

        agent.run = _PausingReset(health_retry_while_reset_runs, reset_rc=1)   # the reset will FAIL
        res = agent.staged_update_force_rollback(self.tmp, command_id="cmd-I")
        self.assertFalse(res["ok"])
        self.assertEqual(seen["state_during_reset"], "rolling_back")   # decision persisted BEFORE the reset
        self.assertEqual((seen["republish"], seen["mark"]), ("", ""))  # the retry published/protected nothing
        self.assertIsNone(seen["witness"])                             # and created no witness
        st = agent._read_stage_record(self.tmp)
        self.assertEqual(st["state"], "rollback_failed")
        self.assertLess(snapshot["rev"], st["rollback_decided_rev"])
        # Restart: the failed rollback is preserved and the RESTORE is retried — never "confirmed".
        agent.run.reset_rc = 0
        r = agent.staged_update_confirm_or_rollback(self.tmp)
        self.assertEqual(r["action"], "rolled_back")
        self.assertEqual(sum(1 for c in agent.run.calls if "reset" in c), 2)
        self.assertEqual(agent.staged_update_state(self.tmp)["state"], "rolled_back")

    def test_unlocked_witness_never_overrides_a_rollback_decision(self):
        # Even a witness from an EARLIER revision can't override a rollback unless it was written under the
        # checkout lock — an unlocked writer can't establish that its decision came first.
        agent.run = _RunSha(head="NEWSHA")
        agent.staged_update_begin(self.tmp, "PREVSHA", "NEWSHA", None, command_id="cmd-U2")
        self.assertTrue(agent._write_health_witness(self.tmp, agent._read_stage_record(self.tmp)))  # unlocked
        agent._record_rollback_failure(self.tmp, agent._read_stage_record(self.tmp), "git reset failed")
        r = agent.staged_update_confirm_or_rollback(self.tmp)
        self.assertEqual(r["action"], "rolled_back")
        self.assertTrue(any("reset" in c for c in agent.run.calls))

    def test_rollback_is_not_started_if_the_decision_cannot_be_persisted(self):
        agent.run = _RunSha(head="NEWSHA")
        agent.staged_update_begin(self.tmp, "PREVSHA", "NEWSHA", None, command_id="cmd-D")
        real_write = self._orig["_write_stage_record"]
        agent._write_stage_record = lambda d, rec: False if rec.get("state") == "rolling_back" else real_write(d, rec)
        res = agent.staged_update_force_rollback(self.tmp, command_id="cmd-D")
        self.assertFalse(res["ok"])
        self.assertIn("could not be persisted", res["detail"])
        self.assertFalse(any("reset" in c for c in agent.run.calls))   # no decision on disk → no reset

    def test_crash_mid_reset_is_resumed_at_startup(self):
        # The agent stopped while `rolling_back`: startup resumes the restore (HEAD still NEW → reset).
        agent.run = _RunSha(head="NEWSHA")
        agent.staged_update_begin(self.tmp, "PREVSHA", "NEWSHA", None, command_id="cmd-C")
        self.assertIsNotNone(agent._persist_rollback_decision(self.tmp, agent._read_stage_record(self.tmp)))
        r = agent.staged_update_confirm_or_rollback(self.tmp)
        self.assertEqual(r["action"], "rolled_back")
        self.assertEqual(agent.run.head, "PREVSHA")

    def test_crash_after_reset_is_recorded_without_a_second_reset(self):
        agent.run = _RunSha(head="PREVSHA")                            # the reset already landed
        agent.staged_update_begin(self.tmp, "PREVSHA", "NEWSHA", None, command_id="cmd-C2")
        agent._persist_rollback_decision(self.tmp, agent._read_stage_record(self.tmp))
        r = agent.staged_update_confirm_or_rollback(self.tmp)
        self.assertEqual(r["action"], "rolled_back_earlier")
        self.assertFalse(any("reset" in c for c in agent.run.calls))
        self.assertEqual(agent.staged_update_state(self.tmp)["state"], "rolled_back")

    # --- round 12: the rollback decision's RENAME must be durable before the reset ---
    def test_decision_rename_and_directory_sync_complete_before_the_reset(self):
        events = []
        real_dirsync = agent._fsync_dir

        def dirsync(path):
            ok = real_dirsync(path)
            events.append(("dirsync", os.path.basename(path), ok))
            return ok

        class _LoggingReset(_RunSha):
            def __call__(inner, cmd, **kw):
                if "reset" in cmd:
                    events.append(("reset", agent._read_stage_record(self.tmp)["state"]))
                return _RunSha.__call__(inner, cmd, **kw)

        agent.staged_update_begin(self.tmp, "PREVSHA", "NEWSHA", None, command_id="cmd-O")
        agent.run = _LoggingReset(head="NEWSHA")
        orig = agent._fsync_dir
        agent._fsync_dir = dirsync
        try:
            self.assertTrue(agent.staged_update_force_rollback(self.tmp, command_id="cmd-O")["ok"])
        finally:
            agent._fsync_dir = orig
        reset_at = next(i for i, e in enumerate(events) if e[0] == "reset")
        self.assertEqual(events[reset_at], ("reset", "rolling_back"))
        self.assertIn(("dirsync", agent.UPDATE_STAGE_FILE, True), events[:reset_at])   # synced BEFORE reset

    def test_directory_sync_failure_defers_the_reset(self):
        agent.run = _RunSha(head="NEWSHA")
        agent.staged_update_begin(self.tmp, "PREVSHA", "NEWSHA", None, command_id="cmd-Y")
        orig = agent._fsync_dir
        agent._fsync_dir = lambda path: False                  # e.g. EIO syncing the checkout directory
        try:
            res = agent.staged_update_force_rollback(self.tmp, command_id="cmd-Y")
        finally:
            agent._fsync_dir = orig
        self.assertFalse(res["ok"])
        self.assertIn("could not be persisted", res["detail"])
        self.assertFalse(any("reset" in c for c in agent.run.calls))

    def test_directory_sync_failure_defers_the_startup_rollback(self):
        agent.run = _RunSha(head="NEWSHA")
        agent.staged_update_begin(self.tmp, "PREVSHA", "NEWSHA", None, command_id="cmd-Y2")
        st = agent._read_stage_record(self.tmp)
        st["boots"] = agent.UPDATE_MAX_BOOTS
        agent._write_stage_record(self.tmp, st)
        orig = agent._fsync_dir
        agent._fsync_dir = lambda path: False
        try:
            r = agent.staged_update_confirm_or_rollback(self.tmp)
        finally:
            agent._fsync_dir = orig
        self.assertEqual(r["action"], "watching")
        self.assertIn("rollback_deferred", r)
        self.assertFalse(any("reset" in c for c in agent.run.calls))

    def test_fsync_dir_results(self):
        self.assertTrue(agent._fsync_dir(os.path.join(self.tmp, "x")))   # a real directory syncs
        orig = agent._fsync_file
        try:
            def eio(fd):
                raise OSError(errno.EIO, "I/O error")
            agent._fsync_file = eio
            self.assertFalse(agent._fsync_dir(os.path.join(self.tmp, "x")))   # failure → not durable
            def einval(fd):
                raise OSError(errno.EINVAL, "directory sync unsupported")
            agent._fsync_file = einval
            # Round 13: unsupported directory sync is NOT durability …
            self.assertFalse(agent._fsync_dir(os.path.join(self.tmp, "x")))
            agent.BEST_EFFORT_DURABILITY = True                              # … unless explicitly opted in
            try:
                self.assertTrue(agent._fsync_dir(os.path.join(self.tmp, "x")))
            finally:
                agent.BEST_EFFORT_DURABILITY = False
        finally:
            agent._fsync_file = orig
        self.assertFalse(agent._fsync_dir(os.path.join(self.tmp, "missing-dir", "x")))

    # --- round 13: "healthy" only once its record is durable; real I/O errors are never masked ---
    def _checkout_sync_fails(self):
        stage = os.path.abspath(agent._update_stage_path(self.tmp))
        real = agent._fsync_dir
        self._sync_ok = False
        agent._fsync_dir = lambda path: (self._sync_ok or os.path.abspath(path) != stage) and real(path)

    def test_failed_checkout_sync_never_reports_healthy(self):
        # Auditor's repro: the checkout-directory sync fails while publishing the healthy outcome.
        agent.run = _RunSha(head="NEWSHA")
        agent.staged_update_begin(self.tmp, "PREVSHA", "NEWSHA", None, command_id="cmd-D13")
        self._checkout_sync_fails()
        try:
            self.assertEqual(agent.staged_update_mark_healthy(self.tmp, "NEWSHA", None, command_id="cmd-D13"),
                             "protected")
            self.assertEqual(agent._read_stage_record(self.tmp)["state"], "healthy")   # visible on disk …
            self.assertEqual(agent.staged_update_state(self.tmp)["state"], "protected")   # … but NOT reported
            self.assertEqual(agent._republish_healthy(self.tmp, None, "NEWSHA", "cmd-D13"), "")   # still failing
            self.assertIsNotNone(agent._read_health_witness(self.tmp))                 # witness retained
            r = agent.staged_update_confirm_or_rollback(self.tmp)
            self.assertEqual(r["action"], "protected")                                 # startup agrees
            self._sync_ok = True                                                       # the disk recovers
            self.assertEqual(agent._republish_healthy(self.tmp, None, "NEWSHA", "cmd-D13"), "published")
        finally:
            agent._fsync_dir = self._orig_fsync_dir
        self.assertIsNone(agent._read_health_witness(self.tmp))                        # retired only now
        self.assertEqual(agent.staged_update_state(self.tmp)["state"], "healthy")

    def test_publication_retry_confirms_only_after_a_successful_sync(self):
        agent.run = _RunSha(head="NEWSHA")
        agent.staged_update_begin(self.tmp, "PREVSHA", "NEWSHA", None, command_id="cmd-D14")
        self._checkout_sync_fails()
        try:
            agent.staged_update_mark_healthy(self.tmp, "NEWSHA", None, command_id="cmd-D14")
            res = agent.staged_update_publish_retry(self.tmp, "NEWSHA", command_id="cmd-D14", interval=0,
                                                    max_interval=0, horizon=0)
            self.assertEqual(res["action"], "protected")                               # never "confirmed"
        finally:
            agent._fsync_dir = self._orig_fsync_dir

    # --- round 14: durability is established per record revision, serialized with the writer ---
    def test_check_in_during_the_write_waits_for_its_sync(self):
        # Auditor's repro: a check-in lands between the rename and the (failing) directory sync.
        import threading
        agent.staged_update_begin(self.tmp, "PREVSHA", "NEWSHA", None, command_id="cmd-W14")
        stage = os.path.abspath(agent._update_stage_path(self.tmp))
        in_sync, release = threading.Event(), threading.Event()
        real = self._orig_fsync_dir

        def dirsync(path):
            if os.path.abspath(path) == stage:
                in_sync.set()
                release.wait(5)
                return False                                   # this sync fails
            return real(path)
        agent._fsync_dir = dirsync
        out = {}
        writer = threading.Thread(target=lambda: out.__setitem__(
            "write", agent._write_stage_record(self.tmp, agent._healthy_record(agent._read_stage_record(self.tmp)))))
        writer.start()
        self.assertTrue(in_sync.wait(5))                       # the new record is visible; sync in progress
        self.assertEqual(agent._read_stage_record(self.tmp)["state"], "healthy")
        checker = threading.Thread(target=lambda: out.__setitem__(
            "state", agent.staged_update_state(self.tmp)["state"]))
        checker.start()
        checker.join(0.3)
        self.assertTrue(checker.is_alive())                    # serialized: waits for the writer's outcome
        release.set()
        writer.join(5)
        checker.join(5)
        self.assertFalse(out["write"])
        self.assertEqual(out["state"], "protected")            # never "healthy" for an unsynced record

    def test_fresh_process_treats_a_visible_healthy_record_as_unverified(self):
        # Auditor's repro: a retry recreated the record from the snapshot, the sync failed, there is no
        # witness, and the process restarts. It must not report healthy or confirm without a sync.
        agent.run = _RunSha(head="NEWSHA")
        agent.staged_update_begin(self.tmp, "PREVSHA", "NEWSHA", None, command_id="cmd-F14")
        snapshot = agent._read_stage_record(self.tmp)
        self.assertTrue(agent.staged_update_clear(self.tmp))  # marker dropped earlier as a last resort
        self._checkout_sync_fails()
        self.assertEqual(agent._republish_healthy(self.tmp, snapshot, "NEWSHA", "cmd-F14"), "")
        self.assertEqual(agent._read_stage_record(self.tmp)["state"], "healthy")   # visible …
        self.assertIsNone(agent._read_health_witness(self.tmp))                   # … with no witness
        agent._STAGE_VERIFIED.clear()                                             # a FRESH process
        syncs = []
        failing = agent._fsync_dir
        agent._fsync_dir = lambda path: (syncs.append(path), failing(path))[1]
        self.assertEqual(agent.staged_update_state(self.tmp)["state"], "protected")
        self.assertEqual(agent.staged_update_confirm_or_rollback(self.tmp)["action"], "protected")
        self.assertTrue(syncs)                                 # it actually ATTEMPTED a sync
        self._sync_ok = True                                   # storage recovers
        self.assertEqual(agent.staged_update_state(self.tmp)["state"], "healthy")
        self.assertEqual(agent.staged_update_confirm_or_rollback(self.tmp)["action"], "confirmed")

    def test_fresh_process_verifies_once_then_trusts_that_revision(self):
        agent.run = _RunSha(head="NEWSHA")
        agent.staged_update_begin(self.tmp, "PREVSHA", "NEWSHA", None, command_id="cmd-V14")
        agent.staged_update_mark_healthy(self.tmp, "NEWSHA", None, command_id="cmd-V14")
        agent._STAGE_VERIFIED.clear()                          # fresh process
        syncs = []
        real = self._orig_fsync_dir
        agent._fsync_dir = lambda path: (syncs.append(path), real(path))[1]
        self.assertEqual(agent.staged_update_state(self.tmp)["state"], "healthy")
        self.assertEqual(agent.staged_update_state(self.tmp)["state"], "healthy")
        self.assertEqual(len(syncs), 1)                        # synced once for this revision, then cached

    # --- round 15: durability is keyed by a unique write identity, never a repeating revision ---
    def test_same_revision_from_another_process_is_not_trusted(self):
        # Auditor's regression: process A confirms update 1 at revision 2. Process B — a SEPARATE process
        # sharing the checkout — saves a different update, also at revision 2, and its directory sync fails.
        # A must not reuse its confirmation for B's record.
        import subprocess as _sp
        import sys as _sys
        agent.run = _RunSha(head="NEW1")
        agent.staged_update_begin(self.tmp, "PREV1", "NEW1", None, command_id="cmd-1")
        self.assertEqual(agent.staged_update_mark_healthy(self.tmp, "NEW1", None, command_id="cmd-1"), "published")
        first = agent._read_stage_record(self.tmp)
        self.assertEqual(first["rev"], 2)
        code = ("import os,sys\n"
                "sys.path.insert(0, sys.argv[1])\n"
                "import agent\n"
                "d = sys.argv[2]\n"
                "stage = os.path.abspath(agent._update_stage_path(d))\n"
                "real = agent._fsync_dir\n"
                "agent._fsync_dir = lambda p: False if os.path.abspath(p) == stage else real(p)\n"
                "agent.run = lambda cmd, **kw: (0, 'NEW2', '') if 'rev-parse' in cmd else (0, '', '')\n"
                "agent.staged_update_begin(d, 'PREV2', 'NEW2', None, command_id='cmd-2')\n"
                "print(agent.staged_update_mark_healthy(d, 'NEW2', None, command_id='cmd-2'))\n")
        agent_dir = os.path.dirname(os.path.abspath(agent.__file__))
        out = _sp.run([_sys.executable, "-c", code, agent_dir, self.tmp], cwd=agent_dir,
                      capture_output=True, text=True, timeout=60)
        self.assertEqual(out.stdout.strip().splitlines()[-1], "protected", out.stderr)   # B: correctly protected
        second = agent._read_stage_record(self.tmp)
        self.assertEqual((second["rev"], second["command_id"], second["state"]), (2, "cmd-2", "healthy"))
        self.assertNotEqual(second["write_id"], first["write_id"])          # same revision, different write
        self.assertIsNotNone(agent._read_health_witness(self.tmp))          # B's witness
        # Back in process A, with the disk still failing:
        syncs = []
        stage = os.path.abspath(agent._update_stage_path(self.tmp))
        agent._fsync_dir = lambda p: (syncs.append(p), os.path.abspath(p) != stage and self._orig_fsync_dir(p))[1]
        self.assertEqual(agent.staged_update_state(self.tmp)["state"], "protected")   # NOT healthy
        self.assertTrue(syncs)                                               # it attempted its own sync
        self.assertIsNotNone(agent._read_health_witness(self.tmp))           # witness NOT deleted
        agent._fsync_dir = self._orig_fsync_dir                              # the disk recovers
        self.assertEqual(agent.staged_update_state(self.tmp)["state"], "healthy")
        self.assertIsNotNone(agent._read_health_witness(self.tmp))  # a check-in never deletes it (round 16) …
        self.assertEqual(agent._republish_healthy(self.tmp, None, "NEW2", "cmd-2"), "published")
        self.assertIsNone(agent._read_health_witness(self.tmp))     # … a locked publication path retires it

    # --- round 16: a check-in never deletes a witness; retirement is locked compare-and-delete ---
    _B_CODE = ("import os,sys\n"
               "sys.path.insert(0, sys.argv[1])\n"
               "import agent\n"
               "d = sys.argv[2]\n"
               "stage = os.path.abspath(agent._update_stage_path(d))\n"
               "real = agent._fsync_dir\n"
               "agent._fsync_dir = lambda p: False if os.path.abspath(p) == stage else real(p)\n"
               "agent.run = lambda cmd, **kw: (0, 'NEW2', '') if 'rev-parse' in cmd else (0, '', '')\n"
               "agent.staged_update_begin(d, 'PREV2', 'NEW2', None, command_id='cmd-2')\n"
               "print(agent.staged_update_mark_healthy(d, 'NEW2', None, command_id='cmd-2'))\n")

    def _run_process_b(self):
        import subprocess as _sp
        import sys as _sys
        agent_dir = os.path.dirname(os.path.abspath(agent.__file__))
        out = _sp.run([_sys.executable, "-c", self._B_CODE, agent_dir, self.tmp], cwd=agent_dir,
                      capture_output=True, text=True, timeout=60)
        return out.stdout.strip().splitlines()[-1] if out.stdout.strip() else out.stderr

    def test_check_in_never_deletes_a_newer_updates_witness(self):
        # Auditor's regression (round 16): A's check-in has MATCHED update 1's witness and is paused before
        # deleting it; B (a separate process) stages update 2 under the checkout lock, fails its sync and
        # leaves a NEW witness; A resumes. B's witness must survive. The pause is placed exactly there: the
        # witness read returns update 1's witness, then B runs before the caller continues.
        agent.run = _RunSha(head="NEW1")
        agent.staged_update_begin(self.tmp, "PREV1", "NEW1", None, command_id="cmd-1")
        self._checkout_sync_fails()
        self.assertEqual(agent.staged_update_mark_healthy(self.tmp, "NEW1", None, command_id="cmd-1"), "protected")
        self.assertEqual(agent._read_health_witness(self.tmp)["command_id"], "cmd-1")   # update 1's witness
        agent._fsync_dir = self._orig_fsync_dir                 # the disk recovers for A
        seen = {}
        real_read = agent._read_health_witness

        def read_then_pause(d):
            w = real_read(d)                                    # A has just matched update 1's witness …
            if "b" not in seen and w and w.get("command_id") == "cmd-1":
                seen["b"] = self._run_process_b()               # … and is paused while B runs
            return w
        agent._read_health_witness = read_then_pause
        try:
            agent.staged_update_state(self.tmp)                 # A's check-in
            if "b" not in seen:                                 # (a check-in that never reads witnesses can't
                seen["b"] = self._run_process_b()               #  be paused there — let B run now instead)
                agent.staged_update_state(self.tmp)             # and check in again
        finally:
            agent._read_health_witness = real_read
        self.assertEqual(seen["b"], "protected")                # B saved update 2 but couldn't sync it
        w = agent._read_health_witness(self.tmp)
        self.assertIsNotNone(w)                                  # B's witness was NOT deleted by A's check-in
        self.assertEqual((w["command_id"], w["new_sha"]), ("cmd-2", "NEW2"))

    def test_locked_retirement_never_deletes_another_updates_witness(self):
        agent.run = _RunSha(head="NEW1")
        agent.staged_update_begin(self.tmp, "PREV1", "NEW1", None, command_id="cmd-1")
        rec1 = agent._read_stage_record(self.tmp)
        agent.staged_update_mark_healthy(self.tmp, "NEW1", None, command_id="cmd-1")
        # The witness file now belongs to a DIFFERENT update (written after update 1 was matched).
        other = dict(rec1, new_sha="NEW2", command_id="cmd-2")
        self.assertTrue(agent._write_health_witness(self.tmp, other, locked=True))
        self.assertFalse(agent._retire_witness(self.tmp, rec1))                   # not ours → kept
        self.assertEqual(agent._read_health_witness(self.tmp)["command_id"], "cmd-2")
        self.assertTrue(agent._write_health_witness(self.tmp, rec1, locked=True))  # update 1's own witness …
        self.assertTrue(agent._retire_witness(self.tmp, rec1))                    # … is retired
        self.assertIsNone(agent._read_health_witness(self.tmp))

    def test_retirement_requires_a_durable_healthy_record(self):
        agent.run = _RunSha(head="NEW1")
        agent.staged_update_begin(self.tmp, "PREV1", "NEW1", None, command_id="cmd-1")
        rec = agent._read_stage_record(self.tmp)                                  # still probation
        self.assertTrue(agent._write_health_witness(self.tmp, rec, locked=True))
        self.assertFalse(agent._retire_witness(self.tmp, rec))                    # nothing published → keep it
        self.assertIsNotNone(agent._read_health_witness(self.tmp))

    # --- round 17: a failed restore never loses a witness; every read is descriptor-validated ---
    def _durable_update1(self):
        agent.run = _RunSha(head="NEW1")
        agent.staged_update_begin(self.tmp, "PREV1", "NEW1", None, command_id="cmd-1")
        agent.staged_update_mark_healthy(self.tmp, "NEW1", None, command_id="cmd-1")
        return agent._read_stage_record(self.tmp)

    def _claims(self):
        return agent._witness_claims(self.tmp)

    def test_failed_restore_keeps_the_foreign_witness_discoverable(self):
        # Auditor's repro: cleanup moves a DIFFERENT update's witness aside, then can't link it back (ENOSPC).
        rec1 = self._durable_update1()
        other = dict(rec1, new_sha="NEW2", command_id="cmd-2")
        self.assertTrue(agent._write_health_witness(self.tmp, other, locked=True))
        real_link = agent.os.link
        agent.os.link = lambda *a, **k: (_ for _ in ()).throw(OSError(errno.ENOSPC, "No space left on device"))
        try:
            self.assertFalse(agent._retire_witness(self.tmp, rec1))
        finally:
            agent.os.link = real_link
        self.assertEqual(len(self._claims()), 1)                       # the moved-aside copy was KEPT …
        self.assertEqual(agent._read_health_witness(self.tmp)["command_id"], "cmd-2")   # … and is discoverable
        # Recovery (under the checkout lock) puts it back once it matches the current update.
        agent._write_stage_record(self.tmp, dict(agent._read_stage_record(self.tmp), new_sha="NEW2",
                                                 command_id="cmd-2"))
        agent._recover_witness_claims(self.tmp)
        self.assertEqual(self._claims(), [])
        self.assertEqual(agent._open_witness_safely(agent._health_witness_path(self.tmp))["command_id"], "cmd-2")

    def test_recovery_keeps_copies_that_match_nothing_current(self):
        rec1 = self._durable_update1()
        self.assertTrue(agent._write_health_witness(self.tmp, dict(rec1, new_sha="X", command_id="cmd-x"),
                                                    locked=True))
        real_link = agent.os.link
        agent.os.link = lambda *a, **k: (_ for _ in ()).throw(OSError(errno.ENOSPC, "No space"))
        try:
            agent._retire_witness(self.tmp, rec1)
        finally:
            agent.os.link = real_link
        agent._recover_witness_claims(self.tmp)                        # nothing for the current update …
        self.assertEqual(len(self._claims()), 1)                       # … so the copy is left alone

    def _no_block(self, fn):
        import threading
        out = {}
        t = threading.Thread(target=lambda: out.__setitem__("r", fn()))
        t.start()
        t.join(5)
        self.assertFalse(t.is_alive(), "blocked on a special file")
        return out.get("r")

    def test_fifo_at_the_witness_path_never_blocks_or_counts(self):
        rec1 = self._durable_update1()
        path = agent._health_witness_path(self.tmp)
        os.mkfifo(path, 0o600)
        self.assertIsNone(self._no_block(lambda: agent._read_health_witness(self.tmp)))
        self.assertFalse(self._no_block(lambda: agent._retire_witness(self.tmp, rec1)))
        self.assertTrue(stat.S_ISFIFO(os.lstat(path).st_mode))         # not ours → put back, not deleted
        os.remove(path)

    def test_symlink_at_the_witness_path_is_not_followed(self):
        self._durable_update1()
        target = os.path.join(self.tmp, "elsewhere.json")
        with open(target, "w") as f:
            json.dump({"checkout": os.path.abspath(self.tmp), "new_sha": "NEW1", "command_id": "cmd-1"}, f)
        os.chmod(target, 0o600)
        os.symlink(target, agent._health_witness_path(self.tmp))
        try:
            self.assertIsNone(agent._read_health_witness(self.tmp))
        finally:
            os.remove(agent._health_witness_path(self.tmp))

    def test_witness_directory_must_be_private(self):
        wdir = agent._witness_dir()
        self.assertEqual(os.stat(wdir).st_mode & 0o777, 0o700)
        os.chmod(wdir, 0o755)                                          # tampered: readable by others
        try:
            self.assertIsNone(agent._witness_dir())
        finally:
            os.chmod(wdir, 0o700)
        self.assertEqual(agent._witness_dir(), wdir)

    # --- round 18: evidence is selected FOR THE CURRENT UPDATE; the private dir's creation is durable ---
    def _older_primary_hides_preserved_copy(self):
        agent.staged_update_begin(self.tmp, "PREV2", "NEW2", None, command_id="cmd-2")
        st = agent._read_stage_record(self.tmp)
        st["boots"] = agent.UPDATE_MAX_BOOTS                          # at the restart limit
        agent._write_stage_record(self.tmp, st)
        st = agent._read_stage_record(self.tmp)
        path = agent._health_witness_path(self.tmp)
        self.assertTrue(agent._write_health_witness(self.tmp, st, locked=True))       # update 2's witness …
        os.replace(path, path + ".retire-" + "a" * 32)                                # … preserved aside
        self.assertTrue(agent._write_health_witness(self.tmp, dict(st, new_sha="NEW1", command_id="cmd-1"),
                                                    locked=True))                    # an OLDER primary
        self.assertEqual(agent._open_witness_safely(path)["command_id"], "cmd-1")
        return st

    def test_older_primary_never_hides_the_current_updates_preserved_witness(self):
        # Auditor's repro (round 18): startup at the restart limit must find update 2's preserved witness
        # despite the older primary, and never reach reset.
        agent.run = _RunSha(head="NEW2")
        st = self._older_primary_hides_preserved_copy()
        picked = agent._read_health_witness(self.tmp, st)
        state = agent.staged_update_state(self.tmp)["state"]
        r = agent.staged_update_confirm_or_rollback(self.tmp)
        self.assertFalse(any("reset" in c for c in agent.run.calls))   # the auditor's failure: never reset
        self.assertIn(r["action"], ("confirmed", "protected"))
        self.assertEqual((picked or {}).get("command_id"), "cmd-2")     # this update's evidence was selected
        self.assertEqual(state, "protected")

    def test_older_primary_never_hides_it_from_active_rollback(self):
        agent.run = _RunSha(head="NEW2")
        self._older_primary_hides_preserved_copy()
        res = agent.staged_update_force_rollback(self.tmp, command_id="cmd-2")
        self.assertFalse(res["ok"])
        self.assertFalse(any("reset" in c for c in agent.run.calls))

    def test_first_witness_write_syncs_the_private_directorys_parent(self):
        agent._WITNESS_DIR_SYNCED.clear()
        wdir = agent._witness_dir()
        calls = []
        agent._fsync_dir = lambda path: (calls.append(path), self._orig_fsync_dir(path))[1]
        agent.staged_update_begin(self.tmp, "PREV", "NEW", None, command_id="cmd-p")
        self.assertTrue(agent._write_health_witness(self.tmp, agent._read_stage_record(self.tmp), locked=True))
        self.assertIn(wdir, calls)                    # _fsync_dir(wdir) syncs dirname(wdir): the temp dir entry

    def test_unsynced_private_directory_is_not_durable(self):
        agent._WITNESS_DIR_SYNCED.clear()
        wdir = agent._witness_dir()
        agent._fsync_dir = lambda path: False if path == wdir else self._orig_fsync_dir(path)
        agent.staged_update_begin(self.tmp, "PREV", "NEW", None, command_id="cmd-q")
        self.assertFalse(agent._write_health_witness(self.tmp, agent._read_stage_record(self.tmp), locked=True))
        agent._fsync_dir = self._orig_fsync_dir
        self.assertTrue(agent._write_health_witness(self.tmp, agent._read_stage_record(self.tmp), locked=True))

    # --- round 19: eligibility before selection; identity-keyed directory sync ---
    def _eligible_preserved_vs_newer_unlocked_primary(self):
        agent.staged_update_begin(self.tmp, "PREV", "NEW", None, command_id="cmd-R")
        st1 = agent._read_stage_record(self.tmp)                         # probation, rev 1
        path = agent._health_witness_path(self.tmp)
        self.assertTrue(agent._write_health_witness(self.tmp, st1, locked=True))   # ELIGIBLE: locked, pre-decision
        claim = path + ".retire-" + "b" * 32
        os.replace(path, claim)                                           # preserved aside
        agent._record_rollback_failure(self.tmp, st1, "git reset failed")  # decision at rev 2
        time.sleep(0.01)
        self.assertTrue(agent._write_health_witness(self.tmp, dict(st1), locked=False))   # NEWER, unlocked primary
        self.assertIs(agent._open_witness_safely(path)["locked"], False)
        return claim

    def test_newer_unlocked_witness_never_displaces_the_eligible_one(self):
        # Auditor's repro (round 19): startup must keep and honor the earlier LOCKED preserved witness — the
        # only one eligible to stop the rollback — despite the newer unlocked primary. Never reset.
        agent.run = _RunSha(head="NEW")
        claim = self._eligible_preserved_vs_newer_unlocked_primary()
        r = agent.staged_update_confirm_or_rollback(self.tmp)
        self.assertFalse(any("reset" in c for c in agent.run.calls))
        self.assertIn(r["action"], ("confirmed", "protected"))
        self.assertTrue(os.path.exists(claim) or agent.staged_update_state(self.tmp)["state"] == "healthy")

    def test_selection_and_eligibility_prefer_the_stronger_witness(self):
        agent.run = _RunSha(head="NEW")
        self._eligible_preserved_vs_newer_unlocked_primary()
        st = agent._read_stage_record(self.tmp)
        self.assertIs(agent._read_health_witness(self.tmp, st)["locked"], True)   # strongest, not newest
        self.assertEqual(agent._witness_state(self.tmp, st)[0], "protects")
        agent._recover_witness_claims(self.tmp)                                     # recovery deletes nothing
        self.assertTrue(any(w.get("locked") is True for _p, w in agent._matching_witnesses(self.tmp, st)))

    def test_recreated_witness_directory_is_synced_again(self):
        # Auditor's repro (round 19): remove the private directory after a successful write; the next write
        # recreates it and must sync its parent again.
        import shutil
        agent.staged_update_begin(self.tmp, "PREV", "NEW", None, command_id="cmd-D")
        st = agent._read_stage_record(self.tmp)
        self.assertTrue(agent._write_health_witness(self.tmp, st, locked=True))
        wdir = agent._witness_dir()
        shutil.rmtree(wdir)
        calls = []
        agent._fsync_dir = lambda path: (calls.append(path), self._orig_fsync_dir(path))[1]
        self.assertTrue(agent._write_health_witness(self.tmp, st, locked=True))
        self.assertIn(wdir, calls)

    def test_replaced_witness_directory_is_synced_again(self):
        agent.staged_update_begin(self.tmp, "PREV", "NEW", None, command_id="cmd-E")
        st = agent._read_stage_record(self.tmp)
        self.assertTrue(agent._write_health_witness(self.tmp, st, locked=True))
        wdir = agent._witness_dir()
        for n in os.listdir(wdir):
            os.remove(os.path.join(wdir, n))
        os.rmdir(wdir)
        os.mkdir(wdir, 0o700)                                            # replaced from outside: same path, new inode
        calls = []
        agent._fsync_dir = lambda path: (calls.append(path), self._orig_fsync_dir(path))[1]
        self.assertTrue(agent._write_health_witness(self.tmp, st, locked=True))
        self.assertIn(wdir, calls)

    def test_recreated_directory_reusing_the_inode_is_synced_again(self):
        # Linux reuses a freed inode number at once, so a recreated witness directory can carry the SAME
        # device + inode as the one this process already synced (1.17.3; this failed on GitHub's Linux
        # runners). Emulated on any OS: the recreated directory reports the original inode.
        agent.staged_update_begin(self.tmp, "PREV", "NEW", None, command_id="cmd-F")
        st = agent._read_stage_record(self.tmp)
        self.assertTrue(agent._write_health_witness(self.tmp, st, locked=True))
        wdir = agent._witness_dir()
        orig = os.lstat(wdir)
        for n in os.listdir(wdir):
            os.remove(os.path.join(wdir, n))
        os.rmdir(wdir)
        os.mkdir(wdir, 0o700)
        real_lstat = os.lstat

        class _SameInode:
            def __init__(self, real):
                self._real = real

            def __getattr__(self, k):
                if k in ("st_ino", "st_dev"):
                    return getattr(orig, k)
                return getattr(self._real, k)

        def fake_lstat(path, *a, **kw):
            r = real_lstat(path, *a, **kw)
            return _SameInode(r) if os.path.abspath(path) == os.path.abspath(wdir) else r

        calls = []
        agent._fsync_dir = lambda path: (calls.append(path), self._orig_fsync_dir(path))[1]
        from unittest import mock as _mock
        with _mock.patch.object(agent.os, "lstat", fake_lstat):
            self.assertTrue(agent._write_health_witness(self.tmp, st, locked=True))
        self.assertIn(wdir, calls)

    def test_every_write_gets_a_unique_persisted_identity(self):
        agent.staged_update_begin(self.tmp, "PREVSHA", "NEWSHA", None)
        ids = {agent._read_stage_record(self.tmp)["write_id"]}
        for _ in range(3):
            agent._write_stage_record(self.tmp, agent._read_stage_record(self.tmp))
            ids.add(agent._read_stage_record(self.tmp)["write_id"])
        agent.staged_update_begin(self.tmp, "PREVSHA", "OTHERSHA", None)    # a new update restarts the revision …
        self.assertEqual(agent._read_stage_record(self.tmp)["rev"], 1)
        ids.add(agent._read_stage_record(self.tmp)["write_id"])
        self.assertEqual(len(ids), 5)                                        # … but never repeats a write_id

    def test_allow_unverified_update_requires_an_explicit_affirmative(self):
        # SCOUTER_ALLOW_UNVERIFIED_UPDATE=0 / false must leave signature verification ON.
        import subprocess as _sp
        import sys as _sys
        agent_dir = os.path.dirname(os.path.abspath(agent.__file__))
        for v, want in (("0", "False"), ("false", "False"), ("no", "False"), ("", "False"),
                        ("1", "True"), ("true", "True")):
            env = dict(os.environ, SCOUTER_ALLOW_UNVERIFIED_UPDATE=v)
            out = _sp.run([_sys.executable, "-c", "import sys; sys.path.insert(0, sys.argv[1]); import agent; "
                           "print(agent.ALLOW_UNVERIFIED_UPDATE)", agent_dir],
                          cwd=agent_dir, env=env, capture_output=True, text=True, timeout=60)
            self.assertEqual(out.stdout.strip().splitlines()[-1], want, repr(v))

    def test_env_flag_requires_an_explicit_affirmative(self):
        for v, want in (("0", False), ("false", False), ("no", False), ("off", False), ("", False),
                        ("1", True), ("true", True), ("YES", True), (" on ", True)):
            os.environ["SCOUTER_TEST_FLAG"] = v
            self.assertEqual(agent._env_flag("SCOUTER_TEST_FLAG"), want, repr(v))
        del os.environ["SCOUTER_TEST_FLAG"]
        self.assertFalse(agent._env_flag("SCOUTER_TEST_FLAG"))

    @unittest.skipUnless(hasattr(agent.fcntl, "F_FULLFSYNC"), "F_FULLFSYNC is macOS-only")
    def test_full_fsync_io_error_is_not_masked(self):
        real_fcntl, real_fsync = agent.fcntl.fcntl, agent.os.fsync
        plain = []
        try:
            agent.os.fsync = lambda fd: plain.append(fd)
            agent.fcntl.fcntl = lambda fd, op, *a: (_ for _ in ()).throw(OSError(errno.EIO, "I/O error"))
            with self.assertRaises(OSError):
                agent._fsync_file(3)                                                   # EIO propagates
            self.assertEqual(plain, [])                                                # no silent fallback
            agent.fcntl.fcntl = lambda fd, op, *a: (_ for _ in ()).throw(OSError(errno.ENOTSUP, "unsupported"))
            agent._fsync_file(3)                                                       # unsupported → fallback
            self.assertEqual(plain, [3])
        finally:
            agent.fcntl.fcntl, agent.os.fsync = real_fcntl, real_fsync

    def test_health_watch_rolls_back_when_never_healthy(self):
        agent.run = _RunSha(head="NEWSHA")
        agent.staged_update_begin(self.tmp, "PREVSHA", "NEWSHA", None)
        hit = []
        agent.staged_update_health_watch(self.tmp, "NEWSHA", health_ok=lambda: False,
                                         probes=3, interval=0, reexec_cb=lambda: hit.append(1))
        self.assertEqual(agent.staged_update_state(self.tmp)["state"], "rolled_back")   # completed rollback kept as a note (round 4)
        self.assertTrue(any("reset" in c and "PREVSHA" in c for c in agent.run.calls))
        self.assertEqual(hit, [1])


class _HeldByAnotherProcess:
    """Hold a checkout's update lock from a SEPARATE PROCESS (round 7) — a thread would not prove the lock
    is shared across processes."""
    def __init__(self, d):
        self.d = d

    def __enter__(self):
        import subprocess as _sp
        import sys as _sys
        code = ("import fcntl,os,sys,time\n"
                "fd=os.open(sys.argv[1],os.O_RDWR|os.O_CREAT,0o600)\n"
                "fcntl.flock(fd,fcntl.LOCK_EX)\n"
                "print('held',flush=True)\n"
                "sys.stdin.readline()\n")
        self.p = _sp.Popen([_sys.executable, "-c", code, os.path.join(self.d, agent.UPDATE_LOCK_FILE)],
                           stdin=_sp.PIPE, stdout=_sp.PIPE, text=True)
        assert self.p.stdout.readline().strip() == "held"
        return self

    def __exit__(self, *exc):
        try:
            self.p.stdin.write("\n")
            self.p.stdin.flush()
        except OSError:
            pass
        self.p.wait(timeout=10)
        return False


class _RunSha:
    """Scriptable run() that also answers `rev-parse HEAD`, `verify-commit`, `merge`, and records the
    allowed-signers path each verify-commit was handed."""
    def __init__(self, head="NEWSHA", verify_rc=0, reset_rc=0):
        self.head, self.verify_rc, self.reset_rc = head, verify_rc, reset_rc
        self.calls, self.verify_signer_paths = [], []

    def __call__(self, cmd, **kw):
        self.calls.append(cmd)
        if "reset" in cmd:                       # stateful: a successful reset moves HEAD
            if self.reset_rc == 0:
                self.head = cmd[-1]
            return (self.reset_rc, "", "" if self.reset_rc == 0 else "fatal: could not reset")
        if "rev-parse" in cmd and "HEAD" in cmd:
            return (0, self.head, "")
        if "verify-commit" in cmd:
            for a in cmd:
                if a.startswith("gpg.ssh.allowedSignersFile="):
                    self.verify_signer_paths.append(a.split("=", 1)[1])
            return (self.verify_rc, "", "ok" if self.verify_rc == 0 else "bad")
        return (0, "", "")


class _HeadUnreadable(_RunSha):
    """`git rev-parse HEAD` fails (transiently) — every other git call succeeds and is recorded."""
    def __call__(self, cmd, **kw):
        if "rev-parse" in cmd and "HEAD" in cmd:
            self.calls.append(cmd)
            return (128, "", "fatal: unable to read HEAD")
        return super().__call__(cmd, **kw)


class _PausingReset(_RunSha):
    """A git whose `reset` is "in progress" long enough to run `during_reset()` before it completes —
    the window the round-11 review found."""
    def __init__(self, during_reset, reset_rc=0):
        super().__init__(head="NEWSHA", reset_rc=reset_rc)
        self.during_reset, self.paused = during_reset, False

    def __call__(self, cmd, **kw):
        if "reset" in cmd and not self.paused:
            self.paused = True
            self.during_reset()
        return super().__call__(cmd, **kw)


class _LockUnavailable:
    """Stands in for _CheckoutLock in a process that cannot open the checkout's lock file."""
    def __init__(self, d, timeout=0.0):
        self.acquired, self.contended, self.unavailable = False, False, True

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class TrustAnchorTests(unittest.TestCase):
    """Finding #3 re-review: the update's trust anchor must be the INSTALLED signer, captured before any
    fetch, so a candidate commit can't ship its own signer and vouch for itself."""
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.src = os.path.join(self.tmp, agent.RELEASE_SIGNERS_FILE)

    def test_anchor_absent_reports_none(self):
        anchor, why = agent._release_anchor_snapshot(self.tmp)
        self.assertIsNone(anchor)
        self.assertIn("pinned release signer", why)

    def test_anchor_is_a_frozen_pre_fetch_copy(self):
        with open(self.src, "w") as f:
            f.write("lonnie.best@bestcyber.co ssh-ed25519 REALKEY\n")
        anchor, _ = agent._release_anchor_snapshot(self.tmp)
        self.assertTrue(anchor and os.path.exists(anchor))
        self.assertNotEqual(anchor, self.src)                # a copy OUTSIDE the worktree
        # Simulate the attack: the "fetch" rewrites the in-tree signer to the attacker's key.
        with open(self.src, "w") as f:
            f.write("attacker@evil ssh-ed25519 ATTACKERKEY\n")
        with open(anchor) as f:
            self.assertIn("REALKEY", f.read())               # anchor still the installed key
        agent._release_anchor_cleanup(anchor)
        self.assertFalse(os.path.exists(anchor))

    def test_verify_commit_uses_the_passed_anchor_not_the_worktree(self):
        with open(self.src, "w") as f:
            f.write("installed ssh-ed25519 KEY\n")
        anchor, _ = agent._release_anchor_snapshot(self.tmp)
        orig, agent.run = agent.run, _RunSha(verify_rc=0)
        try:
            ok, detail = agent._release_verify_commit(self.tmp, "CANDSHA", anchor)
        finally:
            got = agent.run.verify_signer_paths
            agent.run = orig
        self.assertTrue(ok)
        self.assertEqual(got, [anchor])                      # verified against the snapshot, not self.src
        agent._release_anchor_cleanup(anchor)

    def test_verify_commit_no_anchor_fails_closed(self):
        ok, _ = agent._release_verify_commit(self.tmp, "CANDSHA", None, allow_unverified=False)
        self.assertFalse(ok)
        ok2, _ = agent._release_verify_commit(self.tmp, "CANDSHA", None, allow_unverified=True)
        self.assertTrue(ok2)                                 # explicit escape hatch

    def test_verify_commit_rejects_bad_signature(self):
        with open(self.src, "w") as f:
            f.write("installed ssh-ed25519 KEY\n")
        anchor, _ = agent._release_anchor_snapshot(self.tmp)
        orig, agent.run = agent.run, _RunSha(verify_rc=1)
        try:
            ok, detail = agent._release_verify_commit(self.tmp, "CANDSHA", anchor)
        finally:
            agent.run = orig
        self.assertFalse(ok)
        self.assertIn("not signed by a pinned release key", detail)
        agent._release_anchor_cleanup(anchor)


class HealthGatedConfirmTests(unittest.TestCase):
    """Finding #3 re-review: the 90s healthy-mark must not confirm unless we are actually running the
    staged commit AND the agent is serving healthy."""
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self._orig_run = agent.run

    def tearDown(self):
        agent.run = self._orig_run

    def _pending(self):
        return os.path.exists(agent._update_stage_path(self.tmp))

    def test_version_mismatch_does_not_confirm(self):
        agent.staged_update_begin(self.tmp, "PREV", "NEWSHA", None)
        agent.run = _RunSha(head="SOMETHING-ELSE")           # HEAD != staged new_sha
        agent.staged_update_mark_healthy(self.tmp, expected_sha="NEWSHA", health_ok=lambda: True)
        self.assertTrue(self._pending())                     # marker kept → can still roll back

    def test_unhealthy_does_not_confirm(self):
        agent.staged_update_begin(self.tmp, "PREV", "NEWSHA", None)
        agent.run = _RunSha(head="NEWSHA")                   # right version…
        agent.staged_update_mark_healthy(self.tmp, expected_sha="NEWSHA", health_ok=lambda: False)
        self.assertTrue(self._pending())                     # …but not serving → not confirmed

    def test_version_and_health_ok_confirms(self):
        agent.staged_update_begin(self.tmp, "PREV", "NEWSHA", None)
        agent.run = _RunSha(head="NEWSHA")
        agent.staged_update_mark_healthy(self.tmp, expected_sha="NEWSHA", health_ok=lambda: True)
        self.assertEqual(agent.staged_update_state(self.tmp)["state"], "healthy")   # terminal outcome retained (round 5)

    def test_the_health_probe_wants_a_console_that_serves_this_version(self):
        # The flood and the real answers are in test_console_sign_in.py.
        self.assertFalse(agent._update_health_probe(None, expect_version="9.9.9", timeout=1))


if __name__ == "__main__":
    unittest.main()
