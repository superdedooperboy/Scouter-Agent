"""Command idempotency on redispatch (code-review finding #4 re-review).

The mesh redispatches a command it hasn't recorded a result for (e.g. the result POST was lost), so the
same command id can reach the agent more than once. A non-idempotent containment action must not run
twice: the agent remembers the outcome per command id and just re-reports it on a repeat.
"""
import os
import tempfile
import unittest

import agent


class FakeSecrets:
    def __init__(self):
        self.d = {}

    def get(self, k):
        return self.d.get(k)

    def set(self, k, v):
        self.d[k] = v
        return "memory"


class FakeResponder:
    def __init__(self):
        self.exec_count = 0

    def _accepts_remote(self):
        return True

    def execute_remote(self, action, target, source=None, command_id=None):
        self.exec_count += 1
        return {"ok": True, "result": "did %s (#%d)" % (action, self.exec_count)}


class FakeCache:
    def __init__(self, responder):
        self.responder = responder


class CmdIdempotencyTests(unittest.TestCase):
    def _reporter(self, responder):
        mr = agent.MeshReporter(cache=FakeCache(responder), secrets=FakeSecrets(),
                                settings_file=os.path.join(tempfile.mkdtemp(), "mesh.json"))
        self.sent = []
        def fake_report(cid, ok, result=None, error=None, extra=None):
            mr._remember_cmd(cid, ok, result, error)         # same bookkeeping the real one does
            self.sent.append((cid, ok, result, error))
        mr._report_result = fake_report
        return mr

    def test_redispatched_command_runs_once(self):
        resp = FakeResponder()
        mr = self._reporter(resp)
        cmd = {"id": "cmd-1", "action": "block_ip", "target": {"ip": "203.0.113.9"}}
        mr._run_command(cmd)
        mr._run_command(cmd)                                 # same id arrives again (redispatch)
        self.assertEqual(resp.exec_count, 1)                 # executed exactly once
        self.assertEqual(len(self.sent), 2)                  # but acknowledged both times
        self.assertEqual(self.sent[0], self.sent[1])         # same stored outcome re-reported

    def test_distinct_ids_each_run(self):
        resp = FakeResponder()
        mr = self._reporter(resp)
        mr._run_command({"id": "a", "action": "block_ip", "target": {}})
        mr._run_command({"id": "b", "action": "block_ip", "target": {}})
        self.assertEqual(resp.exec_count, 2)                 # different commands both execute

    def test_ledger_is_bounded(self):
        mr = self._reporter(FakeResponder())
        for i in range(1100):
            mr._remember_cmd("id-%d" % i, True, None, None)
        self.assertLessEqual(len(mr._cmd_ledger()), 1024)    # oldest evicted, stays bounded

    # --- atomic reservation + restart-durable outcomes (finding #4b re-review) ---
    def test_reserve_claims_then_reports_done(self):
        mr = self._reporter(FakeResponder())
        self.assertEqual(mr._cmd_reserve("x")[0], "go")      # new id → caller owns execution
        self.assertEqual(mr._cmd_reserve("x")[0], "running") # a concurrent dispatch is told to stand down
        mr._remember_cmd("x", True, "done", None)            # execution completes
        claim, prior = mr._cmd_reserve("x")
        self.assertEqual(claim, "done")                      # now a redispatch re-reports, never re-runs
        self.assertEqual(prior, (True, "done", None))

    def test_running_reservation_blocks_second_execution(self):
        resp = FakeResponder()
        mr = self._reporter(resp)
        mr._cmd_reserve("cmd-r")                             # a sibling thread is mid-execution
        mr._run_command({"id": "cmd-r", "action": "block_ip", "target": {}})
        self.assertEqual(resp.exec_count, 0)                 # the in-flight run owns it — no double execution

    def test_outcome_persists_across_restart(self):
        shared = os.path.join(tempfile.mkdtemp(), "mesh.json")   # same settings dir = same ledger file
        resp1 = FakeResponder()
        mr1 = agent.MeshReporter(cache=FakeCache(resp1), secrets=FakeSecrets(), settings_file=shared)
        mr1._run_command({"id": "persist-1", "action": "block_ip", "target": {"ip": "203.0.113.7"}})
        self.assertEqual(resp1.exec_count, 1)
        # A fresh agent process (new reporter, same on-disk ledger) must NOT re-execute on redispatch.
        resp2 = FakeResponder()
        mr2 = agent.MeshReporter(cache=FakeCache(resp2), secrets=FakeSecrets(), settings_file=shared)
        mr2._run_command({"id": "persist-1", "action": "block_ip", "target": {"ip": "203.0.113.7"}})
        self.assertEqual(resp2.exec_count, 0)                # re-reported from the durable ledger, not re-run


class InterruptedCommandTests(unittest.TestCase):
    """Finding #4b, round 3: a crash AFTER an action takes effect but BEFORE its outcome is saved must not
    lead to blind re-execution. The command is recorded (write-ahead) before it runs; a redispatch after a
    restart is reconciled against endpoint state and reported, never simply re-run."""

    class _ReconcilingResponder(FakeResponder):
        def __init__(self, verdict):
            super().__init__()
            self.verdict, self.asked = verdict, []

        def reconcile_remote(self, action, target, since=0, command_id=None):
            self.asked.append((action, target))
            return (self.verdict, "tok123" if self.verdict == "applied" else None)

    def _pair(self, verdict):
        shared = os.path.join(tempfile.mkdtemp(), "mesh.json")
        mr1 = agent.MeshReporter(cache=FakeCache(FakeResponder()), secrets=FakeSecrets(), settings_file=shared)
        # Simulate the crash window: the command was durably recorded as started, then the process died
        # before any outcome was saved.
        self.assertEqual(mr1._cmd_reserve("c-1")[0], "go")
        self.assertTrue(mr1._cmd_begin("c-1", "block_ip", {"ip": "203.0.113.4"}))
        resp2 = self._ReconcilingResponder(verdict)
        mr2 = agent.MeshReporter(cache=FakeCache(resp2), secrets=FakeSecrets(), settings_file=shared)
        sent = []
        def capture(cid, ok, result=None, error=None, extra=None):
            sent.append((cid, ok, result, error))
            mr2._remember_cmd(cid, ok, result, error)
        mr2._report_result = capture
        mr2._run_command({"id": "c-1", "action": "block_ip", "target": {"ip": "203.0.113.4"}})
        return mr2, resp2, sent

    def test_interrupted_and_applied_reports_success_without_rerun(self):
        mr2, resp2, sent = self._pair("applied")
        self.assertEqual(resp2.exec_count, 0)                     # NOT re-executed
        self.assertEqual(resp2.asked, [("block_ip", {"ip": "203.0.113.4"})])   # reconciled first
        self.assertTrue(sent[0][1])
        self.assertIn("already in effect", sent[0][2])
        self.assertIn("tok123", sent[0][2])                       # undo handle recovered

    def test_interrupted_and_unverifiable_is_not_rerun(self):
        mr2, resp2, sent = self._pair("unknown")
        self.assertEqual(resp2.exec_count, 0)                     # conservative: never a blind retry
        self.assertFalse(sent[0][1])
        self.assertIn("NOT re-run", sent[0][3])
        # The interruption is resolved by that outcome — a later redispatch just re-reports it.
        self.assertEqual(mr2._cmd_reserve("c-1")[0], "done")

    def test_command_not_executed_if_write_ahead_cannot_be_saved(self):
        resp = FakeResponder()
        mr = agent.MeshReporter(cache=FakeCache(resp), secrets=FakeSecrets(),
                                settings_file=os.path.join(tempfile.mkdtemp(), "mesh.json"))
        mr._save_cmd_ledger_locked = lambda: False                # disk full / read-only
        sent = []
        mr._report_result = lambda cid, ok, result=None, error=None, extra=None: sent.append((cid, ok, error))
        mr._run_command({"id": "c-2", "action": "block_ip", "target": {"ip": "203.0.113.5"}})
        self.assertEqual(resp.exec_count, 0)                      # refused rather than open the crash window
        self.assertFalse(sent[0][1])
        self.assertIn("not executed", sent[0][2])

    def test_completed_command_clears_its_inflight_record(self):
        shared = os.path.join(tempfile.mkdtemp(), "mesh.json")
        mr = agent.MeshReporter(cache=FakeCache(FakeResponder()), secrets=FakeSecrets(), settings_file=shared)
        mr._run_command({"id": "c-3", "action": "block_ip", "target": {"ip": "203.0.113.6"}})
        mr2 = agent.MeshReporter(cache=FakeCache(FakeResponder()), secrets=FakeSecrets(), settings_file=shared)
        self.assertNotIn("c-3", mr2._cmd_inflight)                # outcome recorded → not "interrupted"
        self.assertEqual(mr2._cmd_reserve("c-3")[0], "done")


class UpdateEvidenceTests(unittest.TestCase):
    """Finding #3, round 5: an update ack carries structured evidence — the FULL candidate commit and
    whether anything was staged — and a redispatch re-sends that same evidence."""

    def test_update_ack_carries_candidate_and_is_resent(self):
        resp = FakeResponder()
        mr = agent.MeshReporter(cache=FakeCache(resp), secrets=FakeSecrets(),
                                settings_file=os.path.join(tempfile.mkdtemp(), "mesh.json"))
        full = "e" * 40
        seen = {}
        def fake_update(target, command_id=None):
            seen["cid"] = command_id
            return {"ok": True, "result": "updated: x→eeeeeeeeeeee", "candidate": full, "staged": True}
        mr._git_update = fake_update
        mr._reexec = lambda: None
        sent = []
        real_remember = mr._remember_cmd
        mr._report_result = lambda cid, ok, result=None, error=None, extra=None: (
            sent.append(extra), real_remember(cid, ok, result, error, extra=extra))
        mr._run_command({"id": "u-1", "action": "update", "target": {}})
        mr._run_command({"id": "u-1", "action": "update", "target": {}})     # redispatch
        self.assertEqual(seen["cid"], "u-1")                      # the command id reaches the staged record
        self.assertEqual(sent[0], {"update": {"candidate": full, "staged": True}})
        self.assertEqual(sent[1], sent[0])                       # same evidence re-sent, no second update


class OneUpdatePerCheckoutTests(unittest.TestCase):
    """Finding #3, round 6: FETCH_HEAD and the rollback record are shared by the checkout, so a second
    update must not start while another is running or still on probation (it would replace the first
    update's record mid-probation). These refusals happen before any git command runs."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.mr = agent.MeshReporter(cache=FakeCache(FakeResponder()), secrets=FakeSecrets(),
                                     settings_file=os.path.join(self.tmp, "mesh.json"))
        self.orig_run = agent.run
        agent.run = lambda *a, **k: self.fail("git must not run when an update is refused")

    def tearDown(self):
        agent.run = self.orig_run

    def test_refused_while_another_update_is_on_probation(self):
        agent.staged_update_begin(self.tmp, "a" * 40, "b" * 40, None, command_id="cmd-A")
        res = self.mr._git_update({}, command_id="cmd-B", checkout=self.tmp)
        self.assertFalse(res["ok"])
        self.assertIn("still on health probation", res["error"])
        self.assertEqual(agent.staged_update_state(self.tmp)["command_id"], "cmd-A")   # A's record intact

    def test_refused_while_a_prior_rollback_failed(self):
        agent.staged_update_begin(self.tmp, "a" * 40, "b" * 40, None, command_id="cmd-A")
        st = agent._read_stage_record(self.tmp)
        st.update({"state": "rollback_failed", "rollback_failed": True, "rollback_error": "git reset failed"})
        agent._write_stage_record(self.tmp, st)
        res = self.mr._git_update({}, command_id="cmd-B", checkout=self.tmp)
        self.assertIn("rollback FAILED", res["error"])

    def test_refused_while_another_update_is_in_flight(self):
        self.mr._update_lock.acquire()
        try:
            res = self.mr._git_update({}, command_id="cmd-B", checkout=self.tmp)
        finally:
            self.mr._update_lock.release()
        self.assertIn("already running", res["error"])

    def test_another_process_holding_the_checkout_lock_blocks_the_update(self):
        from test_signed_update import _HeldByAnotherProcess
        with _HeldByAnotherProcess(self.tmp):
            res = self.mr._git_update({}, command_id="cmd-B", checkout=self.tmp)
        self.assertFalse(res["ok"])
        self.assertIn("another agent process", res["error"])

    def test_witnessed_healthy_update_is_published_at_the_gate(self):
        # Round 7: a healthy decision that was only PROTECTED (witness) must not block the next update
        # until a restart — the gate publishes it and proceeds.
        new = "b" * 40
        agent.staged_update_begin(self.tmp, "a" * 40, new, None, command_id="cmd-A")
        self.assertTrue(agent._write_health_witness(self.tmp, agent._read_stage_record(self.tmp)))
        try:
            agent.run = lambda cmd, **kw: (0, new, "") if "rev-parse" in cmd else (1, "", "unexpected")
            res = self.mr._git_update({}, command_id="cmd-B", checkout=self.tmp)
        finally:
            agent._clear_health_witness(self.tmp)
        self.assertIn("not a git checkout", res["error"])               # passed the gate into the txn
        self.assertEqual(agent.staged_update_state(self.tmp)["state"], "healthy")   # outcome published

    def test_terminal_outcome_does_not_block_the_next_update(self):
        agent.staged_update_begin(self.tmp, "a" * 40, "b" * 40, None, command_id="cmd-A")
        st = agent._read_stage_record(self.tmp)
        st["state"] = "healthy"
        agent._write_stage_record(self.tmp, st)
        agent.run = self.orig_run
        res = self.mr._git_update({}, command_id="cmd-B", checkout=self.tmp)   # proceeds past the gate…
        self.assertIn("not a git checkout", res["error"])                    # …to the transaction itself


class ReconcileRemoteTests(unittest.TestCase):
    """The Responder side of #4b, round 4: an interrupted command is reconciled ONLY by its own
    command-linked receipt — written in the same atomic save that records the action's effect. No
    overlapping-target guesswork, and an absent ledger entry is NOT proof that an undo happened."""

    def setUp(self):
        import collections as _c
        import threading as _t
        import types as _ty
        self.state_file = os.path.join(tempfile.mkdtemp(), "response-state.json")
        st = type("R", (), {})()
        st.lock, st.ledger, st.receipts = _t.Lock(), {}, _c.OrderedDict()
        st._cmd_ctx, st.state_file, st.isolation = _t.local(), self.state_file, {"active": False}
        st.RECEIPTS_MAX = agent.Responder.RECEIPTS_MAX
        for name in ("_receipt_locked", "_save_ledger", "_ledger_add", "_ledger_remove_match",
                     "reconcile_remote", "_load_receipts"):
            setattr(st, name, _ty.MethodType(getattr(agent.Responder, name), st))
        self.st = st
        self.spec = {"label": "Block IP", "undo": "unblock_ip", "kind": "network"}

    def _as_command(self, cid, action):
        self.st._cmd_ctx.cid, self.st._cmd_ctx.action = cid, action

    def _done(self):
        self.st._cmd_ctx.cid = self.st._cmd_ctx.action = None

    def test_forward_action_applied_by_its_own_receipt(self):
        self._as_command("c1", "block_ip")
        tok = self.st._ledger_add("block_ip", self.spec, {"ip": "203.0.113.4"}, "203.0.113.4", "203.0.113.4")
        self._done()
        self.assertEqual(self.st.reconcile_remote("block_ip", {"ip": "203.0.113.4"}, command_id="c1"),
                         ("applied", tok))                    # exactly this command's undo token

    def test_matching_entry_from_another_command_is_not_proof(self):
        self._as_command("c1", "block_ip")
        self.st._ledger_add("block_ip", self.spec, {"ip": "203.0.113.4"}, "203.0.113.4", "203.0.113.4")
        self._done()
        # Same action, same target, but a DIFFERENT command: never credited, never given c1's token.
        self.assertEqual(self.st.reconcile_remote("block_ip", {"ip": "203.0.113.4"}, command_id="c9"),
                         ("unknown", None))

    def test_receipt_for_a_different_action_is_not_proof(self):
        self._as_command("c1", "block_ip")
        self.st._ledger_add("block_ip", self.spec, {"ip": "203.0.113.4"}, "203.0.113.4", "203.0.113.4")
        self._done()
        self.assertEqual(self.st.reconcile_remote("unblock_ip", {"ip": "203.0.113.4"}, command_id="c1"),
                         ("unknown", None))

    def test_absent_entry_is_not_proof_of_undo(self):
        # Round 4: an empty ledger used to count as "the undo happened". Without a receipt it is unknown.
        self.assertEqual(self.st.reconcile_remote("unblock_ip", {"ip": "203.0.113.4"}, command_id="c2"),
                         ("unknown", None))

    def test_undo_applied_by_its_receipt(self):
        self._as_command("c1", "block_ip")
        self.st._ledger_add("block_ip", self.spec, {"ip": "203.0.113.4"}, "203.0.113.4", "203.0.113.4")
        self._as_command("c2", "unblock_ip")
        self.st._ledger_remove_match("network", "203.0.113.4")   # the undo's success point
        self._done()
        self.assertEqual(self.st.reconcile_remote("unblock_ip", {}, command_id="c2"), ("applied", None))

    def test_no_command_id_is_unknown(self):
        self.assertEqual(self.st.reconcile_remote("block_ip", {"ip": "x"}), ("unknown", None))

    def test_local_actions_leave_no_receipt(self):
        self.st._ledger_add("block_ip", self.spec, {"ip": "198.51.100.1"}, "198.51.100.1", "198.51.100.1")
        self.assertEqual(len(self.st.receipts), 0)           # only mesh commands carry an id

    def test_receipts_persist_with_the_ledger(self):
        self._as_command("c1", "block_ip")
        tok = self.st._ledger_add("block_ip", self.spec, {"ip": "203.0.113.4"}, "203.0.113.4", "203.0.113.4")
        self._done()
        reloaded = self.st._load_receipts()                  # what a restarted agent would read
        self.assertEqual(reloaded["c1"]["action"], "block_ip")
        self.assertEqual(reloaded["c1"]["token"], tok)


class UnisolateReceiptTests(unittest.TestCase):
    """Finding #4, round 5 (macOS): unisolation may only record success — and a receipt — once the default
    pf rules are actually restored. A failed reload leaves the isolation ruleset loaded, so the prior
    isolation state is kept and no receipt is written."""

    def _state(self, reload_ok):
        import collections as _c
        import threading as _t
        import types as _ty
        st = type("R", (), {})()
        st.lock, st.ledger, st.receipts = _t.Lock(), {}, _c.OrderedDict()
        st._cmd_ctx, st.RECEIPTS_MAX = _t.local(), agent.Responder.RECEIPTS_MAX
        st.state_file = os.path.join(tempfile.mkdtemp(), "response-state.json")
        st.isolation = {"active": True, "at": 1.0, "allow": [], "prior_enabled": True}
        st.calls = []
        def pfctl(args, stdin=None):
            st.calls.append(args)
            if args[:1] == ["-f"]:
                return (reload_ok, "" if reload_ok else "pfctl: /etc/pf.conf: syntax error")
            return (True, "")
        st._pfctl = pfctl
        st._audit = lambda *a, **k: None
        st.status = lambda: {}
        for name in ("_receipt_locked", "_save_ledger", "unisolate_host"):
            setattr(st, name, _ty.MethodType(getattr(agent.Responder, name), st))
        return st

    def _run_as_command(self, st):
        orig_euid, orig_notify = os.geteuid, agent.notify_all
        try:
            os.geteuid = lambda: 0
            agent.notify_all = lambda *a, **k: None
            st._cmd_ctx.cid, st._cmd_ctx.action = "c-iso", "unisolate"
            return st.unisolate_host()
        finally:
            st._cmd_ctx.cid = st._cmd_ctx.action = None
            os.geteuid, agent.notify_all = orig_euid, orig_notify

    def test_failed_restore_keeps_isolation_and_writes_no_receipt(self):
        st = self._state(reload_ok=False)
        res = self._run_as_command(st)
        self.assertFalse(res["ok"])
        self.assertIn("still isolated", res["error"])
        self.assertTrue(st.isolation["active"])                    # prior state retained
        self.assertNotIn("c-iso", st.receipts)                     # nothing certifies a restore that didn't happen

    def test_confirmed_restore_records_receipt(self):
        st = self._state(reload_ok=True)
        res = self._run_as_command(st)
        self.assertTrue(res["ok"])
        self.assertFalse(st.isolation["active"])
        self.assertEqual(st.receipts["c-iso"]["action"], "unisolate")


if __name__ == "__main__":
    unittest.main()
