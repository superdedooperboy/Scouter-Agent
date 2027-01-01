#!/usr/bin/env python3
"""Changes and commands from a Mesh take effect once, and in the order they were made there.

A Mesh hands a job out again when it has seen no result for it. The job may never have arrived, or it was done and the
answer got lost. So an older "close" could follow a newer "open" that had already been confirmed, and close the alert
again. Here the jobs come as a Mesh sends them, and the real console of an agent carries them out on stores and
databases in a temporary folder. The same file runs in both agents' test folders.
"""
import json
import os
import sys
import threading
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
import agent  # noqa: E402
import test_bulk_changes  # noqa: E402

TRIAGE, CASES = "/api/triage-bulk", "/api/incidents-bulk"


class Secrets(dict):
    keychain = False

    def set(self, k, v):
        self[k] = v
        return "memory"


class Host(test_bulk_changes.Agent):
    locals().update({n: None for n in dir(test_bulk_changes.Agent) if n.startswith("test_")})   # they run in their own file

    def setUp(self):
        super().setUp()
        self.cache.mesh_write_token = self.srv.RequestHandlerClass.mesh_token = "relay-in-this-test"
        self.cache.http_server = self.srv
        self.cache.responder = mock.Mock()
        self.cache.responder._accepts_remote.return_value = True
        self.cache.responder.execute_remote.side_effect = lambda action, target, **k: self.did.append(action) or {"ok": True, "result": action}
        self.did, self.n, self.answers = [], 0, []
        self.m = self.started()

    def started(self):
        """The part of the agent that talks to the Mesh, as after a (re)start."""
        m = agent.MeshReporter(self.cache, secrets=Secrets(), settings_file=os.path.join(self.tmp, "mesh.json"))
        m._report_hunt_result = lambda hid, res, cap: self.answers.append((hid, res))
        return m

    def job(self, path, body=None, run="run-1", n=None):
        self.n = n or self.n + 1
        return {"id": "hunt-%s-%d" % (run, self.n), "kind": "apipost", "sql": "", "params": {"path": path, **({"body": body} if body is not None else {})},
                **({"order": [run, self.n, "change"]} if run else {})}

    def triage_job(self, status, *ids, **k):
        return self.job(TRIAGE, {"ids": list(ids), "status": status}, **k)

    def command(self, action, run="run-1", concerns="isolation"):
        self.n += 1
        return {"id": "cmd-%d" % self.n, "action": action, "target": {}, **({"order": [run, self.n, concerns]} if concerns else {})}

    def hand(self, *jobs, m=None):
        """Hand these over, as they come off the wire. What was answered."""
        del self.answers[:]
        (m or self.m)._process_jobs(json.loads(json.dumps({"hunts": jobs})))
        return [r for _, r in self.answers]

    def order(self, *cmds, m=None):
        sent = []
        m = m or self.m
        real = m._remember_cmd
        with mock.patch.object(m, "_remember_cmd", lambda *a, **k: (sent.append(a[:4]), real(*a, **k))):
            m._process_jobs(json.loads(json.dumps({"commands": cmds})))
        return sent

    def is_open(self, *ids):
        """In the triage file, and in the history."""
        tri = agent.TriageStore(path=self.triage.path)
        rows = dict(self.history.conn.execute("SELECT node_id,triage_status FROM alerts").fetchall())
        out = {(tri.get(i) or {}).get("status", "open") for i in ids} | {rows[i] for i in ids}
        self.assertEqual(len(out), 1, out)
        return out == {"open"}


class Changes(Host):
    def test_a_repeated_change_is_answered_and_not_made_again(self):
        self.alerts(["a", "b"])
        close, reopen = self.triage_job("closed", "a", "b"), self.triage_job("open", "a")
        first, = self.hand(close)
        self.assertEqual((first["ok"], first["view"]["count"]), (True, 2))
        self.hand(reopen)
        for m in (self.m, self.started()):                       # also after a restart
            again, = self.hand(close, m=m)
            self.assertEqual((again["ok"], again["error"], again["view"]["count"]), (True, None, 2))
            self.assertTrue(self.is_open("a"))
            self.assertFalse(self.is_open("b"))

    def test_a_note_is_added_once_and_a_case_is_made_once(self):
        self.alerts(["a"])
        made = self.job("/api/incident-members", {"op": "add", "id": "new", "members": [{"id": "a"}]})
        for _ in range(3):
            self.hand(made)
        iid, = [c["id"] for c in self.cases.list()]
        note = self.job("/api/incident-note", {"id": iid, "text": "once"})
        for start in (lambda: self.m, lambda: self.m, self.started):
            self.assertTrue(self.hand(note, m=start())[0]["ok"])
        self.assertEqual([n["text"] for n in self.cases.get(iid)["notes"]], ["once"])

    def test_an_older_change_that_comes_too_late_is_refused(self):
        self.alerts(["a"])
        iid = self.case("a")
        older = [self.triage_job("closed", "a"), self.job("/api/triage?id=a&status=closed"),
                 self.job(CASES, {"ids": [iid], "status": "closed", "cascade": True}), self.job("/api/incidents?id=%s&status=closed&cascade=1" % iid)]
        self.assertTrue(self.hand(self.triage_job("open", "a"))[0]["ok"])
        for m in (self.m, self.started(), self.started()):
            for old in older:
                out, = self.hand(old, m=m)
                self.assertEqual((out["ok"], out.get("view")), (False, None))
                self.assertIn("arrived after a newer one", out["error"])
                self.assertTrue(self.is_open("a"))
                self.assertEqual(self.cases.get(iid)["status"], "open")

    def test_the_mesh_can_start_again(self):
        self.alerts(["a"])
        self.n = 50
        self.hand(self.triage_job("closed", "a"))
        self.assertTrue(self.hand(self.triage_job("open", "a", run="run-2", n=1))[0]["ok"])
        self.assertTrue(self.is_open("a"))
        self.assertFalse(self.hand(self.triage_job("closed", "a", run="run-1", n=49))[0]["ok"])

    def test_a_mesh_that_gives_no_order(self):
        self.alerts(["a"])
        close, reopen = self.triage_job("closed", "a", run=None), self.triage_job("open", "a", run=None)
        self.hand(close, reopen, close)
        self.assertTrue(self.is_open("a"))
        for bad in ("x", [], ["r", "1", "change"], ["r", True, "change"], ["r", 1, None], [1, 1, "change"], {"n": 1}):
            self.assertTrue(self.hand({**self.triage_job("open", "a", run=None), "order": bad})[0]["ok"], bad)
        self.assertEqual(len(self.m._order_seen), 0)

    def test_a_change_the_agent_was_stopped_in_is_not_made_blindly(self):
        self.alerts(["a"])
        close = self.triage_job("closed", "a")
        with mock.patch.object(self.m, "_run_apipost", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.hand(close)
        m = self.started()
        for _ in range(2):
            out, = self.hand(close, m=m)
            self.assertEqual(out["ok"], False)
            self.assertIn("isn't known whether it was made", out["error"])
        self.assertTrue(self.is_open("a"))
        self.assertTrue(self.hand(self.triage_job("closed", "a"), m=m)[0]["ok"])

    def test_nothing_is_done_that_could_not_be_recorded(self):
        self.alerts(["a"])
        with mock.patch.object(self.m, "_save_cmd_ledger_locked", return_value=False):
            out, = self.hand(self.triage_job("closed", "a"))
        self.assertIn("could not durably record", out["error"])
        self.assertTrue(self.is_open("a"))

    def test_the_other_thread_cannot_overtake(self):
        self.alerts(["a"])
        close, reopen, real = self.triage_job("closed", "a"), self.triage_job("open", "a"), self.m._run_apipost
        begun, go = threading.Event(), threading.Event()

        def slow(params):
            if params["body"]["status"] == "closed":
                begun.set()
                self.assertTrue(go.wait(20))
            return real(params)
        with mock.patch.object(self.m, "_run_apipost", slow):
            t1 = threading.Thread(target=self.m._process_jobs, args=({"hunts": [close]},), daemon=True)
            t1.start()
            self.assertTrue(begun.wait(20))
            t2 = threading.Thread(target=self.m._process_jobs, args=({"hunts": [close, reopen]},), daemon=True)
            t2.start()
            t2.join(0.3)
            self.assertTrue(t2.is_alive())
            go.set()
            t1.join(20), t2.join(20)
        self.assertEqual([(h, r["ok"]) for h, r in self.answers], [(close["id"], True), (close["id"], True), (reopen["id"], True)])
        self.assertTrue(self.is_open("a"))

    def test_a_change_that_outlives_the_wait_still_comes_before_the_next(self):
        self.alerts(["a"])
        begun, go, real = threading.Event(), threading.Event(), self.triage.set_many
        ask = agent.console_inside

        def slow(ids, status, *a, **k):
            if status == "closed":
                begun.set()
                go.wait(20)
            return real(ids, status, *a, **k)
        with mock.patch.object(self.triage, "set_many", slow), mock.patch.object(agent, "console_inside", lambda *a, **k: ask(*a, **{**k, "timeout": 0.5 if not begun.is_set() else 20})):
            out, = self.hand(self.triage_job("closed", "a"))
            self.assertIn("isn't known whether it was made", out["error"])
            with mock.patch.object(threading.Event, "wait", lambda ev, t=None: ev.is_set()):       # it goes on for longer than anyone waits
                out, = self.hand(self.triage_job("open", "a"))
            self.assertIn("an earlier change is still being made", out["error"])
            threading.Timer(0.3, go.set).start()
            self.assertTrue(self.hand(self.triage_job("open", "a"))[0]["ok"])
        self.assertTrue(self.is_open("a"))

    def test_what_is_kept_of_an_answer_is_small(self):
        big = {"ok": True, "count": 3, "why": "short", "text": "x" * 400, "rows": ["y" * 100] * 100}
        with mock.patch.object(self.m, "_run_apipost", return_value={"ok": True, "view": big}):
            job = self.job("/api/rules-test", {})
            self.assertEqual(self.hand(job)[0]["view"], big)
            self.assertEqual(self.hand(job)[0]["view"], {"ok": True, "count": 3, "why": "short"})
            for _ in range(agent.MESH_CMD_LEDGER_MAX + 20):
                self.m._cmd_reserve("x%d" % _)
            self.assertEqual(len(self.m._cmd_extra), 0)
        for i in range(200):
            self.assertIsNone(self.m._too_late({"order": ["later-%d" % i, 1, "change"]}))
        self.assertEqual(len(self.m._order_seen), self.m.ORDER_KEPT)


class Commands(Host):
    def test_an_older_command_that_comes_too_late_is_refused(self):
        isolate, lift = self.command("isolate"), self.command("unisolate")
        self.order(lift)
        for m in (self.m, self.started()):
            (cid, ok, _, error), = self.order(isolate, m=m)
            self.assertEqual((cid, ok), (isolate["id"], False))
            self.assertIn("arrived after a newer one", error)
        self.assertEqual(self.did, ["unisolate"])

    def test_in_order_each_runs_once(self):
        isolate, lift = self.command("isolate"), self.command("unisolate")
        self.order(isolate)
        self.order(isolate, lift)
        self.order(isolate, lift, self.command("block_ip", concerns="ip"), m=self.started())
        self.assertEqual(self.did, ["isolate", "unisolate", "block_ip"])

    def test_what_concerns_something_else_or_has_no_order_still_runs(self):
        block, lift, plain = self.command("block_ip", concerns="ip"), self.command("unisolate"), self.command("isolate", concerns=None)
        self.order(lift, block, plain)
        self.assertEqual(self.did, ["unisolate", "block_ip", "isolate"])

    def test_the_other_thread_cannot_overtake(self):
        isolate, lift, begun, go = self.command("isolate"), self.command("unisolate"), threading.Event(), threading.Event()

        def act(action, target, **k):
            if action == "isolate":
                begun.set()
                self.assertTrue(go.wait(20))
            self.did.append(action)
            return {"ok": True}
        self.cache.responder.execute_remote.side_effect = act
        self.m._report_result = lambda *a, **k: self.m._remember_cmd(*(a + (None,) * 4)[:4])
        t1 = threading.Thread(target=self.m._process_jobs, args=({"commands": [isolate]},), daemon=True)
        t1.start()
        self.assertTrue(begun.wait(20))
        t2 = threading.Thread(target=self.m._process_jobs, args=({"commands": [isolate, lift]},), daemon=True)
        t2.start()
        t2.join(0.3)
        self.assertTrue(t2.is_alive())
        go.set()
        t1.join(20), t2.join(20)
        self.assertEqual(self.did, ["isolate", "unisolate"])


class Says(Host):
    def test_the_agent_says_that_it_keeps_the_order(self):
        self.m.url = "http://127.0.0.1:9"
        with mock.patch.object(agent.urllib.request, "urlopen", side_effect=OSError) as asked, self.assertRaises(OSError):
            self.m._poll_once()
        self.assertEqual(json.loads(asked.call_args[0][0].data)["ordered"], 1)
        self.cache.get = lambda: {}
        self.assertEqual(self.m._payload()["ordered"], 1)


if __name__ == "__main__":
    unittest.main()
