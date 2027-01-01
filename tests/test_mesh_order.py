#!/usr/bin/env python3
"""Changes and commands from a Mesh take effect once, and in the order they were made there.

A Mesh hands a job out again when it has seen no result for it. The job may never have arrived, or it was done and the
answer got lost. So an older "close" could follow a newer "open" that had already been confirmed, and close the alert
again. Here the jobs come as a Mesh sends them, and the real console of an agent carries them out on stores and
databases in a temporary folder. The same file runs in both agents' test folders.
"""
import contextlib
import gzip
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
        self.did, self.n, self.answers, self.made = [], 0, [], {}
        self.m = self.started()

    def started(self):
        """The part of the agent that talks to the Mesh, as after a (re)start."""
        m = agent.MeshReporter(self.cache, secrets=Secrets(), settings_file=os.path.join(self.tmp, "mesh.json"))
        m._report_hunt_result = lambda hid, res, cap: self.answers.append((hid, res))
        return m

    def job(self, path, body=None, order=True, n=None, concerns=("change",)):
        self.n = n or self.n + 1
        after = self.after("hunt-%d" % self.n)
        return {"id": "hunt-%d" % self.n, "kind": "apipost", "sql": "", "params": {"path": path, **({"body": body} if body is not None else {})},
                **({"order": [self.n, list(concerns), self.m._line["id"]], "after": after} if order else {})}

    def after(self, new):
        """The jobs that were made here with a lower number, as a Mesh says it with the next one."""
        self.made[new] = self.n
        return [i for i, n in self.made.items() if n < self.n]

    def respond(self, op, *concerns, **body):
        return self.job("/api/respond", {"op": op, **body}, concerns=concerns)

    def triage_job(self, status, *ids, **k):
        return self.job(TRIAGE, {"ids": list(ids), "status": status}, **k)

    def command(self, action, concerns="isolation", n=None):
        self.n = n or self.n + 1
        after = self.after("cmd-%d" % self.n)
        return {"id": "cmd-%d" % self.n, "action": action, "target": {}, **({"order": [self.n, [concerns], self.m._line["id"]], "after": after} if concerns else {})}

    def hand(self, *jobs, m=None):
        """Hand these over, as they come off the wire. What was answered: nothing for a job that is left alone."""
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
        for m, old in [(self.m, x) for x in older] + [(self.started(), x) for x in older]:
            for out in self.hand(old, m=m):                       # a job of before the restart isn't even answered, unless it was
                self.assertEqual((out["ok"], out.get("view")), (False, None))
                self.assertIn("arrived after a newer one", out["error"])
            self.assertTrue(self.is_open("a"))
            self.assertEqual(self.cases.get(iid)["status"], "open")

    def test_a_job_from_an_earlier_line_is_left_alone_whatever_its_number(self):
        self.alerts(["a"])
        late = [self.triage_job("closed", "a", n=2 ** 53 - 1), self.job("/api/triage?id=a&status=closed", n=2 ** 53 - 2)]
        mesh_again, agent_again, both = self.m, self.started(), self.started()
        for m in (mesh_again, both):
            m._line_join({"mesh_run": "another run"}, m._line_says())
        for m in (mesh_again, agent_again, both):
            self.m = m
            self.assertTrue(self.hand(self.triage_job("open", "a", n=5))[0]["ok"])       # the new numbers may well be lower
            for old in late:
                self.assertEqual(self.hand(old), [])
                self.assertNotIn(old["id"], m._cmd_outcomes)
            self.assertTrue(self.is_open("a"))
            again = {**late[0], "order": [4, ["change"], m._line["id"]]}                  # the Mesh still wants it, in the order it knows
            self.assertIn("arrived after a newer one", self.hand({**again, "id": "x"})[0]["error"])
            self.assertTrue(self.hand({**again, "id": "y%d" % id(m), "order": [6] + again["order"][1:], "after": list(self.made)})[0]["ok"])
            self.assertFalse(self.is_open("a"))

    def join(self, run, m=None):
        m = m or self.m
        m._line_at = float("-inf")                                # without the pause after two in a row
        m._line_join({"mesh_run": run}, m._line_says())

    def test_a_command_from_before_this_line_runs_only_if_it_is_the_newer_one(self):
        """It says which jobs the mesh knew of when it was made. What we did last is on disk."""
        unsure, done = agent.MeshReporter.UNSURE, {"isolation": "cmd-20", "ip": "cmd-30", "mcp": "cmd-31", "change": "cmd-31"}
        self.join("r1")
        self.order(self.command("unisolate", n=20))
        self.join("r2")
        self.order(self.command("block_ip", concerns="ip", n=30))
        both = self.command("quarantine_mcp", n=31)
        both["order"][1] = ["change", "mcp"]
        self.order(both)
        self.assertEqual(self.m._line_says()["done"], done)
        for n, (after, concerns, why) in enumerate((
                (["cmd-20"], ["isolation"], None), (["cmd-1", "cmd-20", "cmd-2"], ["isolation"], None), ([], ["isolation"], unsure), (["cmd-30"], ["isolation"], unsure),
                (["cmd-30"], ["ip"], None), (["cmd-20", "cmd-29"], ["ip"], unsure), ([], ["file"], None), (["x"], ["file"], None),
                (["cmd-20", "cmd-30"], ["ip", "isolation"], None), (["cmd-30"], ["ip", "isolation"], unsure), (["cmd-30"], ["ip", "file"], None),
                (["cmd-31"], ["change"], None), (["cmd-31"], ["mcp"], None),
                (None, ["ip"], unsure), ("cmd-30", ["ip"], unsure), ({"cmd-30": 1}, ["ip"], unsure), ([["cmd-30"]], ["ip"], unsure), (5, ["ip"], unsure), (None, ["file"], None))):
            for again in (False, True):
                with self.subTest(after=after, concerns=concerns, agent_started_again=again):
                    self.m = self.started()                       # from what is on disk
                    self.join("r3")
                    if again:
                        self.m = self.started()
                        self.join("r3")
                    self.assertEqual(self.m._line_says()["done"], done)
                    with mock.patch.object(self.m, "_save_cmd_ledger_locked", lambda: True):
                        late = self.command("block_ip", n=100 + 2 * n + again)
                        late["order"][1] = concerns
                        (_, ok, _, error), = self.order({**late, "after": after})
                        self.assertEqual((ok, error), (why is None, why))
                        self.assertEqual(self.m._line_says()["done"], {**done, **({} if why else {c: late["id"] for c in concerns})})
                        if why:                                   # and then a fresh one
                            (_, ok, _, error), = self.order(self.command("block_ip", concerns=concerns[0], n=500))
                            self.assertEqual((ok, error), (True, None))

    def test_several_that_waited_run_in_their_order(self):
        self.join("r1")
        self.order(self.command("unisolate", n=5))
        self.m = self.started()
        self.join("r2")
        first, second = {**self.command("isolate", n=6), "after": ["cmd-5"]}, {**self.command("unisolate", n=7), "after": ["cmd-5", "cmd-6"]}
        self.assertEqual([x[1] for x in self.order(second, first)], [True, True])
        self.assertEqual(self.did[-2:], ["isolate", "unisolate"])
        for late, why in (({**self.command("isolate", n=6), "id": "x", "after": ["cmd-5"]}, agent.MeshReporter.LATE), ({**self.command("isolate", n=8), "after": ["cmd-6"]}, agent.MeshReporter.UNSURE)):
            (_, ok, _, error), = self.order(late)
            self.assertEqual((ok, error), (False, why))

    def test_a_number_proves_nothing(self):
        """The mesh's whole machine was put back to an earlier moment, with its run, our line and its clock. So a job that it had
        sent before that can have a higher number than the newer ones, and the newer ones a lower one than we have seen."""
        self.join("r1")
        self.order(self.command("unisolate", n=5))
        held = {**self.command("isolate", n=90), "after": ["cmd-5"]}
        self.order({**self.command("isolate", n=10), "after": ["cmd-5"]}, {**self.command("unisolate", n=11), "after": ["cmd-5", "cmd-10"]})
        self.assertEqual(self.did[-2:], ["isolate", "unisolate"])
        no = dict(held)
        del no["after"]
        for job in (held, {**no, "id": "no list"}, {**no, "id": "none", "after": None}):
            (_, ok, _, error), = self.order(job)
            self.assertEqual((ok, error), (False, agent.MeshReporter.UNSURE))
        self.order({**self.command("isolate", n=80), "after": ["cmd-11"]})
        (_, ok, _, _), = self.order({**self.command("unisolate", n=12), "after": ["cmd-11", "cmd-80"]})       # its clock went back after it
        self.assertEqual((ok, self.did[-2:]), (True, ["isolate", "unisolate"]))

    def test_an_answer_to_a_question_from_an_earlier_line_changes_nothing(self):
        """By both of the ways that answers come in. Its job is left, and so is our line."""
        for way in ("poll", "report"):
            with self.subTest(way=way):
                self.setUp()
                m, asked, inside, newer = self.m, [], threading.Event(), threading.Event()
                m.url = "http://mesh.test"
                self.join("r1")

                def server(req, **k):
                    """The first question waits for its answer until the agent has met the next run."""
                    body = gzip.decompress(req.data) if req.headers.get("Content-encoding") == "gzip" else req.data
                    asked.append(json.loads(body)["line"])
                    run = "r1" if len(asked) == 1 else "r2"
                    if len(asked) == 1:
                        inside.set()
                        self.assertTrue(newer.wait(20))
                    said = {"mesh_run": run, "commands": [{**self.command("isolate", n=70 + len(asked)), "order": [70, ["isolation"], asked[-1]["id"]]}], "hunts": []}
                    return contextlib.closing(mock.Mock(read=lambda: json.dumps(said).encode()))
                ask = (lambda: m._process_jobs(m._poll_once())) if way == "poll" else m._push_once
                with mock.patch.object(agent.urllib.request, "urlopen", server), mock.patch.object(m, "_mesh_accepts_gzip", lambda: way == "report"), \
                        mock.patch.object(m, "_payload", lambda **k: {"line": m._line_says()}):
                    t = threading.Thread(target=ask, daemon=True)
                    t.start()
                    self.assertTrue(inside.wait(20))
                    self.join("r2")
                    before = m._line_says()
                    newer.set()
                    t.join(20)
                    self.assertEqual((m._line_says(), self.did), (before, []))
                    ask()                                         # and the next one is as it should be
                    self.assertEqual((asked[0]["mesh"], asked[1], self.did), ("r1", before, ["isolate"]))

    def test_what_is_kept_of_the_kinds_stays_small(self):
        for i in range(200):
            self.join("r%d" % i)
            self.m._too_late(self.command("x", concerns="c%d" % i))
        self.assertEqual((len(self.m._order_done), self.m._order_done["c199"]), (64, self.command("x", n=200)["id"]))
        for bad, kept in (({"order_done": []}, {}), ({"order_done": {"ip": 5, "file": ["r", 1], "mcp": "cmd-1", "job": None}}, {"mcp": "cmd-1"}), ({}, {})):
            with open(self.m._cmd_ledger_file, "w") as f:
                json.dump(bad, f)
            self.assertEqual(dict(self.started()._order_done), kept)

    def test_when_a_line_starts(self):
        m, seen = self.m, []
        with mock.patch.object(agent.time, "sleep", seen.append):
            first = m._line_says()
            self.assertEqual(first["mesh"], "")
            for none in (None, {}, {"mesh_run": None}, {"mesh_run": ""}, {"mesh_run": 5}, {"mesh_run": "x" * 65}):
                m._line_join(none, m._line_says())
                self.assertEqual(m._line_says(), first)
            m._line_join({"mesh_run": "r1"}, m._line_says())
            self.order(self.command("isolate"))
            r1 = m._line_says()
            self.assertEqual((r1["mesh"], r1["id"] != first["id"], len(m._order_seen)), ("r1", True, 1))
            m._line_join({"mesh_run": "r1"}, m._line_says())
            self.assertEqual((m._line_says(), len(m._order_seen), seen), (r1, 1, []))
            m._line_join({"mesh_run": "r2"}, m._line_says())
            self.assertEqual((len({first["id"], r1["id"], m._line_says()["id"], self.started()._line_says()["id"]}), len(m._order_seen)), (4, 0))
            self.assertEqual(seen, [5])                           # twice in a moment: don't ask again without a pause

    def test_the_line_changes_while_a_job_runs_or_waits(self):
        """What began in the old line comes before the new one's jobs; what still waited there doesn't run."""
        self.alerts(["a"])
        running, waiting, real = self.triage_job("closed", "a", n=50), self.triage_job("closed", "a"), self.m._run_apipost
        begun, go, ran = threading.Event(), threading.Event(), []

        def slow(params, concerns):
            ran.append(params["body"]["status"])
            if not begun.is_set():
                begun.set()
                self.assertTrue(go.wait(20))
            return real(params, concerns)
        with mock.patch.object(self.m, "_run_apipost", slow):
            t1 = threading.Thread(target=self.m._process_jobs, args=({"hunts": [running, waiting]},), daemon=True)
            t1.start()
            self.assertTrue(begun.wait(20))
            self.m._line_join({"mesh_run": "another run"}, self.m._line_says())
            t2 = threading.Thread(target=self.m._process_jobs, args=({"hunts": [{**self.triage_job("open", "a", n=1), "after": [running["id"], waiting["id"]]}]},), daemon=True)
            t2.start()
            go.set()
            t1.join(20), t2.join(20)
        self.assertEqual(ran, ["closed", "open"])
        self.assertTrue(self.is_open("a"))

    def test_a_mesh_that_gives_no_order(self):
        self.alerts(["a"])
        close, reopen = self.triage_job("closed", "a", order=False), self.triage_job("open", "a", order=False)
        self.hand(close, reopen, close)
        self.assertTrue(self.is_open("a"))
        for bad in ("x", [], ["1", ["change"]], [True, ["change"]], [1, None], [1, []], [1, "change"], [1, [1]], [0, ["change"]], [2 ** 53, ["change"]], {"n": 1}, ["run", 1, "change"], [1, ["change"]], [1, ["change"], 5], ["1", ["change"], "x"], [True, ["change"], "x"],
                    [1, [], "x"], [1, "change", "x"], [1, [1], "x"], [0, ["change"], "x"], [2 ** 53, ["change"], "x"]):
            self.assertTrue(self.hand({**self.triage_job("open", "a", order=False), "order": bad})[0]["ok"], bad)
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
        self.m = m
        self.assertTrue(self.hand(self.triage_job("closed", "a"))[0]["ok"])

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

        def slow(params, concerns):
            if params["body"]["status"] == "closed":
                begun.set()
                self.assertTrue(go.wait(20))
            return real(params, concerns)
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
            self.assertIsNone(self.m._too_late({"order": [5000 + i, ["what-%d" % i], self.m._line["id"]]}))
        self.assertEqual(len(self.m._order_seen), self.m.ORDER_KEPT)


class Commands(Host):
    def test_an_older_command_that_comes_too_late_is_refused(self):
        isolate, lift = self.command("isolate"), self.command("unisolate")
        self.order(lift)
        self.assertEqual(self.order(isolate, m=self.started()), [])                    # sent before a restart
        (cid, ok, _, error), = self.order(isolate)
        self.assertEqual((cid, ok), (isolate["id"], False))
        self.assertIn("arrived after a newer one", error)
        self.assertEqual(self.did, ["unisolate"])

    def test_in_order_each_runs_once(self):
        isolate, lift = self.command("isolate"), self.command("unisolate")
        self.order(isolate)
        self.order(isolate, lift)
        self.m = self.started()
        self.order(isolate, lift, self.command("block_ip", concerns="ip"))
        self.assertEqual(self.did, ["isolate", "unisolate", "block_ip"])

    def test_what_concerns_something_else_or_has_no_order_still_runs(self):
        block, lift, plain = self.command("block_ip", concerns="ip"), self.command("unisolate"), self.command("isolate", concerns=None)
        self.order(lift, block, plain)
        self.assertEqual(self.did, ["block_ip", "unisolate", "isolate"])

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


class BothWays(Host):
    """The same containment can come as a command and as a change for this host's console. Here the machine is a dict that
    refuses what is already so, like the real actions do, so a repeat can't hide behind them."""
    PAIRS = [("block-target", "unblock-target", "blocked")] + [("isolate", "unisolate", "isolated")] * hasattr(agent.Responder, "isolate_host")

    def setUp(self):
        super().setUp()
        self.now, r = {}, self.cache.responder

        def act(what, to):
            if self.now.get(what, False) == to:
                return {"ok": False, "error": "already so"}
            self.now[what] = to
            return {"ok": True, "result": what}
        does = {"isolate": ("isolated", True), "unisolate": ("isolated", False), "block_ip": ("blocked", True), "unblock_ip": ("blocked", False)}
        r.execute_remote.side_effect = lambda action, target, **k: act(*does[action])
        r.isolate_host.side_effect = lambda **k: act(*does["isolate"])
        r.unisolate_host.side_effect = lambda **k: act(*does["unisolate"])
        r.block_target.side_effect = lambda **k: [act(*does["block_ip"])]
        r.unblock_target.side_effect = lambda **k: act(*does["unblock_ip"])
        r.undo.side_effect = lambda *a, **k: act(*does["unisolate"])
        r.status.return_value = {}
        self.cache.invalidate = lambda: None

    def one(self, op, posted):
        concerns = "isolation" if "iso" in op else "ip"
        if not posted:
            return self.command({"block-target": "block_ip", "unblock-target": "unblock_ip"}.get(op, op), concerns=concerns)
        return self.respond(op, concerns, target={"ip": "192.0.2.1"}, confirm=True)

    def run_jobs(self, *jobs, m=None):
        m, said = m or self.m, {}
        real = m._remember_cmd
        with mock.patch.object(m, "_remember_cmd", lambda *a, **k: (said.update({a[0]: a[1]}), real(*a, **k))):
            m._process_jobs(json.loads(json.dumps({"commands": [j for j in jobs if "action" in j], "hunts": [j for j in jobs if "action" not in j]})))
        return [said.get(j["id"]) for j in jobs]

    def test_the_last_one_confirmed_stays(self):
        """First the lost one, then the same again another way, then its opposite. Then the lost one turns up."""
        for on, off, what in self.PAIRS:
            for ways in ((True, False, False), (False, True, True), (True, True, False), (False, False, True)):
                with self.subTest(on=on, posted=ways):
                    lost, again, back = self.one(on, ways[0]), self.one(on, ways[1]), self.one(off, ways[2])
                    self.assertEqual(self.run_jobs(again), [True])
                    self.assertEqual(self.run_jobs(back), [True])
                    self.assertFalse(self.now[what])
                    for m in (self.m, self.started()):
                        self.assertEqual(self.run_jobs(lost, m=m)[0] or False, False)
                        self.assertFalse(self.now[what])

    def test_one_batch_of_both_kinds_runs_in_order(self):
        for ways in ((True, False), (False, True)):
            for on, off, what in self.PAIRS:
                self.assertEqual(self.run_jobs(self.one(on, ways[0]), self.one(off, ways[1])), [True, True])
                self.assertFalse(self.now[what])
                self.assertEqual(self.run_jobs(self.one(off, ways[0]), self.one(on, ways[1]))[1], True)
                self.assertTrue(self.now.pop(what))

    def test_an_undo_or_a_plan_counts_for_everything_it_may_touch(self):
        isolate = self.command("isolate")
        undo = self.respond("undo", "file", "ip", "isolation", "job", "mcp", "process", token="t")
        self.now["isolated"] = True
        self.assertEqual(self.run_jobs(undo), [True])
        self.assertEqual(self.run_jobs(isolate), [False])
        self.assertFalse(self.now["isolated"])

    def test_containment_goes_ahead_of_a_slow_change_to_something_else(self):
        self.alerts(["a"])
        ran = []
        with mock.patch.object(self.m, "_run_change", side_effect=lambda j: ran.append(j["id"]) or {"ok": True}), \
                mock.patch.object(self.m, "_run_command", side_effect=lambda j: ran.append(j["id"])):
            slow, policy = self.triage_job("closed", "a"), self.job("/api/mcp-supply-chain", {}, concerns=("change", "mcp"))
            isolate, mcp, plain = self.command("isolate"), self.command("quarantine_mcp", concerns="mcp"), self.command("restart", concerns=None)
            self.run_jobs(slow, policy, isolate, mcp, plain)
        self.assertEqual(ran, [x["id"] for x in (isolate, slow, policy, mcp, plain)])

    def test_a_command_waits_for_a_change_that_outlived_its_wait(self):
        ended = threading.Event()
        self.m._unfinished.append(({"isolation"}, ended))
        block, lift = self.command("block_ip", concerns="ip"), self.command("unisolate")
        self.now["isolated"] = True
        with mock.patch.object(threading.Event, "wait", lambda ev, t=None: ev.is_set()):
            self.assertEqual(self.run_jobs(block, lift), [True, False])
        self.assertTrue(self.now["isolated"])
        ended.set()
        self.assertEqual(self.run_jobs(self.command("unisolate")), [True])
        self.assertEqual(self.m._unfinished, [])

    def test_two_threads_with_several_concerns_cannot_block_each_other(self):
        a = [self.job("/api/rules-test", {}, concerns=("ip", "file")) for _ in range(30)]
        b = [self.job("/api/rules-test", {}, concerns=("file", "ip")) for _ in range(30)]
        with mock.patch.object(self.m, "_run_apipost", return_value={"ok": True}):
            threads = [threading.Thread(target=self.m._process_jobs, args=({"hunts": x},), daemon=True) for x in (a, b)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(20)
                self.assertFalse(t.is_alive())


class Says(Host):
    def test_the_agent_says_that_it_keeps_the_order(self):
        self.m.url = "http://127.0.0.1:9"
        with mock.patch.object(agent.urllib.request, "urlopen", side_effect=OSError) as asked, self.assertRaises(OSError):
            self.m._poll_once()
        first = json.loads(asked.call_args[0][0].data)["line"]
        self.assertEqual((first["mesh"], len(first["id"])), ("", 16))
        reply = mock.MagicMock()
        reply.__enter__.return_value.read.return_value = b'{"ok": true, "mesh_run": "r1", "commands": [], "hunts": []}'
        with mock.patch.object(agent.urllib.request, "urlopen", return_value=reply):
            self.assertEqual(self.m._poll_once(), {"commands": [], "hunts": []})
        self.cache.get = lambda: {}
        said = self.m._payload()["line"]
        self.assertEqual((said, said["mesh"], said["id"] != first["id"]), ({**self.m._line, "done": {}}, "r1", True))


if __name__ == "__main__":
    unittest.main()
