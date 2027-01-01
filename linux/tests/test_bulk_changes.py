#!/usr/bin/env python3
"""A change to several alerts or investigations: what the agent says it did is what it saved. Real requests to the real
server, over stores and databases in a temporary folder. The same file runs in both agents' test folders.
"""
import json
import os
import sqlite3
import sys
import threading
import time
import unittest
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
import agent  # noqa: E402
import test_console_home  # noqa: E402
import test_local_safety  # noqa: E402

BULK, CASES = "/api/triage-bulk", "/api/incidents-bulk"


class Agent(test_local_safety.Console):
    locals().update({n: None for n in dir(test_local_safety.Console) if n.startswith("test_")})   # they run in their own file

    def setUp(self):
        super().setUp()
        db = os.path.join(self.tmp, "h.db")
        self.history = agent.HistoryDB(path=db)
        self.addCleanup(self.history.conn.close)
        self.assertTrue(os.path.samefile(self.history.conn.execute("PRAGMA database_list").fetchone()[2], db))
        self.triage = agent.TriageStore(path=os.path.join(self.tmp, "triage.json"))
        self.cases = agent.IncidentStore(path=os.path.join(self.tmp, "incidents.json"))
        self.addCleanup(self.cases.db.close)
        vars(self.cache).update(triage=self.triage, history=self.history, incidents=self.cases, lifecycle=None, data=None, suppressions=None, mesh_write_token="",
                                invalidate=lambda: None, resolve_node=lambda nid: ("process", {"exe": "/bin/" + nid}, []))
        keys = self.cache.console_auth.sign_in(self.cache.console_auth.new_code())
        self.keys = {"X-Scouter-View": keys["view"], "X-Scouter-Control": keys["control"]}

    def alerts(self, ids, status="open"):
        with self.history.conn as c:
            c.executemany("INSERT INTO alerts(node_id,triage_status) VALUES(?,?)", [(i, status) for i in ids])
        return ids

    def post(self, path, body=None):
        st, raw = self.ask("POST", path, body, self.keys)
        return st, json.loads(raw)

    def saved(self, status):
        """The alerts that have this status after a restart: in the triage file, and in the history."""
        again = agent.TriageStore(path=self.triage.path).as_map()
        rows = self.history.conn.execute("SELECT node_id FROM alerts WHERE triage_status=?", (status,)).fetchall()
        return {k for k, r in again.items() if r["status"] == status}, {r[0] for r in rows}

    def case(self, *members, iid="new"):
        iid = self.cases.add_members(iid, [{"id": m} for m in members])[1]
        self.cases.reconcile([])                                 # as every snapshot does
        return iid


class BulkTriage(Agent):
    def test_a_request_is_done_in_full_or_refused_before_anything_is_written(self):
        for n in (4999, 5000):
            ids = self.alerts(["%d-%d" % (n, i) for i in range(n)])
            st, d = self.post(BULK, {"ids": ids + ids[:3], "status": "investigating"})
            self.assertEqual((st, d["ok"], d["count"]), (200, True, n))                  # each alert counts once
            for got in self.saved("investigating"):
                self.assertTrue(set(ids) <= got)
        ids = self.alerts(["x%d" % i for i in range(5001)])
        st, d = self.post(BULK, {"ids": ids, "status": "investigating"})
        self.assertEqual((st, d["ok"], d["limit"]), (413, False, 5000))
        for got in self.saved("investigating"):
            self.assertFalse(set(ids) & got)

    def test_what_the_console_sends_for_5001_alerts_is_saved_in_full(self):
        page = test_console_home.ConsoleHome("test_the_console_opens_on_overview")
        page.setUpClass()
        out = page.queue("""rows=many(5001); renderAlerts(); selectAllMatching(); applyBulk('closed:Benign'); el('closeNote').value='why'; await closeModalConfirm(); await tick();
out.bodies=sent.map(s=>s[1]); out.left=alertSel.size;""")
        self.assertEqual(([len(b["ids"]) for b in out["bodies"]], out["left"]), ([5000, 1], 0))
        ids = self.alerts(["n%03d" % i for i in range(5001)])
        for b in out["bodies"]:
            st, d = self.post(BULK, b)
            self.assertEqual((st, d["count"]), (200, len(b["ids"])))
        for got in self.saved("closed"):
            self.assertEqual(got, set(ids))
        self.assertEqual(self.triage.get("n5000")["note"], "why")

    def test_a_change_that_could_not_be_saved_says_so(self):
        self.alerts(["a", "b"])
        self.post(BULK, {"ids": ["a"], "status": "investigating"})
        with mock.patch.object(agent.os, "replace", side_effect=OSError("no space left")):
            st, d = self.post(BULK, {"ids": ["a", "b"], "status": "closed", "substatus": "Benign"})
            self.assertEqual((st, d["ok"], d["count"]), (500, False, 0))
            self.assertIn("couldn't save", d["error"])
            st, d = self.post("/api/triage?id=b&status=investigating")
            self.assertEqual((st, d["ok"]), (500, False))
        self.assertEqual([self.triage.get(i)["status"] for i in "ab"], ["investigating", "open"])     # nor kept in memory
        self.assertEqual(self.saved("closed"), (set(), set()))
        real, self.history.conn = self.history.conn, mock.MagicMock()
        self.history.conn.executemany.side_effect = sqlite3.OperationalError("disk I/O error")
        self.history.conn.__exit__.return_value = False
        try:
            st, d = self.post(BULK, {"ids": ["a", "b"], "status": "open"})
        finally:
            self.history.conn = real
        self.assertEqual((st, d["ok"]), (500, False))
        st, d = self.post("/api/triage?id=b&status=closed&substatus=Benign&note=why")
        self.assertEqual((st, d["triage"]["substatus"], d["triage"]["note"]), (200, "Benign", "why"))
        self.assertEqual(self.saved("closed"), ({"b"}, {"b"}))

    def test_bad_requests(self):
        for body in ({"ids": "a", "status": "open"}, {"ids": ["a"], "status": "gone"}, {}):
            self.assertEqual(self.post(BULK, body)[0], 400)
        for body in ({"ids": ["a"], "status": "open", "expect": ["a"]}, {"ids": ["a"], "status": "open", "expect": {"a": "b"}}):
            self.assertEqual(self.post(CASES, body)[0], 400)
        self.assertEqual(self.post(CASES, {"ids": ["c%d" % i for i in range(5001)], "status": "open"})[0], 413)


class BulkCases(Agent):
    def test_an_alert_that_joins_at_the_last_moment_is_not_changed_unseen(self):
        self.alerts(["a", "b", "late"])
        iid, other = self.case("a", "b"), self.case("z")
        seen = {iid: ["a", "b"], other: ["z"]}
        self.case("late", iid=iid)                       # after the console looked, before it wrote
        for status in ("investigating", "open", "closed"):
            st, d = self.post(CASES, {"ids": [other, iid], "status": status, "cascade": True, "expect": seen})
            self.assertEqual((st, d["ok"], d["changed"]), (409, False, [iid]))
        self.assertEqual([self.cases.get(i)["status"] for i in (iid, other)], ["open", "open"])      # not even the other one
        self.assertEqual(self.triage.as_map(), {})
        seen[iid].append("late")
        st, d = self.post(CASES, {"ids": [other, iid], "status": "investigating", "cascade": True, "expect": seen})
        self.assertEqual((st, d["count"], d["missing"]), (200, 2, 0))
        self.assertEqual(self.saved("investigating"), ({"a", "b", "late", "z"}, {"a", "b", "late"}))

    def test_alerts_that_left_or_were_not_named_do_not_stop_a_change(self):
        iid = self.case("a", "b")
        self.cases.remove_members(iid, ["b"])
        self.cases.reconcile([])
        st, d = self.post(CASES, {"ids": [iid, "gone"], "status": "investigating", "cascade": True, "expect": {iid: ["a", "b"]}})
        self.assertEqual((st, d["count"], d["missing"], set(self.triage.as_map())), (200, 1, 1, {"a"}))
        st, d = self.post(CASES, {"ids": [iid], "status": "closed", "substatus": "Benign"})          # as the managing server asks
        self.assertEqual((st, d["ok"], self.triage.get("a")["status"]), (200, True, "investigating"))
        st, d = self.post("/api/incidents?id=%s&status=closed&cascade=1" % iid)
        self.assertEqual((st, d["ok"], self.triage.get("a")["status"]), (200, True, "closed"))
        self.assertEqual(self.post("/api/incidents?id=nope&status=closed")[0], 404)

    def test_alerts_that_could_not_be_saved_are_reported(self):
        iid = self.case("a")
        with mock.patch.object(self.triage, "_save", return_value=False):
            self.assertEqual(self.post(CASES, {"ids": [iid], "status": "investigating", "cascade": True})[0], 500)
            self.assertEqual(self.post("/api/incidents?id=%s&status=investigating&cascade=1" % iid)[0], 500)


class Membership(Agent):
    """An edit counts at once: no snapshot runs between it and the change that follows."""

    def test_an_alert_just_removed_is_left_alone_and_one_just_added_is_not(self):
        for path in ("bulk", "one"):
            a, b, c = self.alerts([path + x for x in "abc"])
            iid = self.case(a, b)
            self.assertEqual(self.post("/api/incident-members", {"op": "remove", "id": iid, "ids": [b]})[0], 200)
            self.assertEqual(self.post("/api/incident-members", {"op": "add", "id": iid, "members": [{"id": c}]})[0], 200)
            st, d = self.ask("GET", "/api/incidents?compact=1", None, self.keys)
            row = next(x for x in json.loads(d)["incidents"] if x["id"] == iid)
            self.assertEqual((st, row["members"], row["size"]), (200, [a, c], 2))
            if path == "bulk":
                st, d = self.post(CASES, {"ids": [iid], "status": "closed", "substatus": "Benign", "cascade": True, "expect": {iid: [a, c]}})
            else:
                st, d = self.post("/api/incidents?id=%s&status=closed&substatus=Benign&cascade=1" % iid)
            self.assertEqual((st, d["ok"]), (200, True))
            again = agent.IncidentStore(path=self.cases.path)
            self.addCleanup(again.db.close)
            self.assertEqual((again.get(iid)["status"], again.get(iid)["members"]), ("closed", [a, c]))
            for got in self.saved("closed"):
                self.assertEqual({i for i in got if i.startswith(path)}, {a, c})

    def test_an_edit_between_the_check_and_the_change_is_noticed(self):
        a, b, c = self.alerts(["a", "b", "c"])
        iid = self.case(a, b)
        seen = {iid: self.cases.list(evidence=False)[0]["members"]}
        self.cases.add_members(iid, [{"id": c}])
        st, d = self.post(CASES, {"ids": [iid], "status": "closed", "cascade": True, "expect": seen})
        self.assertEqual((st, d["changed"], self.triage.as_map()), (409, [iid], {}))
        self.cases.remove_members(iid, [b, c])
        st, d = self.post(CASES, {"ids": [iid], "status": "closed", "cascade": True, "expect": seen})
        self.assertEqual((st, set(self.triage.as_map())), (200, {a}))

    def test_the_next_snapshot_agrees_with_the_edit(self):
        iid = self.case("a", "b")
        self.cases.remove_members(iid, ["b"])
        self.cases.add_members(iid, [{"id": "c", "severity": "high"}])
        now = self.cases.get(iid)
        self.cases.reconcile([])
        got = self.cases.get(iid)
        self.assertEqual((got["members"], got["size"], got["severity"]), (now["members"], now["size"], "high"))

    def test_an_alert_joining_during_the_change_waits(self):
        iid, order = self.case("a"), []
        real = self.triage.set_many

        def slow(*a, **k):
            t = threading.Thread(target=lambda: (self.cases.add_members(iid, [{"id": "late"}]), order.append("joined")))
            t.start()
            self.addCleanup(t.join)
            t.join(0.3)
            order.append("alerts saved")
            return real(*a, **k)
        with mock.patch.object(self.triage, "set_many", slow):
            self.assertEqual(self.post(CASES, {"ids": [iid], "status": "closed", "cascade": True})[0], 200)
        for _ in range(100):
            if len(order) == 2:
                break
            time.sleep(0.02)
        self.assertEqual(order, ["alerts saved", "joined"])


class AtTheSameTime(Agent):
    def setUp(self):
        super().setUp()
        self.life = self.cache.lifecycle = agent.AlertLifecycle(path=os.path.join(self.tmp, "life.json"))

    def overlap(self, first, second):
        """Start `second` while `first` is between the triage file and the history."""
        real, started, threads = self.history.set_triage_many, threading.Event(), []

        def write(*a, **k):
            if not started.is_set():
                started.set()
                threads.append(threading.Thread(target=lambda: answers.append(second())))
                threads[0].start()
                threads[0].join(0.4)
            return real(*a, **k)
        answers = []
        with mock.patch.object(self.history, "set_triage_many", write):
            answers.append(first())
            threads[0].join(10)
        self.assertEqual([(st, d["ok"]) for st, d in answers], [(200, True)] * 2)

    def test_two_changes_leave_one_answer_everywhere(self):
        def one(i, st):
            return lambda: self.post("/api/triage?id=%s&status=%s&substatus=Benign" % (i, st))

        def bulk(i, st):
            return lambda: self.post(BULK, {"ids": [i], "status": st, "substatus": "Benign"})

        def case(i, st):
            iid = self.case(i)
            return lambda: self.post(CASES, {"ids": [iid], "status": st, "substatus": "Benign", "cascade": True})
        n = 0
        for a in (one, bulk, case):
            for b in (one, bulk, case):
                for first, last in (("closed", "open"), ("open", "closed"), ("closed", "investigating")):
                    n += 1
                    i, = self.alerts(["n%d" % n], "closed" if first == "open" else "open")
                    if first == "open":
                        self.triage.set(i, "closed", "Benign")
                    self.overlap(a(i, first), b(i, last))
                    with self.subTest(first=a.__name__, second=b.__name__, status=last):
                        kept = agent.TriageStore(path=self.triage.path).get(i)["status"]
                        row = self.history.conn.execute("SELECT triage_status FROM alerts WHERE node_id=?", (i,)).fetchone()[0]
                        life = agent.AlertLifecycle(path=self.life.path).data[i]["status"]
                        self.assertEqual((kept, row, life), (last, last, last))
                        shown = {x["node_id"] for x in json.loads(self.ask("GET", "/api/alerts", None, self.keys)[1])["alerts"]}
                        self.assertEqual(i in shown, last != "closed")

    def test_a_response_does_not_undo_a_close(self):
        self.alerts(["a"])
        real, threads = self.triage.get, []

        def get(nid):                                            # someone closes the alert right after it was seen as open
            got = real(nid)
            if not threads:
                threads.append(threading.Thread(target=self.post, args=("/api/triage?id=a&status=closed&substatus=Benign",)))
                threads[0].start()
                threads[0].join(0.4)
            return got
        with mock.patch.object(self.triage, "get", get):
            agent.Responder._record_action(mock.Mock(triage=self.triage, lifecycle=self.life), "a", "x", "done", False, "")
            threads[0].join(10)
        self.assertEqual((self.triage.get("a")["status"], self.saved("closed"), self.life.data["a"]["status"]), ("closed", ({"a"}, {"a"}), "closed"))

    def test_an_alert_closed_by_hand_is_not_pulled_into_an_investigation(self):
        for by_hand in (True, False):
            nid = "low%s" % by_hand
            iid = self.case("m%s" % by_hand)
            self.triage.set(nid, "closed", agent.AUTO_CLOSE_SUB)
            real = self.cases.list

            def look(**k):
                if by_hand:
                    self.triage.set(nid, "closed", "Malicious")
                return [c for c in real(**k) if c["id"] == iid]
            with mock.patch.object(self.cases, "list", look):
                n = agent.resurface_low_signal([], self.triage, self.cases)
            self.assertEqual((n, self.triage.get(nid)["status"], nid in self.cases.get(iid)["members"]),
                             (0, "closed", False) if by_hand else (1, "investigating", True))

    def test_a_status_set_while_a_snapshot_is_made_is_kept(self):
        for before, after in (("closed", "open"), ("open", "closed"), ("closed", "investigating")):
            i, = self.alerts([before + after], before)
            self.triage.set(i, before, "Benign", ntype="process", detail={"exe": "/bin/" + i}, techniques=[])
            cache = agent.SnapshotCache(5, True, triage=self.triage, history=self.history)

            def build(**k):
                was = dict(self.triage.effective(i, "process", {"exe": "/bin/" + i}, []))
                self.cache.invalidate = cache.invalidate
                self.assertEqual(self.post("/api/triage?id=%s&status=%s&substatus=Benign" % (i, after))[0], 200)
                return {"nodes": [{"id": i, "type": "process", "label": i, "severity": "low", "score": 20, "reasons": [], "detail": {"exe": "/bin/" + i},
                                   "triage": was}], "edges": [], "meta": {}}
            self.history.last_write = 0
            with mock.patch.object(agent, "build_graph", build):
                got = cache.get()
            self.assertEqual(got["nodes"][0]["triage"]["status"], after)
            self.assertEqual(self.history.conn.execute("SELECT triage_status FROM alerts WHERE node_id=?", (i,)).fetchone()[0], after)
            self.assertEqual(cache.ts, 0.0)                      # and the next one starts afresh

    def snapshots(self):
        """Real snapshots over this test's stores, with two alerts, A and B, that belong together."""
        found = mock.Mock(status=lambda: {}, snapshot=lambda: [
            {"id": i, "label": i, "type": "process", "severity": "high", "score": 89, "reasons": [], "detail": {"exe": "/bin/" + i}} for i in "AB"])
        real = agent.correlate_incidents

        def together(nodes, *a):
            ids = sorted(n["id"] for n in nodes if n["id"] in ("A", "B"))
            real(nodes, *a)
            return [{"members": ids, "size": 2, "severity": "high", "sig": "ab", "member_meta": {}, "member_labels": {}, "types": {},
                     "techniques": [], "indicators": []}] if len(ids) == 2 else []
        for name, new in (("collect_processes", dict), ("collect_network", dict), ("collect_persistence", list), ("correlate_incidents", together)):
            p = mock.patch.object(agent, name, new)
            p.start()
            self.addCleanup(p.stop)
        cache = agent.SnapshotCache(5, True, triage=self.triage, history=self.history, incidents=self.cases, sqldet=found)
        self.cache.invalidate = cache.invalidate
        return cache

    def test_a_snapshot_never_acts_on_a_change_that_is_taken_back(self):
        for works in (False, True):
            with self.subTest(works=works):
                self.setUp()
                cache = self.snapshots()
                cache.get()
                iid, = self.cases.data
                self.assertFalse(self.cases.get(iid).get("manual"))          # only those are closed by a snapshot
                inside, seen, answer = threading.Event(), threading.Event(), []
                write, low = self.history.set_triage_many, agent.auto_close_low_signal

                def halfway(*a):                                             # the triage file already says closed
                    inside.set()
                    seen.wait(0.5)                                           # a snapshot that waits for us isn't seen
                    return write(*a) if works else None

                def annotated(*a):
                    seen.set()
                    closing.join(10)
                    return low(*a)
                closing = threading.Thread(target=lambda: answer.append(self.post(
                    CASES, {"ids": [iid], "status": "closed", "substatus": "Benign", "cascade": True, "expect": {iid: ["A", "B"]}})))
                cache.ts = 0
                with mock.patch.object(self.history, "set_triage_many", halfway), mock.patch.object(agent, "auto_close_low_signal", annotated):
                    closing.start()
                    self.assertTrue(inside.wait(10))
                    got = cache.get()
                want = "closed" if works else "open"
                self.assertEqual((answer[0][0], answer[0][1]["count"]), (200, 1) if works else (500, 0))
                self.assertEqual([n["triage"]["status"] for n in got["nodes"] if n["id"] in ("A", "B")], [want] * 2)
                cache.ts = 0
                cache.get()                                                  # nor does the next one
                again = agent.IncidentStore(path=self.cases.path)
                self.addCleanup(again.db.close)
                rec = again.get(iid)
                self.assertEqual((len(again.data), rec["status"], iid in {c["id"] for c in again.list(open_only=True)}), (1, want, not works))
                self.assertNotIn("Auto-closed", json.dumps(rec))
                self.assertEqual([again_t.get("status") for again_t in map(agent.TriageStore(path=self.triage.path).get, "AB")], [want] * 2)

    def test_a_snapshot_still_closes_an_investigation_whose_alerts_are_all_closed(self):
        cache = self.snapshots()
        cache.get()
        iid, = self.cases.data
        for i, status in (("A", "open"), ("B", "closed")):
            self.assertEqual(self.post("/api/triage?id=%s&status=closed&substatus=Benign" % i)[0], 200)
            cache.ts = 0
            cache.get()
            self.assertEqual(self.cases.get(iid)["status"], status)
        self.assertEqual(self.cases.get(iid)["substatus"], "Benign")

    def test_note_survives_overlapping_auto_close(self):
        cache = self.snapshots()
        cache.get()
        iid, = self.cases.data
        for mid in "AB":
            self.assertEqual(self.post("/api/triage?id=%s&status=closed&substatus=Benign" % mid)[0], 200)
        cache.ts = 0
        store = self.cases
        written, resume, finished = (threading.Event() for _ in range(3))
        write, keep, close = store._write, store._keep, store.auto_close_resolved

        def after_write(key, rec, stored):
            write(key, rec, stored)
            if key == iid and rec["status"] == "closed" and not written.is_set():
                written.set()
                self.assertTrue(resume.wait(5))

        def before_keep(was):
            resume.set()
            self.assertTrue(finished.wait(5))
            return keep(was)

        def closing(check):
            try:
                return close(check)
            finally:
                finished.set()

        with mock.patch.object(store, "_write", after_write), mock.patch.object(store, "_keep", before_keep), \
                mock.patch.object(store, "auto_close_resolved", closing), ThreadPoolExecutor(1) as pool:
            future = pool.submit(cache.get)
            try:
                self.assertTrue(written.wait(5))
                if store.lock.acquire(blocking=False):
                    store.lock.release()  # The note can enter before auto-close finishes.
                else:
                    resume.set()          # Serialized correctly. Let the writer finish.
                status, reply = self.post("/api/incident-note", {"id": iid, "text": "closing observation", "rid": "r"})
                self.assertEqual((status, reply["ok"]), (200, True))
            finally:
                resume.set()
            future.result(timeout=5)
        fresh = agent.IncidentStore(path=store.path)
        self.addCleanup(fresh.db.close)
        saved = fresh.get(iid)
        self.assertEqual(saved["status"], "closed")
        self.assertEqual([n["text"] for n in saved.get("notes", [])], ["closing observation"])

    def test_a_low_signal_alert_does_not_join_a_case_that_was_just_closed(self):
        self.alerts(["low"])
        self.triage.set("low", "closed", agent.AUTO_CLOSE_SUB)
        iid = self.case("x")
        real = self.cases.list

        def then_closed(**k):
            got = real(**k)
            self.post(CASES, {"ids": [iid], "status": "closed", "cascade": False})
            return got
        with mock.patch.object(self.cases, "list", then_closed):
            self.assertEqual(agent.resurface_low_signal([], self.triage, self.cases), 0)
        self.assertEqual((self.triage.get("low")["status"], self.cases.get(iid)["members"]), ("closed", ["x"]))

    def test_a_failed_change_leaves_an_alert_closed_by_another_as_it_was(self):
        i, = self.alerts(["twin"], "closed")
        cache = agent.SnapshotCache(5, True, triage=self.triage, history=self.history)

        def build(**k):
            self.cache.invalidate = cache.invalidate
            with mock.patch.object(self.history, "set_triage_many", return_value=None):
                self.assertEqual(self.post(BULK, {"ids": [i], "status": "open"})[0], 500)
            return {"nodes": [{"id": i, "type": "process", "label": i, "severity": "low", "score": 20, "reasons": [], "detail": {},
                               "triage": {"status": "closed", "substatus": "Benign"}}], "edges": [], "meta": {}}      # it has no record of its own
        with mock.patch.object(agent, "build_graph", build):
            self.assertEqual(cache.get()["nodes"][0]["triage"]["status"], "closed")
        self.assertNotIn(i, self.triage.data)

    def test_a_reopened_alert_stays_open(self):
        node = {"id": "p", "type": "process", "severity": "low", "score": 20, "detail": {"exe": "/bin/p"}, "reasons": []}
        self.alerts(["p"])
        with mock.patch.object(agent, "_is_low_signal", lambda n: True):
            agent.auto_close_low_signal([dict(node, triage={"status": "open"})], self.triage)
            self.assertEqual(self.triage.get("p")["status"], "closed")
            self.assertEqual(self.post("/api/triage?id=p&status=open")[0], 200)
            self.assertEqual(agent.auto_close_low_signal([dict(node, triage={"status": "open"})], self.triage), 0)
        self.post("/api/triage?id=p&status=closed&substatus=Benign")
        self.assertEqual(self.triage.effective("p2", "process", {"exe": "/bin/p"}, [])["status"], "closed")      # known by its signature
        self.post("/api/triage?id=p2&status=closed&substatus=Benign")
        again = agent.TriageStore(path=self.triage.path)
        self.post("/api/triage?id=p&status=open")
        again = agent.TriageStore(path=self.triage.path)
        self.assertEqual(again.effective("p", "process", {"exe": "/bin/p"}, [])["status"], "open")               # not closed by p2's

    def test_overlapping_lifecycle_changes_are_all_saved(self):
        real, inside = agent.AlertLifecycle._save, threading.Event()

        def slow(me, *a, **k):
            inside.set()
            time.sleep(0.05)
            return real(me, *a, **k)
        with mock.patch.object(agent.AlertLifecycle, "_save", slow):
            ts = [threading.Thread(target=self.life.on_status_many, args=(["l%d" % i, "m%d" % i], "closed", "Benign")) for i in range(5)]
            [t.start() for t in ts]
            [t.join() for t in ts]
        self.assertNotIn("_save", vars(self.life))
        self.life.on_status("after", "closed", "Benign")
        self.assertEqual(len(agent.AlertLifecycle(path=self.life.path).data), 11)


class AllOrNothing(Agent):
    def broken(self, what):
        if what == "triage file":
            return mock.patch.object(self.triage, "_save", return_value=False)
        if what == "history":
            conn = mock.MagicMock()
            conn.execute.side_effect = conn.executemany.side_effect = sqlite3.OperationalError("disk I/O error")
            conn.__exit__.return_value = False
            return mock.patch.object(self.history, "conn", conn)
        db = mock.MagicMock()
        db.__enter__.side_effect = sqlite3.OperationalError("disk full")
        return mock.patch.object(self.cases, "db", db)

    def test_a_failure_anywhere_changes_nothing_and_can_be_tried_again(self):
        for what in ("triage file", "history", "investigations"):
            for path in ("bulk", "one"):
                a, b = self.alerts([what + path + x for x in "ab"])
                iid = self.case(a, b)
                self.post("/api/triage?id=%s&status=investigating" % b.replace(" ", "%20"))

                def close():
                    if path == "bulk":
                        return self.post(CASES, {"ids": [iid], "status": "closed", "substatus": "Benign", "cascade": True, "expect": {iid: [a, b]}})
                    return self.post("/api/incidents?id=%s&status=closed&substatus=Benign&cascade=1" % iid)

                def stored():
                    cases = agent.IncidentStore(path=self.cases.path)
                    self.addCleanup(cases.db.close)
                    tri = agent.TriageStore(path=self.triage.path)
                    rows = dict(self.history.conn.execute("SELECT node_id,triage_status FROM alerts").fetchall())
                    listed = iid in {c["id"] for c in cases.list(open_only=True)}
                    return cases.get(iid)["status"], listed, [tri.get(x)["status"] for x in (a, b)], [rows[x] for x in (a, b)]
                with self.subTest(what=what, path=path):
                    with self.broken(what):
                        st, d = close()
                    self.assertEqual((st, d["ok"], d.get("count", 0)), (500, False, 0))
                    self.assertIn("Nothing was changed.", d["error"])
                    self.cases._save(force=True)                 # what the next snapshot would write
                    self.assertEqual(stored(), ("open", True, ["open", "investigating"], ["open", "investigating"]))
                    self.assertEqual(close()[0], 200)
                    self.assertEqual(stored(), ("closed", False, ["closed"] * 2, ["closed"] * 2))

    def test_an_unforeseen_error_is_taken_back_too(self):
        self.alerts(["a"])
        iid = self.case("a")
        for where, name in ((self.cases, "set_status_many"), (self.cases, "_apply_status")):
            with mock.patch.object(where, name, side_effect=ValueError("odd")):
                st, d = self.post(CASES, {"ids": [iid], "status": "closed", "cascade": True, "expect": {iid: ["a"]}})
            self.assertEqual((st, d["count"]), (500, 0))
            self.assertIn("Nothing was changed.", d["error"])
            self.assertEqual((self.saved("open")[1], self.saved("closed")), ({"a"}, (set(), set())))
            self.assertEqual(self.cases.get(iid)["status"], "open")

    def on_disk(self, iid):
        again = agent.IncidentStore(path=self.cases.path)
        self.addCleanup(again.db.close)
        return again.get(iid)

    def test_exception_after_case_edit_leaves_no_pending_close(self):
        self.alerts(["a", "b"])
        target, other = self.case("a"), self.case("b")
        for error in (ValueError("injected"), sqlite3.OperationalError("disk full"), MemoryError()):
            with mock.patch.object(self.cases, "_write", side_effect=error):
                status, reply = self.post(CASES, {"ids": [target], "status": "closed", "cascade": True, "expect": {target: ["a"]}})
            self.assertEqual((status, reply["ok"], reply["count"]), (500, False, 0))
            self.assertIn("Nothing was changed.", reply["error"])
            immediate = self.cases.get(target)["status"]
            self.assertEqual(self.post("/api/incident-note", {"id": other, "text": "control"})[0], 200)
            self.assertEqual((immediate, self.on_disk(target)["status"]), ("open", "open"))
            self.assertNotIn("closed", json.dumps(self.on_disk(target)))         # nor in its activity
            self.assertEqual(agent.TriageStore(path=self.triage.path).get("a")["status"], "open")
            self.assertIn("a", self.saved("open")[1])

    def test_an_error_at_the_second_of_two_cases_takes_both_back(self):
        self.alerts(["a", "b", "c"])
        one, two, other = self.case("a"), self.case("b"), self.case("c")
        self.cases.data[other]["severity"] = "low"                               # work of Scouter's own that waits for a save
        self.cases._dirty.add(other)
        for name in ("_write", "_apply_status"):
            real, calls = getattr(self.cases, name), []

            def second(*a):
                calls.append(a)
                if len(calls) == 2:
                    raise ValueError("injected")
                return real(*a)
            with self.subTest(name=name):
                with mock.patch.object(self.cases, name, second):
                    st, d = self.post(CASES, {"ids": [one, two], "status": "closed", "cascade": True, "expect": {one: ["a"], two: ["b"]}})
                self.assertEqual((st, d["count"], len(calls)), (500, 0, 2))
                self.assertIn(other, self.cases._dirty)
                self.assertTrue(self.cases._save(force=True))
                self.assertEqual([self.on_disk(i)["status"] for i in (one, two)], ["open"] * 2)
                self.assertEqual(self.on_disk(other)["severity"], "low")
                self.assertEqual(self.saved("closed"), (set(), set()))
                self.cases._dirty.add(other)

    def test_every_edit_made_by_hand_is_taken_back_after_any_error(self):
        iid = self.case("a", "b")
        self.assertTrue(self.cases._save(force=True))
        before, number = self.on_disk(iid), self.cases._next_case
        edits = {"note": lambda: self.cases.add_note(iid, "n", "r"), "title": lambda: self.cases.set_title(iid, "t"),
                 "add": lambda: self.cases.add_members(iid, [{"id": "x"}])[0], "remove": lambda: self.cases.remove_members(iid, ["a"]),
                 "status": lambda: self.cases.set_status(iid, "closed", "Benign"), "new": lambda: self.cases.add_members("new", [{"id": "y"}], rid="z")[0]}
        for name, make in edits.items():
            for where in ("_write", "_event"):
                with self.subTest(edit=name, where=where):
                    with mock.patch.object(self.cases, where, side_effect=ValueError("odd")):
                        try:
                            self.assertFalse(make())
                        except ValueError:
                            self.assertEqual(where, "_event")
                    self.assertTrue(self.cases._save(force=True))
                    self.assertEqual((list(self.cases.data), self.cases._next_case), ([iid], number))
                    self.assertEqual([self.on_disk(iid), self.cases.get(iid)], [before] * 2)

    def commit(self, conn, saves, readable):
        """The database gives an error at the commit: after it was done, or before."""
        class Conn:
            broken = False

            def __getattr__(me, name):
                if me.broken and not readable:
                    raise sqlite3.OperationalError("disk I/O error")
                return getattr(conn, name)

            def __enter__(me):
                if me.broken and not readable:
                    raise sqlite3.OperationalError("disk I/O error")
                return conn.__enter__()

            def __exit__(me, *e):
                if e[0] or me.broken:
                    return conn.__exit__(*e)
                me.broken = True
                if saves:
                    conn.commit()
                raise sqlite3.OperationalError("disk I/O error")
        return Conn()

    def test_an_error_at_the_commit_is_looked_into(self):
        for saves in (True, False):
            for readable in (True, False):
                for store, attr in ((self.cases, "db"), (self.history, "conn")):
                    a, = self.alerts(["%s%s%s" % (saves, readable, attr)])
                    iid, real = self.case(a), getattr(store, attr)
                    with self.subTest(saves=saves, readable=readable, store=attr):
                        with mock.patch.object(store, attr, self.commit(real, saves, readable)):
                            st, d = self.post(CASES, {"ids": [iid], "status": "closed", "substatus": "Benign", "cascade": True, "expect": {iid: [a]}})
                        if not readable:                                         # a new connection would find one or the other
                            real.rollback()
                        closed = saves and readable and attr == "db"             # it is there, so it counts
                        self.assertEqual((st, d["ok"]), (200, True) if closed else (500, False))
                        if not closed:
                            self.assertEqual("Nothing was changed." in d["error"], readable, d["error"])
                            self.assertEqual("Check them" in d["error"], not readable)
                        want = "closed" if closed else "open"
                        self.assertEqual((self.cases.get(iid)["status"], self.triage.get(a)["status"]), (want, want))
                        self.assertTrue(self.cases._save(force=True))            # and whatever was there is put right
                        self.assertEqual((self.on_disk(iid)["status"], self.cases.problem), (want, ""))
                        self.assertEqual(a in self.saved("closed")[0], closed)
                        if attr == "db" or readable:
                            self.assertEqual(a in self.saved("closed")[1], closed)

    def test_an_error_right_after_the_save_is_undone_on_disk_too(self):
        iid, real = self.case("a"), self.cases._save

        def then_fails(**k):
            self.assertTrue(real(**k))
            raise ValueError("odd")
        with mock.patch.object(self.cases, "_save", then_fails), self.assertRaises(ValueError):
            self.cases.set_status(iid, "closed", "Benign")
        self.assertEqual(self.on_disk(iid)["status"], "closed")
        self.assertTrue(self.cases._save(force=True))
        self.assertEqual([self.on_disk(iid)["status"], self.cases.get(iid)["status"]], ["open"] * 2)

    def test_details_that_were_not_saved_are_not_taken_for_saved(self):
        iid = self.cases.add_members("new", [{"id": "a", "label": "old"}])[1]
        real = self.cases.db
        with mock.patch.object(self.cases, "db", self.commit(real, False, True)):        # only the details differ
            self.assertIsNone(self.cases.add_members(iid, [{"id": "a", "label": "new"}])[0])
        self.assertTrue(self.cases._save(force=True))
        self.assertEqual([r["member_meta"]["a"]["label"] for r in (self.on_disk(iid), self.cases.get(iid))], ["old"] * 2)

    def evidence(self, iid):
        rows = sqlite3.connect(self.cases.db_path).execute("SELECT member, body FROM evidence WHERE case_id=?", (iid,)).fetchall()
        return {m: json.loads(b)["label"] for m, b in rows}

    def test_uncertain_member_edit_restores_evidence(self):
        other = self.case("other")
        for saves in (True, False):
            for n, (op, change) in enumerate((("add", {"members": [{"id": "a", "label": "changed"}, {"id": "b", "label": "new"}]}), ("remove", {"ids": ["a"]}))):
                target = self.cases.add_members("new", [{"id": "a", "label": "original"}])[1]
                with self.subTest(saves=saves, op=op):
                    with mock.patch.object(self.cases, "db", self.commit(self.cases.db, saves, False)):
                        st, d = self.post("/api/incident-members", dict(change, id=target, op=op))
                    self.assertEqual((st, d.get("uncertain"), self.cases.unclear), (503, True, True))
                    self.cases.db.rollback()
                    self.assertEqual(self.post("/api/incident-note", {"id": other, "text": "control%d" % n})[0], 200)
                    self.assertEqual((self.on_disk(target)["members"], self.evidence(target)), (["a"], {"a": "original"}))

    def test_evidence_scouter_adds_itself_survives_an_uncertain_save(self):
        cluster = {"members": ["a", "b"], "size": 2, "severity": "high", "sig": "s", "member_labels": {}, "types": {}, "techniques": [], "indicators": [],
                   "member_meta": {"a": {"label": "one"}, "b": {"label": "two"}}}
        self.cases.reconcile([cluster])
        iid, = self.cases.data
        self.assertTrue(self.cases._save(force=True))
        self.cases.reconcile([dict(cluster, members=["a", "b", "c"], size=3, member_meta=dict(cluster["member_meta"], c={"label": "three"}))])
        self.assertIn(iid, self.cases._dirty)
        for saves in (True, False):
            with mock.patch.object(self.cases, "db", self.commit(self.cases.db, saves, False)):
                self.assertFalse(self.cases._save(force=True))
            self.cases.db.rollback()
        self.assertTrue(self.cases._save(force=True))
        self.assertEqual(self.evidence(iid), {"a": "one", "b": "two", "c": "three"})

    def test_a_refused_save_does_not_rewrite_all_evidence(self):
        iid = self.cases.add_members("new", [{"id": str(i), "label": "l"} for i in range(50)])[1]
        with mock.patch.object(self.cases, "_write", side_effect=ValueError("odd")):
            self.assertIsNone(self.cases.set_title(iid, "t"))
        changes = self.cases.db.total_changes
        self.assertTrue(self.cases.set_title(iid, "t"))
        self.assertLess(self.cases.db.total_changes - changes, 5)

    def edits(self, iid):
        return {"note": ("/api/incident-note", {"id": iid, "text": "n", "rid": "r"}), "title": ("/api/incident-note", {"id": iid, "title": "t"}),
                "add": ("/api/incident-members", {"op": "add", "id": iid, "members": [{"id": "x"}]}),
                "new": ("/api/incident-members", {"op": "add", "id": "new", "members": [{"id": "x"}], "rid": "q"}),
                "remove": ("/api/incident-members", {"op": "remove", "id": iid, "ids": ["a"]}),
                "one": ("/api/incidents?id=%s&status=closed" % iid, None), "status": (CASES, {"ids": [iid], "status": "closed", "cascade": False}),
                "one, alerts": ("/api/incidents?id=%s&status=closed&cascade=1" % iid, None), "cascade": (CASES, {"ids": [iid], "status": "closed", "cascade": True})}

    def test_every_answer_says_when_it_is_not_known_whether_it_was_saved(self):
        self.alerts(["a"])
        for name in self.edits("x"):
            for saves, readable in ((True, False), (False, False), (False, True)):
                iid = self.case("a")
                path, body = self.edits(iid)[name]
                with self.subTest(edit=name, saves=saves, readable=readable):
                    with mock.patch.object(self.cases, "db", self.commit(self.cases.db, saves, readable)):
                        st, d = self.post(path, body)
                    self.cases.db.rollback()
                    self.assertEqual((st, d["ok"], d.get("uncertain", False)), (500 if name in ("one, alerts", "cascade") else 503, False, not readable))
                    self.assertEqual("couldn't confirm" in d["error"], not readable, d["error"])
                    st, d = self.post("/api/incident-note", {"id": "none", "text": "n"})      # nor does the next request inherit it
                    self.assertFalse("uncertain" in d)
                    self.assertTrue(self.cases._save(force=True))
                    self.assertEqual(self.on_disk(iid)["status"], "open")

    def test_the_answer_is_that_of_its_own_change(self):
        iid = self.case("a")
        with mock.patch.object(self.cases, "db", self.commit(self.cases.db, False, False)):
            self.assertIsNone(self.cases.add_note(iid, "n"))
        self.assertTrue(self.cases.in_doubt())
        seen = []
        t = threading.Thread(target=lambda: seen.extend([self.cases.in_doubt(), bool(self.cases.add_note(iid, "m")), self.cases.in_doubt()]))
        t.start()
        t.join()
        self.assertEqual((seen, self.cases.in_doubt()), ([False, True, False], True))         # the other one's success changes nothing here
        self.assertIsNone(self.cases.add_note("none", "x"))              # refused before it got to a save
        self.assertFalse(self.cases.in_doubt())
        self.assertTrue(self.cases.add_note(iid, "k"))
        self.assertFalse(self.cases.in_doubt())

    def test_an_error_right_after_the_commit_is_uncertain_too(self):
        self.alerts(["a"])
        iid, real = self.case("a"), self.cases._save

        def then_fails(**k):
            real(**k)
            raise ValueError("odd")
        with mock.patch.object(self.cases, "_save", then_fails):
            st, d = self.post(CASES, {"ids": [iid], "status": "closed", "cascade": True, "expect": {iid: ["a"]}})
        self.assertEqual((st, d["uncertain"], "Nothing was changed" in d["error"]), (500, True, False))
        self.assertEqual((self.cases.get(iid)["status"], self.saved("closed")), ("open", (set(), set())))

    def test_a_note_or_case_of_unknown_fate_is_there_once_after_a_retry(self):
        for restart in (False, True):
            for saves in (True, False):
                with self.subTest(restart=restart, saves=saves):
                    iid, key = self.case("a"), "%s%s" % (restart, saves)
                    asks = [("/api/incident-note", {"id": iid, "text": "seen", "rid": "n" + key}),
                            ("/api/incident-members", {"op": "add", "id": "new", "title": key, "members": [{"id": "z"}], "rid": "c" + key})]
                    for path, body in asks:
                        with mock.patch.object(self.cases, "db", self.commit(self.cases.db, saves, False)):
                            self.assertTrue(self.post(path, body)[1]["uncertain"])
                        self.cases.db.rollback()
                        if restart:
                            self.cases = self.cache.incidents = agent.IncidentStore(path=self.cases.path)
                            self.addCleanup(self.cases.db.close)
                        for _ in range(2):
                            self.assertEqual(self.post(path, body)[0], 200)
                    again = agent.IncidentStore(path=self.cases.path)
                    self.addCleanup(again.db.close)
                    self.assertEqual([n["text"] for n in again.get(iid)["notes"]], ["seen"])
                    self.assertEqual([c["title"] for c in again.list() if c.get("title") == key], [key])

    def test_a_new_case_that_was_saved_after_all_is_removed_again(self):
        real = self.cases.db
        with mock.patch.object(self.cases, "db", self.commit(real, True, False)):
            self.assertIsNone(self.cases.add_members("new", [{"id": "a"}], rid="q")[0])
        iid = self.cases.add_members("new", [{"id": "a"}], rid="q")[1]           # sent again
        again = agent.IncidentStore(path=self.cases.path)
        self.addCleanup(again.db.close)
        self.assertEqual(list(again.data), [iid])

    def test_an_alert_that_cannot_be_handled_takes_the_others_back(self):
        self.alerts(["a", "b"])
        real = self.triage._put

        def odd(nid, *a):
            if nid == "b":
                raise TypeError("odd")
            return real(nid, *a)
        for patch in (mock.patch.object(self.triage, "_put", odd), mock.patch.object(agent.json, "dump", side_effect=TypeError("odd"))):
            with patch:
                st, d = self.post(BULK, {"ids": ["a", "b"], "status": "closed", "substatus": "Benign"})
            self.assertEqual((st, d["count"]), (500, 0))
            self.assertIn("Nothing was changed.", d["error"])
            self.triage.set("z", "investigating")                                # another change saves the file
            self.assertEqual(self.saved("closed"), (set(), set()))

    def test_figures_that_cannot_be_written_do_not_fail_a_saved_change(self):
        self.alerts(["a"])
        self.cache.lifecycle = mock.Mock(on_status_many=mock.Mock(side_effect=ValueError("odd")))
        self.assertEqual(self.post(BULK, {"ids": ["a"], "status": "closed", "substatus": "Benign"})[0], 200)
        self.assertEqual(self.saved("closed"), ({"a"}, {"a"}))

    def test_when_it_cannot_be_put_back_either_it_says_so(self):
        self.alerts(["a"])
        real = self.triage._save
        with self.broken("history"), mock.patch.object(self.triage, "_save", side_effect=[True, False]):
            st, d = self.post(BULK, {"ids": ["a"], "status": "closed", "substatus": "Benign"})
        self.assertEqual(st, 500)
        self.assertNotIn("Nothing was changed", d["error"])
        self.assertIn("Check them", d["error"])
        self.assertEqual(self.triage.get("a")["status"], "closed")       # as it is in the file
        self.assertTrue(real())

    def test_a_case_that_cannot_be_read_keeps_its_alerts(self):
        self.alerts(["a", "b"])
        good, bad = self.case("a"), self.case("b")
        whole = self.cases._whole
        with mock.patch.object(self.cases, "_whole", lambda i: None if i == bad else whole(i)):
            st, d = self.post(CASES, {"ids": [good, bad], "status": "closed", "cascade": True})
        self.assertEqual((st, d["count"], d["missing"], set(self.triage.as_map())), (200, 1, 1, {"a"}))

    def while_answering(self, fault, path, body, between):
        """The answer to a change made under `fault`, when `between` runs after the change and before the answer is put together."""
        ready, resume = threading.Event(), threading.Event()

        def pause_first():
            if not ready.is_set():
                ready.set()
                resume.wait(10)
        with mock.patch.object(self.cache, "invalidate", pause_first), ThreadPoolExecutor(1) as pool:
            try:
                with fault:
                    first = pool.submit(self.post, path, body)
                    self.assertTrue(ready.wait(5))
                between()
            finally:
                resume.set()
            return first.result(timeout=5)

    def full(self):
        return mock.patch.object(self.cases, "_write", side_effect=sqlite3.OperationalError("disk full"))

    def by_hand(self, iid):
        c = self.on_disk(iid)
        return {k: c.get(k) for k in ("status", "title", "members", "notes", "events")}, self.evidence(iid)

    def test_another_save_cannot_erase_a_known_refusal(self):
        self.alerts(["a"])
        other = self.case("b")
        for name in self.edits("x"):
            target = self.case("a")
            with self.subTest(edit=name):
                path, body = self.edits(target)[name]
                before, cases = self.by_hand(target), set(self.cases.data)
                st, d = self.while_answering(self.full(), path, body, lambda: self.assertEqual(
                    self.post("/api/incident-note", {"id": other, "text": "control"})[0], 200))
                self.assertEqual((self.cases.problem, self.by_hand(target), set(self.cases.data)), ("", before, cases))
                self.assertEqual((st, d["ok"], d.get("uncertain", False)), (500 if name in ("one, alerts", "cascade") else 503, False, False))
                self.assertIn("disk full", d["error"])

    def test_another_failed_save_is_not_blamed_for_a_missing_case(self):
        other = self.case("b")

        def fails():
            with self.full():
                self.assertEqual(self.post("/api/incident-note", {"id": other, "text": "n"})[0], 503)
        for name, (path, body) in self.edits("gone").items():
            if name in ("add", "new"):                 # these make a new one
                continue
            for during in (True, False):
                with self.subTest(edit=name, during=during):
                    if during:
                        st, d = self.while_answering(mock.MagicMock(), path, body, fails)
                    else:
                        fails()
                        st, d = self.post(path, body)
                    self.assertTrue(self.cases.problem)
                    if path == CASES:
                        self.assertEqual((st, d), (200, {"ok": True, "count": 0, "missing": 1, "unread": 0}))
                    else:
                        self.assertEqual((st, d["error"].startswith("no such incident")), (400 if name == "note" else 404, True))

    def test_a_case_that_cannot_be_read_is_not_called_missing(self):
        self.alerts(["a", "b"])
        good, bad = self.case("a"), self.case("b")
        real = self.cases._read
        self.cases._briefs.add(bad)
        with mock.patch.object(self.cases, "_read", lambda i: None if i == bad else real(i)):
            for name, (path, body) in self.edits(bad).items():
                if name == "new":
                    continue
                with self.subTest(edit=name):
                    st, d = self.post(path, body)
                    self.assertEqual((st, d["ok"], d["error"]), (503, False, "The investigation can't be read right now."))
            for cascade in (False, True):
                with self.subTest(cascade=cascade):
                    st, d = self.post(CASES, {"ids": [good, bad, "gone", good], "status": "closed", "cascade": cascade})
                    self.assertEqual((st, d), (200, {"ok": True, "count": 1, "missing": 2, "unread": 1}))
                    st, d = self.post(CASES, {"ids": [good, "gone"], "status": "open", "cascade": cascade})      # not carried over
                    self.assertEqual((st, d), (200, {"ok": True, "count": 1, "missing": 1, "unread": 0}))
        self.assertEqual((self.on_disk(bad)["status"], self.triage.as_map().get("b", {}).get("status", "open")), ("open", "open"))

    def test_without_a_database_every_edit_says_why(self):
        iid = self.case("a")
        self.addCleanup(self.cases.db.close)
        for problem in ("The investigations database can't be used (odd).", ""):
            self.cases.db, self.cases.problem = None, problem
            for name, (path, body) in self.edits(iid).items():
                with self.subTest(edit=name, problem=problem):
                    st, d = self.post(path, body)
                    self.assertEqual((st, d["ok"], d["error"]), (503, False, problem or "The investigations can't be saved right now."))


class TooLong(Agent):
    """A text over the limit is refused, before anything is changed. It is never cut."""
    TEXTS = ("x", "é", "\U0001f600", "x\n", "e\u0301")

    def disk(self, iid):
        again = agent.IncidentStore(path=self.cases.path)
        try:
            return again.get(iid)
        finally:
            again.db.close()

    def of(self, unit, n):
        return (unit * n)[:n]

    def refused(self, got, field, n):
        limit = agent.TEXT_MAX[field]
        self.assertEqual(got, (400, {"ok": False, "field": field, "limit": limit, "length": n, "error": "The %s is %s characters long. The limit is %s." % (field, format(n, ","), format(limit, ","))}))

    def test_notes_and_titles(self):
        for unit in self.TEXTS:
            for field, key in (("note", "text"), ("title", "title")):
                limit, iid = agent.TEXT_MAX[field], self.case("a")
                fits, over = self.of(unit, limit), self.of(unit, limit + 1)
                with self.subTest(field=field, unit=unit):
                    before = self.cases.get(iid), self.disk(iid)
                    self.refused(self.post("/api/incident-note", {"id": iid, key: over, "rid": "r"}), field, limit + 1)
                    self.assertEqual((self.cases.get(iid), self.disk(iid)), before)
                    self.assertEqual(self.post("/api/incident-note", {"id": iid, key: fits, "rid": "r"})[0], 200)       # the same id is still good
                    got = self.disk(iid)
                    self.assertEqual(got["notes"][-1]["text"] if key == "text" else got["title"], fits)
        many = len(self.cases.data)
        ask = {"op": "add", "id": "new", "members": [{"id": "z"}], "title": "t" * 121, "rid": "n"}
        self.refused(self.post("/api/incident-members", ask), "title", 121)
        self.assertEqual(len(self.cases.data), many)
        self.assertEqual(self.post("/api/incident-members", dict(ask, title="t" * 120))[1]["incident"]["title"], "t" * 120)

    def test_a_refused_closure_leaves_the_case_and_its_alerts(self):
        q = lambda path, note: self.post(path + "&status=closed&substatus=Benign&note=" + urllib.parse.quote(note))
        limit = agent.TEXT_MAX["closing note"]
        for n, unit in enumerate(self.TEXTS):
            a, b = self.alerts(["a%d" % n, "b%d" % n])
            iid = self.case(a, b)
            fits, over = self.of(unit, limit), self.of(unit, limit + 1)
            body = {"status": "closed", "substatus": "Benign"}
            ways = {"bulk": lambda t: self.post(CASES, dict(body, ids=[iid], cascade=True, note=t)), "one": lambda t: q("/api/incidents?cascade=1&id=" + iid, t),
                    "alert": lambda t: q("/api/triage?id=" + a, t), "alerts": lambda t: self.post(BULK, dict(body, ids=[a, b], note=t))}
            self.cases._save(force=True)
            before = self.cases.get(iid), self.disk(iid)
            for way, send in ways.items():
                with self.subTest(way=way, unit=unit):
                    self.refused(send(over), "closing note", limit + 1)
                    self.assertEqual((self.cases.get(iid), self.disk(iid)), before)
                    for got in self.saved("closed"):
                        self.assertFalse(got & {a, b})
            for way, send in ways.items():
                with self.subTest(way=way, unit=unit, fits=True):
                    self.assertEqual(send(fits)[0], 200)
                    self.assertEqual(self.triage.get(a)["note"], fits)
                    self.assertEqual(self.history.conn.execute("SELECT triage_note FROM alerts WHERE node_id=?", (a,)).fetchone()[0], fits)
                    if way in ("bulk", "one"):
                        self.assertEqual(self.disk(iid)["note"], fits)

    def test_a_vulnerability_note(self):
        vulns = self.cache.vulns = mock.Mock(set_remediation=mock.Mock(return_value={"ok": True}))
        self.refused(self.post("/api/vulns?sig=s&status=patched&note=" + "x" * 1001), "vulnerability note", 1001)
        vulns.set_remediation.assert_not_called()
        self.assertEqual(self.post("/api/vulns?sig=s&status=patched&note=" + "x" * 1000)[0], 200)

    def test_the_console_has_the_same_limits_and_counts_the_same(self):
        page = test_console_home.ConsoleHome("test_the_console_opens_on_overview")
        page.setUpClass()
        texts = [u * 7 for u in self.TEXTS] + ["", "\U0001f468\u200d\U0001f469\u200d\U0001f467"]
        out = page.js(page.PRINT + page.limits() + "print_([TEXT_MAX,%s.map(textLen),TEXT_MAX&&tooLong('title','t'.repeat(1234))]);" % json.dumps(texts))
        self.assertEqual(out, [agent.TEXT_MAX, [len(t) for t in texts], agent.too_long("title", "t" * 1234)["error"]])


class Retry(Agent):
    def note(self, iid, text, rid=None):
        return self.post("/api/incident-note", {"id": iid, "text": text, "rid": rid})

    def texts(self, iid):
        again = agent.IncidentStore(path=self.cases.path)
        self.addCleanup(again.db.close)
        return [n["text"] for n in again.get(iid).get("notes") or []]

    def full(self):
        return AllOrNothing.broken(self, "investigations")

    def test_a_note_sent_again_is_there_once(self):
        iid = self.case("a")
        for flushed in (False, True):
            rid = "r%s" % flushed
            with self.full():
                st, d = self.note(iid, "found it", rid)
            self.assertEqual((st, d["ok"]), (503, False))
            if flushed:
                self.cases.reconcile([])
                self.cases._save(force=True)
            self.assertEqual(len(self.texts(iid)), int(flushed))                # the failed one doesn't turn up later
            self.assertEqual(self.note(iid, "found it", rid)[0], 200)
            self.assertEqual(self.note(iid, "found it", rid)[0], 200)           # its answer got lost: sent once more
            self.assertEqual(len(self.texts(iid)), 1 + flushed)
        self.assertEqual(self.note(iid, "found it", "another")[0], 200)         # the same words, meant twice
        self.assertEqual(self.note(iid, "found it")[0], 200)
        self.assertEqual(self.texts(iid), ["found it"] * 4)

    def test_other_edits_that_were_refused_do_not_turn_up_later(self):
        iid, number = self.case("a", "b"), self.cases._next_case
        before = self.cases.get(iid)
        with self.full():
            self.assertEqual(self.post("/api/incident-note", {"id": iid, "title": "T"})[0], 503)
            self.assertEqual(self.post("/api/incident-members", {"op": "remove", "id": iid, "ids": ["a"]})[0], 503)
            self.assertEqual(self.post("/api/incident-members", {"op": "add", "id": iid, "members": [{"id": "c"}]})[0], 503)
            self.assertEqual(self.post("/api/incident-members", {"op": "add", "id": "new", "members": [{"id": "d"}]})[0], 503)
            self.assertEqual(self.post(CASES, {"ids": [iid], "status": "closed"})[0], 503)
        self.assertEqual((self.cases.get(iid), len(self.cases.data), self.cases._next_case), (before, 1, number))
        self.cases._save(force=True)
        again = agent.IncidentStore(path=self.cases.path)
        self.addCleanup(again.db.close)
        got = again.get(iid)
        self.assertEqual((len(again.data), got["members"], got["status"], got.get("title")), (1, ["a", "b"], "open", None))

    def test_a_new_investigation_sent_again_is_made_once(self):
        ask = {"op": "add", "id": "new", "members": [{"id": "a"}], "title": "T", "rid": "x1"}
        one, two = self.post("/api/incident-members", ask)[1], self.post("/api/incident-members", ask)[1]
        self.assertEqual((one["id"], len(self.cases.data)), (two["id"], 1))
        self.assertNotEqual(self.post("/api/incident-members", dict(ask, rid="x2"))[1]["id"], one["id"])

    def test_it_is_still_known_once_the_investigation_is_closed(self):
        ask = {"op": "add", "id": "new", "members": [{"id": "a"}], "title": "T", "rid": "x1"}
        iid = self.post("/api/incident-members", ask)[1]["id"]
        self.assertEqual(self.post(CASES, {"ids": [iid], "status": "closed", "cascade": False})[0], 200)
        for when in ("closed", "cooled", "restarted"):
            if when == "cooled":                                 # only its short record is kept in memory
                self.cases.data[iid] = self.cases._brief(self.cases.data[iid])
                self.cases._briefs.add(iid)
            if when == "restarted":
                self.cases = self.cache.incidents = agent.IncidentStore(path=self.cases.path)
                self.addCleanup(self.cases.db.close)
                self.assertIn(iid, self.cases._briefs)
            with self.subTest(when=when):
                st, d = self.post("/api/incident-members", ask)
                self.assertEqual((st, d["ok"], d["id"], len(self.cases.data)), (200, True, iid, 1))
                self.assertEqual((self.cases.get(iid)["status"], self.cases.get(iid)["title"]), ("closed", "T"))
        self.assertNotEqual(self.post("/api/incident-members", dict(ask, rid="x2"))[1]["id"], iid)
        self.assertEqual(len(self.cases.data), 2)


if __name__ == "__main__":
    unittest.main()
