#!/usr/bin/env python3
"""Scouter runs all day, so what it keeps in memory and how often it writes matter.

Run:  python3 -m unittest discover -s tests
Covers the shared "lean stores" block (byte-identical in both agents): the on-disk location index, the list of known
files and the start from compiled code. Also the cases in incidents.db and how often the VirusTotal cache is saved.
"""
import csv
import gzip
import io
import ipaddress
import json
import os
import random
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
import tracemalloc
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
AGENT_DIR = os.path.dirname(HERE)
sys.path.insert(0, AGENT_DIR)
import agent  # noqa: E402

HEAD = ["start_ip", "end_ip", "country", "country_name", "continent", "continent_name", "asn", "as_name", "as_domain"]


class NoKeys:
    keychain = None

    def get(self, *_a):
        return None


def read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def folder(test):
    d = tempfile.mkdtemp()
    test.addCleanup(shutil.rmtree, d, True)
    return d


class SharedBlock(unittest.TestCase):
    def test_both_agents_have_the_same_code(self):
        root = AGENT_DIR if os.path.isdir(os.path.join(AGENT_DIR, "linux")) else os.path.dirname(AGENT_DIR)
        files = [os.path.join(root, "agent.py"), os.path.join(root, "linux", "agent.py")]
        if not all(map(os.path.isfile, files)):
            self.skipTest("only one agent here")
        text = [read(f) for f in files]
        for pat in (r"^# >>> lean stores.*?^# <<< lean stores\n", r"^class IncidentStore:.*?^    def member_severity.*?\n\n"):
            a, b = [re.search(pat, t, re.S | re.M).group(0) for t in text]
            self.assertGreater(len(a), 3000)
            self.assertEqual(a, b)


class LocationIndex(unittest.TestCase):
    def setUp(self):
        self.dir = folder(self)
        self.gz = os.path.join(self.dir, "geoip-db.csv.gz")
        self.idx = os.path.join(self.dir, "geoip-db.idx")

    def write(self, rows, head=HEAD, zipped=True):
        text = io.StringIO()
        csv.writer(text).writerows([head] + rows)
        with (gzip.open if zipped else open)(self.gz, "wb") as f:
            f.write(text.getvalue().encode())

    def geo(self):
        return agent.GeoIP(enabled=True, cache_file=self.gz, settings_file=os.path.join(self.dir, "s.json"), secrets=NoKeys())

    def ranges(self, r, n, bits, cls):
        points = sorted({r.getrandbits(bits) for _ in range(2 * n + 50)})[:2 * n]
        return [[str(cls(a)), str(cls(b)), r.choice(["US", "DE", ""]), "Name, %d" % (i % 7), "", "", "AS%d" % (i % 50), 'A "quoted" name é', ""]
                for i, (a, b) in enumerate(zip(points[::2], points[1::2]))]

    def test_it_finds_what_a_plain_search_finds(self):
        r = random.Random(3)
        rows = self.ranges(r, 400, 32, ipaddress.IPv4Address) + self.ranges(r, 400, 128, ipaddress.IPv6Address)
        for shuffled in (False, True):
            if shuffled:
                r.shuffle(rows)
            self.write(rows)
            g = self.geo()
            self.assertEqual(g.status()["rows"], 800)
            tries = [x for row in rows for x in row[:2]]
            tries += [str(ipaddress.ip_address(x) + d) for x in tries[:300] for d in (-1, 1)]
            tries += ["0.0.0.0", "255.255.255.255", "::", "ffff:" * 7 + "ffff"]
            for ip in tries:
                a = ipaddress.ip_address(ip)
                want = next((row for row in rows if ipaddress.ip_address(row[0]).version == a.version
                             and ipaddress.ip_address(row[0]) <= a <= ipaddress.ip_address(row[1])), None)
                got = g.lookup(ip)
                if want is None:
                    self.assertIsNone(got, ip)
                else:
                    self.assertEqual((got.get("country", ""), got["country_name"], got["asn"], got["as_name"]),
                                     (want[2], want[3], want[6], want[7]))

    def test_networks_instead_of_ranges_and_an_unzipped_file(self):
        self.write([["1.2.3.0/24", "FR"], ["2001:db8::/32", "NL"], ["junk", "XX"], []], head=["network", "country"], zipped=False)
        g = self.geo()
        self.assertEqual([(g.lookup(i) or {}).get("country") for i in ("1.2.3.4", "2001:db8::5", "1.2.4.0")], ["FR", "NL", None])

    def test_the_index_is_reused_private_and_rebuilt_when_it_does_not_fit(self):
        self.write([["1.0.0.0", "1.0.0.255", "AU"] + [""] * 6])
        self.geo()
        self.assertEqual(stat.S_IMODE(os.stat(self.idx).st_mode), 0o600)
        made = os.stat(self.idx).st_ino
        self.assertEqual(self.geo().lookup("1.0.0.7")["country"], "AU")
        self.assertEqual(os.stat(self.idx).st_ino, made)
        for spoil in (lambda: self.write([["1.0.0.0", "1.0.0.255", "NZ"] + [""] * 6]),
                      lambda: os.truncate(self.idx, 40), lambda: os.truncate(self.idx, 70),
                      lambda: shutil.copyfile(self.gz, self.idx), lambda: os.unlink(self.idx)):
            spoil()
            self.assertIn(self.geo().lookup("1.0.0.7")["country"], ("AU", "NZ"))
        self.assertEqual(self.geo().lookup("1.0.0.7")["country"], "NZ")
        self.assertEqual(sorted(os.listdir(self.dir)), ["geoip-db.csv.gz", "geoip-db.idx"])

    def test_a_bad_download_replaces_nothing(self):
        self.write([["1.0.0.0", "1.0.0.255", "AU"] + [""] * 6])
        g = self.geo()
        g.secrets = mock.Mock(get=lambda *_a: "token")
        for body in (b"<html>no</html>", b"\x1f\x8bbroken"):
            with mock.patch.object(agent.urllib.request, "urlopen", return_value=io.BytesIO(body)):
                g._fetch()
            self.assertTrue(g.status()["last_error"])
            self.assertEqual(g.lookup("1.0.0.7")["country"], "AU")
            self.assertEqual(self.geo().lookup("1.0.0.7")["country"], "AU")
        new = io.BytesIO(gzip.compress((",".join(HEAD) + "\n1.0.0.0,1.0.0.255,NZ,,,,,,\n").encode()))
        with mock.patch.object(agent.urllib.request, "urlopen", return_value=new):
            g._fetch()
        self.assertEqual((g.lookup("1.0.0.7")["country"], g.status()["last_error"]), ("NZ", None))
        self.assertEqual(sorted(os.listdir(self.dir)), ["geoip-db.csv.gz", "geoip-db.idx"])

    def test_it_costs_next_to_no_memory(self):
        self.write(self.ranges(random.Random(5), 30000, 32, ipaddress.IPv4Address))
        self.geo()
        tracemalloc.start()
        try:
            g = self.geo()
            g.lookup("8.8.8.8")
            self.assertLess(tracemalloc.get_traced_memory()[0], 200000)
        finally:
            tracemalloc.stop()


class KnownFileList(unittest.TestCase):
    def test_it_answers_like_a_dictionary(self):
        r, plain = random.Random(9), {}
        rows = [("/f/%d" % i, r.randint(0, 9), r.randint(0, 9)) for i in range(500)]
        known = agent.KnownFiles(rows)
        plain.update({p: (m, s) for p, m, s in rows})
        for step in range(6000):
            path, state = "/f/%d" % r.randint(0, 900), (r.randint(0, 9), r.randint(0, 9))
            self.assertEqual(known.same(path, state), plain.get(path) == state)
            if r.random() < .5:
                known.put(path, state)
                plain[path] = state
                self.assertTrue(known.same(path, state))
            if step % 1500 == 0:
                known.tidy()
            self.assertEqual(len(known), len(plain))

    def test_names_that_are_not_text(self):
        known = agent.KnownFiles()
        known.put("/tmp/a\udcff", (1, 2))
        self.assertTrue(known.same("/tmp/a\udcff", (1, 2)))
        self.assertFalse(known.same("/tmp/a", (1, 2)))

    def test_sixteen_bytes_a_file(self):
        tracemalloc.start()
        try:
            known = agent.KnownFiles(("/some/folder/with/a/long/name/%d" % i, i, i) for i in range(50000))
            self.assertLess(tracemalloc.get_traced_memory()[0] / len(known), 40)
        finally:
            tracemalloc.stop()


def cluster(*members, **more):
    return dict({"members": list(members), "size": len(members), "severity": "high", "sig": "s-" + members[0],
                 "member_meta": {m: {"label": "L" + m, "severity": "high", "detail": {"cmdline": "c" * 50}} for m in members},
                 "member_labels": {m: "L" + m for m in members}, "types": {}, "techniques": ["T1059"], "indicators": []}, **more)


class Cases(unittest.TestCase):
    def setUp(self):
        self.dir = folder(self)
        self.path = os.path.join(self.dir, "incidents.json")
        self.db = os.path.join(self.dir, "incidents.db")

    def store(self):
        return agent.IncidentStore(path=self.path)

    def closed_case(self, s, *members):
        s.reconcile([cluster(*members)])
        iid = next(i for i, r in s.data.items() if members[0] in r["members"])
        s.add_note(iid, "what I found")
        s.set_status(iid, "closed", "Benign")
        return iid

    def test_a_closed_case_rests_on_disk_and_comes_back_whole(self):
        s = self.store()
        iid = self.closed_case(s, "a", "b")
        before = s.get(iid)
        for s in (s, self.store()):
            s.WARM_SECS = -1
            s._save(force=True)
            self.assertNotIn("member_meta", s.data[iid])
            self.assertNotIn("events", s.data[iid])
            self.assertEqual(s.get(iid), before)
            self.assertEqual(s.list(), [before])
            self.assertEqual(before["member_meta"]["a"]["detail"]["cmdline"], "c" * 50)
        s.add_note(iid, "more")
        self.assertEqual([n["text"] for n in self.store().get(iid)["notes"]], ["what I found", "more"])
        self.assertEqual(self.store().get(iid)["member_meta"], before["member_meta"])

    def test_a_quiet_snapshot_writes_nothing(self):
        s = self.store()
        self.closed_case(s, "a", "b")
        iid = s.add_members("new", [{"id": "c", "label": "c"}, {"id": "d", "label": "d"}])[1]
        s.reconcile([])
        s.set_status(iid, "closed", "Benign")
        s.reconcile([])
        s._save(force=True)
        seen = []
        s.db.set_trace_callback(seen.append)
        for _ in range(3):
            s._last_save = 0
            out, where = s.reconcile([])
        self.assertEqual(seen, [])
        self.assertEqual((where, [c["id"] for c in out]), ({"c": iid, "d": iid}, [iid]))

    def test_only_the_case_that_changed_is_written(self):
        s = self.store()
        for i in range(20):
            self.closed_case(s, "m%d" % i, "n%d" % i)
        seen = []
        s.db.set_trace_callback(seen.append)
        s.set_title(next(iter(s.data)), "t")
        self.assertEqual(len([q for q in seen if q.startswith(("UPDATE", "INSERT", "DELETE"))]), 1)

    def test_the_old_file_is_taken_over_and_left_alone(self):
        rec = {"id": "x1", "status": "closed", "created": 5, "last_seen": 10, "case_no": 7, "severity": "high", "size": 2,
               "members": ["a", "b"], "member_meta": {"a": {"label": "A"}}, "events": [], "notes": [{"text": "n"}]}
        with open(self.path, "w") as f:
            json.dump({"x1": rec, "bad": 3}, f)
        was = read(self.path)
        s = self.store()
        self.assertEqual(s.get("x1")["member_meta"], {"a": {"label": "A"}})
        s.set_title("x1", "mine")
        self.assertEqual(self.store().get("x1")["title"], "mine")           # not taken over twice
        self.assertEqual(read(self.path), was)
        self.assertEqual(stat.S_IMODE(os.stat(self.db).st_mode), 0o600)
        # an older version ran in between: its newer cases count, and what it never saw stays
        late = int(time.time()) + 50
        with open(self.path, "w") as f:
            json.dump({"x1": dict(rec, title="theirs", ts=late), "x2": dict(rec, id="x2", case_no=8)}, f)
        s = self.store()
        self.assertEqual((s.get("x1")["title"], s.get("x2")["case_no"], s._next_case), ("theirs", 8, 9))

    def test_a_damaged_database_is_kept_aside(self):
        with open(self.path, "w") as f:
            json.dump({"x1": {"id": "x1", "status": "closed", "size": 2, "members": ["a", "b"]}}, f)
        with open(self.db, "wb") as f:
            f.write(b"not a database at all" * 500)
        with mock.patch("builtins.print"):
            s = self.store()
        self.assertEqual([c["id"] for c in s.list()], ["x1"])
        self.assertEqual(len([n for n in os.listdir(self.dir) if ".corrupt-" in n]), 1)

    def test_a_case_that_cannot_be_read_is_not_overwritten(self):
        s = self.store()
        iid = self.closed_case(s, "a", "b")
        s.WARM_SECS = -1
        s._save(force=True)
        with mock.patch.object(s, "_read", return_value=None):
            self.assertIsNone(s.add_note(iid, "x"))
            self.assertIsNone(s.add_members(iid, [{"id": "q"}])[0])
            self.assertEqual(s.reconcile([cluster("a", "b")])[0], [])
            self.assertEqual(len(s.list()), 1)
        self.assertEqual(len(s.get(iid)["member_meta"]), 2)

    def test_a_failed_save_is_tried_again(self):
        s = self.store()
        iid = self.closed_case(s, "a", "b")
        real, s.db = s.db, mock.MagicMock()
        s.db.__enter__.side_effect = sqlite3.OperationalError("disk full")
        s.add_note(iid, "kept")
        s.db = real
        s._save(force=True)
        self.assertEqual(self.store().get(iid)["notes"][-1]["text"], "kept")

    def test_listing_everything_has_a_limit_on_evidence(self):
        s = self.store()
        ids = [self.closed_case(s, "a%d" % i, "b%d" % i) for i in range(6)]
        s.LIST_EVIDENCE_MAX = 6
        got = s.list()
        self.assertEqual([bool(c["member_meta"]) for c in got], [True] * 3 + [False] * 3)
        self.assertEqual([c.get("evidence_omitted", False) for c in got], [False] * 3 + [True] * 3)
        self.assertTrue(all(s.get(i)["member_meta"] for i in ids))
        self.assertTrue(all("events" in c and not c["member_meta"] for c in s.list(evidence=False)))

    def test_a_case_reopened_after_a_week_stays(self):
        s = self.store()
        s.reconcile([cluster("a", "b")])
        iid = next(iter(s.data))
        s.set_status(iid, "closed", "Benign")
        s.data[iid]["last_seen"] -= 30 * 86400
        s._save(force=True)
        s = self.store()
        s.set_status(iid, "open")
        s.reconcile([])
        self.assertEqual(s.open_count(), 1)

    def test_counts_and_the_severity_of_each_member(self):
        s = self.store()
        self.closed_case(s, "a", "b")
        s.reconcile([cluster("c", "d", severity="critical")])
        self.assertEqual(s.open_count(), 1)
        self.assertEqual(s.member_severity(), {"a": "high", "b": "high", "c": "critical", "d": "critical"})
        self.assertEqual([c["members"] for c in s.list(open_only=True)], [["c", "d"]])


class AlertArchive(unittest.TestCase):
    """A host can hold 100,000 alerts. The console polls for them, so an answer must be small and never pile up."""

    def setUp(self):
        self.dir = folder(self)
        with mock.patch.object(agent.threading, "Thread"):
            self.h = agent.HistoryDB(path=os.path.join(self.dir, "h.db"))
        self.addCleanup(self.h.conn.close)
        self.tri = agent.TriageStore(path=os.path.join(self.dir, "t.json"))
        self.add(*[("c%d" % i, "closed", i) for i in range(5)], ("o1", "open", 90), ("i1", "closed", 91), ("x1", "open", 92))
        self.tri.set("i1", "investigating")
        self.tri.set("x1", "closed", "Benign")

    def add(self, *rows):
        with self.h.conn:
            self.h.conn.executemany(
                "INSERT INTO alerts(node_id,type,label,severity,score,reasons,detail,triage_status,first_seen,last_seen,"
                "times_seen) VALUES(?,'process',?,'low',5,?,?,?,1,?,1)",
                [(i, "L" + i, json.dumps([{"text": "é " + i, "mitre": "T1059"}]), json.dumps({"exe": "/x/" + i, "big": "y" * 500}),
                  state, at) for i, state, at in rows])

    def ask(self, path, **headers):
        cache = mock.Mock(history=self.h, triage=self.tri, suppressions=None, mesh_write_token="", console_auth=None)
        cls = agent.make_handler(cache)
        hd = cls.__new__(cls)
        sent = {}
        hd.path, hd.headers, hd.wfile, hd._mesh_write = path, headers, io.BytesIO(), False
        hd._host_ok = hd._may_get = lambda *_a: True
        hd._moved = lambda *_a: False
        hd.send_response = lambda code, *_a: sent.update(code=code)
        hd.send_header = lambda k, v: sent.update({k: v})
        hd.end_headers = lambda: None
        hd.do_GET()
        body = hd.wfile.getvalue()
        self.assertEqual(int(sent["Content-Length"]), len(body))
        if sent.get("Content-Encoding") == "gzip":
            body = gzip.decompress(body)
        return sent, json.loads(body)

    def test_every_alert_comes_with_its_state_as_of_now(self):
        _, got = self.ask("/api/alerts?all=1")
        state = {a["node_id"]: a["triage_status"] for a in got["alerts"]}
        self.assertEqual(state, dict({"c%d" % i: "closed" for i in range(5)}, o1="open", i1="investigating", x1="closed"))
        self.assertEqual([a["node_id"] for a in got["alerts"]][:3], ["x1", "i1", "o1"])
        self.assertTrue(all(a["detail"]["exe"] == "/x/" + a["node_id"] and a["headline"] for a in got["alerts"]))
        self.assertEqual((got["total"], got["truncated"]), (8, False))

    def test_brief_leaves_out_only_the_evidence_of_closed_alerts(self):
        _, whole = self.ask("/api/alerts?all=1")
        _, brief = self.ask("/api/alerts?all=1&brief=1")
        for a, b in zip(whole["alerts"], brief["alerts"]):
            self.assertEqual("detail" in b, a["triage_status"] != "closed")
            self.assertEqual({k: v for k, v in a.items() if k != "detail"}, {k: v for k, v in b.items() if k != "detail"})

    def test_the_poll_the_limit_and_one_alert(self):
        self.assertEqual({a["node_id"] for a in self.ask("/api/alerts")[1]["alerts"]}, {"o1", "i1", "x1"})
        _, got = self.ask("/api/alerts?all=1&limit=2")
        self.assertEqual((len(got["alerts"]), got["total"], got["truncated"]), (2, 8, True))
        _, got = self.ask("/api/alerts?id=c3")
        self.assertEqual([(a["node_id"], a["triage_status"], a["detail"]["exe"]) for a in got["alerts"]], [("c3", "closed", "/x/c3")])
        self.assertEqual(self.ask("/api/alerts?id=c3%27%20OR%201=1")[1]["alerts"], [])

    def test_packed_for_a_browser_and_plain_for_anything_else(self):
        sent, a = self.ask("/api/alerts?all=1", **{"Accept-Encoding": "gzip, deflate, br"})
        self.assertEqual(sent["Content-Encoding"], "gzip")
        sent, b = self.ask("/api/alerts?all=1")
        self.assertNotIn("Content-Encoding", sent)
        self.assertEqual(a, b)

    def test_a_closed_alert_that_fires_again_is_open(self):
        with self.h.conn:
            self.h.conn.execute("UPDATE alerts SET triage_status='open' WHERE node_id='c1'")
        self.assertIn("c1", {a["node_id"] for a in self.ask("/api/alerts")[1]["alerts"]})

    def test_a_broken_database_is_an_error_not_an_empty_list(self):
        with mock.patch.object(agent.sqlite3, "connect", side_effect=sqlite3.OperationalError("locked")):
            sent, got = self.ask("/api/alerts?all=1")
            self.assertEqual((sent["code"], got["ok"]), (500, False))
            self.assertEqual(self.h.recent_alerts(), [])
        self.assertTrue(agent.ALERTS_GATE.acquire(blocking=False))
        agent.ALERTS_GATE.release()

    def test_a_large_archive_is_not_held_in_memory(self):
        self.add(*[("n%d" % i, "closed", 100 + i) for i in range(20000)])
        tracemalloc.start()
        try:
            _, _, count, size = agent.packed_alerts(agent.overlaid_alerts(self.h.each_alert(limit=None), self.tri), brief=False)
            self.assertEqual(count, 20008)
            self.assertLess(tracemalloc.get_traced_memory()[1], size / 5)
        finally:
            tracemalloc.stop()

    def test_the_page_asks_for_one_answer_at_a_time(self):
        page = read(os.path.join(AGENT_DIR, "index.html"))
        self.assertEqual(page.count("fetch('/api/alerts"), 2)          # the poll, and one alert
        self.assertNotIn("fetch('/api/alerts?all=1')", page)
        self.assertIn("if(alertsBusy){ alertsAgain=alertsAgain||full; return; }", page)

    def test_the_page_puts_new_answers_into_the_archive(self):
        jsc = "/System/Library/Frameworks/JavaScriptCore.framework/Versions/Current/Helpers/jsc"
        engine = jsc if os.path.exists(jsc) else shutil.which("node")
        if not engine:
            self.skipTest("no JavaScript engine")
        page = read(os.path.join(AGENT_DIR, "index.html"))
        code = page[page.index("let alertsBusy=false"):page.index("function timeAgo(sec){")]
        sup = page[page.index("function suppressOpenFromAlert("):page.index("function suppressOpenManage(")]
        js = """var histAlerts=[], histIndex=new Map(), asked=[], waiting=[], currentTab='alerts', showClosed=false, pendingAlertOpen=null;
var R=new Map(), shown=0, el={style:{}}, document={hidden:false, getElementById:()=>el}, suppressState={};
var updateSevCounts=()=>{}, renderAlerts=()=>{shown++;}, triageSelectOpen=()=>false, selectAlert=()=>{};
var wantsFullAlerts=()=>currentTab==='alerts', suppressFields=f=>Object.keys(f.detail), suppressLoad=()=>{}, suppressRender=()=>{};
var suppressNodeFor=id=>histIndex.get(id);
var fetch=u=>{ asked.push(u); return new Promise(r=>waiting.push(v=>r({json:()=>v}))); };
var A=(id,st,d)=>Object.assign({node_id:id,triage_status:st,last_seen:1}, d?{detail:{exe:id}}:{});
var tick=async()=>{ for(let i=0;i<12;i++) await null; }, answer=async l=>{ waiting.shift()({ok:true,alerts:l}); await tick(); };
""" + code + sup + """
(async()=>{ var out={};
fetchHistAlerts(); fetchHistAlerts(); fetchHistAlerts(); out.first=asked.slice();
await answer([A('a','closed'),A('b','open',1),A('c','closed')]); out.again=asked.length-1; if(waiting.length) await answer([A('a','closed'),A('b','open',1),A('c','closed')]);
asked=[]; fetchHistAlerts(); out.poll=asked.slice(); await answer([A('d','open',1)]);
out.state=histAlerts.map(a=>a.node_id+':'+a.triage_status).sort(); out.stale=alertsStale;
asked=[]; suppressOpenFromAlert('a'); out.one=asked.slice(); out.before=el.style.display||''; await answer([A('a','closed',1)]); out.open=el.style.display; out.fields=suppressState.ctx.fields;
asked=[]; needAlert('a'); out.none=asked.length; document.hidden=true; alertsFullAt=1; fetchHistAlerts(); out.hidden=asked.slice();
(typeof print==='function'?print:console.log)(JSON.stringify(out)); })();"""
        path = os.path.join(self.dir, "t.js")
        with open(path, "w", encoding="utf-8") as f:
            f.write(js)
        p = subprocess.run([engine, path], capture_output=True, text=True, timeout=60)
        out = json.loads(p.stdout.strip() or p.stderr)
        self.assertEqual(out["first"], ["/api/alerts?all=1&brief=1"])
        self.assertLessEqual(out["again"], 1)                         # however often it was asked meanwhile
        self.assertEqual(out["poll"], ["/api/alerts"])
        self.assertEqual((out["state"], out["stale"]), (["a:closed", "b:closed", "c:closed", "d:open"], True))
        self.assertEqual((out["one"], out["before"], out["open"], out["fields"]), (["/api/alerts?id=a"], "", "flex", ["exe"]))
        self.assertEqual((out["none"], out["hidden"]), (0, ["/api/alerts"]))


class VirusTotalCache(unittest.TestCase):
    def test_it_is_saved_every_few_minutes_not_after_each_answer(self):
        d = folder(self)
        with mock.patch.object(agent.threading, "Thread"):
            vt = agent.VTClient(secrets=NoKeys(), cache_file=d + "/c", usage_file=d + "/u", settings_file=d + "/s")
        vt.cache[("file", "x")] = {"status": "notfound"}
        vt._unsaved = True
        vt._save_if_due()
        self.assertFalse(os.path.exists(d + "/c"))
        vt._saved_at -= vt.SAVE_EVERY_SECS
        vt._save_if_due()
        self.assertEqual(json.loads(read(d + "/c")), {"file|x": {"status": "notfound"}})
        os.unlink(d + "/c")
        vt._saved_at -= vt.SAVE_EVERY_SECS
        vt._save_if_due()
        self.assertFalse(os.path.exists(d + "/c"))                # nothing new


class StartFromCompiledCode(unittest.TestCase):
    """With a small stand-in for agent.py that holds the real function."""

    def setUp(self):
        self.dir = os.path.join(folder(self), "a folder")
        os.mkdir(self.dir)
        src = read(os.path.join(AGENT_DIR, "agent.py"))
        block = src[src.index("def start_compiled("):src.index("# Building the whole alert archive")]
        self.text = ("import importlib.util, json, marshal, os, py_compile, stat, struct, sys\nV = 1\n" + block + "\nprint('start', os.getpid())\n"
                     "if __name__ == '__main__':\n    notes = start_compiled(['early'])\n    print(notes)\n    print(json.dumps([V, sys.argv, __file__, os.getpid(), "
                     "getattr(sys, '_scouter_compiled', False), sys.flags.isolated, sys.path[0]]))\n")
        self.file = os.path.join(self.dir, "agent.py")
        self.put(self.text)

    def put(self, text):
        with open(self.file, "w") as f:
            f.write(text)

    def go(self, *args, flags=(), daemon="1"):
        env = {k: v for k, v in os.environ.items() if k not in ("SCOUTER_DAEMON", "PYTHONDONTWRITEBYTECODE")}
        if daemon:
            env["SCOUTER_DAEMON"] = daemon
        p = subprocess.run([sys.executable, *flags, self.file, *args], capture_output=True, text=True, env=env, cwd="/", timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr)
        lines = p.stdout.splitlines()
        return lines, json.loads(lines[-1])

    def test_same_process_same_arguments(self):
        lines, (_, argv, file, pid, compiled, isolated, first) = self.go("--port", "1 2", "--x='q'")
        self.assertEqual(argv, [self.file, "--port", "1 2", "--x='q'"])
        self.assertEqual((os.path.realpath(file), compiled, isolated, first), (os.path.realpath(self.file), True, 0, self.dir))
        self.assertEqual([s for s in lines if s.startswith("start")], ["start %d" % pid] * 2)

    def test_startup_notes_are_shown_once(self):
        for daemon in ("1", ""):
            lines, _ = self.go(daemon=daemon)
            self.assertEqual([s for s in lines if "early" in s], ["['early']"])

    def test_flags_for_python_are_kept(self):
        self.assertEqual(self.go(flags=("-I",))[1][4:6], [True, 1])

    def test_only_the_background_service(self):
        self.assertFalse(self.go(daemon="")[1][4])
        self.assertTrue(self.go("--daemon", daemon="")[1][4])

    def test_new_code_runs_even_with_the_same_size_and_time(self):
        self.go()
        st = os.stat(self.file)
        self.put(self.text.replace("V = 1", "V = 2"))
        os.utime(self.file, ns=(st.st_atime_ns, st.st_mtime_ns))
        self.assertEqual(self.go()[1][0], 2)

    def compiled(self):
        folder = os.path.join(self.dir, "__pycache__")
        return os.path.join(folder, os.listdir(folder)[0])

    def test_a_damaged_compiled_file_is_made_again(self):
        self.go()
        size = os.path.getsize(self.compiled())
        for keep in (size // 2, 16, 3, 0):
            os.truncate(self.compiled(), keep)
            self.assertTrue(self.go()[1][4])
            self.assertEqual(os.path.getsize(self.compiled()), size)

    def test_a_compiled_file_others_can_change_is_not_used(self):
        self.go()
        for path, mode in ((self.compiled(), 0o666), (os.path.dirname(self.compiled()), 0o777)):
            was = stat.S_IMODE(os.stat(path).st_mode)
            os.chmod(path, mode)
            lines, got = self.go()
            self.assertFalse(got[4])
            self.assertIn("another user can change", "".join(lines))
            os.chmod(path, was)
        self.assertTrue(self.go()[1][4])

    def test_it_starts_anyway_when_the_compiled_file_cannot_be_written(self):
        with open(os.path.join(self.dir, "__pycache__"), "w"):
            pass
        lines, got = self.go()
        self.assertFalse(got[4])
        self.assertIn("not started from compiled code", "".join(lines))


if __name__ == "__main__":
    unittest.main(verbosity=2)
