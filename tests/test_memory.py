#!/usr/bin/env python3
"""Scouter runs all day, so what it keeps in memory and how often it writes matter.

Run:  python3 -m unittest discover -s tests
Covers the shared "lean stores" block (byte-identical in both agents): the on-disk location index, the list of known
files and the start from compiled code. Also the cases in incidents.db and how often the VirusTotal cache is saved.
"""
import builtins
import csv
import errno
import gzip
import importlib.util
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
        with mock.patch("builtins.print"):
            s = self.store()
        self.assertEqual([x["id"] for x in s.skipped], ["bad"])
        self.assertEqual(s.get("x1")["member_meta"], {"a": {"label": "A"}})
        s.set_title("x1", "mine")
        self.assertEqual(self.store().get("x1")["title"], "mine")           # not taken over twice
        self.assertEqual(read(self.path), was)
        self.assertEqual(stat.S_IMODE(os.stat(self.db).st_mode), 0o600)
        # an older version ran in between: its newer cases count, and what it never saw stays
        late = int(time.time()) + 50
        with open(self.path, "w") as f:
            json.dump({"x1": dict(rec, title="theirs", ts=late), "x2": dict(rec, id="x2", case_no=8)}, f)
        with mock.patch("builtins.print"):
            s = self.store()
        self.assertEqual((s.get("x1")["title"], s.get("x2")["case_no"], s._next_case), ("mine", 8, 9))
        self.assertEqual([x["id"] for x in s.skipped], [])
        self.assertTrue([e for e in s.get("x1")["events"] if e["kind"] == "conflict"])

    def older(self):
        """The case store of Scouter 1.18.3, working on incidents.json as it did."""
        with open(os.path.join(HERE, "fixtures", "incident_store_1_18_3.py.txt"), encoding="utf-8") as f:
            src = f.read()
        ns = dict(vars(agent))
        exec(compile(src, "incident_store_1_18_3", "exec"), ns)        # noqa: S102 - a fixed copy of released code
        return ns["IncidentStore"](path=self.path)

    def test_the_older_store_is_the_released_one(self):
        try:
            rel = subprocess.run(["git", "-C", AGENT_DIR, "show", "a8b4fb0:./agent.py"], capture_output=True,
                                 text=True, timeout=30)
        except OSError:
            self.skipTest("no git")
        if rel.returncode:
            self.skipTest("the 1.18.3 commit isn't in this checkout")
        src = rel.stdout[rel.stdout.index("class IncidentStore:"):]
        src = src[:re.search(r"\n(?=class |def |[A-Za-z_]+ = |# ----)", src).start()]
        with open(os.path.join(HERE, "fixtures", "incident_store_1_18_3.py.txt"), encoding="utf-8") as f:
            fixture = f.read()
        fixture = fixture[fixture.index("class IncidentStore:"):]
        squeeze = lambda s: [ln.rstrip() for ln in s.splitlines() if ln.strip()]
        self.assertEqual(squeeze(fixture), squeeze(src))

    def legacy(self, **cases):
        with open(self.path, "w") as f:
            json.dump(cases, f)

    def test_one_bad_record_takes_nothing_else_offline(self):
        s = self.store()
        mine = self.closed_case(s, "a", "b")                    # only in incidents.db
        s.db.close()
        good = {"id": "g1", "status": "open", "created": 5, "last_seen": int(time.time()), "case_no": 40,
                "members": ["c", "d"], "manual": True, "notes": [{"ts": 1, "text": "legacy note"}]}
        self.legacy(g1=good, bad=dict(good, id="bad", case_no="bad"), worse=dict(good, id="worse", members="x"))
        with mock.patch("builtins.print") as said:
            s = self.store()
        self.assertIsNotNone(s.db)
        self.assertEqual(s.problem, "")
        self.assertEqual([n for n in os.listdir(self.dir) if ".corrupt-" in n], [])
        self.assertEqual({c["id"] for c in s.list()}, {mine, "g1"})
        self.assertEqual([(x["id"], x["fields"]) for x in s.skipped], [("bad", ["case_no"]), ("worse", ["members"])])
        self.assertIn("bad, worse", str(said.call_args_list))
        self.assertIsNotNone(s.add_note("g1", "after"))
        s.db.close()
        for _ in range(2):                                      # and after two more restarts
            with mock.patch("builtins.print"):
                s = self.store()
            self.assertEqual([n["text"] for n in s.get("g1")["notes"]], ["legacy note", "after"])
            self.assertEqual(s.get(mine)["notes"][0]["text"], "what I found")
            self.assertEqual(len(s.skipped), 2)
            s.db.close()

    def test_a_case_the_database_cannot_read_is_left_alone(self):
        s = self.store()
        keep = self.closed_case(s, "a", "b")
        hurt = self.closed_case(s, "c", "d")
        broken = '{"status": "closed", "case_no": 2, "members": 7}'
        s.db.execute("UPDATE cases SET body=? WHERE id=?", (broken, hurt))
        s.db.commit()
        s.db.close()
        with mock.patch("builtins.print"):
            s = self.store()
        self.assertEqual(([c["id"] for c in s.list()], [x["id"] for x in s.skipped]), ([keep], [hurt]))
        n = s.add_members("new", [{"id": "e"}])[0]["case_no"]
        self.assertGreater(n, 2)
        s._save(force=True)
        row = s.db.execute("SELECT body FROM cases WHERE id=?", (hurt,)).fetchone()[0]
        self.assertEqual(row, broken)

    def test_nothing_looks_saved_that_was_not(self):
        with mock.patch.object(agent.sqlite3, "connect", side_effect=sqlite3.OperationalError("database is locked")), \
                mock.patch("builtins.print"):
            s = self.store()
        self.assertIsNone(s.db)
        self.assertIn("database is locked", s.problem)
        self.assertEqual([n for n in os.listdir(self.dir) if ".corrupt-" in n], [])
        s.reconcile([cluster("a", "b")])                        # correlation goes on, in memory
        iid = next(iter(s.data))
        self.assertIsNone(s.add_note(iid, "x"))
        self.assertIsNone(s.set_title(iid, "x"))
        self.assertIsNone(s.set_status(iid, "closed", "Benign"))
        self.assertEqual(s.set_status_many([iid], "closed"), [])
        self.assertEqual(s.add_members("new", [{"id": "q"}]), (None, "new"))
        self.assertIsNone(s.remove_members(iid, ["a"]))
        self.assertNotIn("notes", s.data[iid])
        # and the console says why
        cache = mock.Mock(incidents=s, mesh_write_token="", console_auth=None)
        hd = agent.make_handler(cache).__new__(agent.make_handler(cache))
        sent = {}
        hd._send_json = lambda body, status=200: sent.update(body=body, status=status)
        self.assertTrue(hd._case_refused())
        self.assertEqual((sent["status"], sent["body"]["ok"]), (503, False))
        self.assertIn("database is locked", sent["body"]["error"])

    def test_a_save_that_fails_is_not_acknowledged(self):
        s = self.store()
        iid = self.closed_case(s, "a", "b")
        real, s.db = s.db, mock.MagicMock()
        s.db.__enter__.side_effect = sqlite3.OperationalError("disk I/O error")
        self.assertIsNone(s.add_note(iid, "not saved"))
        self.assertIn("disk I/O error", s.problem)
        s.db = real
        self.assertTrue(s._save(force=True))
        self.assertEqual(s.problem, "")
        self.assertEqual([n["text"] for n in self.store().get(iid)["notes"]], ["what I found"])     # nor does it turn up later

    def test_edits_made_by_the_older_version_come_back(self):
        s = self.store()
        iid = self.closed_case(s, "a", "b")
        s.WARM_SECS = -1
        s._save(force=True)
        with open(self.path, "w") as f:                         # as 1.18.3 had it when the user upgraded
            json.dump({iid: dict(s.get(iid), id=iid)}, f)
        s.db.execute("DELETE FROM meta")
        s.db.commit()
        s.db.close()
        s = self.store()                                        # the upgrade: taken over
        s.db.close()
        old = self.older()                                      # back to 1.18.3, within the same second
        old.add_note(iid, "written in 1.18.3")
        old.set_title(iid, "from 1.18.3")
        old.add_members(iid, [{"id": "c", "label": "C"}])
        old.remove_members(iid, ["a"])
        old._save(force=True)
        s = self.store()                                        # and up again
        got = s.get(iid)
        self.assertEqual([n["text"] for n in got["notes"]], ["what I found", "written in 1.18.3"])
        self.assertEqual(got["title"], "from 1.18.3")
        self.assertEqual((got["manual_members"], got["removed_members"]), (["c"], ["a"]))
        self.assertEqual(s._read(iid)["member_meta"]["c"]["label"], "C")
        s.db.close()
        s = self.store()                                        # a second start takes nothing twice
        again = s.get(iid)
        self.assertEqual((again["notes"], again["events"]), (got["notes"], got["events"]))

    def test_both_versions_changed_the_case(self):
        s = self.store()
        iid = self.closed_case(s, "a", "b")
        with open(self.path, "w") as f:
            json.dump({iid: dict(s.get(iid), id=iid)}, f)
        s.db.execute("DELETE FROM meta")
        s.db.commit()
        s.db.close()
        s = self.store()
        s.set_title(iid, "mine")
        s.add_note(iid, "noted here")
        s.db.close()
        old = self.older()
        old.set_title(iid, "theirs")
        old.add_note(iid, "noted there")
        old._save(force=True)
        s = self.store()
        got = s.get(iid)
        self.assertEqual(got["title"], "mine")
        self.assertEqual(sorted(n["text"] for n in got["notes"]), ["noted here", "noted there", "what I found"])
        clash = [e["detail"] for e in got["events"] if e["kind"] == "conflict"]
        self.assertEqual(len(clash), 1)
        self.assertIn('"theirs"', clash[0])
        self.assertIn('"mine"', clash[0])

    def test_case_numbers_are_never_shared(self):
        s = self.store()
        one = self.closed_case(s, "a", "b")
        self.assertEqual(s.get(one)["case_no"], 1)
        with open(self.path, "w") as f:
            json.dump({one: dict(s.get(one), id=one)}, f)
        s.db.execute("DELETE FROM meta")
        s.db.commit()
        s.db.close()
        s = self.store()
        two = s.add_members("new", [{"id": "x"}])[1]            # #2, here
        s.db.close()
        old = self.older()                                      # 1.18.3 also makes its #2
        theirs = old.add_members("new", [{"id": "y"}])[1]
        old._save(force=True)
        for _ in range(3):                                      # and the numbers hold across restarts
            s = self.store()
            nums = {i: s.get(i)["case_no"] for i in (one, two, theirs)}
            self.assertEqual((nums[one], nums[two]), (1, 2))
            self.assertEqual(len(set(nums.values())), 3)
            self.assertTrue(any("#2" in e["detail"] for e in s.get(theirs)["events"] if e["kind"] == "renumbered"))
            s.db.close()

    def test_a_database_made_before_copies_were_kept(self):
        rec = {"id": "x1", "status": "open", "created": 5, "last_seen": int(time.time()), "case_no": 3, "manual": True,
               "members": ["a", "b"], "title": "first"}
        self.legacy(x1=rec)
        s = self.store()
        s.db.execute("DELETE FROM legacy")
        s.db.execute("DELETE FROM meta WHERE key='json_base'")
        s.db.commit()
        s.set_title("x1", "mine")
        s.db.close()
        s = self.store()                                        # the file is unchanged: no conflict, nothing lost
        self.assertEqual(s.get("x1")["title"], "mine")
        self.assertFalse([e for e in s.get("x1").get("events") or [] if e["kind"] == "conflict"])
        self.assertEqual(s.db.execute("SELECT COUNT(*) FROM legacy").fetchone()[0], 1)

    def upgraded(self, *members_per_case):
        """Cases made by this version, written to incidents.json as 1.18.3 had them at the upgrade, then taken over."""
        s = self.store()
        ids = [self.closed_case(s, *m) for m in members_per_case]
        with open(self.path, "w") as f:
            json.dump({i: dict(s.get(i), id=i) for i in ids}, f)
        s.db.execute("DELETE FROM meta")
        s.db.commit()
        s.db.close()
        self.store().db.close()
        return ids

    def test_a_case_that_cannot_be_merged_waits_for_its_change(self):
        """This version's copy, or the copy from the last import, damaged in one value; then 1.18.3 changes the case."""
        damage = [("cases", "body", "{not json", "database"), ("cases", "body", None, "database"),
                  ("legacy", "base", "{not json", "import copy"), ("legacy", "base", "[1]", "import copy"),
                  ("legacy", "base", '{"digest": 5}', "import copy")]
        for table, column, value, where in damage:
            with self.subTest(table=table, value=value):
                self.setUp()
                hurt, fine = self.upgraded(("a", "b"), ("c", "d"))
                s = self.store()
                good = s.db.execute("SELECT %s FROM %s WHERE id=?" % (column, table), (hurt,)).fetchone()[0]
                s.db.execute("UPDATE %s SET %s=? WHERE id=?" % (table, column), (value, hurt))
                s.db.commit()
                s.db.close()
                old = self.older()
                old.add_note(hurt, "written in 1.18.3")
                old._save(force=True)
                with mock.patch("builtins.print"):
                    s = self.store()                            # no exception, and the other case works
                self.assertEqual([(x["id"], x["where"]) for x in s.skipped], [(hurt, where)])
                self.assertIsNotNone(s.add_note(fine, "still works"))
                self.assertEqual(s.db.execute("SELECT %s FROM %s WHERE id=?" % (column, table), (hurt,)).fetchone()[0],
                                 value)                         # left as it was
                s.db.close()
                with mock.patch("builtins.print"):
                    s = self.store()                            # still waiting, still untouched
                self.assertEqual([(x["id"], x["where"]) for x in s.skipped], [(hurt, where)])
                s.db.execute("UPDATE %s SET %s=? WHERE id=?" % (table, column), (good, hurt))      # repaired
                s.db.commit()
                s.db.close()
                for _ in range(2):
                    s = self.store()
                    texts = [n["text"] for n in s.get(hurt)["notes"]]
                    self.assertEqual(texts.count("written in 1.18.3"), 1)
                    self.assertEqual(s.skipped, [])
                    self.assertEqual(s.get(fine)["notes"][-1]["text"], "still works")
                    s.db.close()

    def test_a_case_without_a_time_is_kept(self):
        now = int(time.time())
        case = lambda **k: dict({"status": "open", "members": ["m", "n"], "size": 2, "severity": "low"}, **k)
        self.legacy(gone=case(id="gone"), empty=case(id="empty", last_seen=None, created=None, ts=None),
                    old=case(id="old", last_seen=now - 30 * 86400, created=now - 31 * 86400),
                    new=case(id="new", last_seen=now, created=now))
        s = self.store()
        s.db.execute("INSERT INTO cases(id, closed, body) VALUES('row', 0, ?)", (json.dumps(case(last_seen=None)),))
        s.db.commit()
        s.db.close()
        s = self.store()
        self.assertEqual(s.skipped, [])
        s.reconcile([])                                         # no error, and no case dropped for an assumed age
        self.assertEqual(sorted(s.data), ["empty", "gone", "new", "row"])     # only the one known to be old
        self.assertIsNotNone(s.add_note("empty", "x"))
        s.reconcile([])
        s.db.close()
        s = self.store()
        s.reconcile([])
        self.assertEqual(sorted(s.data), ["empty", "gone", "new", "row"])

    def test_a_case_reopened_by_the_older_version_stays(self):
        week_and_a_half = time.time() - 10 * 86400
        with mock.patch("time.time", return_value=week_and_a_half):
            old = self.older()
            old.reconcile([cluster("a", "b")])
            iid = next(iter(old.data))
            old.set_status(iid, "closed", "Benign")
            old._save(force=True)
        s = self.store()                                        # the upgrade
        before = s.get(iid)
        s.db.close()
        old = self.older()                                      # back to 1.18.3, which reopens it today
        old.set_status(iid, "open")
        old._save(force=True)
        s = self.store()
        self.assertEqual(s.get(iid)["status"], "open")
        s.reconcile([])                                         # an empty scan
        s._save(force=True)
        s.db.close()
        for _ in range(2):
            s = self.store()
            got = s.get(iid)
            self.assertIsNotNone(got)
            self.assertEqual((got["status"], got.get("case_no"), got["members"]),
                             ("open", before.get("case_no"), before["members"]))
            self.assertEqual(got["member_meta"], before["member_meta"])
            s.reconcile([])
            s.db.close()

    def test_a_case_closed_and_reopened_by_the_older_version_stays(self):
        """Open before the downgrade and open after it, so the status alone doesn't show the reopen."""
        now = time.time()
        with mock.patch("time.time", return_value=now - 20 * 86400):
            old = self.older()
            old.reconcile([cluster("a", "b"), cluster("c", "d")])
            kept, control = (next(i for i, r in old.data.items() if m in r["members"]) for m in ("a", "c"))
            old._save(force=True)
        with mock.patch("time.time", return_value=now - 20 * 86400):
            s = self.store()                                    # the upgrade, and an empty scan
            s.reconcile([])
            before = s.get(kept)
            s.db.close()
        with mock.patch("time.time", return_value=now - 19 * 86400):
            old = self.older()                                  # back to 1.18.3: both closed, and the control reopened
            old.set_status(kept, "closed", "Benign")
            old.set_status(control, "closed", "Benign")
        with mock.patch("time.time", return_value=now - 9 * 86400):
            old.set_status(control, "open")                     # reopened 9 days ago, then left: it ages out
        with mock.patch("time.time", return_value=now):
            old.set_status(kept, "open")                        # reopened now
            old._save(force=True)
        s = self.store()
        self.assertEqual(s.get(kept)["status"], "open")
        self.assertEqual(s.get(control)["status"], "open")
        s.reconcile([])
        s._save(force=True)
        s.db.close()
        for _ in range(2):
            s = self.store()
            got = s.get(kept)
            self.assertIsNotNone(got)
            self.assertEqual((got["status"], got.get("case_no"), got["members"]),
                             ("open", before.get("case_no"), before["members"]))
            self.assertEqual(got["member_meta"], before["member_meta"])
            self.assertIsNone(s.get(control))
            s.reconcile([])
            s.db.close()

    def test_a_case_waiting_for_its_change_is_not_aged_out(self):
        """The copy from the last import damaged while 1.18.3 reopens an old case: what only this version has stays."""
        now = time.time()
        with mock.patch("time.time", return_value=now - 10 * 86400):
            old = self.older()
            old.reconcile([cluster("x", "y"), cluster("c", "d")])
            iid, control = (next(i for i, r in old.data.items() if m in r["members"]) for m in ("x", "c"))
            old._save(force=True)
            s = self.store()                                    # the upgrade; then Z joins and the case gets a title
            s.reconcile([cluster("x", "y", "z")])
            s.set_title(iid, "analyst title")
            before = s.get(iid)
            good = s.db.execute("SELECT base FROM legacy WHERE id=?", (iid,)).fetchone()[0]
            s.db.execute("UPDATE legacy SET base='{not json' WHERE id=?", (iid,))
            s.db.commit()
            s.db.close()
        self.assertEqual(sorted(before["member_meta"]), ["x", "y", "z"])
        old = self.older()                                      # back to 1.18.3: closed, and reopened now
        old.set_status(iid, "closed", "Benign")
        old.set_status(iid, "open")
        old._save(force=True)

        def same(s):
            got = s.get(iid)
            self.assertIsNotNone(got)
            self.assertEqual((got.get("title"), got.get("case_no"), sorted(got["member_meta"])),
                             ("analyst title", before.get("case_no"), ["x", "y", "z"]))
            self.assertEqual(got["member_meta"], before["member_meta"])
            return got

        for _ in range(2):                                      # waiting: two empty scans and restarts
            with mock.patch("builtins.print"):
                s = self.store()
            self.assertEqual([(x["id"], x["where"]) for x in s.skipped], [(iid, "import copy")])
            same(s)
            s.reconcile([])
            s._save(force=True)
            same(s)
            self.assertIsNone(s.get(control))                   # an unrelated stale case still ages out
            s.db.close()
        with mock.patch("builtins.print"):
            s = self.store()
        s.db.execute("UPDATE legacy SET base=? WHERE id=?", (good, iid))                  # repaired
        s.db.commit()
        s.db.close()
        for _ in range(2):                                      # the reopen comes in once, and the case stays
            s = self.store()
            self.assertEqual(s.skipped, [])
            got = same(s)
            self.assertEqual(got["status"], "open")
            reopens = [e for e in got["events"] if e.get("kind") == "status"
                       and str(e.get("detail") or "").startswith("Status → open")]
            self.assertEqual(len(reopens), 1)
            s.reconcile([])
            s._save(force=True)
            same(s)
            self.assertIsNone(s.get(control))
            s.db.close()

    def unreadable(self, how):
        """The older version's file there, but failing to be read in one way, for as long as the context lasts."""
        real_open, real_stat = builtins.open, os.stat
        eio = OSError(errno.EIO, "Input/output error")

        def fake_open(f, *a, **k):
            if f == self.path:
                raise eio
            return real_open(f, *a, **k)

        def fake_stat(f, *a, **k):
            if f == self.path:
                raise eio
            return real_stat(f, *a, **k)
        if how == "open":
            return mock.patch("builtins.open", fake_open)
        if how == "stat":
            return mock.patch("os.stat", fake_stat)
        with open(self.path, "rb") as f:                        # cut short, as by a write that didn't finish
            whole = f.read()
        test = self

        class Cut:
            def __enter__(self):
                with open(test.path, "wb") as f:
                    f.write(whole[:len(whole) // 2])

            def __exit__(self, *_):
                with open(test.path, "wb") as f:
                    f.write(whole)
        return Cut()

    def reopened_while_away(self, damage=False):
        """1.18.3 makes an automatic case and a stale control 10 days back; this version adds Z, a title and a case of
        its own; then 1.18.3 closes the case and reopens it now. Returns (id, the case before, control, own)."""
        now = time.time()
        with mock.patch("time.time", return_value=now - 10 * 86400):
            old = self.older()
            old.reconcile([cluster("x", "y"), cluster("c", "d")])
            iid, control = (next(i for i, r in old.data.items() if m in r["members"]) for m in ("x", "c"))
            old._save(force=True)
            s = self.store()
            s.reconcile([cluster("x", "y", "z"), cluster("p", "q")])
            own = next(i for i, r in s.data.items() if "p" in r["members"])
            s.set_title(iid, "analyst title")
            before = s.get(iid)
            self.good_copy = s.db.execute("SELECT base FROM legacy WHERE id=?", (iid,)).fetchone()[0]
            if damage:                                          # the copy from the import damaged meanwhile
                s.db.execute("UPDATE legacy SET base='{not json' WHERE id=?", (iid,))
                s.db.commit()
            s.db.close()
        old = self.older()
        old.set_status(iid, "closed", "Benign")
        old.set_status(iid, "open")
        old._save(force=True)
        return iid, before, control, own

    def same_case(self, s, iid, before):
        got = s.get(iid)
        self.assertIsNotNone(got)
        self.assertEqual((got.get("title"), got.get("case_no"), sorted(got["member_meta"])),
                         ("analyst title", before.get("case_no"), ["x", "y", "z"]))
        self.assertEqual(got["member_meta"], before["member_meta"])
        return got

    def reopened_once(self, got):
        self.assertEqual(got["status"], "open")
        self.assertEqual(len([e for e in got["events"] if e.get("kind") == "status"
                              and str(e.get("detail") or "").startswith("Status → open")]), 1)

    def test_a_case_is_kept_while_the_older_file_cannot_be_read(self):
        for how in ("open", "stat", "cut short"):
            with self.subTest(how=how):
                self.setUp()
                iid, before, control, own = self.reopened_while_away()
                with self.unreadable(how):
                    for _ in range(2):                          # two starts and empty scans while it fails
                        with mock.patch("builtins.print"):
                            s = self.store()
                        self.assertEqual([x["where"] for x in s.skipped], ["older version's file"])   # shown
                        s.reconcile([])
                        s._save(force=True)
                        self.same_case(s, iid, before)
                        self.assertIsNotNone(s.get(control))    # it came from the file: it may have a change too
                        self.assertIsNone(s.get(own))           # this version's own stale case still ages out
                        s.db.close()
                for _ in range(2):                              # readable again
                    s = self.store()
                    self.assertEqual(s.skipped, [])
                    self.reopened_once(self.same_case(s, iid, before))
                    s.reconcile([])
                    s._save(force=True)
                    self.same_case(s, iid, before)
                    self.assertIsNone(s.get(control))           # taken over, so normal retention again
                    s.db.close()

    def test_the_older_file_is_taken_over_once_it_can_be_read_again(self):
        """Without a restart: tried again every few minutes while the service runs."""
        iid, before, control, own = self.reopened_while_away()
        with self.unreadable("open"), mock.patch("builtins.print"):
            s = self.store()
            s.reconcile([])
            s.add_note(own if s.get(own) else iid, "made while it waited")
        self.assertIsNotNone(s.get(control))
        later = time.time() + s.RETRY_SECS + 1
        with mock.patch("time.time", return_value=later), mock.patch("builtins.print"):
            s.reconcile([])                                     # tried again: merged, and the control ages out
        self.assertEqual(s.skipped, [])
        got = self.same_case(s, iid, before)
        self.reopened_once(got)
        self.assertEqual([n["text"] for n in got["notes"]].count("made while it waited"), 1)
        self.assertIsNone(s.get(control))
        s._save(force=True)
        s.db.close()
        for _ in range(2):
            s = self.store()
            self.assertEqual(s.skipped, [])
            self.reopened_once(self.same_case(s, iid, before))
            s.reconcile([])
            self.assertIsNone(s.get(control))
            s.db.close()

    def test_a_waiting_case_stays_protected_when_the_file_then_fails(self):
        """The update-5 sequence, and then a read error at the next start."""
        iid, before, control, own = self.reopened_while_away(damage=True)
        good = self.good_copy
        with mock.patch("builtins.print"):
            s = self.store()
        self.assertEqual(s.db.execute("SELECT value FROM meta WHERE key='waiting'").fetchone()[0], json.dumps([iid]))
        s.reconcile([])
        s._save(force=True)
        self.same_case(s, iid, before)
        s.db.close()
        with self.unreadable("open"):
            for _ in range(2):
                with mock.patch("builtins.print"):
                    s = self.store()
                s.reconcile([])
                s._save(force=True)
                self.same_case(s, iid, before)
                s.db.close()
        with mock.patch("builtins.print"):
            s = self.store()                                    # readable, but the copy is still damaged
        self.assertEqual([(x["id"], x["where"]) for x in s.skipped], [(iid, "import copy")])
        s.reconcile([])
        self.same_case(s, iid, before)
        s.db.execute("UPDATE legacy SET base=? WHERE id=?", (good, iid))
        s.db.commit()
        s.db.close()
        for _ in range(2):
            s = self.store()
            self.assertEqual(s.skipped, [])
            self.same_case(s, iid, before)
            s.reconcile([])
            s._save(force=True)
            self.same_case(s, iid, before)
            self.assertIsNone(s.get(control))
            s.db.close()

    def test_a_merge_taken_over_while_running_stays_when_a_read_fails(self):
        """The retry merges and commits; one read of the database right after it fails; then a scheduled save."""
        iid, before, control, own = self.reopened_while_away()
        with self.unreadable("open"), mock.patch("builtins.print"):
            s = self.store()
        real_import, real_read, armed = agent.IncidentStore._import_json, agent.IncidentStore._read, []

        def import_then_fail(store, *a, **k):
            real_import(store, *a, **k)
            armed.append(True)

        def read(store, case, *a, **k):
            if armed and armed.pop():
                return None                                     # as when loading its evidence raises once
            return real_read(store, case, *a, **k)
        later = time.time() + s.RETRY_SECS + 1
        with mock.patch.object(agent.IncidentStore, "_import_json", import_then_fail), \
                mock.patch.object(agent.IncidentStore, "_read", read), mock.patch("builtins.print"):
            with mock.patch("time.time", return_value=later):
                s.reconcile([])                                 # the retry
            self.assertEqual(s.skipped, [])
            self.reopened_once(self.same_case(s, iid, before))
            with mock.patch("time.time", return_value=later + 15):
                s.reconcile([])                                 # an ordinary scan, and its scheduled save
            self.reopened_once(self.same_case(s, iid, before))
            self.assertIsNone(s.get(control))
        s.db.close()
        for _ in range(2):
            s = self.store()
            self.assertEqual(s.skipped, [])
            self.reopened_once(self.same_case(s, iid, before))
            s.reconcile([])
            s._save(force=True)
            self.assertIsNone(s.get(control))
            s.db.close()

    def test_a_waiting_case_stays_while_the_older_file_is_missing(self):
        iid, before, control, own = self.reopened_while_away(damage=True)
        with mock.patch("builtins.print"):
            s = self.store()
        self.assertEqual([(x["id"], x["where"]) for x in s.skipped], [(iid, "import copy")])
        s.reconcile([])
        s._save(force=True)
        self.same_case(s, iid, before)
        s.db.close()
        aside = self.path + ".aside"
        os.replace(self.path, aside)
        for _ in range(2):                                      # two starts without the file
            with mock.patch("builtins.print"):
                s = self.store()
            self.assertIn(("incidents.json", "older version's file"), [(x["id"], x["where"]) for x in s.skipped])
            s.reconcile([])
            s._save(force=True)
            self.same_case(s, iid, before)
            self.assertIsNone(s.get(own))                       # nothing waits for these: they age out
            self.assertIsNone(s.get(control))
            s.db.close()
        os.replace(aside, self.path)
        with mock.patch("builtins.print"):
            s = self.store()                                    # back, with the copy still damaged
        self.assertEqual([(x["id"], x["where"]) for x in s.skipped], [(iid, "import copy")])
        s.reconcile([])
        self.same_case(s, iid, before)
        s.db.execute("UPDATE legacy SET base=? WHERE id=?", (self.good_copy, iid))
        s.db.commit()
        s.db.close()
        for _ in range(2):
            s = self.store()
            self.assertEqual(s.skipped, [])
            self.reopened_once(self.same_case(s, iid, before))
            s.reconcile([])
            s._save(force=True)
            self.reopened_once(self.same_case(s, iid, before))
            s.db.close()

    def test_a_removed_older_file_with_nothing_waiting_lets_cases_age_out(self):
        with mock.patch("time.time", return_value=time.time() - 10 * 86400):
            old = self.older()
            old.reconcile([cluster("a", "b")])
            iid = next(iter(old.data))
            old._save(force=True)
            self.store().db.close()                             # taken over, nothing waiting
        os.remove(self.path)
        s = self.store()
        self.assertEqual(s.skipped, [])
        s.reconcile([])
        self.assertIsNone(s.get(iid))
        s.db.close()

    def evidence_held(self, s):
        """Closed cases whose evidence the store holds anywhere in memory, found by walking what it keeps."""
        closed = {i for i, r in s.data.items() if r.get("status") == "closed"}
        found, seen, todo = set(), set(), [v for k, v in vars(s).items() if k != "db"]
        while todo:
            v = todo.pop()
            if id(v) in seen or not isinstance(v, (dict, list, tuple, set)):
                continue
            seen.add(id(v))
            if isinstance(v, dict):
                if v.get("member_meta") and v.get("id") in closed:
                    found.add(v["id"])
                todo.extend(v.values())
            else:
                todo.extend(v)
        return found

    def big_closed_cases(self, old, n=64):
        ids = []
        for k in range(n):
            c = cluster("a%d" % k, "b%d" % k)
            for m in c["member_meta"].values():
                m["detail"]["cmdline"] = "c" * 8192
            old.reconcile([c])
            iid = next(i for i, r in old.data.items() if "a%d" % k in r["members"])
            old.set_status(iid, "closed", "Benign")
            ids.append(iid)
        old._save(force=True)
        return ids

    def test_an_import_keeps_only_summaries_of_closed_cases(self):
        ids = self.big_closed_cases(self.older())
        s = self.store()                                        # the first migration
        self.assertEqual(self.evidence_held(s), set())
        self.assertIsNone(s._took)
        self.assertEqual(sorted(s.get(ids[0])["member_meta"]), ["a0", "b0"])         # still there when opened
        self.assertEqual(len(s.get(ids[0])["member_meta"]["a0"]["detail"]["cmdline"]), 8192)
        s.db.close()
        old = self.older()                                      # 1.18.3 again: a note on each, read while running
        for iid in ids:
            old.add_note(iid, "noted in 1.18.3")
        old._save(force=True)
        with self.unreadable("open"), mock.patch("builtins.print"):
            s = self.store()
        with mock.patch("time.time", return_value=time.time() + s.RETRY_SECS + 1), mock.patch("builtins.print"):
            s.reconcile([])                                     # the retry merges all of them
        self.assertEqual(s.skipped, [])
        self.assertEqual(self.evidence_held(s), set())
        self.assertIsNone(s._took)
        got = s.get(ids[-1])
        self.assertEqual(len(got["member_meta"]["a63"]["detail"]["cmdline"]), 8192)
        self.assertEqual([n["text"] for n in got["notes"]].count("noted in 1.18.3"), 1)
        s.db.close()

    def test_without_an_older_file_old_cases_age_out(self):
        with mock.patch("time.time", return_value=time.time() - 10 * 86400):
            s = self.store()
            s.reconcile([cluster("a", "b")])
            iid = next(iter(s.data))
        self.assertFalse(os.path.exists(self.path))
        s.reconcile([])
        self.assertIsNone(s.get(iid))
        self.assertEqual(s.skipped, [])
        s.db.close()

    def test_no_database_value_breaks_the_store(self):
        """Every column of every table, with values of each kind, in the row of a case that 1.18.3 then changes. Nothing
        may raise, and a healthy case next to it stays usable."""
        values = [None, 0, 7, 1.5, "", "x", "{not json", "null", "[]", "[1]", "{}", '{"a": 1}', '{"digest": null}',
                  b"\x00\xff", "9" * 400]
        failed = []
        columns = [("cases", "id"), ("cases", "closed"), ("cases", "body"), ("evidence", "case_id"),
                   ("evidence", "member"), ("evidence", "body"), ("legacy", "id"), ("legacy", "base"),
                   ("meta", "value")]
        for n, ((table, column), value) in enumerate((c, v) for c in columns for v in values):
            self.path = os.path.join(self.dir, "%d" % n, "incidents.json")
            os.mkdir(os.path.dirname(self.path))
            step = "setup"
            try:
                with mock.patch("builtins.print"):
                    hurt, fine = self.upgraded(("a", "b"), ("c", "d"))
                    s = self.store()
                    where = {"meta": "key IN ('json', 'json_base', 'skipped')",
                             "evidence": "rowid=(SELECT min(rowid) FROM evidence WHERE case_id=?)"}.get(table, "id=?")
                    args = () if table == "meta" else (hurt,)
                    s.db.execute("UPDATE %s SET %s=? WHERE %s" % (table, column, where), (value,) + args)
                    s.db.commit()
                    s.db.close()
                    old = self.older()
                    old.add_note(hurt, "written in 1.18.3")
                    old.set_status(hurt, "open")
                    old._save(force=True)
                    for step in ("load", "reconcile", "list", "edit", "edit-hurt", "restart", "again"):
                        if step == "load":
                            s = self.store()
                        elif step == "reconcile":
                            s.reconcile([])
                            s.reconcile([cluster("a", "b"), cluster("c", "d")])
                        elif step == "list":
                            s.list()
                            s.list(evidence=False)
                            s.get(hurt)
                            s.open_count()
                            s.member_severity()
                        elif step == "edit":
                            self.assertIsNotNone(s.add_note(fine, "ok"))
                        elif step == "edit-hurt":
                            s.add_note(hurt, "y")
                            s.set_title(hurt, "z")
                        elif step == "restart":
                            s.db.close()
                            s = self.store()
                            self.assertIsNotNone(s.get(fine))
                        else:
                            s.reconcile([cluster("a", "b")])
                            s._save(force=True)
                    s.db.close()
            except Exception as e:  # noqa: BLE001 - every failure is collected and reported together
                failed.append("%s.%s=%r, at %s: %r" % (table, column, value, step, e))
        self.assertEqual(failed, [])

    def test_no_value_in_any_field_breaks_the_store(self):
        """Every field of a manual and an automatic case, with values of every kind, from incidents.json, from the
        database and through a merge after a downgrade. Nothing may raise, and a healthy case next to it stays usable."""
        now = int(time.time())
        manual = {"id": "v", "status": "open", "substatus": None, "note": "n", "title": "t", "created": now - 100,
                  "last_seen": now - 50, "ts": now - 40, "case_no": 5, "severity": "high", "size": 2, "members": ["a", "b"],
                  "manual": True, "manual_members": ["a"], "removed_members": [], "member_meta": {"a": {"label": "A"}},
                  "member_labels": {"a": "A"}, "types": {"process": 1}, "techniques": ["T1059"],
                  "indicators": [{"kind": "ip", "value": "1.2.3.4"}], "notes": [{"ts": 1, "text": "x"}],
                  "events": [{"ts": 1, "kind": "status", "detail": "Status → open"}], "sig": "s-a",
                  "severity_raised_at": now - 60}
        auto = {k: v for k, v in manual.items() if k not in ("manual", "manual_members", "notes")}
        healthy = dict(manual, id="h", case_no=6, manual_members=["c"], members=["c", "d"], sig="s-c")
        values = [None, "", "x", -1, 1.5, True, [], {}, [None], [1], {"a": None}, [{"ts": "x", "text": None}], 10 ** 30]
        cases = [(good, k, v) for good in (manual, auto) for k in list(manual) + ["extra"] for v in values]
        cases += [(good, "body", "{not json") for good in (manual, auto)]
        failed = []
        for n, (good, field, value) in enumerate(cases):
            for where in ("json", "database", "merge"):
                d = os.path.join(self.dir, "%d-%s" % (n, where))
                os.mkdir(d)
                path = os.path.join(d, "incidents.json")
                rec = dict(good, **{field: value}) if field != "body" else dict(good)
                step = "load"
                try:
                    with mock.patch("builtins.print"):
                        if where == "json":
                            with open(path, "w") as f:
                                json.dump({"v": rec, "h": healthy}, f)
                        elif where == "merge":
                            with open(path, "w") as f:
                                json.dump({"v": good, "h": healthy}, f)
                            s = agent.IncidentStore(path=path)
                            if field == "body":
                                s.db.execute("UPDATE cases SET body=? WHERE id='v'", (value,))
                                s.db.commit()
                                rec = dict(good, notes=[{"ts": 2, "text": "older"}])
                            s.db.close()
                            st = os.stat(path)
                            with open(path, "w") as f:
                                json.dump({"v": rec, "h": healthy}, f)
                            os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + 10 ** 9))
                        else:
                            with open(path, "w") as f:
                                json.dump({"h": healthy}, f)
                            s = agent.IncidentStore(path=path)
                            body = value if field == "body" else json.dumps({k: x for k, x in rec.items() if k != "member_meta"})
                            s.db.execute("INSERT INTO cases VALUES('v', 0, ?)", (body,))
                            s.db.commit()
                            s.db.close()
                        s = agent.IncidentStore(path=path)
                        for step in ("reconcile", "cluster", "list", "get", "counts", "auto-close", "edit", "edit-v",
                                     "restart", "again"):
                            if step == "reconcile":
                                s.reconcile([])
                            elif step == "cluster":
                                s.reconcile([cluster("a", "b"), cluster("c", "d")])
                            elif step == "list":
                                s.list()
                                s.list(evidence=False)
                            elif step == "get":
                                s.get("v")
                                self.assertIsNotNone(s.get("h"))
                            elif step == "counts":
                                s.open_count()
                                s.member_severity()
                            elif step == "auto-close":
                                s.auto_close_resolved(lambda m: "Benign")
                            elif step == "edit":
                                self.assertIsNotNone(s.add_note("h", "ok"))
                            elif step == "edit-v":
                                s.add_note("v", "y")
                                s.set_title("v", "z")
                                s.set_status("v", "investigating")
                            elif step == "restart":
                                s.db.close()
                                s = agent.IncidentStore(path=path)
                                self.assertIsNotNone(s.get("h"))
                            else:
                                s.reconcile([cluster("a", "b")])
                                s._save(force=True)
                        s.db.close()
                except Exception as e:  # noqa: BLE001 - every failure is collected and reported together
                    failed.append("%s=%r from %s, at %s: %r" % (field, value, where, step, e))
        self.assertEqual(failed, [])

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
        s.log_event(iid, "response", "kept")                    # what Scouter adds by itself
        s.db = real
        s._save(force=True)
        self.assertEqual(self.store().get(iid)["events"][-1]["detail"], "kept")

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

    def page(self, script):
        """Run the page's own alert code with a fetch the test answers, in order. Returns what `script` printed."""
        jsc = "/System/Library/Frameworks/JavaScriptCore.framework/Versions/Current/Helpers/jsc"
        engine = jsc if os.path.exists(jsc) else shutil.which("node")
        if not engine:
            self.skipTest("no JavaScript engine")
        page = read(os.path.join(AGENT_DIR, "index.html"))
        code = page[page.index("let alertsBusy=false"):page.index("function timeAgo(sec){")]
        sup = page[page.index("function suppressOpenFromAlert("):page.index("function suppressOpenManage(")]
        js = """var histAlerts=[], histIndex=new Map(), asked=[], waiting=[], currentTab='alerts', showClosed=false, pendingAlertOpen=null;
var R=new Map(), shown=0, el={style:{}}, document={hidden:false, getElementById:()=>el}, suppressState={}, toasts=[];
var updateSevCounts=()=>{}, renderAlerts=()=>{shown++;}, triageSelectOpen=()=>false, selectAlert=()=>{};
var wantsFullAlerts=()=>currentTab==='alerts', suppressFields=f=>Object.keys(f.detail), suppressLoad=()=>{}, suppressRender=()=>{};
var suppressNodeFor=id=>histIndex.get(id), esc=s=>String(s), within=()=>({}), savedAlertsNote=()=>'';
var fetch=u=>{ asked.push(u); return new Promise(r=>{ const f=v=>r({json:()=>v}); f.u=u; waiting.push(f); }); };
var A=(id,st,d,seen)=>Object.assign({node_id:id,triage_status:st,last_seen:seen||1}, d?{detail:{exe:id}}:{});
var tick=async()=>{ for(let i=0;i<12;i++) await null; };
var reply=async v=>{ waiting.shift()(v); await tick(); }, answer=l=>reply({ok:true,alerts:l});
var answerTo=async (u,l)=>{ const i=waiting.findIndex(f=>f.u===u); waiting.splice(i,1)[0]({ok:true,alerts:l}); await tick(); };
""" + code + sup + """
retryToast=(title,body,again)=>toasts.push([title,body,again]);
var show=()=>histAlerts.map(a=>a.node_id+':'+a.triage_status+':'+a.last_seen+(a.detail?':e':'')).sort();
(async()=>{ var out={};
""" + script + """
(typeof print==='function'?print:console.log)(JSON.stringify(out)); })().catch(e=>(typeof print==='function'?print:console.log)(JSON.stringify({error:String(e)})));"""
        path = os.path.join(self.dir, "t.js")
        with open(path, "w", encoding="utf-8") as f:
            f.write(js)
        p = subprocess.run([engine, path], capture_output=True, text=True, timeout=60)
        out = json.loads(p.stdout.strip() or p.stderr)
        self.assertNotIn("error", out)
        return out

    def test_the_page_puts_new_answers_into_the_archive(self):
        out = self.page("""
fetchHistAlerts(); fetchHistAlerts(); fetchHistAlerts(); out.first=asked.slice();
await answer([A('a','closed'),A('b','open',1),A('c','closed')]); out.again=asked.length-1; if(waiting.length) await answer([A('a','closed'),A('b','open',1),A('c','closed')]);
asked=[]; fetchHistAlerts(); out.poll=asked.slice(); await answer([A('d','open',1)]);
out.state=histAlerts.map(a=>a.node_id+':'+a.triage_status).sort(); out.stale=alertsStale;
asked=[]; suppressOpenFromAlert('a'); out.one=asked.slice(); out.before=el.style.display||''; await answer([A('a','closed',1)]); out.open=el.style.display; out.fields=suppressState.ctx.fields;
asked=[]; loadAlert('a'); out.none=asked.length; document.hidden=true; alertsFullAt=1; fetchHistAlerts(); out.hidden=asked.slice();
""")
        self.assertEqual(out["first"], ["/api/alerts?all=1&brief=1"])
        self.assertLessEqual(out["again"], 1)                         # however often it was asked meanwhile
        self.assertEqual(out["poll"], ["/api/alerts"])
        self.assertEqual((out["state"], out["stale"]), (["a:closed", "b:closed", "c:closed", "d:open"], True))
        self.assertEqual((out["one"], out["before"], out["open"], out["fields"]), (["/api/alerts?id=a"], "", "flex", ["exe"]))
        self.assertEqual((out["none"], out["hidden"]), (0, ["/api/alerts"]))

    def test_suppress_waits_for_the_evidence_the_detail_view_asked_for(self):
        out = self.page("""
await (fetchHistAlerts(), answer([A('a','closed'), A('b','closed')]));
asked=[]; loadAlert('a'); suppressOpenFromAlert('a'); suppressOpenFromAlert('a');
out.asked=asked.slice(); out.early=el.style.display||'';
await answer([A('a','closed',1)]); out.open=el.style.display; out.fields=suppressState.ctx.fields;
el.style.display=''; asked=[]; suppressOpenFromAlert('b'); await reply({ok:false, error:'database is locked'});
out.failed=[el.style.display||'', toasts.length, toasts[0][1]];
asked=[]; toasts[0][2](); out.retry=asked.slice(); await answer([A('b','closed',1)]); out.after=[el.style.display, suppressState.ctx.fields];
el.style.display=''; histAlerts.push(A('z','closed')); histIndex.set('z', histAlerts[histAlerts.length-1]);
suppressOpenFromAlert('z'); await answer([]); out.empty=[el.style.display||'', toasts.length];
""")
        self.assertEqual((out["asked"], out["early"]), (["/api/alerts?id=a"], ""))     # one request, no dialog yet
        self.assertEqual((out["open"], out["fields"]), ("flex", ["exe"]))
        self.assertEqual(out["failed"], ["", 1, "database is locked"])
        self.assertEqual((out["retry"], out["after"]), (["/api/alerts?id=b"], ["flex", ["exe"]]))
        self.assertEqual(out["empty"], ["", 2])

    def test_a_late_answer_never_undoes_a_newer_poll(self):
        out = self.page("""
await (fetchHistAlerts(), answer([A('a','closed'), A('b','closed'), A('c','closed'), A('d','closed', 0, 5)]));
var pa=loadAlert('a'), pb=loadAlert('b'), pc=loadAlert('c');
await answerTo('/api/alerts?id=a', [A('a','closed',1,1)]);     // a: its answer first, then the poll
fetchHistAlerts();
await answerTo('/api/alerts', [A('a','open',1,2), A('b','open',0,1), A('c','open',1,2)]);   // b reopened in the same second; c moved on
await answerTo('/api/alerts?id=b', [A('b','closed',1,1)]);     // b's answer: the same alert, as it was
await answerTo('/api/alerts?id=c', [A('c','closed',1,1)]);     // c's late answer: older than the poll
out.state=show(); out.c=await pc;
alertsFullAt=0; currentTab='alerts'; var pd=loadAlert('d'); fetchHistAlerts(30000);
await answerTo('/api/alerts?all=1&brief=1', [A('a','open',1,2)]);   // a full read without d: it was removed
await answerTo('/api/alerts?id=d', [A('d','closed',1,5)]); out.d=await pd; out.after=show();
""")
        self.assertEqual(out["state"], ["a:open:2:e", "b:open:1:e", "c:open:2:e", "d:closed:5"])
        self.assertEqual(out["c"]["triage_status"], "open")
        self.assertIsNone(out["d"])
        self.assertEqual(out["after"], ["a:open:2:e"])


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
        # As for the service, which starts with umask 022. A user's own may let the group write (002 on Ubuntu), and a
        # compiled file the group can change is rightly refused.
        self.addCleanup(os.umask, os.umask(0o022))
        self.dir = os.path.join(folder(self), "a folder")
        os.mkdir(self.dir)
        src = read(os.path.join(AGENT_DIR, "agent.py"))
        block = src[src.index("def start_compiled("):src.index("# Building the whole alert archive")]
        self.text = ("import importlib.util, json, marshal, os, py_compile, stat, struct, sys\nV = 1\n" + block + "\nprint('start', os.getpid())\n"
                     "if __name__ == '__main__':\n    notes = start_compiled(['early'])\n    print(notes)\n    print(json.dumps([V, sys.argv, __file__, os.getpid(), "
                     "getattr(sys, '_scouter_compiled', False), sys.flags.isolated, sys.path[0]]))\n")
        self.file = os.path.join(self.dir, "agent.py")
        self.put(self.text)
        if sys.pycache_prefix:                          # Apple's own Python keeps compiled files under ~/Library/Caches
            self.addCleanup(shutil.rmtree, os.path.dirname(self.cache()), True)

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

    def cache(self):
        return importlib.util.cache_from_source(self.file)

    def compiled(self):
        self.assertTrue(os.path.isfile(self.cache()))
        return self.cache()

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
        os.makedirs(os.path.dirname(os.path.dirname(self.cache())), exist_ok=True)
        with open(os.path.dirname(self.cache()), "w"):
            pass
        lines, got = self.go()
        self.assertFalse(got[4])
        self.assertIn("not started from compiled code", "".join(lines))


if __name__ == "__main__":
    unittest.main(verbosity=2)
