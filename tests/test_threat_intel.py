#!/usr/bin/env python3
"""The Threat Intelligence tab: adversary overlap, group readiness, indicator sightings, lookup,
retro-hunt and the exploited-now watchlist.

All of it is built from what the agent already holds (bundled ATT&CK groups, cached feeds, the KEV and
initial-access catalogs, this host's history); nothing here fetches anything. The same file lives in
both agents' test folders and checks the shared block is byte-identical across them.

Pure stdlib. Run from the agent folder:  python3 -m unittest discover -s tests -v
"""
import inspect
import os
import re
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
AGENT_DIR = os.path.dirname(HERE)
sys.path.insert(0, AGENT_DIR)
import agent  # noqa: E402

REPO = AGENT_DIR if os.path.exists(os.path.join(AGENT_DIR, "linux", "agent.py")) else os.path.dirname(AGENT_DIR)
NOW = time.time()


def G(gid, tech, name=None):
    return {"id": gid, "name": name or gid, "tech": tech, "aliases": [], "source": "mitre"}


def A(node_id, techs, days_ago=1, status="open", sub=None, **kw):
    a = {"node_id": node_id, "type": "process", "label": node_id, "severity": "high",
         "reasons": [{"text": "x", "mitre": t, "weight": 10} for t in techs],
         "last_seen": NOW - days_ago * 86400, "first_seen": NOW - days_ago * 86400,
         "triage_status": status, "triage_substatus": sub, "detail": {}}
    a.update(kw)
    return a


class FakeIOC:
    enabled = True

    def __init__(self, ip=None, domain=None, url=None, hashes=None, severity="high"):
        self.ip, self.domain, self.url, self.hashes = ip or {}, domain or {}, url or {}, hashes or {}
        self.sev = severity

    def _hit(self, name):
        return [{"feed": name.lower().replace(" ", "-"), "name": name, "severity": self.sev}]

    def match_ip(self, ip):
        return self._hit(self.ip[ip]) if ip in self.ip else []

    def match_url(self, url):
        host = agent.host_from_url(url)
        if url.lower() in self.url:
            return self._hit(self.url[url.lower()])
        return self._hit(self.domain[host]) if host in self.domain else []

    def match_hash(self, h):
        for v in h.values():
            if v in self.hashes:
                return self._hit(self.hashes[v])
        return []

    def status(self):
        return {"enabled": True, "feeds": [{"id": "f", "on": True, "count": len(self.ip) + len(self.domain),
                                            "last_fetched": 1}]}


def history():
    return agent.HistoryDB(path=os.path.join(tempfile.mkdtemp(), "h.db"))


class TheSharedBlockIsIdentical(unittest.TestCase):
    def test_both_agents_carry_the_same_threat_intel_block(self):
        pat = re.compile(r"^# >>> threat intel.*?^# <<< threat intel\n", re.S | re.M)
        blocks = []
        for p in (os.path.join(REPO, "agent.py"), os.path.join(REPO, "linux", "agent.py")):
            with open(p, encoding="utf-8") as f:
                m = pat.findall(f.read())
            self.assertEqual(len(m), 1, p)
            blocks.append(m[0])
        self.assertEqual(blocks[0], blocks[1], "the threat intel block differs between the two agents")


class AdversaryOverlap(unittest.TestCase):
    GROUPS = [G("G1", ["T1059", "T1105", "T1547.015"], "Rare-user"),
              G("G2", ["T1059", "T1105"], "Common-only"),
              G("G3", ["T1059", "T1105", "T1071"]), G("G4", ["T1059", "T1105", "T1071"]),
              G("G5", ["T1547"], "Parent-only")]

    def test_a_rare_technique_counts_for_more_than_a_common_one(self):
        w, _ = agent.ti_technique_weights(self.GROUPS)
        self.assertGreater(w["T1547.015"], w["T1059"])

    def test_the_group_explaining_the_rare_technique_ranks_first(self):
        obs = agent.ti_observed_techniques([A("a", ["T1059", "T1105", "T1547.015"])])
        r = agent.ti_adversary_overlap(self.GROUPS, obs)
        self.assertEqual(r[0]["name"], "Rare-user")
        self.assertEqual(r[0]["score"], 100.0)
        self.assertIn("Common-only", [x["name"] for x in r])

    def test_a_group_needs_two_matching_techniques(self):
        obs = agent.ti_observed_techniques([A("a", ["T1547.015"])])
        self.assertEqual(agent.ti_adversary_overlap(self.GROUPS, obs), [])

    def test_a_parent_match_is_half_credit(self):
        g = [G("P", ["T1547", "T1105"]), G("X", ["T1000"])]
        obs = agent.ti_observed_techniques([A("a", ["T1547.015", "T1105"])])
        (r,) = agent.ti_adversary_overlap(g, obs)
        m = {x["id"]: x["exact"] for x in r["matched"]}
        self.assertEqual(m, {"T1105": True, "T1547.015": False})
        self.assertLess(r["score"], 100.0)

    def test_leads_put_what_the_agent_cannot_see_first(self):
        g = [G("L", ["T1059", "T1105", "T1003", "T1110", "T1046"]), G("X", ["T1000"])]
        cov = {"T1003": {"depth": 0, "applies": True}, "T1110": {"depth": 3, "applies": True},
               "T1046": {"depth": 0, "applies": False}}
        obs = agent.ti_observed_techniques([A("a", ["T1059", "T1105"])])
        (r,) = agent.ti_adversary_overlap(g, obs, cov)
        self.assertEqual([x["id"] for x in r["leads"]], ["T1003", "T1110"])   # T1046 doesn't apply here
        self.assertEqual(r["blind_leads"], 1)

    def test_the_window_drops_old_and_benign_alerts(self):
        alerts = [A("new", ["T1059"]), A("old", ["T1105"], days_ago=40),
                  A("fp", ["T1071"], status="closed", sub="False Positive"),
                  A("bad", ["T1003"], status="closed", sub="Malicious")]
        ids = [a["node_id"] for a in agent.ti_alert_window(alerts, 30, NOW)]
        self.assertEqual(ids, ["new", "bad"])

    def test_one_alert_counts_a_technique_once(self):
        obs = agent.ti_observed_techniques([A("a", ["T1059", "T1059"]), A("b", ["T1059", "bogus"])])
        self.assertEqual(obs, {"T1059": {"alerts": 2, "ids": ["a", "b"]}})


class GroupReadiness(unittest.TestCase):
    def test_every_technique_lands_in_one_bucket(self):
        g = G("G", ["T1", "T2", "T3", "T4", "T5"])
        cov = {"T1": {"depth": 3}, "T2": {"depth": 2}, "T3": {"depth": 1}, "T4": {"depth": 0},
               "T5": {"depth": 0, "applies": False}}
        r = agent.ti_group_readiness(g, cov, {"T1": {"alerts": 2, "ids": ["a"]}})
        self.assertEqual(r["counts"], {"seen": 1, "detected": 1, "telemetry": 1, "blind": 1})
        self.assertEqual((r["applicable"], r["not_applicable"], r["readiness"]), (4, 1, 50))


class Sightings(unittest.TestCase):
    def test_indicators_come_from_the_stored_evidence(self):
        conn = A("remote:203.0.113.9:443", [], type="remote", label="203.0.113.9:443",
                 reasons=[{"text": "Threat-intel match — listed on Feodo Tracker, ThreatFox", "mitre": "T1071"}])
        proc = A("proc:7", [], reasons=[{"text": "Threat-intel match — listed on MalwareBazaar"}],
                 detail={"exe": "/tmp/x", "hashes": {"sha256": "a" * 64},
                         "ioc": [{"feed": "mb", "name": "MalwareBazaar", "severity": "high"}]})
        plain = A("proc:8", ["T1059"])
        s = agent.ti_sightings([conn, proc, plain])
        self.assertEqual(s["total"], 2)
        rows = {r["node_id"]: r for r in s["rows"]}
        self.assertEqual((rows[conn["node_id"]]["kind"], rows[conn["node_id"]]["value"]), ("ip", "203.0.113.9"))
        self.assertEqual(rows[conn["node_id"]]["feeds"], ["Feodo Tracker", "ThreatFox"])
        self.assertEqual((rows["proc:7"]["kind"], rows["proc:7"]["value"], rows["proc:7"]["process"]),
                         ("hash", "a" * 64, "x"))
        self.assertEqual(s["by_feed"]["MalwareBazaar"], 1)

    def test_a_decoy_is_not_a_sighting(self):
        d = A("decoy:1", [], reasons=[{"text": "Bait credential used"}], type="decoy")
        self.assertEqual(agent.ti_sightings([d])["total"], 0)


class Lookup(unittest.TestCase):
    def test_classify(self):
        C = agent.ti_classify
        self.assertEqual(C(" 8.8.8.8 "), ("ip", "8.8.8.8"))
        self.assertEqual(C("[2001:db8::1]"), ("ip", "2001:db8::1"))
        self.assertEqual(C("evil[.]example"), ("domain", "evil.example"))
        self.assertEqual(C("hxxps://Evil.example/a"), ("url", "https://evil.example/a"))
        self.assertEqual(C("A" * 64), ("hash", "a" * 64))
        self.assertEqual(C("not an indicator")[0], None)

    def test_history_and_feeds_answer(self):
        h = history()
        h.conn.execute("INSERT INTO dns_events(key,qname,qtype,proc_name,exe,pid,source,resolved_ip,first_seen,"
                       "last_seen,times_seen) VALUES('k','cdn.evil.example','A','curl','/usr/bin/curl',1,'t',"
                       "'198.51.100.7',?,?,3)", (int(NOW), int(NOW)))
        h.conn.execute("INSERT INTO conn_events(id,ts,exe,proc_name,raddr,rport,proto,asorg,country,first_seen,"
                       "last_seen) VALUES('c',?,'/usr/bin/curl','curl','198.51.100.7','443','tcp','','',?,?)",
                       (int(NOW), int(NOW), int(NOW)))
        h.conn.commit()
        ioc = FakeIOC(domain={"evil.example": "URLhaus"})
        d = agent.ti_lookup("evil.example", ioc, h)
        self.assertEqual(d["feeds"][0]["name"], "URLhaus")
        self.assertEqual(d["seen"]["dns lookups"][0]["qname"], "cdn.evil.example")     # subdomains too
        ip = agent.ti_lookup("198.51.100.7", ioc, h)
        self.assertEqual(ip["feeds"], [])
        self.assertIn("connection events", ip["seen"])
        self.assertIn("dns answers", ip["seen"])
        self.assertEqual(agent.ti_lookup("evil.examplex", ioc, h)["total_seen"], 0)
        self.assertIn("error", agent.ti_lookup("?!", ioc, h))


class RetroHunt(unittest.TestCase):
    def setUp(self):
        self.h = history()
        c = self.h.conn
        t = int(NOW - 3 * 86400)
        c.execute("INSERT INTO dns_events(key,qname,qtype,proc_name,exe,pid,source,resolved_ip,first_seen,last_seen,"
                  "times_seen) VALUES('k1','Late.Evil.example','A','python3','/usr/bin/python3',1,'t','',?,?,2)", (t, t))
        c.execute("INSERT INTO conn_events(id,ts,exe,proc_name,raddr,rport,proto,asorg,country,first_seen,last_seen) "
                  "VALUES('c1',?,'/x/beacon','beacon','45.95.147.10','8443','tcp','','',?,?)", (t, t, t))
        c.execute("INSERT INTO conn_events(id,ts,exe,proc_name,raddr,rport,proto,asorg,country,first_seen,last_seen) "
                  "VALUES('c2',?,'/x/beacon','beacon','10.0.0.5','8443','tcp','','',?,?)", (t, t, t))
        c.execute("INSERT INTO conn_events(id,ts,exe,proc_name,raddr,rport,proto,asorg,country,first_seen,last_seen) "
                  "VALUES('c3',?,'/x/old','old','45.95.147.11','80','tcp','','',?,?)",
                  (int(NOW - 90 * 86400),) * 3)
        c.commit()
        self.ioc = FakeIOC(ip={"45.95.147.10": "Feodo Tracker", "10.0.0.5": "x", "45.95.147.11": "y"},
                           domain={"late.evil.example": "ThreatFox"})

    def test_history_listed_later_becomes_an_alert(self):
        r = agent.TIRetroHunt(history=self.h, ioc=self.ioc, start=False)
        st = r.run(now=NOW)
        self.assertEqual(sorted(f["value"] for f in st["findings"]), ["45.95.147.10", "late.evil.example"])
        nodes = {n["label"]: n for n in r.snapshot(now=NOW)}
        n = nodes["45.95.147.10"]
        self.assertEqual((n["type"], n["severity"]), ("intel", "high"))
        self.assertEqual(n["detail"]["processes"], ["beacon"])
        self.assertEqual(agent.alert_headline(n["type"], n["label"], n["reasons"], n["detail"]),
                         "Past contact with a threat-intel indicator")
        self.assertEqual(agent.ti_sightings([dict(n, node_id=n["id"])])["rows"][0]["value"], "45.95.147.10")

    def test_findings_persist_and_are_not_raised_twice(self):
        agent.TIRetroHunt(history=self.h, ioc=self.ioc, start=False).run(now=NOW)
        r2 = agent.TIRetroHunt(history=self.h, ioc=self.ioc, start=False)
        self.assertEqual(r2.status()["total"], 2)
        found = r2.findings["ip|45.95.147.10"]["found_at"]
        r2.run(now=NOW + 3600)
        self.assertEqual(r2.findings["ip|45.95.147.10"]["found_at"], found)
        self.assertEqual(r2.snapshot(now=NOW + agent.TI_RETRO_KEEP + 1), [])        # ages out of the live view

    def test_a_low_severity_feed_is_recorded_without_an_alert(self):
        r = agent.TIRetroHunt(history=self.h, ioc=FakeIOC(ip={"45.95.147.10": "Tor exits"}, severity="low"),
                              start=False)
        r.run(now=NOW)
        self.assertEqual(r.status()["total"], 1)
        self.assertEqual(r.snapshot(now=NOW), [])

    def test_what_the_live_path_already_alerted_on_is_not_raised_again(self):
        node = {"id": "remote:45.95.147.10:8443", "type": "remote", "label": "45.95.147.10:8443",
                "severity": "high", "score": 90,
                "reasons": [{"text": "Threat-intel match — listed on Feodo Tracker", "mitre": "T1071", "weight": 0}],
                "triage": {"status": "open"}, "detail": {}}
        self.h._record({"nodes": [node], "edges": []}, int(NOW))
        r = agent.TIRetroHunt(history=self.h, ioc=self.ioc, start=False)
        r.run(now=NOW)
        self.assertTrue(r.findings["ip|45.95.147.10"]["live_matched"])
        self.assertEqual([n["label"] for n in r.snapshot(now=NOW)], ["late.evil.example"])

    def test_off_without_feeds(self):
        self.assertFalse(agent.TIRetroHunt(history=self.h, ioc=None, start=False).enabled)


class FakeFeed:
    enabled = True

    def __init__(self, recs):
        self.recs = recs

    def recent(self, days=14):
        return list(self.recs.items())


class ExploitedNow(unittest.TestCase):
    def day(self, n):
        return time.strftime("%Y-%m-%d", time.localtime(NOW - n * 86400))

    def test_relevance_and_order(self):
        kev = FakeFeed({"CVE-2026-0001": {"product": "Tomcat", "vendor": "Apache", "name": "Tomcat RCE",
                                          "added": self.day(2), "ransomware": True},
                        "CVE-2026-0002": {"product": "Jenkins", "vendor": "Jenkins", "added": self.day(3)},
                        "CVE-2026-0003": {"product": "Exchange", "vendor": "Microsoft", "added": self.day(5)},
                        "CVE-2026-0004": {"product": "Gitlab", "vendor": "Gitlab", "added": self.day(1)},
                        "CVE-2025-9999": {"product": "Old", "added": self.day(200)}})
        ia = FakeFeed({"CVE-2026-0002": {"product": ["jenkins"], "vendor": "Jenkins", "added": self.day(4),
                                         "service": "http", "port": 8080},
                       "CVE-2026-0005": {"product": ["nodate"], "added": ""}})
        vst = {"findings": [{"id": "CVE-2026-0003", "component": "exchange"},
                            {"id": "GHSA-x", "aliases": ["CVE-2026-0004"], "component": "gitlab",
                             "remediation": {"status": "patched"}}]}
        d = agent.ti_exploited(kev, ia, 30, {"tomcat", "java"}, vst, {"tomcat"})
        rel = {x["cve"]: x["relevance"] for x in d["items"]}
        self.assertEqual(rel, {"CVE-2026-0001": "installed", "CVE-2026-0002": "not_seen",
                               "CVE-2026-0003": "affected", "CVE-2026-0004": "handled"})
        self.assertEqual([x["cve"] for x in d["items"]][:2], ["CVE-2026-0003", "CVE-2026-0001"])
        j = next(x for x in d["items"] if x["cve"] == "CVE-2026-0002")
        self.assertEqual((sorted(j["sources"]), j["exploit_available"], j["port"]),
                         (["initial-access", "kev"], True, 8080))
        t = next(x for x in d["items"] if x["cve"] == "CVE-2026-0001")
        self.assertTrue(t["running"] and t["ransomware"] and t["sql"])
        self.assertEqual(d["counts"]["ransomware"], 1)


class Wiring(unittest.TestCase):
    def test_build_graph_takes_retro_hunt_nodes(self):
        self.assertIn("retro", inspect.signature(agent.build_graph).parameters)

    def test_endpoints_and_whitelists(self):
        with open(os.path.join(AGENT_DIR, "agent.py"), encoding="utf-8") as f:
            src = f.read()
        for p in ("/api/ti-adversary", "/api/ti-group", "/api/ti-sightings", "/api/ti-lookup",
                  "/api/ti-retrohunt", "/api/ti-exploited"):
            self.assertIn('"%s"' % p, src)
        wl = agent.MeshClient.VIEW_WHITELIST if hasattr(agent, "MeshClient") else None
        if wl is not None:
            self.assertIn("/api/ti-adversary", wl)
            self.assertNotIn("/api/ti-lookup", wl)       # arbitrary history lookups stay on the host
        self.assertIn('"--no-retro-hunt"', src)


class TheConsoleHasTheTabs(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(AGENT_DIR, "index.html"), encoding="utf-8") as f:
            self.page = f.read()

    def test_the_group_lists_every_tab_and_each_has_a_pane_and_renderer(self):
        self.assertIn("ti:['tiadv','tiind','tiexp','tibrief','groups']", self.page)
        for tab, fn in (("tiadv", "renderTiAdv"), ("tiind", "renderTiInd"), ("tiexp", "renderTiExp"),
                        ("tibrief", "renderTiBrief")):
            self.assertIn('<div id="%s">' % tab, self.page)
            self.assertIn("if(t==='%s') %s();" % (tab, fn), self.page)
            self.assertIn("function %s(" % fn, self.page)
            self.assertIn("['%s','tabTi" % tab, self.page)

    def test_the_retro_hunt_run_is_allowed_on_a_managed_host(self):
        self.assertIn("'/api/ti-retrohunt'", self.page[:self.page.index("</head>")])


if __name__ == "__main__":
    unittest.main()
