"""Stored alerts keep ALL of their evidence after the node is gone.

Regression guard for the bug where an alert's detail panel lost its evidence once the node left the
live snapshot (a process exited, an AI-surface finding aged out): the history writer kept only a short
whitelist of detail keys, so e.g. "AI agent reached a new destination" kept raddr/rport and lost the
agent, destination, finding and policy. The 1.16 lineage fix covered process trees only; this covers
every alert type, the graph relationships an alert had, and merging re-seen alerts so a later, thinner
snapshot never erases what an earlier one recorded.

Pure stdlib. Run from the repo root:  python3 -m unittest discover -s tests -v
"""
import json
import os
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import agent  # noqa: E402


def _db():
    d = tempfile.mkdtemp()
    h = agent.HistoryDB(path=os.path.join(d, "h.db"))
    assert h.enabled
    return h


def _node(nid, ntype, detail, severity="medium", score=45, reasons=None):
    return {"id": nid, "type": ntype, "label": nid, "severity": severity, "score": score,
            "reasons": reasons or [{"text": "why", "mitre": "T1071"}], "triage": {"status": "open"},
            "detail": detail}


def _stored(h, nid):
    typ, detail, _techs = h.alert_detail(nid)
    return typ, detail


AI_DEST = {"source": "AI surface", "category": "ai-access", "finding": "dest-unapproved",
           "agent": "chatgpt", "dest": "104.18.33.45", "dest_kind": "ip", "raddr": "104.18.33.45",
           "rport": "443", "correlated_new_identity": False, "policy": "unknown"}


class EveryFieldSurvives(unittest.TestCase):
    def test_ai_new_destination_keeps_its_whole_finding(self):
        """The reported case: the finding's own fields, not just raddr/rport/source."""
        h = _db()
        nid = "ai:dest-unapproved:chatgpt:104.18.33.45"
        h._record({"nodes": [_node(nid, "ai-access", dict(AI_DEST))], "edges": []}, int(time.time()))
        typ, det = _stored(h, nid)
        self.assertEqual(typ, "ai-access")
        for k, v in AI_DEST.items():
            self.assertEqual(det.get(k), v, k)

    def test_every_type_keeps_fields_outside_the_old_whitelist(self):
        cases = {
            "process": {"pid": 44, "ppid": 43, "exe": "/usr/bin/curl", "cmdline": "curl -s x",
                        "state": "S", "elapsed": "00:03", "argv": ["curl", "-s", "x"],
                        "signature": {"category": "unsigned", "detail": "no signature"},
                        "decoded": [{"kind": "base64", "text": "id"}], "via": "esf", "lifetime_s": 1},
            "remote": {"raddr": "1.2.3.4", "rport": 443, "public": True, "direction": "outbound",
                       "geo": {"country": "NL", "asn": "AS1"}},
            "tcc": {"permission": "Full Disk Access", "client": "com.x", "auth": "allowed",
                    "db": "/Library/Application Support/com.apple.TCC/TCC.db", "modified": 1},
            "persist": {"source": "BTM", "identifier": "com.x.helper", "developer": "X",
                        "team_id": "ABC", "payloads": ["a", "b"]},
            "ai-mcp": {"category": "ai-mcp", "finding": "remote-mcp", "server": "s", "client": "claude",
                       "url_host": "mcp.example", "env_keys": ["TOKEN"], "scope": "user"},
            "ai-runtime": {"category": "ai-runtime", "finding": "runtime-exposed", "runtime": "ollama",
                           "bind": "0.0.0.0", "port": 11434, "pids": [77]},
            "detection": {"name": "rule", "match_count": 2, "sql": "SELECT 1",
                          "sample": [{"a": 1}], "columns": ["a"]},
        }
        h = _db()
        nodes = [_node("n:" + t, t, dict(det)) for t, det in cases.items()]
        h._record({"nodes": nodes, "edges": []}, int(time.time()))
        for t, det in cases.items():
            _typ, got = _stored(h, "n:" + t)
            for k, v in det.items():
                self.assertEqual(got.get(k), v, "%s.%s" % (t, k))

    def test_flat_sha256_and_source_url_shortcuts_are_kept(self):
        h = _db()
        n = _node("dl:x", "download", {"name": "x.dmg", "hashes": {"sha256": "ab" * 32, "md5": "cd" * 16},
                                       "source_urls": ["https://e.example/x.dmg", "https://e.example/y"]})
        h._record({"nodes": [n], "edges": []}, int(time.time()))
        _t, det = _stored(h, "dl:x")
        self.assertEqual(det["sha256"], "ab" * 32)
        self.assertEqual(det["source_url"], "https://e.example/x.dmg")
        self.assertEqual(det["hashes"]["md5"], "cd" * 16)

    def test_info_nodes_are_still_not_alerts(self):
        h = _db()
        h._record({"nodes": [_node("proc:1", "process", {"pid": 1}, severity="info", score=0)],
                   "edges": []}, int(time.time()))
        self.assertIsNone(h.alert_detail("proc:1")[0])


class Relationships(unittest.TestCase):
    def test_graph_neighbours_are_stored_with_the_alert(self):
        h = _db()
        proc = _node("proc:44", "process", {"pid": 44, "exe": "/usr/bin/curl"}, severity="high", score=70)
        proc["label"] = "curl"
        rem = _node("remote:1.2.3.4:443", "remote", {"raddr": "1.2.3.4", "rport": 443})
        edges = [{"source": "proc:44", "target": "remote:1.2.3.4:443", "rel": "connects_to"}]
        h._record({"nodes": [proc, rem], "edges": edges}, int(time.time()))
        _t, rdet = _stored(h, "remote:1.2.3.4:443")
        self.assertEqual(rdet["related"], [{"rel": "connects_to", "dir": "in", "id": "proc:44",
                                            "type": "process", "label": "curl", "severity": "high"}])
        _t, pdet = _stored(h, "proc:44")
        self.assertEqual(pdet["related"][0]["dir"], "out")
        self.assertEqual(pdet["related"][0]["id"], "remote:1.2.3.4:443")

    def test_relationships_are_capped(self):
        nodes = [_node("proc:1", "process", {"pid": 1})] + \
                [_node("remote:%d" % i, "remote", {"raddr": "10.0.0.%d" % i}) for i in range(100)]
        edges = [{"source": "proc:1", "target": "remote:%d" % i, "rel": "connects_to"} for i in range(100)]
        rel = agent.alert_related("proc:1", agent.edge_adjacency(edges), {n["id"]: n for n in nodes})
        self.assertEqual(len(rel), agent.ALERT_RELATED_CAP)

    def test_edges_to_nodes_outside_the_snapshot_are_skipped(self):
        rel = agent.alert_related("a", agent.edge_adjacency([{"source": "a", "target": "gone", "rel": "x"}]),
                                  {"a": {"id": "a"}})
        self.assertEqual(rel, [])


class MergeOnReseen(unittest.TestCase):
    def test_a_thinner_later_snapshot_does_not_erase_evidence(self):
        """Owner exits → the next snapshot of the same alert has no lineage / relationships."""
        h = _db()
        lin = [{"name": "launchd", "pid": 1, "cmd": "", "sev": None},
               {"name": "curl", "pid": 44, "cmd": "curl x", "sev": "low"}]
        rich = _node("remote:r", "remote", {"raddr": "1.2.3.4", "rport": 443, "proc_lineage": lin,
                                             "lineage_owner": {"pid": 44, "label": "curl"},
                                             "rule_hits": [{"id": "b-x", "name": "X"}]})
        proc = _node("proc:44", "process", {"pid": 44})
        h._record({"nodes": [rich, proc], "edges": [{"source": "proc:44", "target": "remote:r",
                                                       "rel": "connects_to"}]}, 100)
        thin = _node("remote:r", "remote", {"raddr": "1.2.3.4", "rport": 443, "rule_hits": [],
                                             "direction": "outbound"})
        h._record({"nodes": [thin], "edges": []}, 200)
        _t, det = _stored(h, "remote:r")
        self.assertEqual([r["name"] for r in det["proc_lineage"]], ["launchd", "curl"])
        self.assertEqual(det["lineage_owner"]["label"], "curl")
        self.assertEqual(det["rule_hits"], [{"id": "b-x", "name": "X"}])
        self.assertEqual(det["related"][0]["id"], "proc:44")
        self.assertEqual(det["direction"], "outbound")          # new evidence is added

    def test_peak_snapshot_values_win_and_lower_score_only_adds(self):
        h = _db()
        h._record({"nodes": [_node("x", "ai-access", {"policy": "denied", "agent": "a"}, score=70,
                                   severity="high")], "edges": []}, 100)
        h._record({"nodes": [_node("x", "ai-access", {"policy": "unknown", "dest": "d"}, score=45)],
                   "edges": []}, 200)
        _t, det = _stored(h, "x")
        self.assertEqual(det["policy"], "denied")                # the peak's value is kept
        self.assertEqual(det["agent"], "a")
        self.assertEqual(det["dest"], "d")                       # only-new key is added
        h._record({"nodes": [_node("x", "ai-access", {"policy": "approved"}, score=80, severity="high")],
                   "edges": []}, 300)
        self.assertEqual(_stored(h, "x")[1]["policy"], "approved")   # a new peak overrides

    def test_merging_needs_no_sqlite_json1(self):
        """The merge runs in Python now, so it works the same on a SQLite built without JSON1."""
        h = _db()
        h._record({"nodes": [_node("x", "ai-access", {"agent": "a"})], "edges": []}, 100)
        h._record({"nodes": [_node("x", "ai-access", {"dest": "d"})], "edges": []}, 200)
        self.assertEqual(_stored(h, "x")[1], {"agent": "a", "dest": "d"})


class Bounds(unittest.TestCase):
    def test_strings_lists_and_depth_are_bounded(self):
        deep = {"a": {"b": {"c": {"d": {"e": {"f": {"g": "x"}}}}}}}
        ev = agent.alert_evidence({"detail": {"blob": "z" * 20000, "many": list(range(1000)),
                                              "deep": deep}})
        self.assertLessEqual(len(ev["blob"]), agent.ALERT_EVIDENCE_STR_CAP + 1)
        self.assertEqual(len(ev["many"]), agent.ALERT_EVIDENCE_LIST_CAP)
        json.dumps(ev)                                            # still JSON-safe
        self.assertIn("deep", ev)

    def test_identity_keys_are_stored_verbatim_up_to_their_cap(self):
        """Triage signatures hash exe + cmdline, so identity keys are kept whole up to the identity cap."""
        cmd = "python3 -c " + "A" * 12000
        ev = agent.alert_evidence({"detail": {"exe": "/usr/bin/python3", "cmdline": cmd}})
        self.assertEqual(ev["cmdline"], cmd)
        self.assertNotIn("cmdline_full_sha256", ev)
        live = agent.stable_triage_key("process", {"exe": "/usr/bin/python3", "cmdline": cmd})
        self.assertEqual(agent.stable_triage_key("process", ev), live)

    def test_a_huge_cmdline_is_clamped_but_still_signs_like_the_live_node(self):
        cmd = "python3 -c " + "A" * 200000
        det = {"exe": "/usr/bin/python3", "cmdline": cmd}
        ev = agent.alert_evidence({"detail": det})
        self.assertLessEqual(len(ev["cmdline"]), agent.ALERT_IDENTITY_STR_CAP + 1)
        self.assertEqual(ev["cmdline_full_sha256"],
                         agent.hashlib.sha256(cmd.encode()).hexdigest())
        self.assertLessEqual(len(json.dumps(ev)), agent.ALERT_EVIDENCE_MAX_BYTES)
        live = agent.stable_triage_key("process", det, ["T1059"])
        self.assertEqual(agent.stable_triage_key("process", ev, ["T1059"]), live)

    def test_an_oversized_record_drops_its_largest_optional_fields_and_says_so(self):
        det = {"cmdline": "curl x", "finding": "f",
               **{"big%d" % i: "y" * 7000 for i in range(20)}}
        ev = agent.alert_evidence({"detail": det})
        self.assertLessEqual(len(json.dumps(ev)), agent.ALERT_EVIDENCE_MAX_BYTES)
        self.assertTrue(ev["evidence_truncated"])
        self.assertEqual(ev["cmdline"], "curl x")
        self.assertEqual(ev["finding"], "f")

    def test_empty_values_are_not_stored(self):
        ev = agent.alert_evidence({"detail": {"rule_hits": [], "markers": [], "note": "", "x": None,
                                              "zero": 0, "no": False}})
        self.assertEqual(ev, {"zero": 0, "no": False})


def _bytes(det):
    return len(json.dumps(det, default=str))


class MergedEvidenceStaysUnderTheCap(unittest.TestCase):
    """Auditor finding (1.18): each snapshot was capped, but the SQLite merge of re-seen alerts was
    not, so two compliant snapshots with different keys stored 120,240 bytes. The cap now applies to
    the MERGED object."""

    def test_two_compliant_snapshots_merge_under_the_cap(self):
        h = _db()
        a = {"cmdline": "curl x", **{"a%d" % i: "y" * 7000 for i in range(8)}}
        b = {"cmdline": "curl x", **{"b%d" % i: "z" * 7000 for i in range(8)}}
        for det in (a, b):
            self.assertLessEqual(_bytes(agent.alert_evidence({"detail": det})),
                                 agent.ALERT_EVIDENCE_MAX_BYTES)
        h._record({"nodes": [_node("x", "process", a)], "edges": []}, 100)
        h._record({"nodes": [_node("x", "process", b)], "edges": []}, 200)
        _t, det = _stored(h, "x")
        self.assertLessEqual(_bytes(det), agent.ALERT_EVIDENCE_MAX_BYTES)
        self.assertEqual(det["cmdline"], "curl x")
        # the latest sighting's evidence is kept; the stale keys are what gave way, and say so
        self.assertTrue(all("b%d" % i in det for i in range(8)))
        self.assertTrue(det["evidence_truncated"])
        self.assertTrue(all(k.startswith("a") for k in det["evidence_truncated"]))

    def test_many_sightings_with_changing_keys_never_grow_past_the_cap(self):
        h = _db()
        for t in range(60):
            det = {"exe": "/bin/sh", "cmdline": "sh -c x",
                   "env": {"K%d_%d" % (t, i): "v" * 300 for i in range(40)},
                   "k%d" % t: "w" * 6000}
            h._record({"nodes": [_node("x", "process", det, score=40 + (t % 3))], "edges": []}, 100 + t)
            _t, stored = _stored(h, "x")
            self.assertLessEqual(_bytes(stored), agent.ALERT_EVIDENCE_MAX_BYTES, t)
        self.assertEqual(stored["cmdline"], "sh -c x")
        self.assertLessEqual(len(stored["evidence_truncated"]), agent.ALERT_TRUNCATED_NAMES_CAP)
        self.assertLessEqual(len(stored.get("env") or {}), agent.ALERT_EVIDENCE_LIST_CAP)

    def test_oversized_identity_fields_are_clamped_and_the_whole_still_fits(self):
        det = {"exe": "/bin/sh", "cmdline": "sh -c " + "q" * 60000, "message": "m" * 60000,
               "path": "/p" * 30000, "proc_lineage": [{"cmd": "c" * 5000}] * 50}
        ev = agent.alert_evidence({"detail": det})
        self.assertLessEqual(_bytes(ev), agent.ALERT_EVIDENCE_MAX_BYTES)
        self.assertEqual(ev["exe"], "/bin/sh")
        self.assertTrue(ev["cmdline"].startswith("sh -c q"))
        self.assertIn("cmdline_full_sha256", ev)
        live = agent.stable_triage_key("process", det)
        self.assertEqual(agent.stable_triage_key("process", ev), live)

    def test_non_ascii_pathology_still_fits(self):
        det = {"exe": "/bin/\u2603" * 2000, "cmdline": "\u2603" * 200000}
        ev = agent.fit_alert_evidence(dict(det))
        self.assertLessEqual(_bytes(ev), agent.ALERT_EVIDENCE_MAX_BYTES)
        self.assertTrue(ev.get("exe"))

    def test_a_digest_never_outlives_its_value(self):
        long_cmd = "sh -c " + "x" * 30000
        old = agent.alert_evidence({"detail": {"exe": "/bin/sh", "cmdline": long_cmd}})
        self.assertIn("cmdline_full_sha256", old)
        merged = agent.merge_alert_evidence(old, {"exe": "/bin/sh", "cmdline": "sh -c short"})
        self.assertEqual(merged["cmdline"], "sh -c short")
        self.assertNotIn("cmdline_full_sha256", merged)
        # …but a lower-score sighting does not displace the peak's value or its digest
        kept = agent.merge_alert_evidence(old, {"cmdline": "sh -c short"}, new_wins=False)
        self.assertEqual(kept["cmdline_full_sha256"], old["cmdline_full_sha256"])

    def test_peak_wins_is_unchanged(self):
        m = agent.merge_alert_evidence({"policy": "denied", "nested": {"a": 1}},
                                       {"policy": "unknown", "nested": {"b": 2}}, new_wins=False)
        self.assertEqual(m, {"policy": "denied", "nested": {"a": 1, "b": 2}})

    def test_an_oversized_legacy_row_is_repaired_on_open(self):
        h = _db()
        big = {"cmdline": "curl x", **{"k%d" % i: "y" * 7000 for i in range(30)}}
        h.conn.execute("INSERT INTO alerts(node_id,type,label,severity,score,reasons,detail,triage_status,"
                       "first_seen,last_seen,times_seen) VALUES('x','process','x','medium',45,'[]',?,"
                       "'open',1,1,1)", (json.dumps(big),))
        h.conn.commit()
        self.assertEqual(h._rebudget_alert_details(), 1)
        _t, det = _stored(h, "x")
        self.assertLessEqual(_bytes(det), agent.ALERT_EVIDENCE_MAX_BYTES)
        self.assertEqual(det["cmdline"], "curl x")
        self.assertEqual(h._rebudget_alert_details(), 0)       # idempotent

    def test_fitting_is_idempotent(self):
        det = {"cmdline": "c" * 40000, **{"k%d" % i: "y" * 9000 for i in range(12)}}
        once = agent.fit_alert_evidence(det)
        self.assertEqual(agent.fit_alert_evidence(once), once)


class LineageForEveryType(unittest.TestCase):
    def _procs(self):
        return {1: {"ppid": 0, "exe": "/sbin/launchd", "cmdline": "/sbin/launchd"},
                50: {"ppid": 1, "exe": "/usr/local/bin/claude", "cmdline": "claude"},
                51: {"ppid": 50, "exe": "/bin/cat", "cmdline": "cat ~/.aws/credentials"}}

    def test_ai_finding_with_a_pid_gets_its_chain(self):
        n = {"id": "ai:access", "type": "ai-access", "severity": "high",
             "detail": {"finding": "access-sensitive", "pid": 51}}
        agent.snapshot_alert_lineage([n], [], self._procs())
        self.assertEqual([r["name"] for r in n["detail"]["proc_lineage"]], ["launchd", "claude", "cat"])
        self.assertEqual(n["detail"]["lineage_owner"]["pid"], 51)

    def test_ai_runtime_uses_its_first_pid(self):
        n = {"id": "ai:rt", "type": "ai-runtime", "severity": "medium",
             "detail": {"finding": "runtime-exposed", "pids": [50]}}
        agent.snapshot_alert_lineage([n], [], self._procs())
        self.assertEqual(n["detail"]["proc_lineage"][-1]["pid"], 50)

    def test_unflagged_non_network_nodes_are_left_alone(self):
        n = {"id": "file:x", "type": "file", "severity": "info", "detail": {"pid": 51}}
        agent.snapshot_alert_lineage([n], [], self._procs())
        self.assertNotIn("proc_lineage", n["detail"])

    def test_an_existing_chain_is_not_overwritten(self):
        mine = [{"name": "kept", "pid": 9, "cmd": "", "sev": None}]
        n = {"id": "ai:access", "type": "ai-access", "severity": "high",
             "detail": {"pid": 51, "proc_lineage": mine}}
        agent.snapshot_alert_lineage([n], [], self._procs())
        self.assertEqual(n["detail"]["proc_lineage"], mine)


class MeshRelay(unittest.TestCase):
    def test_related_reaches_the_mesh_structured_and_bounded(self):
        rel = [{"rel": "connects_to", "dir": "in", "id": "proc:%d" % i, "type": "process",
                "label": "p" * 500, "severity": "low"} for i in range(30)]
        slim = agent.MeshReporter._slim_alert({"node_id": "r", "detail": {"related": rel}})
        got = slim["detail"]["related"]
        self.assertIsInstance(got, list)
        self.assertEqual(len(got), 20)
        self.assertLessEqual(len(got[0]["label"]), 160)

    def test_ai_finding_fields_reach_the_mesh(self):
        slim = agent.MeshReporter._slim_alert({"node_id": "x", "detail": dict(AI_DEST)})
        self.assertEqual(slim["detail"]["agent"], "chatgpt")
        self.assertEqual(slim["detail"]["policy"], "unknown")


class Console(unittest.TestCase):
    def test_the_console_renders_stored_evidence(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root, "index.html"), encoding="utf-8") as f:
            html = f.read()
        self.assertIn("kv.push(...evidenceRows(det))", html)       # types without a dedicated layout
        self.assertIn("det.related", html)                          # stored relationships
        self.assertIn("evidence_truncated", html)


if __name__ == "__main__":
    unittest.main()
