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

    def test_without_json1_it_falls_back_to_the_peak_snapshot(self):
        h = _db()
        h._json_merge = False
        h._record({"nodes": [_node("x", "ai-access", {"agent": "a"})], "edges": []}, 100)
        h._record({"nodes": [_node("x", "ai-access", {"dest": "d"})], "edges": []}, 200)
        self.assertEqual(_stored(h, "x")[1], {"dest": "d"})


class Bounds(unittest.TestCase):
    def test_strings_lists_and_depth_are_bounded(self):
        deep = {"a": {"b": {"c": {"d": {"e": {"f": {"g": "x"}}}}}}}
        ev = agent.alert_evidence({"detail": {"blob": "z" * 20000, "many": list(range(1000)),
                                              "deep": deep}})
        self.assertLessEqual(len(ev["blob"]), agent.ALERT_EVIDENCE_STR_CAP + 1)
        self.assertEqual(len(ev["many"]), agent.ALERT_EVIDENCE_LIST_CAP)
        json.dumps(ev)                                            # still JSON-safe
        self.assertIn("deep", ev)

    def test_identity_keys_are_stored_verbatim(self):
        """Triage signatures hash exe + cmdline; a clamped copy would stop matching the live node."""
        cmd = "python3 -c " + "A" * 20000
        ev = agent.alert_evidence({"detail": {"exe": "/usr/bin/python3", "cmdline": cmd}})
        self.assertEqual(ev["cmdline"], cmd)
        live = agent.stable_triage_key("process", {"exe": "/usr/bin/python3", "cmdline": cmd})
        self.assertEqual(agent.stable_triage_key("process", ev), live)

    def test_an_oversized_record_drops_its_largest_optional_fields_and_says_so(self):
        det = {"cmdline": "curl x", "finding": "f",
               **{"big%d" % i: "y" * 7000 for i in range(20)}}
        ev = agent.alert_evidence({"detail": det})
        self.assertLessEqual(len(json.dumps(ev)), agent.ALERT_EVIDENCE_MAX_BYTES + 2000)
        self.assertTrue(ev["evidence_truncated"])
        self.assertEqual(ev["cmdline"], "curl x")
        self.assertEqual(ev["finding"], "f")

    def test_empty_values_are_not_stored(self):
        ev = agent.alert_evidence({"detail": {"rule_hits": [], "markers": [], "note": "", "x": None,
                                              "zero": 0, "no": False}})
        self.assertEqual(ev, {"zero": 0, "no": False})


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
