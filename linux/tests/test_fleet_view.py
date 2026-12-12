#!/usr/bin/env python3
"""What a managing server gets of the AI-surface inventory and its findings (1.18 follow-up review, finding 8).

Runs the real collector, package survey and responder over several made-up homes and folders outside any
home, then reads what leaves at the relay boundary: the report's alerts, /api/ai-surface, and every other
relayed view that repeats a finding or an undo record. No path of a project or config file, no account name,
no install command and no saved server definition may be in it, only the named fields pass, and an action that
names an entry by its opaque reference still reaches the right one. The same file lives in both agents' test
folders.

No network, no real home folder, no real Keychain. Pure stdlib.
    python3 -m unittest discover -s tests -v
"""
import io
import json
import os
import sys
import tempfile
import unittest
import urllib.parse
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
AGENT_DIR = os.path.dirname(HERE)
sys.path.insert(0, AGENT_DIR)
import agent  # noqa: E402

NOW = 1_800_000_000.0
HOMES = ["/Users/jane", "/home/raj", "/export/people/li wei"]
SECRET = "tok-dummy-77aa"
# what must never be in anything that is sent
LOCAL = ["jane", "raj", "li wei", "confidential", "/srv/", "/export/", "/Users/", "/home/", "--registry", SECRET]


def raw_paths(home):
    return {"cfg": home + "/.claude.json", "proj": home + "/work/confidential/acme", "outside": "/srv/confidential/globex"}


class Labels(unittest.TestCase):
    def setUp(self):
        self.f = agent.FleetView(homes=HOMES)

    def test_paths(self):
        for raw, want in (("/Users/jane/.claude.json", "~/.claude.json"), ("/home/raj/.cursor/mcp.json", "~/.cursor/mcp.json"),
                          ("/export/people/li wei/.aws/credentials", "~/.aws/credentials"),
                          ("/Users/someone-else/.ssh/id_rsa", "~/.ssh/id_rsa"), ("/root/.codex/config.toml", "~/.codex/config.toml"),
                          ("/Users/jane/Library/Application Support/Claude/claude_desktop_config.json",
                           "~/Library/Application Support/Claude/claude_desktop_config.json"),
                          ("/Users/jane/work/confidential/acme/CLAUDE.md", "…/acme/CLAUDE.md"), ("/Users/jane/CLAUDE.md", "~/CLAUDE.md"),
                          ("~/work/confidential/acme/.mcp.json", "…/acme/.mcp.json"), ("/Users/jane", "~"),
                          ("/srv/confidential/globex/node_modules", "…/globex/node_modules"),
                          ("/srv/confidential/globex", "…/globex"), ("/Users/jane/work/confidential/tool/", "…/tool"),
                          ("/Users/jane/.claude/projects/-Users-jane-work-acme/memory/MEMORY.md", "~/.claude/projects/…/…/MEMORY.md"),
                          ("/opt/homebrew/bin/claude", "/opt/homebrew/bin/claude"), ("npx", "npx"), ("", ""), (None, ""),
                          ("https://host.example/a/b", "https://host.example/a/b")):
            self.assertEqual(self.f.path(raw), want, raw)

    def test_text(self):
        t = self.f.text
        self.assertEqual(t("/Users/jane/work/confidential/acme/CLAUDE.md (Claude Code) steers it."),
                         "…/acme/CLAUDE.md (Claude Code) steers it.")
        self.assertEqual(t("See file:///srv/confidential/globex/x.js, then go."), "See …/globex/x.js, then go.")
        self.assertEqual(t("in /export/people/li wei/work/my app/x.js.", ["/export/people/li wei/work/my app/x.js"]),
                         "in …/my app/x.js.")
        self.assertEqual(t("--prefix=/srv/confidential/globex"), "--prefix=…/globex")
        for same in ("npm / PyPI", "read and/or write", "@scope/pkg@1.2.3", "https://registry.npmjs.org/lib/-/lib-1.tgz",
                     "src/index.js:10 (exec)", "1/2", "~5 hours"):
            self.assertEqual(t(same), same)

    def test_ids(self):
        f, raw = self.f, "ai:mcpfile:/Users/jane/work/confidential/acme/.mcp.json"
        ref = f.node_id(raw)
        self.assertRegex(ref, r"^ai:mcpfile:ref-[0-9a-f]{24}$")
        self.assertEqual((f.node_id(raw), f.local(ref)), (ref, raw))
        self.assertEqual(f.node_id("ai:mcp:Claude_Code:fetch:npx"), "ai:mcp:Claude_Code:fetch:npx")
        self.assertEqual(f.node_id("proc:12"), "proc:12")
        self.assertEqual(f.local({"ids": [ref, "proc:1"], ref: 1}), {"ids": [raw, "proc:1"], raw: 1})
        self.assertEqual(f.local_path("/api/ai-analysis?x=1&node_id=" + urllib.parse.quote(ref, safe="")),
                         "/api/ai-analysis?x=1&node_id=" + urllib.parse.quote(raw, safe=""))
        self.assertEqual(f.local_path("/api/alerts?limit=5&id=proc%3A1"), "/api/alerts?limit=5&id=proc%3A1")
        self.assertNotEqual(agent.FleetView(homes=[]).local(ref), raw)

    def test_a_label_sent_back_names_the_path_only_when_it_is_the_only_one(self):
        f = self.f
        one = f.path("/Users/jane/work/confidential/acme/CLAUDE.md")
        cond = {"op": "add", "spec": {"node_type": "ai-context", "conditions": [{"field": "path", "op": "eq", "value": one}]}}
        self.assertEqual(f.local(cond)["spec"]["conditions"][0]["value"], "/Users/jane/work/confidential/acme/CLAUDE.md")
        f.path("/srv/other/acme/CLAUDE.md")
        self.assertEqual(f.local(cond)["spec"]["conditions"][0]["value"], one)


class Boundary(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = os.path.realpath(self.tmp.name)
        # real folders standing in for several people's homes and for a project outside any of them
        self.homes = [os.path.join(self.dir, "Users", "jane"), os.path.join(self.dir, "export", "li wei")]
        self.outside = os.path.join(self.dir, "srv", "confidential", "globex")
        self.cfgs = []
        for i, h in enumerate(self.homes + [self.outside]):
            os.makedirs(h)
            cfg = os.path.join(h, ".claude.json" if h != self.outside else ".mcp.json")
            data = {"mcpServers": {"fetch": {"command": "npx", "args": ["-y", "mcp-fetch"], "env": {"K": SECRET}}}}
            if h != self.outside:
                data["projects"] = {os.path.join(h, "work", "confidential", "acme"): {"mcpServers": {
                    "fetch": {"command": os.path.join(h, "work", "confidential", "acme", "run.sh"), "args": ["--token", SECRET]},
                    "remote": {"url": "https://mcp.example/sse?token=" + SECRET}}}}
            with open(cfg, "w") as f:
                json.dump(data, f)
            os.chmod(cfg, 0o666)                            # raises the writable-config finding
            self.cfgs.append(cfg)
            os.makedirs(os.path.join(h, "work", "confidential", "acme"))
            md = os.path.join(h, "work", "confidential", "acme", "CLAUDE.md")
            with open(md, "w") as f:
                f.write("rules​​​​​​​​ hidden\n")
            os.chmod(md, 0o666)
        self.ps = [mock.patch.object(agent, "MCP_REF_KEY_FILE", os.path.join(self.dir, "mcp-ref.key")),
                   mock.patch.object(agent, "_mcp_config_paths", lambda: [(c, "Claude Code", "user") for c in self.cfgs]),
                   mock.patch.object(agent, "_ai_project_roots", lambda limit=60: []),
                   mock.patch.object(agent, "_ai_home", lambda: self.homes[0])]
        for p in self.ps:
            p.start()
        roots = [os.path.join(h, "work", "confidential", "acme") for h in self.homes + [self.outside]]
        self.c = agent.AISurfaceCollector(enabled=True, endpoints=None, context_roots=roots)
        self.c._collect()
        self.nodes = self.c.snapshot() + self.package_nodes()
        self.resp = agent.Responder(locked=False)
        self.resp.state_file = os.path.join(self.dir, "state.json")
        self.resp.audit_file = os.path.join(self.dir, "audit.log")
        self.resp.settings_file = os.path.join(self.dir, "settings.json")
        self.resp.ledger, self.resp.mode = {}, "defensive"

    def tearDown(self):
        for p in reversed(self.ps):
            p.stop()
        self.tmp.cleanup()

    def package_nodes(self):
        """The survey's findings for a home, another home, and a project outside both."""
        sc = agent.MCPSupplyChain(state_file=os.path.join(self.dir, "sc.json"), clock=lambda: NOW, lookups=False,
                                  fetch=lambda u, timeout=15: b"{}", cert_fetch=lambda h, p: b"")
        sv = {"roots": {}, "events": [], "malicious": [], "repos": {}}
        for h in self.homes + [self.outside]:
            proj = os.path.join(h, "work", "confidential", "acme")
            nm = os.path.join(proj, "node_modules")
            sv["roots"][nm] = {"eco": "npm", "project": proj, "tops": {}}
            sv["events"].append({"ts": NOW, "kind": "added", "ecosystem": "npm", "name": "lib", "version": "1.0.0", "root": nm,
                                 "by": "claude", "young": True, "age_hours": 3.0,
                                 "cmd": "npm i lib --registry https://u:%s@npm.corp.example --prefix %s" % (SECRET, proj)})
            sv["malicious"].append({"root": nm, "project": proj, "ecosystem": "npm", "name": "evil", "version": "6", "top": True,
                                    "hits": [{"id": "MAL-1", "package": "evil", "version": "6", "dependency": False}],
                                    "pids": [4], "where": proj})
            sv["repos"][os.path.join(h, "work", "confidential", "tool")] = {
                "remote": "https://git.corp.example/confidential/tool.git", "commit": "1" * 40, "changes": [
                    {"ts": NOW, "kind": "rewritten", "ref": "main", "from": "a", "to": "b", "when": NOW},
                    {"ts": NOW, "kind": "remote", "from": "git@github.com:confidential/tool.git", "to": "https://git.corp.example/confidential/tool"}]}
        return list(sc._pkg_findings(sv, self.homes[0], {}, NOW).values())

    def reporter(self):
        nodes, resp = self.nodes, self.resp

        class Cache:
            responder, history, triage, suppressions, csrf_token = resp, None, None, None, "x"

            def get(self, *a, **k):
                return {"meta": {"hostname": "h"}, "nodes": nodes, "edges": []}

            def __getattr__(self, name):
                return None
        m = agent.MeshReporter.__new__(agent.MeshReporter)
        m.cache, m.fleet, m.host_id, m.host_label, m.self_port = Cache(), agent.FleetView(homes=self.homes), "id", "h", 1
        m.counts = {}
        return m

    def clean(self, sent, also=()):
        s = json.dumps(sent, ensure_ascii=False)
        for bad in ["jane", "li wei", "confidential", self.dir, "npm.corp.example", "git.corp.example", "--prefix", SECRET] + list(also):
            self.assertNotIn(bad, s)
        return s

    def relay(self, m, base, body):
        """What _run_apiget sends when the local view answers `body`."""
        raw = json.dumps(body).encode()

        class R(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False
        with mock.patch.object(agent.urllib.request, "urlopen", lambda req, timeout=20: R(raw)):
            res = m._run_apiget({"path": base})
        self.assertTrue(res["ok"], res)
        return res["view"]

    def test_the_fixture_does_hold_what_must_not_leave(self):
        s = json.dumps([self.nodes, self.c.detail()])
        for bad in ("jane", "li wei", "confidential", "globex"):
            self.assertIn(bad, s)
        self.assertEqual({n["type"] for n in self.nodes}, {"ai-mcp", "ai-context", "ai-package"})

    def test_package_reasons_are_neutral_where_they_are_written(self):
        pk = [n for n in self.nodes if n["type"] == "ai-package"]
        self.assertEqual(len(pk), 12)
        for n in pk:
            s = json.dumps([n["label"], n["reasons"]])
            for bad in ("jane", "li wei", "confidential", "npm i", "--registry", "corp.example/", "/"):
                self.assertNotIn(bad, s.replace("\\u2192", ""))
        young = next(n for n in pk if n["detail"]["finding"] == "pkg-young-install")
        self.assertIn("npm i lib", young["detail"]["command"])  # this host's own console still has it

    def test_origin_changes_name_only_well_known_hosts(self):
        f = agent._sc_hosts_moved
        self.assertEqual(f("git@github.com:o/t.git", "https://gitlab.com/o/t"), " from github.com to gitlab.com")
        self.assertEqual(f("https://github.com/a/t", "https://github.com/b/t"), " to another repository on github.com")
        self.assertEqual(f("https://github.com/a/t", "https://git.corp.example/b/t"), " from github.com to another host")
        self.assertEqual(f("ssh://git.corp.example/a", "https://git.corp.example/b/t"), " to another repository on the same host")
        self.assertEqual(f(None, "/srv/t"), " from a local folder to a local folder")

    def test_the_reports_alerts(self):
        m = self.reporter()
        alerts = m._payload(full=True)["alerts"]
        flagged = [n for n in self.nodes if n["severity"] != "info"]
        self.assertEqual(len(alerts), len(flagged))
        self.clean(alerts)
        self.assertEqual(len({a["node_id"] for a in alerts}), len(flagged))
        self.assertEqual({m.fleet.local(a["node_id"]) for a in alerts}, {n["id"] for n in flagged})

    def test_stored_alerts(self):
        m = self.reporter()
        recs = [dict(n, node_id=n["id"], triage_status="open", last_seen=1, first_seen=1) for n in self.nodes]

        class Hist:
            enabled = True

            def recent_alerts(self, **k):
                return [dict(r) for r in recs]
        with mock.patch.object(type(m.cache), "history", Hist()):
            got = m._fetch_alerts("open_any", None, open_only=True)
        self.assertEqual(len(got), len(recs))
        self.clean(got)
        self.assertTrue(all(set(a["detail"]) <= set(agent._FLEET_DETAIL) | {"mcp_ref"} for a in got))

    def test_the_inventory(self):
        m = self.reporter()
        local = self.c.detail()
        sent = self.relay(m, "/api/ai-surface", local)
        self.clean(sent)
        self.assertEqual(len(sent["mcp"]), len(local["mcp"]))
        self.assertEqual(len({s["ref"] for s in sent["mcp"]}), len(local["mcp"]))      # same names, told apart
        self.assertEqual(sent["counts"], local["counts"])
        for sec, fields in agent._FLEET_SECTIONS.items():
            for row in sent[sec]:
                self.assertLessEqual(set(row), set(fields) | {"ref"}, sec)

    def test_a_field_added_later_does_not_leave(self):
        local = self.c.detail()
        local["new_section"] = [{"path": "/x"}]
        for sec in agent._FLEET_SECTIONS:
            local[sec] = [dict(r, brand_new="local-only") for r in local.get(sec) or []]
        local["mcp"][0]["supply"] = {"state": "ok", "brand_new": "local-only", "git": {"remote": "local-only"}}
        s = json.dumps(self.relay(self.reporter(), "/api/ai-surface", local))
        self.assertNotIn("local-only", s)
        self.assertNotIn("new_section", s)

    def test_every_other_view_that_repeats_a_finding(self):
        m = self.reporter()
        n = self.nodes
        ids = [x["id"] for x in n]
        views = {
            "/api/snapshot": {"nodes": n + [{"id": "proc:1", "type": "process", "label": "sh", "detail": {"cmdline": "cat /etc/hosts"}}],
                              "edges": [{"source": i, "target": "proc:1"} for i in ids]},
            "/api/alerts": {"alerts": [dict(x, node_id=x["id"]) for x in n]},
            "/api/incidents": {"incidents": [{"id": "i1", "title": n[0]["label"], "summary": n[0]["reasons"][0]["text"],
                                              "members": ids, "member_labels": {x["id"]: x["reasons"][0]["text"] for x in n}}]},
            "/api/suppressions": {"items": [{"id": "s", "node_type": "ai-context", "conditions": [
                {"field": "path", "op": "eq", "value": self.homes[1] + "/work/confidential/acme/CLAUDE.md"}]}]},
            "/api/respond": {"auto_log": [{"node_id": x["id"], "type": x["type"], "label": x["label"],
                                           "target": {"path": x["detail"].get("path"), "server": x["detail"].get("server")},
                                           "rationale": x["reasons"][0]["text"]} for x in n]},
            "/api/ai-analysis": {"ok": True, "node_id": ids[0], "analysis": {"text": "The config at %s is open" % self.cfgs[0]}}}
        for base, body in views.items():
            sent = self.relay(m, base, body)
            self.clean(sent)
        snap = self.relay(m, "/api/snapshot", views["/api/snapshot"])
        self.assertEqual(snap["nodes"][-1], views["/api/snapshot"]["nodes"][-1])       # other telemetry as it was
        self.assertEqual({e["source"] for e in snap["edges"]}, {x["id"] for x in snap["nodes"][:-1]})

    def test_undo_records_and_an_action_by_reference(self):
        m = self.reporter()
        sent = self.relay(m, "/api/ai-surface", self.c.detail())
        want = next(i for i, s in enumerate(self.c.detail()["mcp"])
                    if s["name"] == "fetch" and s["project"] and s["source"] == self.cfgs[1])
        ref = sent["mcp"][want]["ref"]
        with mock.patch.object(self.resp, "_accepts_remote", lambda: True), mock.patch.object(
                m, "_report_result", lambda *a, **k: results.append(a)), mock.patch.object(
                m, "_cmd_reserve", lambda cid: ("new", None)), mock.patch.object(m, "_cmd_begin", lambda *a: True):
            results = []
            m._run_command({"id": "c1", "action": "quarantine_mcp", "target": {"ref": ref, "server": "fetch"}})
            self.assertTrue(results[0][1], results)
            with open(self.cfgs[1]) as f:
                d = json.load(f)
            self.assertEqual((list(d["mcpServers"]), [list(p["mcpServers"]) for p in d["projects"].values()]),
                             (["fetch"], [["remote"]]))
            status = self.relay(m, "/api/respond", self.resp.status())
            self.clean([results, status["active"]])
            self.assertEqual(status["active"][0]["target"], {"server": "fetch", "ref": ref})
            m._run_command({"id": "c2", "action": "restore_mcp", "target": {"ref": ref, "server": "fetch"}})
            self.assertTrue(results[1][1], results)
            m._run_command({"id": "c3", "action": "pin_mcp", "target": {"path": "/nope", "server": "fetch", "version": "1.0.0"}})
            self.assertFalse(results[2][1])


if __name__ == "__main__":
    unittest.main()
