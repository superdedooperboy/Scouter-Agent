#!/usr/bin/env python3
"""MCP supply-chain trust, Phase 4 (docs/design/mcp-supply-chain-trust.md): response and policy.

Covers pin_mcp (rewriting the one argument that names the package, and undoing it exactly), the MCP
allowlist (parsing, verdicts, the mcp-unapproved finding), the endpoint-held policy (local or pushed by a
managing server) and what it does on its own: auto-pin after a first clean resolution on an armed host
with live auto-response, and quarantine of unapproved servers under the quarantine mode on an armed host.
Intel-backed MCP findings carry the corroboration that lets armed auto-response quarantine them. The same
file lives in both agents' test folders.

Nothing here touches the network, the real home folder, the real Keychain or a real config: every config
is a temporary file and the responder's files are redirected. Pure stdlib.
    python3 -m unittest discover -s tests -v
"""
import hashlib
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
AGENT_DIR = os.path.dirname(HERE)
sys.path.insert(0, AGENT_DIR)
import agent  # noqa: E402

NOW = 1_800_000_000.0
DIGEST = "sha256:" + "ab" * 32


def npx_install(home, name, version, folder="abc123"):
    d = os.path.join(home, ".npm", "_npx", folder)
    os.makedirs(os.path.join(d, "node_modules", *name.split("/")), exist_ok=True)
    with open(os.path.join(d, "package.json"), "w") as f:
        json.dump({"dependencies": {name: "^" + version}}, f)
    with open(os.path.join(d, "package-lock.json"), "w") as f:
        json.dump({"lockfileVersion": 3, "packages": {
            "": {"dependencies": {name: "^" + version}},
            "node_modules/" + name: {"version": version, "integrity": "sha512-AAA",
                                     "resolved": "https://registry.npmjs.org/%s/-/x-%s.tgz" % (name, version)}}}, f)
    with open(os.path.join(d, "node_modules", *name.split("/"), "package.json"), "w") as f:
        json.dump({"name": name, "version": version}, f)


class Pinning(unittest.TestCase):
    def pin(self, command, args, version):
        return agent.sc_pin_args({"command": command, "args": list(args)}, version)

    def test_npx_forms(self):
        self.assertEqual(self.pin("npx", ["-y", "mcp-fetch"], "1.2.3")[0], ["-y", "mcp-fetch@1.2.3"])
        self.assertEqual(self.pin("npx", ["-y", "@scope/srv@^1"], "1.4.0")[0], ["-y", "@scope/srv@1.4.0"])
        self.assertEqual(self.pin("npx", ["--package=@s/p", "p-cli"], "2.0.0")[0], ["--package=@s/p@2.0.0", "p-cli"])
        self.assertEqual(self.pin("pnpm", ["dlx", "mcp-x"], "0.1.0")[0], ["dlx", "mcp-x@0.1.0"])

    def test_python_forms(self):
        self.assertEqual(self.pin("uvx", ["mcp-server-git"], "0.6.2")[0], ["mcp-server-git@0.6.2"])
        self.assertEqual(self.pin("uvx", ["--from", "mcp-server-git", "mcp-server-git"], "0.6.2")[0],
                         ["--from", "mcp-server-git==0.6.2", "mcp-server-git"])
        self.assertEqual(self.pin("pipx", ["run", "--spec", "tool", "tool"], "1.0")[0],
                         ["run", "--spec", "tool==1.0", "tool"])
        self.assertEqual(self.pin("pipx", ["run", "tool"], "1.0")[0], ["run", "tool==1.0"])

    def test_images_pin_by_digest_only(self):
        self.assertEqual(self.pin("docker", ["run", "-i", "--rm", "mcp/github:latest"], DIGEST)[0],
                         ["run", "-i", "--rm", "mcp/github@" + DIGEST])
        self.assertIsNone(self.pin("docker", ["run", "mcp/github"], "1.0.0")[0])
        self.assertIsNone(self.pin("npx", ["mcp-fetch"], DIGEST)[0])

    def test_refusals(self):
        self.assertEqual(self.pin("npx", ["mcp-fetch@1.2.3"], "1.2.3")[:2], (None, "already pinned to 1.2.3"))
        self.assertIsNone(self.pin("npx", ["mcp-fetch"], "1.0; rm -rf ~")[0])        # not a version
        self.assertIsNone(self.pin("python3", ["/srv/tool.py"], "1.0")[0])           # nothing to pin
        self.assertIsNone(agent.sc_pin_args({"command": "npx", "args": "mcp-fetch"}, "1.0")[0])


class Allowlist(unittest.TestCase):
    def test_parsing_every_kind(self):
        entries, errors = agent.sc_allow_parse("""
            # approved servers
            npm:@modelcontextprotocol/server-github@2025.4.8|2025.4.9
            pypi:MCP_Server_Git==0.6.2
            oci:mcp/github@%s
            remote:https://mcp.example.com/sse
            server:my-tool
            npm:mcp-fetch            # any version
        """ % DIGEST)
        self.assertEqual(errors, [])
        got = {(e["kind"], e["id"]): (e["versions"], e["hashes"]) for e in entries}
        self.assertEqual(got[("npm", "@modelcontextprotocol/server-github")], (["2025.4.8", "2025.4.9"], []))
        self.assertEqual(got[("pypi", "mcp-server-git")], (["0.6.2"], []))
        self.assertEqual(got[("oci", "mcp/github")], ([], [DIGEST]))
        self.assertEqual(got[("remote", "mcp.example.com")], ([], []))
        self.assertIn(("server", "my-tool"), got)
        self.assertEqual(got[("npm", "mcp-fetch")], ([], []))

    def test_bad_lines_are_reported(self):
        _, errors = agent.sc_allow_parse(["mcp-fetch", "cargo:thing", "npm:x@1.0;rm", "oci:img@sha256:zz"])
        self.assertEqual(len(errors), 4)

    def test_the_corpus_both_repositories_share(self):
        """The managing server checks a site's policy with its own copy of this grammar. The same corpus, with the
        same digest, is in its tests: whatever it accepts every agent applies, and the other way around."""
        with open(os.path.join(HERE, "mcp_allowlist_corpus.json"), "rb") as f:
            raw = f.read()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), "7606e72284385c507fa61b513574973de236b2544d9c2d4dc0f63e7c8e2fa660")
        for row in json.loads(raw):
            got, errors = agent.sc_allow_parse([row["line"]])
            self.assertEqual(not errors and len(got) == 1, row["ok"], row["line"])
            if row["ok"]:
                self.assertEqual({k: v for k, v in got[0].items() if k != "line"}, row["entry"])

    def test_verdicts(self):
        entries, _ = agent.sc_allow_parse(["npm:mcp-fetch@1.2.3", "remote:mcp.example.com",
                                           "oci:mcp/github@" + DIGEST, "server:local-tool"])
        rec = {"name": "fetch"}
        self.assertEqual(agent.sc_allow_verdict(entries, rec, {"ecosystem": "npm", "name": "mcp-fetch",
                                                               "version": "1.2.3"})[0], "approved")
        self.assertEqual(agent.sc_allow_verdict(entries, rec, {"ecosystem": "npm", "name": "mcp-fetch",
                                                               "version": "1.2.4"})[0], "version")
        self.assertEqual(agent.sc_allow_verdict(entries, rec, {"ecosystem": "npm", "name": "other"})[0],
                         "unapproved")
        self.assertEqual(agent.sc_allow_verdict(entries, rec, {"ecosystem": "remote", "host": "mcp.example.com"})[0],
                         "approved")
        self.assertEqual(agent.sc_allow_verdict(entries, rec, {"ecosystem": "oci", "name": "mcp/github",
                                                               "digests": [DIGEST]})[0], "approved")
        self.assertEqual(agent.sc_allow_verdict(entries, {"name": "local-tool"}, {"ecosystem": "script"})[0],
                         "approved")
        self.assertEqual(agent.sc_allow_verdict([], rec, {"ecosystem": "npm", "name": "x"}), (None, None))


class FakeResponder:
    def __init__(self, mode="defensive", auto_mode="live", locked=False):
        self.mode, self.auto_mode, self.locked = mode, auto_mode, locked
        self.acts, self.audits, self.logged = [], [], []
        self.stages = []
        self.fail, self.held = False, set()            # held: the edits it still has an undo record for

    def auto_stage(self, name):
        return name, getattr(self, name), 0

    def mcp_held(self, action, target):
        return (action, target["server"]) in self.held

    def act(self, action, target, confirm=False, node_id=None, auto=False, reason=None, stage=None):
        self.acts.append((action, dict(target), auto))
        self.stages.append(stage)
        if self.fail:
            return {"ok": False, "error": "could not write the MCP config: No space left on device"}
        self.held.add((action, target["server"]))
        return {"ok": True, "result": action}

    def _audit(self, action, target, outcome):
        self.audits.append((action, outcome))
        self.logged.append((action, target, outcome))


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = os.path.join(self.tmp.name, "home")
        os.makedirs(self.home)
        self.state = os.path.join(self.tmp.name, "mcp-supply-chain.json")

    def tearDown(self):
        self.tmp.cleanup()

    def sc(self, **kw):
        kw.setdefault("state_file", self.state)
        kw.setdefault("fetch", lambda url, timeout=15: (_ for _ in ()).throw(OSError("offline")))
        kw.setdefault("cert_fetch", lambda h, p: b"")
        kw.setdefault("clock", lambda: NOW)
        kw.setdefault("lookups", False)
        return agent.MCPSupplyChain(**kw)

    @staticmethod
    def rec(name, client="Claude Code", source="/cfg/.mcp.json"):
        return {"name": name, "client": client, "source": source, "scope": "user"}

    @staticmethod
    def findings(out, kind):
        return [n for n in out.values() if n["detail"]["finding"] == kind]


class Policy(Base):
    def test_a_bad_line_rejects_the_whole_change(self):
        sc = self.sc()
        self.assertTrue(sc.set_policy({"allowlist": ["npm:mcp-fetch"]})["ok"])
        res = sc.set_policy({"allowlist": ["npm:ok-one", "bogus"], "mode": "quarantine"})
        self.assertFalse(res["ok"])
        self.assertEqual(sc.policy()["lines"], ["npm:mcp-fetch"])
        self.assertEqual(sc.policy()["mode"], "advisory")
        self.assertFalse(sc.set_policy({"mode": "block"})["ok"])

    def test_policy_persists_and_reports_its_source(self):
        sc = self.sc()
        res = sc.set_policy({"allowlist": "npm:mcp-fetch@1.0.0\n", "mode": "quarantine", "auto_pin": False,
                             "cooldown_hours": 24}, source="mesh")
        self.assertTrue(res["ok"])
        view = self.sc().summary()["policy"]
        self.assertEqual((view["lines"], view["mode"], view["auto_pin"], view["source"], view["cooldown_hours"]),
                         (["npm:mcp-fetch@1.0.0"], "quarantine", False, "mesh", 24))

    def test_unapproved_servers_are_flagged_and_approved_ones_marked(self):
        npx_install(self.home, "mcp-fetch", "1.2.3", folder="a")
        npx_install(self.home, "mcp-other", "0.1.0", folder="b")
        sc = self.sc()
        sc.set_policy({"allowlist": ["npm:mcp-fetch@1.2.3"], "auto_pin": False})
        ok, bad = self.rec("fetch"), self.rec("other")
        out = sc.process([(ok, {"command": "npx", "args": ["-y", "mcp-fetch"]}),
                          (bad, {"command": "npx", "args": ["-y", "mcp-other"]})], self.home)
        self.assertIs(ok["supply"]["approved"], True)
        self.assertIs(bad["supply"]["approved"], False)
        un = self.findings(out, "mcp-unapproved")
        self.assertEqual([(n["detail"]["server"], n["severity"]) for n in un], [("other", "low")])
        self.assertEqual(agent.recommend_response(un[0]), None)          # low: no action proposed unasked
        self.assertEqual(sc.summary()["unapproved"], 1)
        sc.set_policy({"mode": "quarantine"})
        un = self.findings(sc.process([(self.rec("other"), {"command": "npx", "args": ["-y", "mcp-other"]})],
                                      self.home), "mcp-unapproved")
        self.assertEqual(un[0]["severity"], "medium")
        self.assertEqual(agent.recommend_response(un[0])["action"], "quarantine_mcp")

    def test_no_allowlist_means_no_verdict(self):
        npx_install(self.home, "mcp-fetch", "1.2.3")
        sc = self.sc()
        r = self.rec("fetch")
        out = sc.process([(r, {"command": "npx", "args": ["mcp-fetch"]})], self.home)
        self.assertIsNone(r["supply"]["approved"])
        self.assertEqual(self.findings(out, "mcp-unapproved"), [])


class PolicyActions(Base):
    def run_once(self, sc, name="fetch", pkg="mcp-fetch"):
        return sc.process([(self.rec(name), {"command": "npx", "args": ["-y", pkg]})], self.home)

    def test_auto_pin_on_an_armed_live_host_happens_once(self):
        npx_install(self.home, "mcp-fetch", "1.2.3")
        sc, r = self.sc(), FakeResponder()
        sc.responder = r
        self.run_once(sc)
        self.assertEqual(r.acts, [("pin_mcp", {"path": "/cfg/.mcp.json", "server": "fetch", "client": "Claude Code",
                                               "block_key": "mcpServers", "project": None,
                                               "version": "1.2.3", "def": mock.ANY, "policy_gen": 0}, True)])
        self.assertEqual(r.stages, [("auto_mode", "live", 0)])              # a pin needs live auto-response until it is written
        r.held.clear()
        self.run_once(sc)
        self.assertEqual(len(r.acts), 1)                       # an operator's unpin is not overruled
        rec = self.rec("fetch")
        sc.process([(rec, {"command": "npx", "args": ["-y", "mcp-fetch"]})], self.home)
        self.assertTrue(rec["supply"]["auto_pin"]["ok"])

    def test_auto_pin_waits_for_live_auto_response(self):
        npx_install(self.home, "mcp-fetch", "1.2.3")
        sc, r = self.sc(), FakeResponder(auto_mode="dry-run")
        sc.responder = r
        self.run_once(sc)
        self.run_once(sc)
        self.assertEqual(r.acts, [])
        self.assertEqual(r.audits, [("auto-dry-run", "would-pin_mcp")])   # logged once
        sc2, r2 = self.sc(), FakeResponder(mode="scouting", auto_mode="live")
        sc2.responder = r2
        self.run_once(sc2)
        self.assertEqual(r2.acts, [])

    def test_auto_pin_off_and_unclean_servers_are_left_alone(self):
        npx_install(self.home, "mcp-fetch", "1.2.3")
        sc, r = self.sc(), FakeResponder()
        sc.responder = r
        sc.set_policy({"auto_pin": False})
        self.run_once(sc)
        self.assertEqual(r.acts, [])
        sc.set_policy({"auto_pin": True, "allowlist": ["npm:something-else"]})
        self.run_once(sc)
        self.assertEqual(r.acts, [])                           # never pins a server the allowlist rejects

    def test_quarantine_mode_removes_unapproved_servers_on_an_armed_host(self):
        npx_install(self.home, "mcp-other", "0.1.0")
        sc, r = self.sc(), FakeResponder(auto_mode="off")
        sc.responder = r
        sc.set_policy({"allowlist": ["npm:mcp-fetch"], "mode": "quarantine", "auto_pin": False})
        self.run_once(sc, "other", "mcp-other")
        self.assertEqual([a[0] for a in r.acts], ["quarantine_mcp"])
        r.held.clear()
        self.run_once(sc, "other", "mcp-other")
        self.assertEqual(len(r.acts), 1)                       # a restore by the operator stands

    def test_quarantine_mode_on_a_scouting_host_only_logs(self):
        npx_install(self.home, "mcp-other", "0.1.0")
        sc, r = self.sc(), FakeResponder(mode="scouting")
        sc.responder = r
        sc.set_policy({"allowlist": ["npm:mcp-fetch"], "mode": "quarantine", "auto_pin": False})
        self.run_once(sc, "other", "mcp-other")
        self.assertEqual(r.acts, [])
        self.assertEqual(r.audits, [("mcp-policy", "ok"), ("auto-dry-run", "would-quarantine_mcp")])

    def test_a_locked_responder_does_nothing(self):
        npx_install(self.home, "mcp-fetch", "1.2.3")
        sc, r = self.sc(), FakeResponder(locked=True)
        sc.responder = r
        self.run_once(sc)
        self.assertEqual((r.acts, r.audits), ([], []))


class PolicyOutcomes(Base):
    """A failed action is tried again, an operator's undo stands, and a rejected server is never pinned
    (1.18 follow-up review, finding 5)."""

    def setUp(self):
        super().setUp()
        self.now = [NOW]
        npx_install(self.home, "mcp-fetch", "1.2.3")
        self.s, self.r = self.sc(clock=lambda: self.now[0]), FakeResponder()
        self.s.responder = self.r
        self.s.set_policy({"allowlist": ["npm:mcp-fetch@1.0.0"], "mode": "quarantine"}, source="mesh", by="dana (10.0.0.5)")

    def run_once(self, after=0, args=("-y", "mcp-fetch")):
        self.now[0] += after
        rec = self.rec("fetch")
        self.s.process([(rec, {"command": "npx", "args": list(args)})], self.home)
        return next(iter(self.s.state["servers"].values())).get("policy_quarantine") or {}

    def names(self):
        return [a[0] for a in self.r.acts]

    def test_a_failed_quarantine_is_retried_with_growing_pauses(self):
        self.r.fail = True
        st = self.run_once()
        self.assertEqual((st["outcome"], st["ok"], st["tries"]), ("failed", False, 1))
        self.assertIn("No space left", st["error"])
        self.run_once(after=60)
        self.assertEqual(len(self.r.acts), 1)                  # still inside the first pause
        self.run_once(after=600)
        self.assertEqual(len(self.r.acts), 2)
        self.run_once(after=700)
        self.assertEqual(len(self.r.acts), 2)                  # the second pause is twice as long
        self.run_once(after=600)
        self.assertEqual(len(self.r.acts), 3)
        for _ in range(12):
            self.run_once(after=agent.SC_POLICY_RETRY_MAX)      # never longer than the maximum
        self.assertEqual(len(self.r.acts), 15)
        self.r.fail = False
        st = self.run_once(after=agent.SC_POLICY_RETRY_MAX)
        self.assertEqual((st["outcome"], st["error"]), ("done", None))
        self.assertEqual(set(self.names()), {"quarantine_mcp"})  # nothing was pinned meanwhile

    def test_a_retry_survives_a_restart(self):
        self.r.fail = True
        self.run_once()
        self.s = self.sc(clock=lambda: self.now[0])
        self.s.responder = self.r = FakeResponder()
        self.run_once(after=60)
        self.assertEqual(self.r.acts, [])
        self.run_once(after=600)
        self.assertEqual(self.names(), ["quarantine_mcp"])

    def test_an_operators_undo_stands_until_the_server_changes(self):
        self.run_once()
        self.r.held.clear()                                    # restored by an operator
        st = self.run_once(after=3600)
        self.assertEqual(st["outcome"], "reversed")
        self.run_once(after=30 * 3600)
        self.assertEqual(len(self.r.acts), 1)
        self.run_once(after=60, args=("-y", "mcp-fetch", "--other"))      # another definition: decided anew
        self.assertEqual(len(self.r.acts), 2)

    def test_a_client_that_writes_the_server_back_is_not_an_undo(self):
        self.run_once()
        self.run_once(after=60)                                # back in the config, the undo record still here
        self.assertEqual(len(self.r.acts), 1)
        self.run_once(after=600)
        self.assertEqual(self.names(), ["quarantine_mcp"] * 2)

    def test_a_rejected_server_is_never_pinned(self):
        for mode in ("quarantine", "advisory"):
            for allow in ("npm:mcp-fetch@1.0.0", "npm:something-else"):
                self.s.set_policy({"mode": mode, "allowlist": [allow]})
                self.run_once(after=7 * 3600)
        self.assertNotIn("pin_mcp", self.names())

    def test_the_markers_of_earlier_versions(self):
        for old, want in (({"ts": 1, "ok": False, "error": "x"}, 1), ({"ts": 1, "ok": True}, 0)):
            self.r.acts.clear()
            self.r.held.clear()
            self.run_once(after=7 * 3600)
            key = next(iter(self.s.state["servers"]))
            self.s.state["servers"][key]["policy_quarantine"] = old
            self.r.acts.clear()
            self.r.held.clear()
            self.run_once(after=60)
            self.assertEqual(len(self.r.acts), want, old)

    def test_malware_is_reported_whatever_the_allowlist_says(self):
        class OSV:
            enabled, _idx = True, {"npm": {}}

            def set_extra(self, *a, **k):
                return False

            def match(self, eco, name, version):
                return [{"id": "MAL-2026-1", "title": "Malicious code in mcp-fetch"}] if name == "mcp-fetch" else []
        self.s.osv = OSV()
        for allow in ("npm:mcp-fetch", "npm:something-else"):
            self.s.set_policy({"allowlist": [allow]})
            out = self.s.process([(self.rec("fetch"), {"command": "npx", "args": ["mcp-fetch"]})], self.home)
            self.assertEqual(len(self.findings(out, "mcp-malicious-package")), 1, allow)

    def test_the_audit_log_names_the_source_and_the_operator(self):
        self.run_once()
        got = [(w, t["policy_source"], t["policy_by"], t["policy_updated"]) for w, t, _ in self.r.logged]
        self.assertEqual(got, [("mcp-policy", "mesh", "dana (10.0.0.5)", int(NOW)),
                               ("auto-act", "mesh", "dana (10.0.0.5)", int(NOW))])
        self.assertEqual(self.s.policy_view()["by"], "dana (10.0.0.5)")


class SiteAuthority(Base):
    """The managing server is the authority for its site: the host runs the policy it sent, names it in every
    report, and a change made on the host is visible as one."""
    REV = "0a" * 12

    def push(self, s, rev=REV, **policy):
        return s.set_policy(dict({"allowlist": [], "mode": "advisory", "auto_pin": True, "lookups": True,
                                  "cooldown_hours": 72}, **policy), source="mesh", by="dana", rev=rev)

    def test_the_revision_survives_a_restart_and_only_a_server_sets_it(self):
        s = self.sc()
        self.assertIsNone(s.policy()["rev"])
        self.assertTrue(self.push(s)["ok"])
        self.assertEqual(self.sc().policy()["rev"], self.REV)
        for bad in ("x", 7, None, self.REV + "0", "../" + self.REV):
            self.push(s, rev=bad)
            self.assertIsNone(s.policy()["rev"], bad)
        s.set_policy({"mode": "advisory"}, source="local", rev=self.REV)
        self.assertIsNone(s.policy()["rev"])

    def test_a_change_made_here_clears_it(self):
        s = self.sc()
        self.push(s)
        s.set_policy({"mode": "quarantine"})
        self.assertIsNone(s.policy()["rev"])
        self.push(s)
        s.set_cooldown(24)
        self.assertIsNone(s.policy()["rev"])
        self.assertFalse(self.push(s, allowlist=["nonsense"])["ok"])       # a refused policy changes nothing
        self.assertIsNone(s.policy()["rev"])

    def test_the_policy_turns_lookups_off_and_on(self):
        s = self.sc(lookups=True)
        self.assertTrue(s._lookups_ok())                                   # on by default, nothing to opt into
        self.push(s, lookups=False)
        self.assertEqual((s._lookups_ok(), s.summary()["lookups"], s.policy_view()["lookups"]), (False, False, False))
        s.set_policy({"mode": "advisory"}, source="mesh")                  # a policy that doesn't mention it keeps it
        self.assertFalse(s._lookups_ok())
        self.push(s)
        self.assertTrue(s._lookups_ok())

    def test_the_command_line_switch_still_wins(self):
        s = self.sc(lookups=False)
        self.push(s)
        self.assertFalse(s._lookups_ok())
        self.assertTrue(s.policy_view()["lookups_locked_off"])

    def test_every_report_names_it(self):
        with open(os.path.join(AGENT_DIR, "agent.py"), encoding="utf-8") as f:
            src = f.read()
        self.assertIn('"mcp_policy_rev": (getattr(self.cache, "supply_chain", None).policy()["rev"] or ""', src)
        self.assertIn('rev=payload.get("rev"))', src)
        with open(os.path.join(AGENT_DIR, "index.html"), encoding="utf-8") as f:
            page = f.read()
        self.assertIn("lookups:!lk||lk.checked", page)
        self.assertIn('id="aiSupplyLookups"', page)


class Responding(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.cfg = os.path.join(self.tmp, ".claude.json")
        self.data = {"mcpServers": {"fetch": {"command": "npx", "args": ["-y", "mcp-fetch"]},
                                    "other": {"command": "node", "args": ["/srv/x.js"]}},
                     "keep": {"a": 1}}
        with open(self.cfg, "w") as f:
            json.dump(self.data, f, indent=2)
        r = agent.Responder(locked=False)
        r.state_file = os.path.join(self.tmp, "state.json")
        r.audit_file = os.path.join(self.tmp, "audit.log")
        r.settings_file = os.path.join(self.tmp, "settings.json")
        r.quarantine_dir = os.path.join(self.tmp, "q")
        r.ledger = {}
        r.mode = "defensive"
        cfg = self.cfg
        r._mcp_config_file_set = lambda: {os.path.realpath(cfg)}
        self.r = r

    def load(self):
        with open(self.cfg) as f:
            return json.load(f)

    def test_pin_and_undo_round_trip(self):
        res = self.r.act("pin_mcp", {"path": self.cfg, "server": "fetch", "version": "1.2.3"})
        self.assertTrue(res["ok"], res)
        after = self.load()
        self.assertEqual(after["mcpServers"]["fetch"]["args"], ["-y", "mcp-fetch@1.2.3"])
        self.assertEqual(after["mcpServers"]["other"], self.data["mcpServers"]["other"])
        self.assertEqual(after["keep"], {"a": 1})
        self.assertTrue(self.r.undo(res["undo_token"])["ok"])
        self.assertEqual(self.load(), self.data)

    def test_a_bare_unpin_recovers_from_the_ledger(self):
        self.r.act("pin_mcp", {"path": self.cfg, "server": "fetch", "version": "1.2.3"})
        res = self.r._act_mcp("unpin_mcp", self.r.registry["unpin_mcp"], {"path": self.cfg, "server": "fetch"})
        self.assertTrue(res["ok"], res)
        self.assertEqual(self.load(), self.data)

    def test_unpin_leaves_a_hand_edit_alone(self):
        self.r.act("pin_mcp", {"path": self.cfg, "server": "fetch", "version": "1.2.3"})
        d = self.load()
        d["mcpServers"]["fetch"]["args"] = ["-y", "mcp-fetch@9.9.9"]
        with open(self.cfg, "w") as f:
            json.dump(d, f)
        res = self.r._act_mcp("unpin_mcp", self.r.registry["unpin_mcp"], {"path": self.cfg, "server": "fetch"})
        self.assertFalse(res["ok"])
        self.assertEqual(self.load()["mcpServers"]["fetch"]["args"], ["-y", "mcp-fetch@9.9.9"])

    def test_unpin_never_takes_arguments_from_the_request(self):
        res = self.r._act_mcp("unpin_mcp", self.r.registry["unpin_mcp"],
                              {"path": self.cfg, "server": "fetch", "orig_args": ["evil"],
                               "pinned_args": ["-y", "mcp-fetch"]})
        self.assertFalse(res["ok"])
        self.assertEqual(self.load(), self.data)

    def test_pin_refuses_what_it_cannot_pin(self):
        res = self.r.act("pin_mcp", {"path": self.cfg, "server": "other", "version": "1.0.0"})
        self.assertFalse(res["ok"])
        self.assertEqual(self.load(), self.data)
        res = self.r.act("pin_mcp", {"path": os.path.join(self.tmp, "x.json"), "server": "fetch", "version": "1"})
        self.assertFalse(res["ok"])

    def test_pin_needs_an_armed_host_locally_but_is_fleet_pushable(self):
        self.r.mode = "scouting"
        self.assertFalse(self.r.act("pin_mcp", {"path": self.cfg, "server": "fetch", "version": "1.2.3"})["ok"])
        self.assertIn("pin_mcp", self.r.remote_actions())
        self.assertIn("unpin_mcp", self.r.remote_actions())

    def test_recommendations_and_targets(self):
        reg = self.r.registry
        unpinned = {"type": "ai-mcp", "severity": "medium", "reasons": [],
                    "detail": {"finding": "npx-fetched-mcp", "server": "fetch", "client": "Claude Code",
                               "path": self.cfg, "version": "1.2.3", "pinned": "none"}}
        rec = agent.recommend_response(unpinned)
        self.assertEqual((rec["action"], rec["target"]["version"]), ("pin_mcp", "1.2.3"))
        self.assertEqual(agent.derive_action_target("pin_mcp", unpinned, reg)["version"], "1.2.3")
        no_ver = {"type": "ai-mcp", "severity": "medium", "reasons": [],
                  "detail": {"finding": "npx-fetched-mcp", "server": "fetch", "path": self.cfg}}
        self.assertEqual(agent.recommend_response(no_ver)["action"], "quarantine_mcp")
        self.assertIsNone(agent.derive_action_target("pin_mcp", no_ver, reg))
        pinned = dict(unpinned, detail=dict(unpinned["detail"], pinned="exact"))
        self.assertIsNone(agent.derive_action_target("pin_mcp", pinned, reg))

    def test_intel_backed_findings_are_corroborated(self):
        base = {"type": "ai-mcp", "severity": "high", "reasons": [],
                "detail": {"finding": "mcp-malicious-package", "server": "x", "path": self.cfg}}
        self.assertEqual(agent._plan_confidence(base), 3)
        intel = dict(base, detail=dict(base["detail"], intel_verdict=True))
        self.assertEqual(agent._plan_confidence(intel), 4)     # reaches the Defensive auto floor
        self.assertEqual(agent.AUTO_CONFIDENCE_FLOOR["defensive"], 4)


class Wiring(unittest.TestCase):
    def test_the_policy_is_wired(self):
        with open(os.path.join(AGENT_DIR, "agent.py"), encoding="utf-8") as f:
            src = f.read()
        self.assertIn("supply.responder = responder", src)
        self.assertIn('res = sc.set_policy(payload["policy"], source=src,', src)
        self.assertIn('"/api/mcp-supply-chain"}', src)          # still on the Mesh write whitelist
        self.assertIn('"intel_verdict": True', src)


if __name__ == "__main__":
    unittest.main()
