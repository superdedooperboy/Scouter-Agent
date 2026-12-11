#!/usr/bin/env python3
"""MCP supply-chain trust, Phase 5 (docs/design/mcp-supply-chain-trust.md): beyond MCPs.

Covers the package survey: global and per-user npm roots and Python sites found on disk, nested npm trees
(re-read only when a package folder changes), known-malicious packages anywhere in a tree, install and
update events with the coding agent that ran the install, the cool-down note for a fresh release, git
checkouts of tools (a rewritten upstream default branch, a changed origin), and the privacy wall: counts in
the summary that reaches a managing server, the full inventory on this host only. The same file lives in
both agents' test folders.

Everything runs against a scratch home with fake package folders and git checkouts; there are no network
calls, no real home folder, no real Keychain and no git binary. Pure stdlib.
    python3 -m unittest discover -s tests -v
"""
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
AGENT_DIR = os.path.dirname(HERE)
sys.path.insert(0, AGENT_DIR)
import agent  # noqa: E402

NOW = 1_800_000_000.0
C1, C2 = "1" * 40, "2" * 40


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)


def npm_pkg(root, name, version, deps=()):
    d = os.path.join(root, *name.split("/"))
    write(os.path.join(d, "package.json"), json.dumps({"name": name, "version": version}))
    for dn, dv in deps:
        write(os.path.join(d, "node_modules", *dn.split("/"), "package.json"), json.dumps({"name": dn, "version": dv}))
    return d


def py_dist(site, name, version):
    os.makedirs(os.path.join(site, "%s-%s.dist-info" % (name, version)), exist_ok=True)


def git_repo(path, remote="https://github.com/org/tool.git", commit=C1, default="main"):
    g = os.path.join(path, ".git")
    write(os.path.join(g, "HEAD"), "ref: refs/heads/%s\n" % default)
    write(os.path.join(g, "refs", "heads", default), commit + "\n")
    write(os.path.join(g, "refs", "remotes", "origin", "HEAD"), "ref: refs/remotes/origin/%s\n" % default)
    write(os.path.join(g, "config"), '[remote "origin"]\n\turl = %s\n' % remote)
    write(os.path.join(g, "logs", "refs", "remotes", "origin", default), "")
    return g


def force_push(g, branch, ts, old=C1, new=C2):
    with open(os.path.join(g, "logs", "refs", "remotes", "origin", branch), "a") as f:
        f.write("%s %s Dev <d@x> %d +0000\tfetch: forced-update\n" % (old, new, ts))


class FakeOSV:
    enabled = True

    def __init__(self, table=None):
        self.table = table or {}
        self.extra = {}
        self._idx = {"npm": {}, "PyPI": {}}

    def set_extra(self, tag, packages, fetch=True, background=True):
        self.extra[tag] = packages
        return False

    def match(self, eco, name, version):
        return self.table.get((eco, name, version), [])


class FakeHistory:
    def __init__(self, rows):
        self.rows = rows

    def recent_execs(self, since, limit=5000):
        return [r for r in self.rows if r["ts"] >= since]


def mal(i="MAL-2026-0042"):
    return {"id": i, "aliases": [], "title": "Malicious code in package"}


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = os.path.join(self.tmp.name, "home")
        os.makedirs(self.home)
        self.nvm = os.path.join(self.home, ".nvm", "versions", "node", "v22.1.0", "lib", "node_modules")
        os.makedirs(self.nvm)
        self.t = [NOW]

    def tearDown(self):
        self.tmp.cleanup()

    def sc(self, **kw):
        kw.setdefault("state_file", os.path.join(self.tmp.name, "state.json"))
        kw.setdefault("fetch", lambda url, timeout=15: (_ for _ in ()).throw(OSError("offline")))
        kw.setdefault("cert_fetch", lambda h, p: b"")
        kw.setdefault("clock", lambda: self.t[0])
        kw.setdefault("lookups", False)
        return agent.MCPSupplyChain(**kw)

    def survey(self, sc, procs=None, history=None):
        return sc.survey(self.home, procs or {}, history, git_roots=(), system=False)

    @staticmethod
    def kinds(out):
        return sorted(n["detail"]["finding"] for n in out.values())


class Discovery(Base):
    def test_roots_and_trees(self):
        npm_pkg(self.nvm, "@scope/tool", "1.0.0", deps=[("left-pad", "1.3.0"), ("@x/y", "2.0.0")])
        site = os.path.join(self.home, ".local", "pipx", "venvs", "httpie", "lib", "python3.12", "site-packages")
        py_dist(site, "httpie", "3.2.2")
        py_dist(site, "requests", "2.31.0")
        roots = dict(agent.sc_npm_roots(self.home, system=False))
        self.assertIn(self.nvm, roots)
        self.assertIn((site, "httpie"), agent.sc_py_roots(self.home, system=False))
        self.assertEqual(agent.sc_py_dists(site), {"httpie": "3.2.2", "requests": "2.31.0"})
        tree = agent.sc_npm_tree(os.path.join(self.nvm, "@scope", "tool"), [100])
        self.assertEqual(sorted(map(tuple, tree)), [("@x/y", "2.0.0"), ("left-pad", "1.3.0")])

    def test_a_tree_is_reread_only_when_its_folder_changes(self):
        d = npm_pkg(self.nvm, "tool", "1.0.0", deps=[("dep", "1.0.0")])
        sc = self.sc()
        self.survey(sc)
        root = sc.state["survey"]["roots"][self.nvm]["tops"]["tool"]
        self.assertEqual(root["tree"], [["dep", "1.0.0"]])
        # a changed dependency without a changed stamp is not re-read (the cache holds)
        write(os.path.join(d, "node_modules", "dep", "package.json"), json.dumps({"name": "dep", "version": "9"}))
        self.survey(sc)
        self.assertEqual(sc.state["survey"]["roots"][self.nvm]["tops"]["tool"]["tree"], [["dep", "1.0.0"]])
        os.utime(os.path.join(d, "package.json"), (NOW + 5, NOW + 5))
        self.survey(sc)
        self.assertEqual(sc.state["survey"]["roots"][self.nvm]["tops"]["tool"]["tree"], [["dep", "9"]])

    def test_install_commands(self):
        self.assertEqual(agent.sc_install_cmd("npm install -g @scope/tool@1.2 left-pad"),
                         ("npm", ["@scope/tool", "left-pad"]))
        self.assertEqual(agent.sc_install_cmd("/usr/bin/python3 -m pip install --user Requests==2.0 -r req.txt"),
                         ("pypi", ["requests"]))
        self.assertEqual(agent.sc_install_cmd("uv tool install ruff"), ("pypi", ["ruff"]))
        self.assertEqual(agent.sc_install_cmd("npm update -g"), ("npm", []))
        self.assertIsNone(agent.sc_install_cmd("npm run build"))
        self.assertIsNone(agent.sc_install_cmd("pip list"))


class Malicious(Base):
    def test_a_malicious_dependency_in_a_global_tool(self):
        npm_pkg(self.nvm, "tool", "1.0.0", deps=[("evil-dep", "0.0.1")])
        osv = FakeOSV({("npm", "evil-dep", "0.0.1"): [mal()]})
        sc = self.sc(osv=osv)
        out = self.survey(sc)
        hits = [n for n in out.values() if n["detail"]["finding"] == "pkg-malicious"]
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["type"], "ai-package")
        self.assertEqual(hits[0]["severity"], "high")
        self.assertEqual(hits[0]["detail"]["packages"], ["evil-dep@0.0.1 (dependency)"])
        self.assertTrue(hits[0]["detail"]["root"].startswith("~/.nvm/"))
        self.assertIn({"ecosystem": "npm", "name": "evil-dep"}, osv.extra["packages"])

    def test_running_is_critical(self):
        d = npm_pkg(self.nvm, "evil", "6.6.6")
        sc = self.sc(osv=FakeOSV({("npm", "evil", "6.6.6"): [mal()]}))
        out = self.survey(sc, procs={77: {"cmdline": "node " + os.path.join(d, "bin", "x.js"), "ppid": 1}})
        n = [x for x in out.values() if x["detail"]["finding"] == "pkg-malicious"][0]
        self.assertEqual((n["severity"], n["detail"]["pids"]), ("critical", [77]))

    def test_python_names_match_in_any_spelling(self):
        site = os.path.join(self.home, ".local", "lib", "python3.12", "site-packages")
        py_dist(site, "Evil_Pkg", "1.0")
        sc = self.sc(osv=FakeOSV({("PyPI", "evil-pkg", "1.0"): [mal()]}))
        self.assertEqual(self.kinds(self.survey(sc)), ["pkg-malicious"])

    def test_ordinary_vulnerabilities_are_not_called_malicious(self):
        npm_pkg(self.nvm, "old", "1.0.0")
        sc = self.sc(osv=FakeOSV({("npm", "old", "1.0.0"): [{"id": "GHSA-1", "aliases": ["CVE-1"], "title": "ReDoS"}]}))
        self.assertEqual(self.survey(sc), {})


class Installs(Base):
    def setUp(self):
        super().setUp()
        npm_pkg(self.nvm, "base-tool", "1.0.0")

    def published(self, sc, eco, name, ver, hours_ago):
        sc.state["meta"]["%s|%s|%s" % (eco, name, ver)] = {
            "published_at": "2027-01-15T08:00:00Z", "attested": None, "publisher": None, "repo": None, "install": False}
        sc.clock = lambda: agent._sc_age_hours("2027-01-15T08:00:00Z", 0) * 0 + self._epoch("2027-01-15T08:00:00Z") + hours_ago * 3600

    @staticmethod
    def _epoch(iso):
        import calendar
        import time
        return calendar.timegm(time.strptime(iso, "%Y-%m-%dT%H:%M:%SZ"))

    def test_first_sight_is_learned_quietly(self):
        sc = self.sc()
        self.survey(sc)
        self.assertEqual(sc.state["survey"]["events"], [])

    def test_an_agent_installed_a_fresh_release(self):
        sc = self.sc()
        self.survey(sc)                                   # learn
        npm_pkg(self.nvm, "fresh-pkg", "0.1.0")
        self.published(sc, "npm", "fresh-pkg", "0.1.0", hours_ago=6)
        t = sc.clock()
        hist = FakeHistory([
            {"pid": 10, "ppid": 1, "exe": "/usr/local/bin/claude", "cmdline": "claude --print", "ts": t - 60},
            {"pid": 11, "ppid": 10, "exe": "/bin/zsh", "cmdline": "zsh -c npm i -g fresh-pkg", "ts": t - 59},
            {"pid": 12, "ppid": 11, "exe": "/usr/local/bin/npm", "cmdline": "npm i -g fresh-pkg", "ts": t - 58}])
        out = self.survey(sc, history=hist)
        n = [x for x in out.values() if x["detail"]["finding"] == "pkg-young-install"]
        self.assertEqual(len(n), 1, out)
        self.assertEqual((n[0]["severity"], n[0]["detail"]["agent"], n[0]["detail"]["age_hours"]),
                         ("medium", "claude", 6.0))
        self.assertIn("Coding agent (claude) installed", n[0]["label"])
        ev = sc.state["survey"]["events"][-1]
        self.assertEqual((ev["kind"], ev["name"], ev["by"]), ("added", "fresh-pkg", "claude"))

    def test_a_fresh_release_installed_by_hand_is_a_low_note(self):
        sc = self.sc()
        self.survey(sc)
        npm_pkg(self.nvm, "base-tool", "1.1.0")
        self.published(sc, "npm", "base-tool", "1.1.0", hours_ago=10)
        out = self.survey(sc)
        n = [x for x in out.values() if x["detail"]["finding"] == "pkg-young-install"][0]
        self.assertEqual((n["severity"], n["detail"]["from"], n["detail"]["agent"]), ("low", "1.0.0", None))

    def test_an_old_release_is_recorded_without_a_finding(self):
        sc = self.sc()
        self.survey(sc)
        npm_pkg(self.nvm, "base-tool", "1.1.0")
        self.published(sc, "npm", "base-tool", "1.1.0", hours_ago=500)
        self.assertEqual(self.survey(sc), {})
        self.assertEqual(sc.state["survey"]["events"][-1]["young"], False)

    def test_a_private_registry_is_never_looked_up(self):
        write(os.path.join(self.home, ".npmrc"), "registry=https://npm.corp.example/\n")
        sc = self.sc(lookups=True)
        self.survey(sc)
        npm_pkg(self.nvm, "internal-tool", "1.0.0")
        calls = []
        sc.fetch = lambda url, timeout=15: calls.append(url) or b"{}"
        self.survey(sc)
        self.assertEqual(calls, [])
        self.assertNotIn("young", sc.state["survey"]["events"][-1])


class GitTools(Base):
    def setUp(self):
        super().setUp()
        self.repo = os.path.join(self.home, "tools", "tool")
        self.g = git_repo(self.repo)

    def test_discovery(self):
        git_repo(os.path.join(self.home, "src", "org", "nested"))
        found = agent.sc_git_repos(self.home, ())
        self.assertEqual(sorted(os.path.relpath(p, self.home) for p in found), ["src/org/nested", "tools/tool"])
        self.assertEqual(agent.sc_git_default(self.repo), "main")

    def test_a_rewritten_default_branch(self):
        sc = self.sc()
        self.survey(sc)
        force_push(self.g, "main", int(NOW) - 10)
        out = self.survey(sc, procs={5: {"cmdline": "python3 " + self.repo + "/run.py", "ppid": 1}})
        n = [x for x in out.values() if x["detail"]["finding"] == "git-tool-rewritten"]
        self.assertEqual(len(n), 1)
        self.assertEqual((n[0]["severity"], n[0]["detail"]["path"], n[0]["detail"]["running"]),
                         ("high", "~/tools/tool", True))

    def test_a_rewritten_feature_branch_is_ignored(self):
        sc = self.sc()
        self.survey(sc)
        write(os.path.join(self.g, "logs", "refs", "remotes", "origin", "feature"), "")
        force_push(self.g, "feature", int(NOW) - 10)
        self.assertEqual(self.survey(sc), {})

    def test_a_changed_origin(self):
        sc = self.sc()
        self.survey(sc)
        write(os.path.join(self.g, "config"), '[remote "origin"]\n\turl = git@github.com:other/tool.git\n')
        self.assertEqual(self.kinds(self.survey(sc)), ["git-tool-remote-changed"])
        # the same repository over another transport is not a change
        write(os.path.join(self.g, "config"), '[remote "origin"]\n\turl = https://github.com/other/tool\n')
        self.survey(sc)
        self.assertEqual(sum(1 for c in sc.state["survey"]["repos"][self.repo]["changes"] if c["kind"] == "remote"), 1)

    def test_a_new_commit_is_recorded_without_a_finding(self):
        sc = self.sc()
        self.survey(sc)
        write(os.path.join(self.g, "refs", "heads", "main"), C2 + "\n")
        self.assertEqual(self.survey(sc), {})
        self.assertEqual(sc.state["survey"]["repos"][self.repo]["changes"][-1]["kind"], "commit")


class Privacy(Base):
    def test_summary_is_counts_and_inventory_stays_local(self):
        npm_pkg(self.nvm, "tool", "1.0.0", deps=[("dep", "1.0.0")])
        git_repo(os.path.join(self.home, "tools", "secret-project"), remote="https://git.corp.example/team/secret.git")
        sc = self.sc()
        sc.survey(self.home, {}, None, git_roots=(), system=False)
        summary = sc.packages_summary()
        self.assertEqual((summary["packages"], summary["repos"], summary["npm_roots"]), (2, 1, 1))
        self.assertNotIn("secret", json.dumps(summary))
        inv = sc.package_inventory(self.home)
        self.assertEqual(inv["repos"][0]["path"], "~/tools/secret-project")
        self.assertNotIn(self.home, json.dumps(inv))

    def test_the_inventory_endpoint_is_not_relayed(self):
        with open(os.path.join(AGENT_DIR, "agent.py"), encoding="utf-8") as f:
            src = f.read()
        start = src.index("class MeshReporter")
        whitelists = src[start:start + 200000]
        self.assertNotIn("/api/package-supply", whitelists[:whitelists.index("def ")])
        self.assertIn('elif path == "/api/package-supply":', src)

    def test_off_switch(self):
        npm_pkg(self.nvm, "evil", "6.6.6")
        sc = self.sc(osv=FakeOSV({("npm", "evil", "6.6.6"): [mal()]}), packages=False)
        self.assertEqual(self.survey(sc), {})
        self.assertEqual(sc.packages_summary(), {"enabled": False})


if __name__ == "__main__":
    unittest.main()
