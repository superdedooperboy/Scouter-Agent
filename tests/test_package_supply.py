#!/usr/bin/env python3
"""MCP supply-chain trust, Phase 5 (docs/design/mcp-supply-chain-trust.md): beyond MCPs.

Covers the package survey: global and per-user npm roots and Python sites found on disk, nested npm trees
(re-read only when a package folder changes), known-malicious packages anywhere in a tree, install and
update events with the coding agent that ran the install, the cool-down note for a fresh release, git
checkouts of tools (a rewritten upstream default branch, a changed origin), the packages installed inside
projects (npm's hidden lockfile, pnpm's store, plain node_modules, Yarn Plug'n'Play and virtual environments),
conda environments, and the privacy wall: counts in
the summary that reaches a managing server, the full inventory on this host only. The same file lives in
both agents' test folders.

Everything runs against a scratch home with fake package folders and git checkouts; there are no network
calls, no real home folder, no real Keychain and no git binary. Pure stdlib.
    python3 -m unittest discover -s tests -v
"""
import gzip
import hashlib
import json
import os
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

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
        settled = mock.patch.object(agent, "FILE_SETTLE_NS", 0)             # as if its files weren't brand new
        settled.start()
        self.addCleanup(settled.stop)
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


class Unchanged(Base):
    """When a file counts as unchanged. Found on a real Linux host before the 1.18 release."""

    def test_an_edit_that_puts_the_size_and_time_back(self):
        p = os.path.join(self.home, "index.js")
        kinds = {"hash": agent.sc_file_sha256, "survey": agent._sc_stamp,
                 "package": lambda path: agent._sc_files_stamp([("index.js", path)])}
        with mock.patch.object(agent, "FILE_SETTLE_NS", 0):                 # the change time has to show it
            for name, stamp in kinds.items():
                write(p, "run('good')")
                os.utime(p, (NOW, NOW))
                before = stamp(p)
                self.assertEqual(stamp(p), before, name)
                time.sleep(0.05)
                write(p, "run('evil')")
                os.utime(p, (NOW, NOW))
                self.assertNotEqual(stamp(p), before, name)

    def test_a_file_changed_a_moment_ago_is_read_again(self):
        """Two changes a few milliseconds apart can carry the same times, whatever the filesystem says."""
        def st(age_ns):
            t = time.time_ns() - age_ns
            return types.SimpleNamespace(st_mtime_ns=t, st_ctime_ns=t, st_size=1, st_ino=1)
        new, old = st(0), st(60 * 10 ** 9)
        self.assertNotEqual(agent.file_stamp(new), agent.file_stamp(new))
        self.assertEqual(agent.file_stamp(old), agent.file_stamp(old))

    def test_an_update_right_after_a_survey(self):
        npm_pkg(self.nvm, "tool", "1.0.0")
        sc = self.sc()
        for v in ("1.0.1", "1.0.2", "1.0.3"):
            self.survey(sc)
            npm_pkg(self.nvm, "tool", v)                                    # same size, and on Linux the same times
            self.survey(sc)
            self.assertEqual(sc.state["survey"]["roots"][self.nvm]["tops"]["tool"]["v"], v)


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

    def test_the_command_in_a_finding_names_home_as_tilde(self):
        sc = self.sc()
        self.survey(sc)
        npm_pkg(self.nvm, "fresh-pkg", "0.1.0")
        self.published(sc, "npm", "fresh-pkg", "0.1.0", hours_ago=6)
        t = sc.clock()
        npm = os.path.join(self.home, ".nvm", "versions", "node", "v22.1.0", "bin", "npm")
        hist = FakeHistory([{"pid": 12, "ppid": 1, "exe": npm, "cmdline": "%s i -g fresh-pkg --prefix %s" % (npm, self.home),
                             "ts": t - 58}])
        n = [x for x in self.survey(sc, history=hist).values() if x["detail"]["finding"] == "pkg-young-install"][0]
        self.assertEqual(n["detail"]["command"], "~/.nvm/versions/node/v22.1.0/bin/npm i -g fresh-pkg --prefix ~")
        self.assertNotIn(self.home, json.dumps(n))
        self.assertIn(self.home, sc.state["survey"]["events"][-1]["cmd"])     # the host's own record keeps it

    def test_a_long_home_path_does_not_cut_the_command(self):
        self.home = os.path.join(self.tmp.name, "h" * 160)
        self.nvm = os.path.join(self.home, ".nvm", "versions", "node", "v22.1.0", "lib", "node_modules")
        npm_pkg(self.nvm, "base-tool", "1.0.0")
        sc = self.sc()
        self.survey(sc)
        npm_pkg(self.nvm, "@scope/fresh-pkg", "0.1.0")
        self.published(sc, "npm", "@scope/fresh-pkg", "0.1.0", hours_ago=6)
        t = sc.clock()
        npm = os.path.join(self.home, ".nvm", "versions", "node", "v22.1.0", "bin", "npm")
        hist = FakeHistory([{"pid": 12, "ppid": 1, "exe": npm, "cmdline": "%s install -g @scope/fresh-pkg" % npm,
                             "ts": t - 58}])
        n = [x for x in self.survey(sc, history=hist).values() if x["detail"]["finding"] == "pkg-young-install"][0]
        self.assertEqual(n["detail"]["command"], "~/.nvm/versions/node/v22.1.0/bin/npm install -g @scope/fresh-pkg")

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
        ev = sc.state["survey"]["events"][-1]
        self.assertNotIn("young", ev)
        self.assertEqual(ev["origin"], "private")


def npm_cached(home, name, version, host="registry.npmjs.org"):
    """The index entry npm leaves in its cache after downloading one tarball."""
    url = "https://%s/%s/-/%s-%s.tgz" % (host, name, name.rsplit("/", 1)[-1], version)
    h = hashlib.sha256(("make-fetch-happen:request-cache:" + url).encode()).hexdigest()
    write(os.path.join(home, ".npm", "_cacache", "index-v5", h[:2], h[2:4], h[4:]), "x")


def pip_cached(home, name, files=(), got=(), gz=True):
    """pip's cache of one PyPI listing that names `files`, and of the files in `got`."""
    def put(url, body):
        h = hashlib.sha224(url.encode()).hexdigest()
        p = os.path.join(home, ".cache", "pip", "http-v2", *h[:5], h)
        write(p, "x")
        with open(p + ".body", "wb") as f:
            f.write(body)
    url = "https://files.pythonhosted.org/packages/ab/cd/%s"
    body = json.dumps({"name": name, "files": [{"filename": f, "url": url % f} for f in files]}).encode()
    put("https://pypi.org/simple/%s/" % name, gzip.compress(body) if gz else body)
    for f in got:
        put(url % f, b"PK")


class Origin(Base):
    """A name is sent to a public registry only when something on disk shows it came from there and nothing
    that applies to it points elsewhere (1.18 follow-up review, finding 4)."""

    def setUp(self):
        super().setUp()
        self.env = mock.patch.dict(os.environ, {}, clear=False)
        self.env.start()
        for k in list(os.environ):
            if k.lower().startswith(("npm_config", "pip_", "uv_", "pdm_", "pipenv", "yarn_", "bun_", "pnpm_")):
                del os.environ[k]
        self.proj = os.path.join(self.home, "work", "app")
        self.nm = os.path.join(self.proj, "node_modules")
        self.site = os.path.join(self.proj, ".venv", "lib", "python3.12", "site-packages")
        write(os.path.join(self.proj, "package.json"), json.dumps({"name": "app", "dependencies": {"lib": "^1"}}))
        os.makedirs(self.site)

    def tearDown(self):
        self.env.stop()
        super().tearDown()

    def lock(self, resolved, name="lib", path=None):
        write(path or os.path.join(self.nm, ".package-lock.json"), json.dumps({"lockfileVersion": 3, "packages": {
            "node_modules/" + name: {"version": "1.0.0", "resolved": resolved}}}))

    def npm(self, name="lib"):
        return agent.sc_origin("npm", name, "1.0.0", self.home, self.proj, self.nm)

    def py(self, name="lib"):
        return agent.sc_origin("pypi", name, "1.0.0", self.home, self.proj, self.site)

    def test_nothing_known_stays_here(self):
        self.assertEqual((self.npm(), self.py()), ("unknown", "unknown"))
        self.assertEqual(agent.sc_origin("conda", "x", "1", self.home), "unknown")

    def test_npm_evidence(self):
        pub = "https://registry.npmjs.org/lib/-/lib-1.0.0.tgz"
        self.lock(pub)
        self.assertEqual(self.npm(), "public")
        self.lock("https://npm.corp.example/lib/-/lib-1.0.0.tgz")
        npm_cached(self.home, "lib", "1.0.0")
        self.assertEqual(self.npm(), "unknown")                # the lock file says where this copy came from
        self.lock("file:../lib")
        self.assertEqual(self.npm(), "unknown")
        os.unlink(os.path.join(self.nm, ".package-lock.json")) if os.path.exists(
            os.path.join(self.nm, ".package-lock.json")) else None
        self.assertEqual(self.npm(), "public")                 # npm's own cache of the public answer
        self.assertEqual(agent.sc_origin("npm", "lib", "1.0.1", self.home, self.proj, self.nm), "unknown")
        write(os.path.join(self.proj, "yarn.lock"), '"@s/a@^1":\n  version "1.0.0"\n  resolved "%s#abc"\n\n'
              'lib@^1, lib@~1.0:\n  version "1.0.0"\n  resolved "https://npm.corp.example/lib.tgz"\n' %
              "https://registry.yarnpkg.com/@s/a/-/a-1.0.0.tgz")
        self.assertEqual((self.npm("@s/a"), self.npm("lib")), ("public", "unknown"))

    def test_python_evidence(self):
        pip_cached(self.home, "lib", ["lib-1.0.0-py3-none-any.whl", "lib-1.0.0.tar.gz"], ["lib-1.0.0-py3-none-any.whl"])
        self.assertEqual(self.py(), "public")
        d = os.path.join(self.site, "lib-1.0.0.dist-info")
        write(os.path.join(d, "direct_url.json"), '{"url": "file:///srv/lib"}')
        self.assertEqual(self.py(), "unknown")                 # installed from a folder
        write(os.path.join(self.proj, "uv.lock"), '[[package]]\nname = "a"\nversion = "1.0.0"\n'
              'source = { registry = "https://pypi.org/simple" }\n\n[[package]]\nname = "b"\nversion = "1.0.0"\n'
              'source = { registry = "https://idx.corp.example/simple" }\n\n[[package]]\nname = "c"\n'
              'version = "1.0.0"\nsource = { git = "https://github.com/o/c" }\n')
        self.assertEqual([self.py(n) for n in "abc"], ["public", "unknown", "unknown"])
        write(os.path.join(self.proj, "poetry.lock"), '[[package]]\nname = "d"\nversion = "1.0.0"\n\n[[package]]\n'
              'name = "e"\nversion = "1.0.0"\n\n[package.source]\ntype = "legacy"\nurl = "https://idx.corp.example"\n')
        self.assertEqual([self.py(n) for n in "de"], ["public", "unknown"])

    def test_a_package_listing_alone_proves_nothing(self):
        """Second review, finding 4: a name that exists publicly says nothing about the version installed here."""
        h = hashlib.sha256(b"make-fetch-happen:request-cache:https://registry.npmjs.org/lib").hexdigest()
        write(os.path.join(self.home, ".npm", "_cacache", "index-v5", h[:2], h[2:4], h[4:]), "x")
        write(os.path.join(self.home, ".cache", "pnpm", "metadata-v1.3", "registry.npmjs.org", "lib.json"), "{}")
        write(os.path.join(self.home, ".cache", "uv", "simple-v16", "pypi", "lib.rkyv"), "x")
        self.assertEqual((self.npm(), self.py()), ("unknown", "unknown"))
        npm_cached(self.home, "lib", "1.0.1")
        for files, got in (((), ()), (("lib-1.0.1.tar.gz",), ("lib-1.0.1.tar.gz",)),
                           (("lib-1.0.0.tar.gz",), ()),                          # listed, never downloaded
                           (("lib-1.0.0.1.tar.gz", "lib-1.0.0rc1-py3-none-any.whl", "my-lib-1.0.0.tar.gz"),) * 2,
                           (("lib-1.0.0.tar.gz.asc", "lib-1.0.0-py3-none-any.whl.metadata"),) * 2):
            pip_cached(self.home, "lib", files, got)
            self.assertEqual((self.npm(), self.py()), ("unknown", "unknown"), files)
        pip_cached(self.home, "lib", ["Lib-1.0.0.tar.gz"], ["Lib-1.0.0.tar.gz"], gz=False)
        npm_cached(self.home, "lib", "1.0.0")
        self.assertEqual((self.npm(), self.py()), ("public", "public"))

    def test_uv_downloads(self):
        uv = os.path.join(self.home, ".cache", "uv")
        for rel in ("wheels-v5/pypi/f-g/1.0.1-py3-none-any.http", "wheels-v5/pypi/f-g/1.0.0-py3-none-any.msgpack",
                    "wheels-v5/pypi/f-g/1.0.0.1-py3-none-any.http", "wheels-v5/index/abc/f-g/1.0.0-py3-none-any.http",
                    "sdists-v9/pypi/f-g/1.0.1/metadata.msgpack"):
            write(os.path.join(uv, *rel.split("/")), "x")
        self.assertEqual(self.py("F_G"), "unknown")
        write(os.path.join(uv, "wheels-v5", "pypi", "f-g", "1.0.0-py3-none-any.http"), "x")
        self.assertEqual(self.py("F_G"), "public")
        write(os.path.join(uv, "sdists-v9", "pypi", "h", "1.0.0", "revision.http"), "x")
        self.assertEqual(self.py("h"), "public")

    def test_a_uv_entry_is_read_as_one_version_or_none(self):
        """Third review, finding D: a wheel's build tag is not its version."""
        for entry, want in (("2.0-1-py3-none-any.http", "2.0"), ("2.0-1-py3-none-any", "2.0"), ("2.0-py3-none-any.rev", "2.0"),
                            ("lib-2.0-py3-none-any.whl", "2.0"), ("Lib-2.0-1a-cp312-cp312-macosx_11_0_arm64", "2.0"),
                            ("2.0-py2.py3-none-any", "2.0"), ("2.0-1-py3-none-any.msgpack", None), ("2.0", None),
                            ("2.0-py3-none", None), ("a-2.0-1-py3-none-any", None), ("lib-x-2.0-1-py3-none-any", None),
                            ("2.0-x-py3-none-any", None), ("", None), ("2.0-1-none-any-1", None)):
            self.assertEqual(agent._sc_uv_wheel_version(entry, "lib"), want, entry)
        self.assertNotEqual(agent._sc_uv_wheel_version("other-1-py3-none-any", "lib"), "1")
        self.assertIsNone(agent._sc_uv_wheel_version("2.0-1-py3-none-any", "2-0"))      # a package called "2.0"?
        write(os.path.join(self.home, ".cache", "uv", "wheels-v5", "pypi", "lib", "2.0-1-py3-none-any.http"), "x")
        self.assertEqual([agent.sc_origin("pypi", "lib", v, self.home) for v in ("1", "2.0", "2", "0")],
                         ["unknown", "public", "unknown", "unknown"])
        sc, calls = self.sc(lookups=True), []
        self.survey(sc)
        py_dist(os.path.join(self.home, ".local", "pipx", "venvs", "lib", "lib", "python3.12", "site-packages"), "lib", "1")
        sc.fetch = lambda url, timeout=15: calls.append(url) or b"{}"
        self.survey(sc)
        self.assertEqual([u for u in calls if "lib" in u], [])

    def test_an_unproven_version_is_never_asked_about(self):
        sc = self.sc(lookups=True)
        self.survey(sc)
        site = os.path.join(self.home, ".local", "pipx", "venvs", "lib", "lib", "python3.12", "site-packages")
        npm_pkg(self.nvm, "lib", "99.99.99")
        py_dist(site, "lib", "99.0")
        npm_cached(self.home, "lib", "1.0.0")
        pip_cached(self.home, "lib", ["lib-1.0.0.tar.gz", "lib-99.0.tar.gz"], ["lib-1.0.0.tar.gz"])
        calls = []
        sc.fetch = lambda url, timeout=15: calls.append(url) or b"{}"
        self.survey(sc)
        self.assertEqual([u for u in calls if "lib" in u], [])
        npm_pkg(self.nvm, "lib2", "2.0.0")                     # the same steps with proof for the version are asked
        npm_cached(self.home, "lib2", "2.0.0")
        self.survey(sc)
        self.assertTrue([u for u in calls if "lib2" in u], calls)

    def test_npm_settings_anywhere_keep_names_here(self):
        self.lock("https://registry.npmjs.org/lib/-/lib-1.0.0.tgz")
        priv = "https://npm.corp.example/"
        for rel, text in ((("work", "app", ".npmrc"), "registry=" + priv), (("work", ".npmrc"), "registry = " + priv),
                          ((".npmrc",), "registry=${CORP_REGISTRY}"), (("work", "app", ".yarnrc"), 'registry "%s"' % priv),
                          (("work", "app", ".yarnrc.yml"), "npmRegistryServer: '%s'" % priv),
                          (("work", "app", "bunfig.toml"), '[install]\nregistry = "%s"' % priv),
                          ((".config", "pnpm", "rc"), "registry=" + priv)):
            p = os.path.join(self.home, *rel)
            write(p, text + "\n")
            self.assertEqual(self.npm(), "private", rel)
            os.unlink(p)
        for k in ("npm_config_registry", "NPM_CONFIG_REGISTRY", "YARN_NPM_REGISTRY_SERVER"):
            with mock.patch.dict(os.environ, {k: priv}):
                self.assertEqual(self.npm(), "private", k)
        write(os.path.join(self.home, ".npmrc"), "registry=https://registry.npmjs.org/\n//npm.corp.example/:_authToken=x\n")
        write(os.path.join(self.proj, ".yarnrc.yml"), "plugins:\n  - spec: https://mirror.example/plugin.js\n")
        self.assertEqual(self.npm(), "public")                 # the public one written out, and a plugin's address

    def test_a_scoped_registry_covers_its_scope_only(self):
        self.lock("https://registry.npmjs.org/lib/-/lib-1.0.0.tgz")
        npm_cached(self.home, "@corp/x", "1.0.0")
        write(os.path.join(self.proj, ".npmrc"), "@corp:registry=https://npm.corp.example/\n")
        self.assertEqual((self.npm("lib"), self.npm("@corp/x")), ("public", "private"))

    def test_python_settings_anywhere_keep_names_here(self):
        pip_cached(self.home, "lib", ["lib-1.0.0.tar.gz"], ["lib-1.0.0.tar.gz"])
        idx = "https://idx.corp.example/simple"
        for rel, text in (((".config", "pip", "pip.conf"), "[global]\nindex-url = " + idx),
                          ((".config", "pip", "pip.conf"), "[global]\nextra-index-url =\n    https://pypi.org/simple\n    " + idx),
                          ((".config", "pip", "pip.conf"), "[global]\nfind-links = /srv/wheels"),
                          (("work", "app", ".venv", "pip.conf"), "[install]\nextra-index-url=" + idx),
                          (("work", "app", "requirements.txt"), "--extra-index-url %s\nlib" % idx),
                          (("work", "app", "requirements-dev.txt"), "-i " + idx),
                          (("work", "app", "uv.toml"), '[[index]]\nurl = "%s"' % idx),
                          (("work", "app", "pyproject.toml"), '[[tool.uv.index]]\nname = "corp"\nurl = "%s"' % idx),
                          (("work", "app", "pyproject.toml"), '[tool.uv]\nextra-index-url = ["%s"]' % idx),
                          (("work", "app", "pyproject.toml"), '[[tool.poetry.source]]\nname = "corp"\nurl = "%s"' % idx),
                          (("work", "app", "Pipfile"), '[[source]]\nurl = "%s"' % idx)):
            p = os.path.join(self.home, *rel)
            write(p, text + "\n")
            self.assertEqual(self.py(), "private", (rel, text))
            os.unlink(p)
        for k in ("PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL", "UV_INDEX", "UV_DEFAULT_INDEX"):
            with mock.patch.dict(os.environ, {k: ("corp=" if k == "UV_INDEX" else "") + idx}):
                self.assertEqual(self.py(), "private", k)
        write(os.path.join(self.proj, "pyproject.toml"), '[project.urls]\nHomepage = "https://corp.example"\n'
              '[[tool.uv.index]]\nurl = "https://pypi.org/simple"\n')
        write(os.path.join(self.proj, "requirements.txt"), "lib==1.0.0  # see https://corp.example/why\n")
        self.assertEqual(self.py(), "public")

    def test_install_commands_that_name_a_registry(self):
        f = agent.sc_cmd_private
        for c in ("npm i lib --registry https://npm.corp.example", "npm i --registry=https://npm.corp.example lib",
                  "npm i @c/x --@c:registry=https://npm.corp.example", "npm i lib --userconfig /tmp/npmrc"):
            self.assertTrue(f("npm", c), c)
        for c in ("pip install -i https://idx.corp.example/simple lib", "pip install --index-url=https://idx.corp.example lib",
                  "pip install lib --extra-index-url https://idx.corp.example", "pip install --find-links /srv/w lib",
                  "uv add lib --index corp=https://idx.corp.example", "pip install --no-index lib"):
            self.assertTrue(f("pypi", c), c)
        self.assertFalse(f("npm", "npm i lib --registry https://registry.npmjs.org/"))
        self.assertFalse(f("npm", "npm i -g lib"))
        self.assertFalse(f("pypi", "pip install -i https://pypi.org/simple lib"))
        self.assertFalse(f("pypi", "uv pip install lib"))

    def calls_for(self, name, cmd=None, npmrc=None, cached=True):
        """The addresses asked for after `name` appears in the project."""
        sc = self.sc(lookups=True)
        npm_pkg(self.nm, "base", "1.0.0")
        self.survey(sc)
        write(os.path.join(self.proj, "package.json"), json.dumps({"dependencies": {"base": "1", name: "1"}}))
        npm_pkg(self.nm, name, "1.0.0")
        if cached:
            npm_cached(self.home, name, "1.0.0")
        if npmrc:
            write(os.path.join(self.proj, ".npmrc"), npmrc)
        calls = []
        sc.fetch = lambda url, timeout=15: calls.append(url) or b"{}"
        hist = FakeHistory([{"pid": 5, "ppid": 1, "exe": "/usr/local/bin/npm", "cmdline": cmd, "ts": NOW - 5}] if cmd else [])
        self.survey(sc, history=hist)
        return calls, sc.state["survey"]["events"][-1]["origin"]

    def test_what_the_survey_sends(self):
        calls, origin = self.calls_for("lib")
        self.assertEqual((len(calls) > 0, origin), (True, "public"))
        self.assertTrue(all("lib" in c and "registry.npmjs.org" in c for c in calls), calls)

    def test_the_survey_sends_nothing_for_a_private_project(self):
        self.assertEqual(self.calls_for("lib", npmrc="registry=https://npm.corp.example/\n"), ([], "private"))

    def test_the_survey_sends_nothing_without_evidence(self):
        self.assertEqual(self.calls_for("corp-secret-lib", cached=False), ([], "unknown"))

    def test_the_survey_sends_nothing_after_an_install_from_another_registry(self):
        self.assertEqual(self.calls_for("lib", cmd="npm install lib --registry https://npm.corp.example"), ([], "private"))

    def test_an_mcp_server_that_names_its_own_index(self):
        f = agent.MCPSupplyChain._def_private
        self.assertTrue(f("npm", {"args": ["-y", "x"], "env": {"NPM_CONFIG_REGISTRY": "https://npm.corp.example"}}))
        self.assertTrue(f("pypi", {"args": ["--index-url", "https://idx.corp.example", "x"]}))
        self.assertFalse(f("npm", {"args": ["-y", "x"], "env": {"API_KEY": "https://npm.corp.example"}}))


class Malformed(Base):
    """One bad file must not hide the rest (1.18 follow-up review, finding 6)."""
    BAD = ["[]", "[1, 2]", '"x"', "3", "null", "true", "{", "", '{"name": ["x"], "version": {"a": 1}}',
           '{"name": "x", "version": 2}', '{"name": "\\ud800", "version": "1.0.0"}', '{"name": "a b\\u0000", "version": "1"}',
           '{"name": "ok", "version": "1.0.0", "dependencies": ["a"], "bin": 4, "scripts": "x"}', "[" * 200000]

    def test_bad_manifests_beside_a_malicious_one(self):
        osv = FakeOSV({("npm", "evil", "6.6.6"): [mal()]})
        for i, text in enumerate(self.BAD):
            write(os.path.join(self.nvm, "bad%02d" % i, "package.json"), text)
            proj = os.path.join(self.home, "src", "bad%02d" % i)
            write(os.path.join(proj, "package.json"), text)
            write(os.path.join(proj, "node_modules", "x", "package.json"), text)
            write(os.path.join(proj, "node_modules", ".package-lock.json"), text)
        npm_pkg(self.nvm, "good-tool", "1.0.0", deps=[("evil", "6.6.6")])
        good = os.path.join(self.home, "src", "zz-good")
        write(os.path.join(good, "package.json"), "{}")
        npm_pkg(os.path.join(good, "node_modules"), "evil", "6.6.6")
        out = self.survey(self.sc(osv=osv))
        where = sorted((n["detail"]["package"], bool(n["detail"]["project"])) for n in out.values()
                       if n["detail"]["finding"] == "pkg-malicious")
        self.assertEqual(where, [("evil", True), ("good-tool", False)])

    def test_malformed_nested_maps_in_a_lockfile(self):
        for packages in ("[]", '{"node_modules/a": []}', '{"node_modules/a": {"version": ["1"]}}', '{"node_modules/a": null}',
                         '{"node_modules/a": {"version": "1.0.0", "name": {}}, "node_modules/evil": {"version": "6.6.6"}}'):
            proj = os.path.join(self.home, "src", "p")
            write(os.path.join(proj, "package.json"), '{"dependencies": [1]}')
            write(os.path.join(proj, "node_modules", ".package-lock.json"), '{"packages": %s}' % packages)
            self.survey(self.sc())
        self.assertIn(("evil", "6.6.6"), agent.sc_npm_project(os.path.join(proj, "node_modules"), [100])[0])

    def test_a_reader_that_fails_is_counted_and_the_rest_goes_on(self):
        for n in ("one", "two"):
            p = os.path.join(self.home, "src", n)
            write(os.path.join(p, "package.json"), "{}")
            npm_pkg(os.path.join(p, "node_modules"), "evil", "6.6.6")
        real = agent.sc_npm_project

        def flaky(nm, budget):
            if "/one/" in nm:
                raise RuntimeError("unforeseen")
            return real(nm, budget)
        sc = self.sc(osv=FakeOSV({("npm", "evil", "6.6.6"): [mal()]}))
        with mock.patch.object(agent, "sc_npm_project", flaky):
            out = self.survey(sc)
        self.assertEqual([os.path.basename(n["detail"]["project"]) for n in out.values()], ["two"])
        self.assertEqual(sc.packages_summary()["unreadable"], 1)

    def test_registry_answers_of_the_wrong_shape(self):
        for text in self.BAD + ['{"time": [], "versions": 3}', '{"versions": {"1.0.0": []}}', '{"releases": [], "urls": {"a": 1}}',
                                '{"urls": [3, null], "info": "x"}']:
            sc = self.sc(lookups=True, fetch=lambda url, timeout=15: text.encode("utf-8", "replace"))
            for eco in ("npm", "pypi"):
                sc.pkg_meta(eco, "lib", "1.0.0", [5])

    def test_an_mcp_entry_of_the_wrong_shape(self):
        c = agent.AISurfaceCollector(enabled=True, endpoints=None)
        for sdef in ({"command": ["npx", "x"]}, {"url": 3}, {"type": [], "command": "npx", "args": "x"}, {"env": []}):
            rec = c._mcp_record("s", sdef, "Claude Code", "user", "/cfg/.mcp.json", False)
            self.assertEqual(rec["name"], "s")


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


class Projects(Base):
    """Each project's node_modules and virtual environments: every installed package checked, direct
    dependencies watched for installs."""

    def setUp(self):
        super().setUp()
        self.app = os.path.join(self.home, "src", "github.com", "acme", "app")

    def npm_project(self, path, direct, lock=None, plain=()):
        write(os.path.join(path, "package.json"), json.dumps({"name": "app", "dependencies": dict(direct)}))
        nm = os.path.join(path, "node_modules")
        os.makedirs(nm, exist_ok=True)
        if lock is not None:
            write(os.path.join(nm, ".package-lock.json"), json.dumps({"lockfileVersion": 3, "packages": lock}))
            for key, meta in [kv for kv in lock.items() if "version" in kv[1]]:
                npm_pkg(os.path.join(path, os.path.dirname(key)), key.rsplit("node_modules/", 1)[1], meta["version"])
        for name, ver, deps in plain:
            npm_pkg(nm, name, ver, deps)
        return nm

    def test_found_three_levels_down_and_directly_under_home(self):
        self.npm_project(self.app, {"left-pad": "^1"}, plain=[("left-pad", "1.3.0", ())])
        venv_site = os.path.join(self.home, "scratch", ".venv", "lib", "python3.12", "site-packages")
        write(os.path.join(self.home, "scratch", ".venv", "pyvenv.cfg"), "home = /usr/bin\n")
        py_dist(venv_site, "requests", "2.32.0")
        write(os.path.join(self.home, "Documents", "old", "package.json"), "{}")
        os.makedirs(os.path.join(self.home, "Documents", "old", "node_modules"))
        found = {os.path.relpath(p, self.home): (nm is not None, len(sites)) for p, nm, sites in agent.sc_projects(self.home)}
        self.assertEqual(found, {"src/github.com/acme/app": (True, 0), "scratch": (False, 1)})

    def test_npm_hidden_lockfile_gives_the_whole_tree(self):
        lock = {"node_modules/express": {"version": "4.19.2"},
                "node_modules/body-parser": {"version": "1.20.2"},
                "node_modules/express/node_modules/evil-dep": {"version": "0.0.1"},
                "node_modules/linked": {"link": True, "resolved": "../lib"}}
        nm = self.npm_project(self.app, {"express": "^4"}, lock=lock)
        members, tops = agent.sc_npm_project(nm, [100])
        self.assertEqual(sorted(members), [("body-parser", "1.20.2"), ("evil-dep", "0.0.1"), ("express", "4.19.2")])
        self.assertEqual(sorted(tops), ["body-parser", "express"])

    def test_a_folder_the_lockfile_misses_is_read_from_disk(self):
        nm = self.npm_project(self.app, {"express": "^4"}, lock={"node_modules/express": {"version": "4.19.2"}},
                              plain=[("sneaky", "1.0.0", [("payload", "6.6.6")])])
        members, _ = agent.sc_npm_project(nm, [100])
        self.assertIn(("sneaky", "1.0.0"), members)
        self.assertIn(("payload", "6.6.6"), members)

    def test_pnpm_store_names(self):
        nm = self.npm_project(self.app, {"react-dom": "^18"})
        for e in ("react-dom@18.2.0_react@18.2.0", "react@18.2.0", "@babel+core@7.24.0", "node_modules", "lock.yaml"):
            os.makedirs(os.path.join(nm, ".pnpm", e))
        real = npm_pkg(os.path.join(nm, ".pnpm", "react-dom@18.2.0_react@18.2.0", "node_modules"), "react-dom", "18.2.0")
        os.symlink(real, os.path.join(nm, "react-dom"))
        members, tops = agent.sc_npm_project(nm, [100])
        self.assertEqual(sorted(members), [("@babel/core", "7.24.0"), ("react", "18.2.0"), ("react-dom", "18.2.0")])
        self.assertEqual(tops, {"react-dom": ("react-dom", "18.2.0")})

    def test_a_malicious_transitive_dependency_in_a_project(self):
        lock = {"node_modules/express": {"version": "4.19.2"},
                "node_modules/evil-dep": {"version": "0.0.1"}}
        self.npm_project(self.app, {"express": "^4"}, lock=lock)
        osv = FakeOSV({("npm", "evil-dep", "0.0.1"): [mal()]})
        sc = self.sc(osv=osv)
        out = self.survey(sc)
        n = [x for x in out.values() if x["detail"]["finding"] == "pkg-malicious"]
        self.assertEqual(len(n), 1, out)
        self.assertEqual(n[0]["label"], "Known-malicious package in project app: evil-dep@0.0.1")
        self.assertEqual(n[0]["detail"]["project"], "~/src/github.com/acme/app")
        self.assertEqual(n[0]["detail"]["packages"], ["evil-dep@0.0.1 (dependency)"])
        self.assertIn({"ecosystem": "npm", "name": "evil-dep"}, osv.extra["packages"])
        inv = sc.package_inventory(self.home)["malicious"][0]
        self.assertEqual((inv["project"], inv["where"]), ("~/src/github.com/acme/app", "~/src/github.com/acme/app"))

    def test_a_malicious_package_in_a_virtualenv(self):
        site = os.path.join(self.app, ".venv", "lib", "python3.12", "site-packages")
        write(os.path.join(self.app, ".venv", "pyvenv.cfg"), "")
        write(os.path.join(self.app, "requirements.txt"), "requests==2.32.0\n")
        py_dist(site, "requests", "2.32.0")
        py_dist(site, "colorama_x", "0.4.9")
        sc = self.sc(osv=FakeOSV({("PyPI", "colorama-x", "0.4.9"): [mal()]}))
        n = [x for x in self.survey(sc).values() if x["detail"]["finding"] == "pkg-malicious"]
        self.assertEqual([x["detail"]["package"] for x in n], ["colorama-x"])
        self.assertEqual(n[0]["detail"]["packages"], ["colorama-x@0.4.9 (dependency)"])

    def test_an_agent_added_a_fresh_direct_dependency(self):
        lock = {"node_modules/express": {"version": "4.19.2"}}
        self.npm_project(self.app, {"express": "^4"}, lock=lock)
        sc = self.sc()
        self.survey(sc)                                    # learn
        lock["node_modules/fresh-pkg"] = {"version": "0.1.0"}
        lock["node_modules/its-dep"] = {"version": "1.0.0"}
        self.npm_project(self.app, {"express": "^4", "fresh-pkg": "^0.1"}, lock=lock)
        sc.state["meta"]["npm|fresh-pkg|0.1.0"] = {"published_at": "2027-01-15T06:00:00Z", "attested": None,
                                                    "publisher": None, "repo": None, "install": False}
        t = Installs._epoch("2027-01-15T08:00:00Z")
        sc.clock = lambda: t
        hist = FakeHistory([
            {"pid": 10, "ppid": 1, "exe": "/usr/local/bin/claude", "cmdline": "claude", "ts": t - 60},
            {"pid": 12, "ppid": 10, "exe": "/usr/local/bin/npm", "cmdline": "npm install fresh-pkg", "ts": t - 58}])
        out = self.survey(sc, history=hist)
        n = [x for x in out.values() if x["detail"]["finding"] == "pkg-young-install"]
        self.assertEqual([(x["detail"]["package"], x["detail"]["agent"], x["severity"]) for x in n],
                         [("fresh-pkg", "claude", "medium")])
        names = [e["name"] for e in sc.state["survey"]["events"]]
        self.assertEqual(names, ["fresh-pkg"])             # a new transitive dependency is not an event

    def test_unchanged_projects_are_not_reread(self):
        nm = self.npm_project(self.app, {"express": "^4"}, lock={"node_modules/express": {"version": "4.19.2"}})
        sc = self.sc()
        calls = []
        real = agent.sc_npm_project
        agent.sc_npm_project = lambda *a: calls.append(a) or real(*a)
        try:
            with mock.patch.object(agent, "FILE_SETTLE_NS", 0):             # as if its files weren't brand new
                self.survey(sc)
                self.assertEqual(len(calls), 1)
                calls.clear()
                self.survey(sc)
            self.assertEqual(calls, [])
            write(os.path.join(nm, ".package-lock.json"), json.dumps({"packages": {"node_modules/express": {"version": "4.19.3"}}}))
            self.survey(sc)
            self.assertEqual(len(calls), 1)
        finally:
            agent.sc_npm_project = real

    def test_saved_state_keeps_counts_not_whole_trees(self):
        lock = {"node_modules/express": {"version": "4.19.2"}}
        lock.update({"node_modules/dep%d" % i: {"version": "1.0.%d" % i} for i in range(50)})
        nm = self.npm_project(self.app, {"express": "^4"}, lock=lock)
        sc = self.sc()
        self.survey(sc)
        r = sc.state["survey"]["roots"][nm]
        self.assertEqual((r["count"], sorted(r["tops"])), (51, ["express"]))
        s = sc.packages_summary()
        self.assertEqual((s["packages"], s["projects"]), (51, 1))
        inv = {x["root"]: x for x in sc.package_inventory(self.home)["roots"]}
        self.assertEqual(inv["~/src/github.com/acme/app/node_modules"]["project"], "~/src/github.com/acme/app")

    def test_off_switch(self):
        self.npm_project(self.app, {"express": "^4"}, lock={"node_modules/express": {"version": "4.19.2"}})
        sc = self.sc(projects=False)
        self.survey(sc)
        self.assertFalse(any(r.get("project") for r in sc.state["survey"]["roots"].values()))


PNP_CJS = """#!/usr/bin/env node
/* eslint-disable */
"use strict";

const RAW_RUNTIME_STATE =
'{\\
  "__info": [\\
    "This file is automatically generated. Do not touch it, or risk",\\
    "your modifications being lost."\\
  ],\\
  "dependencyTreeRoots": [\\
    {\\
      "name": "app",\\
      "reference": "workspace:."\\
    }\\
  ],\\
  "enableTopLevelFallback": true,\\
  "fallbackExclusionList": [\\
    ["app", ["workspace:."]]\\
  ],\\
  "fallbackPool": [\\
  ],\\
  "packageRegistryData": [\\
    [null, [\\
      [null, {\\
        "packageLocation": "./",\\
        "packageDependencies": [\\
          ["express", "npm:4.19.2"],\\
          ["@types/node", "npm:20.1.0"],\\
          ["local-lib", "workspace:packages/lib"]\\
        ],\\
        "linkType": "SOFT"\\
      }]\\
    ]],\\
    ["@types/node", [\\
      ["npm:20.1.0", {\\
        "packageLocation": "../../.yarn/berry/cache/@types-node-npm-20.1.0-1.zip/node_modules/@types/node/",\\
        "packageDependencies": [\\
          ["@types/node", "npm:20.1.0"]\\
        ],\\
        "linkType": "HARD"\\
      }]\\
    ]],\\
    ["app", [\\
      ["workspace:.", {\\
        "packageLocation": "./",\\
        "packageDependencies": [\\
          ["app", "workspace:."],\\
          ["express", "npm:4.19.2"]\\
        ],\\
        "linkType": "SOFT"\\
      }]\\
    ]],\\
    ["debug", [\\
      ["npm:2.6.9", {\\
        "packageLocation": "./.yarn/cache/debug-npm-2.6.9-1.zip/node_modules/debug/",\\
        "packageDependencies": [\\
          ["debug", "npm:2.6.9"]\\
        ],\\
        "linkType": "HARD"\\
      }],\\
      ["npm:4.3.4", {\\
        "packageLocation": "./.yarn/cache/debug-npm-4.3.4-1.zip/node_modules/debug/",\\
        "packageDependencies": [\\
          ["debug", "npm:4.3.4"]\\
        ],\\
        "linkType": "HARD"\\
      }]\\
    ]],\\
    ["evil-dep", [\\
      ["virtual:abc123#npm:0.0.1", {\\
        "packageLocation": "./.yarn/__virtual__/evil-dep-virtual-abc/0/cache/evil-dep-npm-0.0.1-1.zip/node_modules/evil-dep/",\\
        "packageDependencies": [\\
          ["evil-dep", "virtual:abc123#npm:0.0.1"]\\
        ],\\
        "linkType": "HARD"\\
      }]\\
    ]],\\
    ["express", [\\
      ["npm:4.19.2", {\\
        "packageLocation": "./.yarn/cache/express-npm-4.19.2-1.zip/node_modules/express/",\\
        "packageDependencies": [\\
          ["express", "npm:4.19.2"],\\
          ["debug", "npm:2.6.9"],\\
          ["evil-dep", "virtual:abc123#npm:0.0.1"]\\
        ],\\
        "linkType": "HARD"\\
      }]\\
    ]]\\
  ]\\
}';

function $$SETUP_STATE(hydrateRuntimeState, basePath) {
  return hydrateRuntimeState(JSON.parse(RAW_RUNTIME_STATE), {basePath: basePath || __dirname});
}
"""


class YarnPnP(Base):
    """Yarn Plug'n'Play projects keep no node_modules; the resolved packages are in .pnp.cjs."""

    def setUp(self):
        super().setUp()
        self.app = os.path.join(self.home, "projects", "app")
        write(os.path.join(self.app, "package.json"), json.dumps({"name": "app", "dependencies": {"express": "^4"},
                                                                  "devDependencies": {"@types/node": "^20"}}))
        write(os.path.join(self.app, ".pnp.cjs"), PNP_CJS)

    def test_found_without_node_modules(self):
        self.assertEqual([(os.path.basename(nm), sites) for _, nm, sites in agent.sc_projects(self.home)],
                         [(".pnp.cjs", [])])

    def test_pnp_cjs_is_read_as_text(self):
        members, tops = agent.sc_npm_project(os.path.join(self.app, ".pnp.cjs"), [100])
        self.assertEqual(sorted(members), [("@types/node", "20.1.0"), ("debug", "2.6.9"), ("debug", "4.3.4"),
                                           ("evil-dep", "0.0.1"), ("express", "4.19.2")])
        self.assertEqual(tops, {"express": ("express", "4.19.2"), "@types/node": ("@types/node", "20.1.0")})

    def test_pnp_data_json(self):
        write(os.path.join(self.app, ".pnp.data.json"), json.dumps({"packageRegistryData": [
            [None, [[None, {"packageDependencies": [["express", "npm:4.19.2"]]}]]],
            ["express", [["npm:4.19.2", {}]]], ["qs", [["npm:6.11.0", {}], ["npm:6.12.1", {}]]]]}))
        members, tops = agent.sc_npm_project(os.path.join(self.app, ".pnp.data.json"), [100])
        self.assertEqual(sorted(members), [("express", "4.19.2"), ("qs", "6.11.0"), ("qs", "6.12.1")])
        self.assertEqual(tops, {"express": ("express", "4.19.2")})

    def test_a_malicious_package_in_a_pnp_project(self):
        sc = self.sc(osv=FakeOSV({("npm", "evil-dep", "0.0.1"): [mal()]}))
        out = self.survey(sc)
        n = [x for x in out.values() if x["detail"]["finding"] == "pkg-malicious"]
        self.assertEqual([x["label"] for x in n], ["Known-malicious package in project app: evil-dep@0.0.1"])
        r = sc.state["survey"]["roots"][os.path.join(self.app, ".pnp.cjs")]
        self.assertEqual((r["count"], sorted(r["tops"])), (5, ["@types/node", "express"]))


class Conda(Base):
    """Conda environments: conda's own packages inventoried and watched; what pip put there is checked
    against PyPI advisories."""

    def setUp(self):
        super().setUp()
        self.base = os.path.join(self.home, "miniconda3")
        self.env = os.path.join(self.base, "envs", "ml")
        for env, pkgs in ((self.base, [("python", "3.12.4", "h1_0"), ("conda", "24.5.0", "py312_0")]),
                          (self.env, [("python", "3.11.9", "h2_0"), ("numpy", "1.26.4", "py311h1_0"),
                                      ("pyyaml", "6.0.1", "py311h2_0"), ("libcxx-devel", "17.0.6", "h3_1")])):
            for n, v, b in pkgs:
                write(os.path.join(env, "conda-meta", "%s-%s-%s.json" % (n, v, b)), "{}")
        write(os.path.join(self.env, "conda-meta", "history"),
              "==> 2026-12-01 10:00:00 <==\n# cmd: conda create -n ml python=3.11\n# update specs: ['python=3.11']\n"
              "==> 2026-12-02 10:00:00 <==\n# cmd: conda install numpy pyyaml\n# update specs: [\"numpy\", \"conda-forge::pyyaml\"]\n"
              "==> 2026-12-03 10:00:00 <==\n# remove specs: ['pyyaml']\n")
        self.site = os.path.join(self.env, "lib", "python3.11", "site-packages")
        for di, inst in (("numpy-1.26.4", "conda"), ("PyYAML-6.0.1", None), ("requests-2.32.0", "pip"),
                         ("colorama_x-0.4.9", "pip")):
            os.makedirs(os.path.join(self.site, di + ".dist-info"))
            if inst:
                write(os.path.join(self.site, di + ".dist-info", "INSTALLER"), inst + "\n")
        other = os.path.join(self.tmp.name, "elsewhere", "conda-env")
        write(os.path.join(other, "conda-meta", "zlib-1.3-h0.json"), "{}")
        write(os.path.join(self.home, ".conda", "environments.txt"), "%s\n%s\n" % (self.env, other))

    def test_environments_found(self):
        self.assertEqual(agent.sc_conda_envs(self.home, system=False), [self.base, self.env])

    def test_packages_requests_and_pip_dists(self):
        self.assertEqual(agent.sc_conda_packages(self.env), {"python": "3.11.9", "numpy": "1.26.4", "pyyaml": "6.0.1",
                                                            "libcxx-devel": "17.0.6"})
        self.assertEqual(agent.sc_conda_requested(self.env), {"python", "numpy"})
        self.assertEqual(agent.sc_conda_pip_dists(self.site, agent.sc_conda_packages(self.env)),
                         {"requests": "2.32.0", "colorama-x": "0.4.9"})

    def test_only_pip_installs_are_matched_against_pypi(self):
        table = {("PyPI", "colorama-x", "0.4.9"): [mal()], ("PyPI", "numpy", "1.26.4"): [mal("MAL-2026-9999")]}
        sc = self.sc(osv=FakeOSV(table))
        n = [x for x in self.survey(sc).values() if x["detail"]["finding"] == "pkg-malicious"]
        self.assertEqual([x["label"] for x in n], ["Known-malicious package in conda environment ml: colorama-x@0.4.9"])

    def test_summary_counts_environments_apart_from_projects(self):
        sc = self.sc()
        self.survey(sc)
        s = sc.packages_summary()
        self.assertEqual((s["conda_envs"], s["projects"]), (2, 0))
        kinds = {x["root"]: x["kind"] for x in sc.package_inventory(self.home)["roots"]}
        self.assertEqual(kinds["~/miniconda3/envs/ml/conda-meta"], "conda")

    def test_an_agent_ran_conda_install(self):
        self.assertEqual(agent.sc_install_cmd("conda install -c conda-forge -n ml conda-forge::scipy=1.13 'pandas>=2'"),
                         ("conda", ["scipy", "pandas"]))
        sc = self.sc()
        self.survey(sc)
        write(os.path.join(self.env, "conda-meta", "scipy-1.13.1-py311h4_0.json"), "{}")
        with open(os.path.join(self.env, "conda-meta", "history"), "a") as f:
            f.write("==> 2026-12-04 10:00:00 <==\n# update specs: ['scipy']\n")
        t = sc.clock()
        hist = FakeHistory([
            {"pid": 10, "ppid": 1, "exe": "/usr/local/bin/claude", "cmdline": "claude", "ts": t - 60},
            {"pid": 12, "ppid": 10, "exe": "/opt/conda/bin/conda", "cmdline": "conda install -y scipy", "ts": t - 58}])
        self.survey(sc, history=hist)
        ev = sc.state["survey"]["events"][-1]
        self.assertEqual((ev["ecosystem"], ev["name"], ev["kind"], ev["by"], ev.get("young", False)),
                         ("conda", "scipy", "added", "claude", False))


class Hardening(Base):
    """Files the survey reads sit in folders other software writes (projects, cloned repositories, Homebrew's
    prefix): a FIFO or device where a file is expected is skipped, and the text parsers stay linear."""

    @staticmethod
    def finishes(fn, seconds=5):
        import threading
        out = []
        t = threading.Thread(target=lambda: out.append(fn()), daemon=True)
        t.start()
        t.join(seconds)
        return out

    def unblock(self, fifo):
        try:
            os.close(os.open(fifo, os.O_WRONLY | os.O_NONBLOCK))
        except OSError:
            pass

    def test_fifo_and_device_are_skipped_by_every_reader(self):
        d = os.path.join(self.tmp.name, "f")
        os.makedirs(d)
        fifo = os.path.join(d, "package.json")
        os.mkfifo(fifo)
        try:
            for fn in (lambda: agent._sc_json(fifo), lambda: agent._sc_read(fifo),
                       lambda: agent.sc_file_sha256(fifo), lambda: agent._sc_json("/dev/zero"),
                       lambda: agent._sc_read("/dev/zero", 4096)):
                self.assertEqual(self.finishes(fn), [None])
        finally:
            self.unblock(fifo)

    def test_a_fifo_in_a_project_does_not_stall_the_survey(self):
        app = os.path.join(self.home, "src", "app")
        os.makedirs(os.path.join(app, "node_modules"))
        os.mkfifo(os.path.join(app, "package.json"))
        os.mkfifo(os.path.join(app, "node_modules", ".package-lock.json"))
        g = git_repo(os.path.join(self.home, "src", "tool"))
        os.remove(os.path.join(g, "logs", "refs", "remotes", "origin", "main"))
        os.mkfifo(os.path.join(g, "logs", "refs", "remotes", "origin", "main"))
        sc = self.sc()
        try:
            self.assertEqual(len(self.finishes(lambda: self.survey(sc), 10)), 1)
        finally:
            for f in (os.path.join(app, "package.json"), os.path.join(app, "node_modules", ".package-lock.json"),
                      os.path.join(g, "logs", "refs", "remotes", "origin", "main")):
                self.unblock(f)

    def test_crafted_pnp_file_parses_in_linear_time(self):
        import time
        app = os.path.join(self.tmp.name, "app")
        write(os.path.join(app, ".pnp.cjs"), "packageRegistryData" + "[null, [[null, {" * 60000)
        t0 = time.time()
        agent.sc_yarn_pnp(os.path.join(app, ".pnp.cjs"))
        self.assertLess(time.time() - t0, 2.0)

    def test_crafted_pyproject_parses_in_linear_time(self):
        import time
        write(os.path.join(self.tmp.name, "py", "pyproject.toml"), "[project]\n" + "a = [\n" * 150000)
        t0 = time.time()
        agent.sc_py_direct(os.path.join(self.tmp.name, "py"))
        self.assertLess(time.time() - t0, 2.0)

    def test_pyproject_arrays_with_comments_and_brackets(self):
        write(os.path.join(self.tmp.name, "py", "pyproject.toml"),
              '[project]\ndependencies = [  # runtime\n  "rich[jupyter]>=13",  # [not a bracket]\n  "httpx",\n]\n'
              'keywords = ["requests"]\n[dependency-groups]\ndev = ["pytest"]\n')
        self.assertEqual(agent.sc_py_direct(os.path.join(self.tmp.name, "py")), {"rich", "httpx", "pytest"})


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
