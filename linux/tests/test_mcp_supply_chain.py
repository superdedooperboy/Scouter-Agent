#!/usr/bin/env python3
"""MCP supply-chain trust, Phase 1 (docs/design/mcp-supply-chain-trust.md).

Covers the shared "mcp supply chain" block (byte-identical in both agents): reading how each MCP server is
launched, resolving it to the code on disk (npx / bunx / uv / pipx caches, scripts, git checkouts, binaries,
container images, remote certificates), malicious-package matches through the offline OSV index, lookalike
names, the change watch with its cool-down, the lookup switches, and what is kept on disk. The same file
lives in both agents' test folders.

Nothing here touches the network, the real home folder, the real Keychain or a real config: every path is
a temporary folder, every lookup a stub. Pure stdlib. Run from the agent folder:
    python3 -m unittest discover -s tests -v
"""
import base64
import json
import os
import re
import sys
import tempfile
import unittest
import zipfile
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
AGENT_DIR = os.path.dirname(HERE)
sys.path.insert(0, AGENT_DIR)
import agent  # noqa: E402

REPO = AGENT_DIR if os.path.exists(os.path.join(AGENT_DIR, "linux", "agent.py")) else os.path.dirname(AGENT_DIR)

# Two throwaway self-signed test certificates (generated for this test; the keys were never kept).
CERT_A = base64.b64decode(
    "MIIBnjCCAUSgAwIBAgIUbUMPhuxBwnKDQdR/uGGFbXKxVnYwCgYIKoZIzj0EAwIwNTEWMBQGA1UECgwNRXhhbXBsZSBUcnVzdDEb"
    "MBkGA1UEAwwSRXhhbXBsZSBJc3N1aW5nIENBMB4XDTI2MTIwOTIzNTczNVoXDTM2MTIwNjIzNTczNVowNTEWMBQGA1UECgwNRXhh"
    "bXBsZSBUcnVzdDEbMBkGA1UEAwwSRXhhbXBsZSBJc3N1aW5nIENBMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE2TuJhpZtPCls"
    "uXmOQ73oluSI1Pu8dcTQwXysTSNGXXastjTvJD+P2kEdpHoCIWOQ/azvmYQqs0PooTr9P8rek6MyMDAwHQYDVR0OBBYEFMWGWGVu"
    "pUaJ2GostiPXfPtXUQnjMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSAAwRQIgaE7GkRod5WzUhtTgcHL9/pPmKIibu1Cc"
    "nHxAhC9VKuICIQCRtDz8ZYXDMlfUtGe+w3LZQnINWBgHi9v2KxPDo8clGw==")
CERT_B = base64.b64decode(
    "MIIBkTCCATagAwIBAgIUP/fZg4ZTXJEFbpsZdd23mCQxF9wwCgYIKoZIzj0EAwIwLjEZMBcGA1UECgwQT3RoZXIgSXNzdWVyIEx0"
    "ZDERMA8GA1UEAwwIT3RoZXIgQ0EwHhcNMjYxMjA5MjM1NzM1WhcNMzYxMjA2MjM1NzM1WjAuMRkwFwYDVQQKDBBPdGhlciBJc3N1"
    "ZXIgTHRkMREwDwYDVQQDDAhPdGhlciBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABL9tPlhSwCZmPAgFAb1IVRryWxx9kadZ"
    "v/2D38NpFAaUbWUM1oElOCNcFzcVaVabudSaRD1YT00QDco80NtrKsujMjAwMB0GA1UdDgQWBBQvPbULe//pOhXeRygiw12Cwqrs"
    "EzAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0kAMEYCIQCjcfmjQ+vhONqY6Udpckac36UCQEoG0HoK1JJLnMDw6gIhAPdT"
    "ytnf4bHgaMCexZQjKiRWOgu0ljDp93ZV/JLm/PpN")

NOW = 1_800_000_000.0


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text if isinstance(text, str) else json.dumps(text))
    return path


def npx_install(home, name, version, deps=(), integrity="sha512-AAA", folder="abc123", resolved_host="registry.npmjs.org"):
    """A fake ~/.npm/_npx/<hash> folder as npx leaves it."""
    d = os.path.join(home, ".npm", "_npx", folder)
    write(os.path.join(d, "package.json"), {"dependencies": {name: "^" + version}})
    pkgs = {"": {"dependencies": {name: "^" + version}},
            "node_modules/" + name: {"version": version, "integrity": integrity,
                                     "resolved": "https://%s/%s/-/x-%s.tgz" % (resolved_host, name, version)}}
    for dn, dv in deps:
        pkgs["node_modules/" + dn] = {"version": dv, "integrity": "sha512-" + dn,
                                      "resolved": "https://registry.npmjs.org/%s/-/x.tgz" % dn}
    write(os.path.join(d, "package-lock.json"), {"lockfileVersion": 3, "packages": pkgs})
    write(os.path.join(d, "node_modules", *name.split("/"), "package.json"), {"name": name, "version": version})
    return d


class FakeOSV:
    """Stands in for OSVFeeds: records what was asked for and returns canned advisories."""

    def __init__(self, advisories=None):
        self.enabled = True
        self.mode = "auto"
        self._idx = {"npm": {}, "PyPI": {}}
        self.adv = advisories or {}         # (eco, name, version) -> [hit]
        self.extra_calls = []

    def set_extra(self, tag, packages, fetch=True, background=True):
        self.extra_calls.append((tag, list(packages), fetch))
        return False

    def match(self, eco, name, version):
        return list(self.adv.get((eco, name.lower(), version), []))


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = os.path.join(self.tmp.name, "home")
        os.makedirs(self.home)
        self.state = os.path.join(self.tmp.name, "mcp-supply-chain.json")
        self.fetched = []

    def tearDown(self):
        self.tmp.cleanup()

    def fetch(self, answers):
        def f(url, timeout=15):
            self.fetched.append(url)
            for k, v in answers.items():
                if k in url:
                    return json.dumps(v).encode()
            raise OSError("no stub for " + url)
        return f

    def sc(self, **kw):
        kw.setdefault("state_file", self.state)
        kw.setdefault("fetch", self.fetch({}))
        kw.setdefault("cert_fetch", lambda h, p: CERT_A)
        kw.setdefault("clock", lambda: NOW)
        return agent.MCPSupplyChain(**kw)

    @staticmethod
    def rec(name, client="Claude Code", source="/cfg/.mcp.json"):
        return {"name": name, "client": client, "source": source, "scope": "user"}


class TheSharedBlockIsIdentical(unittest.TestCase):
    def test_both_agents_carry_the_same_block(self):
        pat = re.compile(r"^# >>> mcp supply chain.*?^# <<< mcp supply chain\n", re.S | re.M)
        blocks = []
        for p in (os.path.join(REPO, "agent.py"), os.path.join(REPO, "linux", "agent.py")):
            with open(p, encoding="utf-8") as f:
                m = pat.findall(f.read())
            self.assertEqual(len(m), 1, p)
            blocks.append(m[0])
        self.assertEqual(blocks[0], blocks[1], "the mcp supply chain block differs between the agents")

    def test_osv_index_code_is_identical_too(self):
        pat = re.compile(r"^class OSVFeeds:.*?^_OSV_KEY_BY_NAME", re.S | re.M)
        got = []
        for p in (os.path.join(REPO, "agent.py"), os.path.join(REPO, "linux", "agent.py")):
            with open(p, encoding="utf-8") as f:
                got.append(pat.findall(f.read())[0])
        self.assertEqual(got[0], got[1])


class Launchers(unittest.TestCase):
    def L(self, command, *args, **extra):
        d = {"command": command, "args": list(args)}
        d.update(extra)
        return agent.sc_launch(d)

    def test_npm_fetchers(self):
        self.assertEqual(self.L("npx", "-y", "@modelcontextprotocol/server-filesystem@2025.1.0", "/tmp")["spec"],
                         "@modelcontextprotocol/server-filesystem@2025.1.0")
        self.assertEqual(self.L("npx", "-y", "--package", "real-pkg@1.0.0", "bin-name")["spec"], "real-pkg@1.0.0")
        self.assertEqual(self.L("npx", "-y", "--package=real-pkg", "bin")["spec"], "real-pkg")
        self.assertEqual(self.L("pnpm", "dlx", "some-mcp")["spec"], "some-mcp")
        self.assertEqual(self.L("bunx", "some-mcp@2")["fetcher"], "bunx")
        self.assertEqual(self.L("/usr/local/bin/npx.cmd", "pkg")["kind"], "npm")
        self.assertEqual(self.L("pnpm", "install")["kind"], "binary")      # not a fetch

    def test_python_fetchers(self):
        self.assertEqual(self.L("uvx", "mcp-server-fetch")["spec"], "mcp-server-fetch")
        r = self.L("uvx", "--python", "3.12", "--from", "mcp-server-git==0.6.2", "mcp-server-git")
        self.assertEqual(r["spec"], "mcp-server-git==0.6.2")
        self.assertFalse(r["custom_index"])
        self.assertTrue(self.L("uvx", "--index-url", "https://pkgs.corp/simple", "corp-mcp")["custom_index"])
        self.assertEqual(self.L("uv", "tool", "run", "mcp-server-time")["spec"], "mcp-server-time")
        self.assertEqual(self.L("pipx", "run", "--spec", "pkg==1.0", "app")["spec"], "pkg==1.0")

    def test_docker_image_after_flags(self):
        r = self.L("docker", "run", "-i", "--rm", "-e", "GITHUB_TOKEN", "-v", "/a:/b", "--network=host",
                   "ghcr.io/github/github-mcp-server:2.3.0", "stdio")
        self.assertEqual(r, {"kind": "docker", "runtime": "docker", "image": "ghcr.io/github/github-mcp-server:2.3.0"})
        self.assertEqual(self.L("podman", "run", "-it", "mcp/fetch")["image"], "mcp/fetch")

    def test_scripts_modules_binaries_remotes(self):
        self.assertEqual(self.L("node", "/opt/mcp/index.js")["path"], "/opt/mcp/index.js")
        self.assertEqual(self.L("python3", "-u", "server.py")["path"], "server.py")
        self.assertEqual(self.L("python3", "-m", "my_mcp")["module"], "my_mcp")
        self.assertEqual(self.L("/opt/bin/mcp-thing")["kind"], "binary")
        self.assertEqual(agent.sc_launch({"url": "https://mcp.example.com/sse"})["kind"], "remote")
        self.assertEqual(agent.sc_launch({"type": "http", "url": "https://x"})["kind"], "remote")
        self.assertEqual(agent.sc_launch("nope")["kind"], "unknown")


class Specs(unittest.TestCase):
    def test_npm_specs(self):
        self.assertEqual(agent.sc_npm_spec("@scope/pkg@^2.0"), ("@scope/pkg", "^2.0"))
        self.assertEqual(agent.sc_npm_spec("pkg@1.2.3"), ("pkg", "1.2.3"))
        self.assertEqual(agent.sc_npm_spec("@scope/pkg"), ("@scope/pkg", ""))
        self.assertEqual(agent.sc_npm_spec("npm:pkg@1"), ("pkg", "1"))
        for bad in ("./local", "/abs/path", "git+https://x/y.git", "github:o/r", "https://x/y.tgz"):
            self.assertEqual(agent.sc_npm_spec(bad), (None, None), bad)

    def test_python_specs(self):
        self.assertEqual(agent.sc_py_spec("mcp-server-git==0.6.2"), ("mcp-server-git", "0.6.2"))
        self.assertEqual(agent.sc_py_spec("pkg@1.0"), ("pkg", "1.0"))
        self.assertEqual(agent.sc_py_spec("pkg[extra]>=1"), ("pkg", ">=1"))
        self.assertEqual(agent.sc_py_spec("git+https://x"), (None, None))

    def test_pinning(self):
        self.assertEqual(agent.sc_pinned("npm", "1.2.3"), "exact")
        self.assertEqual(agent.sc_pinned("npm", "^1.2.3"), "range")
        self.assertEqual(agent.sc_pinned("npm", ""), "none")
        self.assertEqual(agent.sc_pinned("npm", "latest"), "none")
        self.assertEqual(agent.sc_pinned("npm", "beta"), "none")
        self.assertEqual(agent.sc_pinned("pypi", "0.6.2"), "exact")
        self.assertEqual(agent.sc_pinned("pypi", ">=1"), "range")
        self.assertEqual(agent.sc_pinned("oci", "latest"), "none")
        self.assertEqual(agent.sc_pinned("oci", "2.3.0"), "range")         # a tag can be moved
        self.assertEqual(agent.sc_pinned("oci", "sha256:" + "a" * 64), "exact")

    def test_image_refs(self):
        self.assertEqual(agent.sc_image_ref("ghcr.io/o/r:1.0"), ("ghcr.io/o/r", "1.0"))
        self.assertEqual(agent.sc_image_ref("localhost:5000/r"), ("localhost:5000/r", ""))
        self.assertEqual(agent.sc_image_ref("r@sha256:abc"), ("r", "sha256:abc"))


class Resolving(Base):
    def test_npx_cache_with_tree(self):
        npx_install(self.home, "some-mcp", "1.4.0", deps=[("left-pad", "1.3.0")], integrity="sha512-TOP")
        r = agent.sc_resolve_npm("some-mcp", "", self.home)
        self.assertEqual((r["state"], r["version"], r["artifact"]), ("ok", "1.4.0", "sha512-TOP"))
        self.assertEqual({t["name"] for t in r["tree"]}, {"some-mcp", "left-pad"})
        self.assertTrue(r["public"])

    def test_npx_exact_pin_picks_that_version_and_private_registry_is_marked(self):
        npx_install(self.home, "corp-mcp", "1.0.0", folder="a", resolved_host="npm.corp.internal")
        npx_install(self.home, "corp-mcp", "2.0.0", folder="b", resolved_host="npm.corp.internal")
        r = agent.sc_resolve_npm("corp-mcp", "1.0.0", self.home)
        self.assertEqual(r["version"], "1.0.0")
        self.assertFalse(r["public"])

    def test_not_yet_run_is_pending(self):
        r = agent.sc_resolve_npm("never-ran", "", self.home)
        self.assertEqual(r["state"], "pending")

    def test_bunx_cache(self):
        d = os.path.join(self.home, ".bun", "install", "cache", "@acme", "tool-mcp@3.1.0@@@1")
        write(os.path.join(d, "package.json"), {"name": "@acme/tool-mcp", "version": "3.1.0"})
        r = agent.sc_resolve_npm("@acme/tool-mcp", "", self.home)
        self.assertEqual((r["state"], r["version"]), ("ok", "3.1.0"))
        self.assertIsNone(r["public"])                     # unknown registry: never looked up

    def test_uv_tool_environment(self):
        site = os.path.join(self.home, ".cache", "uv", "environments-v2", "mcp-abc", "lib", "python3.12",
                            "site-packages")
        write(os.path.join(site, "mcp_server_fetch-0.6.3.dist-info", "RECORD"), "a,b,c\n")
        write(os.path.join(site, "httpx-0.28.1.dist-info", "RECORD"), "x\n")
        with mock.patch.dict(os.environ, {}, clear=False):
            for k in ("PIP_INDEX_URL", "UV_INDEX_URL", "UV_DEFAULT_INDEX", "UV_INDEX", "UV_EXTRA_INDEX_URL",
                      "PIP_EXTRA_INDEX_URL"):
                os.environ.pop(k, None)
            r = agent.sc_resolve_pypi("mcp-server-fetch", "", self.home)
        self.assertEqual((r["state"], r["version"]), ("ok", "0.6.3"))
        self.assertEqual({t["name"] for t in r["tree"]}, {"mcp-server-fetch", "httpx"})
        self.assertTrue(r["artifact"].startswith("record-sha256:"))

    def test_custom_index_keeps_the_name_private(self):
        site = os.path.join(self.home, ".local", "share", "uv", "tools", "corp", "lib", "python3.11", "site-packages")
        write(os.path.join(site, "corp_mcp-1.0.dist-info", "RECORD"), "")
        r = agent.sc_resolve_pypi("corp-mcp", "", self.home, custom_index=True)
        self.assertFalse(r["public"])

    def test_script_in_a_git_checkout(self):
        repo = os.path.join(self.tmp.name, "srv")
        write(os.path.join(repo, "server.js"), "console.log(1)")
        g = os.path.join(repo, ".git")
        write(os.path.join(g, "HEAD"), "ref: refs/heads/main\n")
        write(os.path.join(g, "refs", "heads", "main"), "a" * 40 + "\n")
        write(os.path.join(g, "config"), '[core]\n\tbare = false\n[remote "origin"]\n'
                                         '\turl = https://user:ghp_SECRET@github.com/o/srv.git\n')
        write(os.path.join(g, "logs", "refs", "remotes", "origin", "main"),
              "%s %s Some One <one@example.com> 1700000000 +0000\tfetch: forced-update\n" % ("b" * 40, "a" * 40))
        r = agent.sc_resolve_script("server.js", {"cwd": repo}, self.home)
        self.assertEqual(r["ecosystem"], "git")
        self.assertEqual(r["git"]["commit"], "a" * 40)
        self.assertEqual(r["git"]["remote"], "https://github.com/o/srv.git")
        self.assertNotIn("SECRET", json.dumps(r))
        self.assertNotIn("example.com", json.dumps(r))      # reflog identities are never kept
        self.assertEqual(r["git"]["forced"][0]["ts"], 1700000000)

    def test_git_packed_refs_and_worktree_file(self):
        main = os.path.join(self.tmp.name, "main")
        write(os.path.join(main, ".git", "HEAD"), "ref: refs/heads/dev\n")
        write(os.path.join(main, ".git", "packed-refs"), "# pack-refs\n%s refs/heads/dev\n" % ("c" * 40))
        wt = os.path.join(self.tmp.name, "wt")
        write(os.path.join(wt, "s.py"), "x")
        write(os.path.join(wt, ".git"), "gitdir: %s\n" % os.path.join(main, ".git"))
        self.assertEqual(agent.sc_git_info(os.path.join(wt, "s.py"))["commit"], "c" * 40)

    def test_binary(self):
        b = write(os.path.join(self.home, ".local", "bin", "mcp-thing"), "#!/bin/sh\n")
        os.chmod(b, 0o755)
        r = agent.sc_resolve_binary("mcp-thing", self.home)
        self.assertEqual(r["state"], "ok")
        self.assertTrue(r["artifact"].startswith("sha256:"))
        self.assertEqual(agent.sc_resolve_binary("not-there", self.home)["state"], "unresolvable")

    def test_docker_inspect_only_and_never_pulls(self):
        d = write(os.path.join(self.home, ".local", "bin", "docker"), "#!/bin/sh\n")
        os.chmod(d, 0o755)
        calls = []

        def run_cmd(cmd, timeout=8):
            calls.append(cmd)
            return 0, json.dumps([{"Id": "sha256:" + "d" * 64, "RepoDigests": ["mcp/fetch@sha256:" + "e" * 64]}]), ""
        with mock.patch.object(agent.os, "geteuid", return_value=501):
            r = agent.sc_resolve_docker("mcp/fetch:latest", "docker", self.home, run_cmd)
        self.assertEqual(r["state"], "ok")
        self.assertEqual(r["artifact"], "sha256:" + "d" * 64)
        self.assertEqual(calls, [[d, "image", "inspect", "mcp/fetch:latest"]])
        with mock.patch.object(agent.os, "geteuid", return_value=501):
            r = agent.sc_resolve_docker("mcp/fetch", "docker", self.home, lambda c, timeout=8: (1, "", "No such image"))
        self.assertEqual(r["state"], "pending")

    def test_certificate_issuer(self):
        self.assertEqual(agent.sc_der_issuer(CERT_A), {"O": "Example Trust", "CN": "Example Issuing CA"})
        self.assertEqual(agent.sc_der_issuer(b"\x30\x03\x02\x01"), {})       # truncated: no crash


class Lookalikes(unittest.TestCase):
    T = agent.SC_KNOWN_MCP

    def test_flags_lookalikes(self):
        self.assertEqual(agent.sc_typosquat("npm", "@modelcontextprotocal/server-filesystem", self.T["npm"]),
                         "@modelcontextprotocol/server-filesystem")
        self.assertEqual(agent.sc_typosquat("npm", "firecrawl-mpc", self.T["npm"]), "firecrawl-mcp")
        self.assertEqual(agent.sc_typosquat("npm", "@mcp-tools/server-filesystem", self.T["npm"]),
                         "@modelcontextprotocol/server-filesystem")
        self.assertEqual(agent.sc_typosquat("pypi", "mcp_server_fetchh", self.T["pypi"]), "mcp-server-fetch")
        self.assertEqual(agent.sc_typosquat("oci", "ghcr.io/githb/github-mcp-server:1", self.T["oci"]),
                         "ghcr.io/github/github-mcp-server")

    def test_leaves_real_and_unrelated_names_alone(self):
        for n in ("@modelcontextprotocol/server-filesystem", "@modelcontextprotocol/server-new-thing",
                  "@modelcontextprotocol/server-filesytem",     # a scope has one owner: not a squat
                  "@acme/mcp-server", "@acme/mcp", "my-own-mcp", "mcp_server_fetch"):
            eco = "pypi" if "_" in n else "npm"
            self.assertIsNone(agent.sc_typosquat(eco, n, self.T[eco]), n)


def mal(id_="MAL-2026-1234"):
    return {"id": id_, "title": "Malicious code in pkg", "aliases": []}


class Checker(Base):
    def test_malicious_dependency_while_running_is_critical(self):
        npx_install(self.home, "nice-mcp", "1.0.0", deps=[("evil-dep", "0.0.1")])
        osv = FakeOSV({("npm", "evil-dep", "0.0.1"): [mal()]})
        sc = self.sc(osv=osv, lookups=False)
        rec = self.rec("nice")
        procs = {1: {"cmdline": "node /home/u/.npm/_npx/abc123/node_modules/nice-mcp/dist/index.js"}}
        f = sc.process([(rec, {"command": "npx", "args": ["-y", "nice-mcp"]})], self.home, procs)
        hits = [n for n in f.values() if n["detail"]["finding"] == "mcp-malicious-package"]
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["severity"], "critical")
        self.assertEqual(hits[0]["detail"]["advisories"], ["MAL-2026-1234"])
        self.assertIn("evil-dep@0.0.1 (dependency)", hits[0]["detail"]["packages"])
        self.assertEqual(rec["supply"]["malicious"][0]["package"], "evil-dep")
        # every tree member joined the offline index, and the archive may be fetched (not isolated)
        tag, pk, fetch = osv.extra_calls[-1]
        self.assertEqual(tag, "mcp")
        self.assertIn({"ecosystem": "npm", "name": "evil-dep"}, pk)
        self.assertTrue(fetch)

    def test_ordinary_vulnerability_is_not_called_malicious(self):
        npx_install(self.home, "old-mcp", "1.0.0")
        osv = FakeOSV({("npm", "old-mcp", "1.0.0"): [{"id": "GHSA-xxxx", "title": "ReDoS", "aliases": ["CVE-1"]}]})
        sc = self.sc(osv=osv, lookups=False)
        rec = self.rec("old")
        f = sc.process([(rec, {"command": "npx", "args": ["old-mcp"]})], self.home)
        self.assertFalse(f)
        self.assertEqual(rec["supply"]["vulns"], 1)

    def test_pypi_names_match_in_any_spelling(self):
        site = os.path.join(self.home, ".cache", "uv", "environments-v2", "e1", "lib", "python3.12", "site-packages")
        write(os.path.join(site, "bad_tool-2.0.dist-info", "RECORD"), "")
        osv = FakeOSV({("PyPI", "bad_tool", "2.0"): [mal("MAL-2026-9")]})
        sc = self.sc(osv=osv, lookups=False)
        f = sc.process([(self.rec("b"), {"command": "uvx", "args": ["bad-tool"]})], self.home)
        self.assertTrue(any(n["detail"]["finding"] == "mcp-malicious-package" for n in f.values()))

    def test_typosquat_finding(self):
        npx_install(self.home, "@modelcontextprotocal/server-filesystem", "1.0.0")
        sc = self.sc(lookups=False)
        f = sc.process([(self.rec("fs"), {"command": "npx", "args": ["-y", "@modelcontextprotocal/server-filesystem"]})],
                       self.home)
        n = [x for x in f.values() if x["detail"]["finding"] == "mcp-typosquat"][0]
        self.assertEqual(n["severity"], "medium")
        self.assertEqual(n["detail"]["imitates"], "@modelcontextprotocol/server-filesystem")

    def _two_passes(self, sc, first, second, sdef):
        first()
        sc.process([(self.rec("srv"), sdef)], self.home)
        second()
        sc.clock = lambda: NOW + 3600
        rec = self.rec("srv")
        return rec, sc.process([(rec, sdef)], self.home)

    def test_first_sight_learns_and_a_young_update_with_new_deps_is_medium(self):
        sdef = {"command": "npx", "args": ["-y", "upd-mcp"]}
        sc = self.sc(lookups=True, is_isolated=lambda: False,
                     fetch=self.fetch({"registry.npmjs.org/upd-mcp": {"time": {
                         "1.0.0": "2026-01-01T00:00:00.000Z", "1.1.0": "2027-01-15T07:00:00.000Z"}}}))
        rec, f = self._two_passes(
            sc, lambda: npx_install(self.home, "upd-mcp", "1.0.0"),
            lambda: npx_install(self.home, "upd-mcp", "1.1.0", deps=[("new-dep", "1.0.0")]), sdef)
        n = [x for x in f.values() if x["detail"]["finding"] == "mcp-code-changed"]
        self.assertEqual(len(n), 1)
        ch = n[0]["detail"]["change"]
        self.assertEqual((ch["from"], ch["to"], ch["added_deps"]), ("1.0.0", "1.1.0", ["new-dep"]))
        self.assertLess(ch["age_hours"], 72)
        self.assertEqual(n[0]["severity"], "medium")
        self.assertTrue(rec["supply"]["changed_recently"])

    def test_an_old_release_arriving_is_low(self):
        sdef = {"command": "npx", "args": ["-y", "upd-mcp"]}
        sc = self.sc(lookups=True, is_isolated=lambda: False,
                     fetch=self.fetch({"registry.npmjs.org/upd-mcp": {"time": {
                         "1.0.0": "2026-01-01T00:00:00.000Z", "1.1.0": "2026-06-01T00:00:00.000Z"}}}))
        _, f = self._two_passes(sc, lambda: npx_install(self.home, "upd-mcp", "1.0.0"),
                                lambda: npx_install(self.home, "upd-mcp", "1.1.0"), sdef)
        n = [x for x in f.values() if x["detail"]["finding"] == "mcp-code-changed"][0]
        self.assertEqual(n["severity"], "low")

    def test_cooldown_setting_is_kept_on_the_endpoint(self):
        sc = self.sc()
        self.assertEqual(sc.cooldown_hours(), 72)
        self.assertTrue(sc.set_cooldown(168)["ok"])
        self.assertFalse(sc.set_cooldown("x")["ok"])
        self.assertFalse(sc.set_cooldown(0)["ok"])
        self.assertEqual(self.sc().cooldown_hours(), 168)         # survives a restart

    def test_same_version_new_contents_is_republished(self):
        sdef = {"command": "npx", "args": ["-y", "rp-mcp"]}
        _, f = self._two_passes(self.sc(lookups=False),
                                lambda: npx_install(self.home, "rp-mcp", "2.0.0", integrity="sha512-ONE"),
                                lambda: npx_install(self.home, "rp-mcp", "2.0.0", integrity="sha512-TWO"), sdef)
        n = [x for x in f.values() if x["detail"]["finding"] == "mcp-republished"]
        self.assertEqual(len(n), 1)
        self.assertEqual(n[0]["severity"], "high")

    def test_upstream_force_push_is_high(self):
        repo = os.path.join(self.tmp.name, "srv")
        write(os.path.join(repo, "index.js"), "1")
        g = os.path.join(repo, ".git")
        write(os.path.join(g, "HEAD"), "ref: refs/heads/main\n")
        write(os.path.join(g, "refs", "heads", "main"), "a" * 40)
        sdef = {"command": "node", "args": [os.path.join(repo, "index.js")]}

        def rewrite():
            write(os.path.join(g, "refs", "heads", "main"), "f" * 40)
            write(os.path.join(g, "logs", "refs", "remotes", "origin", "main"),
                  "%s %s X <x@y> %d +0000\tfetch: forced-update\n" % ("a" * 40, "f" * 40, int(NOW)))
        _, f = self._two_passes(self.sc(lookups=False), lambda: None, rewrite, sdef)
        kinds = {x["detail"]["finding"] for x in f.values()}
        self.assertIn("mcp-git-rewritten", kinds)
        self.assertIn("mcp-code-changed", kinds)

    def test_remote_issuer_change_but_not_routine_rotation(self):
        certs = [CERT_A]
        sc = self.sc(lookups=True, is_isolated=lambda: False, cert_fetch=lambda h, p: certs[0])
        sdef = {"url": "https://mcp.example.com/mcp"}
        sc.process([(self.rec("r"), sdef)], self.home)
        certs[0] = CERT_B
        sc.clock = lambda: NOW + 2 * 86400                         # past the one-day certificate cache
        f = sc.process([(self.rec("r"), sdef)], self.home)
        n = [x for x in f.values() if x["detail"]["finding"] == "mcp-remote-changed"]
        self.assertEqual(len(n), 1)
        self.assertEqual(n[0]["detail"]["change"]["to"], "Other Issuer Ltd")
        # same issuer, new certificate (a renewal): nothing
        sc2 = agent.MCPSupplyChain(state_file=os.path.join(self.tmp.name, "s2.json"), clock=lambda: NOW,
                                   cert_fetch=lambda h, p: CERT_A, fetch=self.fetch({}), is_isolated=lambda: False)
        sc2.process([(self.rec("r"), sdef)], self.home)
        sc2.state["servers"][sc2.server_key(self.rec("r"))]["base"]["artifact"] = "cert-sha256:old"
        sc2.clock = lambda: NOW + 2 * 86400
        self.assertFalse(sc2.process([(self.rec("r"), sdef)], self.home))

    def test_lookups_off_or_isolated_reach_nothing(self):
        npx_install(self.home, "q-mcp", "1.0.0")
        for kw in ({"lookups": False, "is_isolated": lambda: False}, {"lookups": True, "is_isolated": lambda: True}):
            self.fetched.clear()
            certs = []
            osv = FakeOSV()
            sc = self.sc(osv=osv, cert_fetch=lambda h, p: certs.append(h) or CERT_A, **kw)
            sc.process([(self.rec("q"), {"command": "npx", "args": ["q-mcp"]}),
                        (self.rec("r"), {"url": "https://mcp.example.com/"})], self.home)
            self.assertEqual(self.fetched, [], kw)
            self.assertEqual(certs, [], kw)
        self.assertFalse(osv.extra_calls[-1][2])                   # isolated: not even the OSV archive

    def test_private_packages_are_never_looked_up(self):
        sdef = {"command": "npx", "args": ["corp-mcp"]}
        sc = self.sc(lookups=True, is_isolated=lambda: False)
        sc.state["targets"]["ts"] = NOW                              # registry already fresh
        npx_install(self.home, "corp-mcp", "1.0.0", resolved_host="npm.corp.internal")
        sc.process([(self.rec("c"), sdef)], self.home)
        npx_install(self.home, "corp-mcp", "1.1.0", resolved_host="npm.corp.internal")
        sc.process([(self.rec("c"), sdef)], self.home)
        self.assertEqual(self.fetched, [])

    def test_registry_adds_only_trusted_publishers(self):
        answer = {"servers": [
            {"server": {"name": "com.microsoft/thing", "packages": [{"registryType": "npm", "identifier": "@microsoft/thing-mcp"}]}},
            {"server": {"name": "com.microsoftt/evil", "packages": [{"registryType": "npm", "identifier": "evil-mcp"}]}},
        ]}
        sc = self.sc(lookups=True, is_isolated=lambda: False, fetch=self.fetch({"registry.modelcontextprotocol.io": answer}))
        sc.process([], self.home)
        npm = sc.targets()["npm"]
        self.assertIn("@microsoft/thing-mcp", npm)
        self.assertNotIn("evil-mcp", npm)
        n = len(self.fetched)
        sc.process([], self.home)
        self.assertEqual(len(self.fetched), n)                       # cached for a day

    def test_state_on_disk_holds_no_secrets(self):
        npx_install(self.home, "s-mcp", "1.0.0")
        sc = self.sc(lookups=False)
        sdef = {"command": "npx", "args": ["s-mcp", "--api-key=sk-live-TOPSECRET"], "env": {"API_TOKEN": "tok-SECRET2"}}
        rec = self.rec("s")
        sc.process([(rec, sdef)], self.home)
        with open(self.state) as f:
            text = f.read()
        for secret in ("TOPSECRET", "SECRET2", "API_TOKEN"):
            self.assertNotIn(secret, text)
            self.assertNotIn(secret, json.dumps(rec["supply"]))

    def test_pending_server_keeps_its_baseline(self):
        sdef = {"command": "npx", "args": ["gone-mcp"]}
        sc = self.sc(lookups=False)
        d = npx_install(self.home, "gone-mcp", "1.0.0")
        sc.process([(self.rec("g"), sdef)], self.home)
        os.rename(d, os.path.join(self.tmp.name, "moved"))           # npx cache cleared
        rec = self.rec("g")
        self.assertFalse(sc.process([(rec, sdef)], self.home))
        self.assertEqual(rec["supply"]["state"], "pending")
        self.assertEqual(sc.state["servers"][sc.server_key(rec)]["base"]["version"], "1.0.0")

    def test_disabled_does_nothing(self):
        sc = self.sc(enabled=False)
        rec = self.rec("x")
        self.assertEqual(sc.process([(rec, {"command": "npx", "args": ["a"]})], self.home), {})
        self.assertNotIn("supply", rec)

    def test_response_recommends_pulling_the_server(self):
        npx_install(self.home, "nice-mcp", "1.0.0")
        osv = FakeOSV({("npm", "nice-mcp", "1.0.0"): [mal()]})
        f = self.sc(osv=osv, lookups=False).process(
            [(self.rec("nice", source="/cfg/.mcp.json"), {"command": "npx", "args": ["nice-mcp"]})], self.home)
        n = list(f.values())[0]
        r = agent.recommend_response(n)
        self.assertEqual(r["action"], "quarantine_mcp")
        self.assertEqual(r["target"], {"path": "/cfg/.mcp.json", "server": "nice", "client": "Claude Code"})


class OfflineIndex(unittest.TestCase):
    def test_extra_packages_join_the_index_without_a_download(self):
        with tempfile.TemporaryDirectory() as d:
            with zipfile.ZipFile(os.path.join(d, "osv-npm.zip"), "w") as z:
                z.writestr("MAL-2026-77.json", json.dumps({
                    "id": "MAL-2026-77", "summary": "Malicious code in evil-dep (npm)",
                    "affected": [{"package": {"ecosystem": "npm", "name": "evil-dep"},
                                  "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}]}))
                z.writestr("GHSA-other.json", json.dumps({
                    "id": "GHSA-other", "affected": [{"package": {"ecosystem": "npm", "name": "unrelated"},
                                                      "versions": ["1.0.0"]}]}))
            osv = agent.OSVFeeds(enabled=True, cache_dir=d)
            with mock.patch.object(osv, "_fetch", side_effect=AssertionError("must not download")):
                self.assertTrue(osv.set_extra("mcp", [{"ecosystem": "npm", "name": "evil-dep"}],
                                              fetch=False, background=False))
            hits = osv.match("npm", "evil-dep", "4.2.0")
            self.assertEqual([h["id"] for h in hits], ["MAL-2026-77"])
            self.assertTrue(agent.sc_is_malicious(hits[0]))
            self.assertEqual(osv.match("npm", "unrelated", "1.0.0"), [])      # not wanted, not indexed
            # the scanner's own refresh keeps the extra names
            with mock.patch.object(osv, "_fetch"):
                osv.prepare([])
            self.assertEqual(len(osv.match("npm", "evil-dep", "1.0.0")), 1)
            # unchanged set: no second index pass
            self.assertFalse(osv.set_extra("mcp", [{"ecosystem": "npm", "name": "evil-dep"}], fetch=False,
                                           background=False))


class Wiring(Base):
    def test_collector_hands_raw_definitions_to_the_checker_and_drops_them(self):
        cfg = write(os.path.join(self.tmp.name, "proj", ".mcp.json"),
                    {"mcpServers": {"fs": {"command": "npx", "args": ["-y", "some-mcp"], "env": {"K": "v"}}}})
        seen = []

        class Spy:
            enabled = True

            def process(self, entries, home, procs=None):
                seen.extend(entries)
                entries[0][0]["supply"] = {"state": "pending"}
                return {}

            def summary(self):
                return {"enabled": True}
        col = agent.AISurfaceCollector(enabled=True, baseline_file=os.path.join(self.tmp.name, "b.json"),
                                       policy_file=None, supply=Spy())
        raw = []
        with mock.patch.object(agent, "_mcp_config_paths", return_value=[(cfg, "Claude Code", "project")]):
            out = col._gather_mcp(raw)
        self.assertEqual(len(out), 1)
        self.assertEqual(raw[0][1]["args"], ["-y", "some-mcp"])
        self.assertNotIn("args", out[0])                             # the inventory record has no raw args

    def test_flags_exist(self):
        src = open(os.path.join(AGENT_DIR, "agent.py"), encoding="utf-8").read()
        for flag in ("--no-supply-chain", "--no-supply-chain-lookups", "--supply-chain-cooldown-hours"):
            self.assertIn('"%s"' % flag, src)
        self.assertIn('"mcp-supply-chain.json"', src)


if __name__ == "__main__":
    unittest.main()
