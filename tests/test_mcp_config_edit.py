#!/usr/bin/env python3
"""Editing one MCP server in a config that belongs to a user and its client (1.18 follow-up review,
findings 1 and 3).

Covers: a client's edit made while Scouter edits is kept, or the edit is refused as a conflict; owner, group
and mode survive, also when the agent is root; the staged file's name can't be guessed; a failed write leaves
the config and the undo ledger as they were; links and hard links that someone else could have made are
refused; the same server name in two projects and at the top level is told apart by quarantine, restore, pin
and unpin, and refused when the request doesn't say which; a fleet reference resolves on this host only; the
saved definition (which can hold tokens) never leaves the ledger file. The same file lives in both agents'
test folders.

Nothing here touches the real home folder, the real Keychain or a real config. Pure stdlib.
    python3 -m unittest discover -s tests -v
"""
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
AGENT_DIR = os.path.dirname(HERE)
sys.path.insert(0, AGENT_DIR)
import agent  # noqa: E402

TOKEN = "tok-dummy-5f1c9a"
JS_ENGINE = next((p for p in ("/System/Library/Frameworks/JavaScriptCore.framework/Versions/Current/Helpers/jsc",
                              shutil.which("node")) if p and os.path.exists(p)), None)


def fetch(pkg="mcp-fetch"):
    return {"command": "npx", "args": ["-y", pkg], "env": {"API_TOKEN": TOKEN}}


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = os.path.realpath(self.tmp.name)
        self.cfg = os.path.join(self.dir, ".claude.json")
        self.ref_key = mock.patch.object(agent, "MCP_REF_KEY_FILE", os.path.join(self.dir, "mcp-ref.key"))
        self.ref_key.start()
        self.paths = [self.cfg]
        self.p = mock.patch.object(agent, "_mcp_config_paths", lambda: [(p, "Claude Code", "user") for p in self.paths])
        self.p.start()
        self.r = self.responder()

    def tearDown(self):
        self.p.stop()
        self.ref_key.stop()
        self.tmp.cleanup()

    def responder(self):
        r = agent.Responder(locked=False)
        r.state_file = os.path.join(self.dir, "state.json")
        r.audit_file = os.path.join(self.dir, "audit.log")
        r.settings_file = os.path.join(self.dir, "settings.json")
        r.quarantine_dir = os.path.join(self.dir, "q")
        r.ledger, r.mode = {}, "defensive"
        return r

    def save(self, data, path=None, **kw):
        with open(path or self.cfg, "w", encoding="utf-8") as f:
            json.dump(data, f, **dict({"indent": 2}, **kw))

    def load(self):
        with open(self.cfg, encoding="utf-8") as f:
            return json.load(f)

    def raw(self, path=None):
        with open(path or self.cfg, "rb") as f:
            return f.read()

    def run_action(self, action, target):
        """As execute_remote and undo() do it: the undo actions are not offered as actions of their own."""
        return self.r._dispatch(action, self.r.registry[action], target)

    def act(self, action, server="fetch", **kw):
        return self.run_action(action, dict({"path": self.cfg, "server": server}, **kw))

    def stray(self):
        return [n for n in os.listdir(self.dir) if "scouter-" in n]


class ConcurrentEdits(Base):
    """The client saves its own change between Scouter's read and its write."""

    def client_saves(self, times):
        real, left = agent._mcp_dump, [times]

        def dump(data, raw):
            if left[0]:
                left[0] -= 1
                d = self.load()
                d["count"] = d.get("count", 0) + 1
                self.save(d)
            return real(data, raw)
        return mock.patch.object(agent, "_mcp_dump", dump)

    def test_every_action_keeps_the_clients_change(self):
        self.save({"mcpServers": {"fetch": fetch()}, "count": 0})
        steps = [("quarantine_mcp", {}, lambda d: "fetch" not in d["mcpServers"]),
                 ("restore_mcp", {}, lambda d: d["mcpServers"]["fetch"] == fetch()),
                 ("pin_mcp", {"version": "1.2.3"}, lambda d: d["mcpServers"]["fetch"]["args"] == ["-y", "mcp-fetch@1.2.3"]),
                 ("unpin_mcp", {}, lambda d: d["mcpServers"]["fetch"] == fetch())]
        for n, (action, kw, ok) in enumerate(steps, 1):
            with self.client_saves(1):
                res = self.act(action, **kw)
            self.assertTrue(res["ok"], (action, res))
            self.assertEqual(self.load()["count"], n, action)
            self.assertTrue(ok(self.load()), action)
        self.assertEqual(self.stray(), [])

    def test_a_client_that_never_stops_writing_is_a_conflict(self):
        self.save({"mcpServers": {"fetch": fetch()}, "count": 0})
        with self.client_saves(99), mock.patch.object(agent.time, "sleep", lambda s: None):
            res = self.act("quarantine_mcp")
        self.assertFalse(res["ok"])
        self.assertTrue(res["conflict"])
        self.assertEqual(self.load(), {"mcpServers": {"fetch": fetch()}, "count": agent.MCP_EDIT_TRIES})
        self.assertEqual((self.r.ledger, self.stray()), ({}, []))

    def test_a_client_that_replaces_the_file_is_noticed(self):
        # same bytes, other file: the client's own save is still in flight
        self.save({"mcpServers": {"fetch": fetch()}})
        real, done = agent._mcp_dump, []

        def dump(data, raw):
            if not done:
                done.append(1)
                with open(self.cfg + ".new", "wb") as f:
                    f.write(raw)
                os.replace(self.cfg + ".new", self.cfg)
            return real(data, raw)
        with mock.patch.object(agent, "_mcp_dump", dump):
            self.assertTrue(self.act("quarantine_mcp")["ok"])
        self.assertEqual(self.load(), {"mcpServers": {}})


class Metadata(Base):
    def test_mode_layout_and_text_survive(self):
        self.save({"mcpServers": {"fetch": fetch()}, "note": "naïve ✓"}, indent=4, ensure_ascii=False)
        os.chmod(self.cfg, 0o640)
        before = os.stat(self.cfg)
        self.act("quarantine_mcp")
        self.act("restore_mcp")
        after = os.stat(self.cfg)
        self.assertEqual(stat.S_IMODE(after.st_mode), 0o640)
        self.assertEqual((after.st_uid, after.st_gid), (before.st_uid, before.st_gid))
        self.assertIn(b'\n    "mcpServers"', self.raw())
        self.assertIn("naïve ✓".encode("utf-8"), self.raw())

    def as_root(self, chown_fails=False):
        """The agent is root: what it creates belongs to root until it is given away."""
        owners, real = {os.stat(self.cfg).st_ino: (501, 20)}, os.fstat

        def fstat(fd):
            st = list(real(fd))[:10]
            if stat.S_ISREG(st[0]):
                st[4], st[5] = owners.get(st[1], (0, 0))
            return os.stat_result(st)

        def fchown(fd, uid, gid):
            if chown_fails:
                raise PermissionError(1, "no")
            was = owners.get(real(fd).st_ino, (0, 0))
            owners[real(fd).st_ino] = (was[0] if uid == -1 else uid, was[1] if gid == -1 else gid)
        return owners, mock.patch.multiple(agent.os, fstat=fstat, fchown=fchown)

    def test_the_file_still_belongs_to_the_user_when_the_agent_is_root(self):
        self.save({"mcpServers": {"fetch": fetch()}})
        owners, root = self.as_root()
        with root, mock.patch.object(agent, "_mcp_link_owners", lambda p: set()):
            self.assertTrue(self.act("quarantine_mcp")["ok"])
        self.assertEqual(owners[os.stat(self.cfg).st_ino], (501, 20))
        self.assertEqual(self.load(), {"mcpServers": {}})

    def test_no_write_when_the_owner_cannot_be_kept(self):
        self.save({"mcpServers": {"fetch": fetch()}})
        before = self.raw()
        _, root = self.as_root(chown_fails=True)
        with root, mock.patch.object(agent, "_mcp_link_owners", lambda p: set()):
            res = self.act("quarantine_mcp")
        self.assertFalse(res["ok"])
        self.assertIn("owner", res["error"])
        self.assertEqual((self.raw(), self.r.ledger, self.stray()), (before, {}, []))

    def test_the_staged_file_is_new_and_unpredictable(self):
        self.save({"mcpServers": {"fetch": fetch()}})
        seen, real = [], os.open

        def spy(path, flags, *a, **kw):
            if "scouter-" in str(path):
                seen.append((path, flags))
            return real(path, flags, *a, **kw)
        with mock.patch.object(agent.os, "open", spy):
            self.act("quarantine_mcp")
            self.act("restore_mcp")
        self.assertEqual(len({p for p, _ in seen}), 2)
        for _, flags in seen:
            self.assertTrue(flags & os.O_EXCL and flags & os.O_CREAT and flags & os.O_NOFOLLOW)


class FailedWrites(Base):
    def test_config_and_ledger_agree_after_a_failed_write(self):
        self.save({"mcpServers": {"fetch": fetch()}})
        before = self.raw()
        with mock.patch.object(agent.os, "rename", side_effect=OSError(28, "No space left on device")):
            for action, kw in (("quarantine_mcp", {}), ("pin_mcp", {"version": "1.2.3"})):
                res = self.act(action, **kw)
                self.assertFalse(res["ok"])
                self.assertEqual((self.raw(), self.r.ledger, self.stray()), (before, {}, []), action)
        token = self.act("quarantine_mcp")["undo_token"]
        with mock.patch.object(agent.os, "rename", side_effect=OSError(28, "No space left on device")):
            self.assertFalse(self.act("restore_mcp")["ok"])
        self.assertIn(token, self.r.ledger)                 # still undoable
        self.assertTrue(self.act("restore_mcp")["ok"])
        self.assertEqual((self.load(), self.r.ledger), ({"mcpServers": {"fetch": fetch()}}, {}))

    def test_no_edit_without_a_saved_undo(self):
        self.save({"mcpServers": {"fetch": fetch()}})
        before = self.raw()
        with mock.patch.object(self.r, "_save_ledger", lambda *a, **k: False):
            res = self.act("quarantine_mcp")
        self.assertFalse(res["ok"])
        self.assertEqual((self.raw(), self.r.ledger), (before, {}))

    def test_an_interrupted_edit_is_settled_at_the_next_start(self):
        self.save({"mcpServers": {"gone": fetch(), "here": fetch()}})
        saved = {"path": self.cfg, "block_key": "mcpServers", "project": None, "removed": fetch()}
        self.r.ledger = {
            "t1": {"token": "t1", "action": "quarantine_mcp", "kind": "ai-mcp", "pending": True,
                   "target": dict(saved, server="gone")},
            "t2": {"token": "t2", "action": "quarantine_mcp", "kind": "ai-mcp", "pending": True,
                   "target": dict(saved, server="here")}}
        self.save({"mcpServers": {"here": fetch()}})        # the first edit landed, the second did not
        self.assertEqual(self.r.status()["active"], [])
        self.r._mcp_settle_ledger()
        self.assertEqual(list(self.r.ledger), ["t1"])
        self.assertNotIn("pending", self.r.ledger["t1"])
        self.assertTrue(self.act("restore_mcp", "gone")["ok"])


class Refusals(Base):
    def test_a_link_made_by_someone_else(self):
        real = os.path.join(self.dir, "dotfiles.json")
        self.save({"mcpServers": {"fetch": fetch()}}, real)
        os.symlink(real, self.cfg)
        before = self.raw(real)
        with mock.patch.object(agent, "_mcp_link_owners", lambda p: {4242}):
            res = self.act("quarantine_mcp")
        self.assertFalse(res["ok"])
        self.assertIn("link", res["error"])
        self.assertEqual(self.raw(real), before)
        self.assertTrue(self.act("quarantine_mcp")["ok"])       # the owner's own dotfiles link is followed ...
        self.assertTrue(os.path.islink(self.cfg))               # ... and stays a link
        self.assertEqual(self.load(), {"mcpServers": {}})

    def test_a_second_hard_link_a_fifo_and_a_folder(self):
        self.save({"mcpServers": {"fetch": fetch()}})
        os.link(self.cfg, self.cfg + ".2")
        self.assertIn("hard link", self.act("quarantine_mcp")["error"])
        os.unlink(self.cfg + ".2")
        os.unlink(self.cfg)
        os.mkfifo(self.cfg)
        self.assertFalse(self.act("quarantine_mcp")["ok"])
        os.unlink(self.cfg)
        os.mkdir(self.cfg)
        self.assertFalse(self.act("quarantine_mcp")["ok"])
        self.assertEqual(self.r.ledger, {})

    def test_what_cannot_be_written_back_is_left_alone(self):
        for text in ('{"mcpServers": {"fetch": {}, "fetch": {"command": "x"}}}', "[1]", "{", "[" * 100000):
            with open(self.cfg, "w") as f:
                f.write(text)
            self.assertFalse(self.act("quarantine_mcp")["ok"], text[:40])
            self.assertEqual(self.raw(), text.encode())

    def test_a_file_that_is_no_mcp_config(self):
        other = os.path.join(self.dir, "other.json")
        self.save({"mcpServers": {"fetch": fetch()}}, other)
        self.assertIn("not a known MCP", self.run_action("quarantine_mcp", {"path": other, "server": "fetch"})["error"])


class Identity(Base):
    """One name in two projects and at the top level."""

    def setUp(self):
        super().setUp()
        self.data = {"mcpServers": {"fetch": fetch("top")},
                     "projects": {"/w/one": {"mcpServers": {"fetch": fetch("one")}},
                                  "/w/two": {"mcpServers": {"fetch": fetch("two")}}}}
        self.save(self.data)

    def args(self):
        d = self.load()
        return [m.get("fetch", {}).get("args", [None])[-1] for m in
                (d["mcpServers"], d["projects"]["/w/one"]["mcpServers"], d["projects"]["/w/two"]["mcpServers"])]

    def test_pin_and_unpin_the_named_entry(self):
        for n, (project, want) in enumerate(((None, "top"), ("/w/one", "one"), ("/w/two", "two"))):
            who = {"block_key": "mcpServers", "project": project}
            expect = ["top", "one", "two"]
            self.assertTrue(self.act("pin_mcp", version="1.2.3", **who)["ok"])
            expect[n] = want + "@1.2.3"
            self.assertEqual(self.args(), expect)
            self.assertTrue(self.act("unpin_mcp", **who)["ok"])
            self.assertEqual(self.load(), self.data)

    def test_quarantine_all_three_and_restore_one(self):
        for project in (None, "/w/one", "/w/two"):
            self.assertTrue(self.act("quarantine_mcp", block_key="mcpServers", project=project)["ok"])
        self.assertEqual((self.args(), len(self.r.ledger)), ([None] * 3, 3))
        self.assertIn("say which", self.act("restore_mcp")["error"])
        self.assertTrue(self.act("restore_mcp", block_key="mcpServers", project="/w/two")["ok"])
        self.assertEqual((self.args(), len(self.r.ledger)), ([None, None, "two"], 2))

    def test_a_name_alone_that_fits_several_is_refused(self):
        for action in ("quarantine_mcp", "pin_mcp"):
            res = self.act(action, version="1.2.3")
            self.assertFalse(res["ok"])
            self.assertIn("3 entries", res["error"])
        self.assertEqual((self.load(), self.r.ledger), (self.data, {}))

    def test_undo_by_token(self):
        token = self.act("pin_mcp", version="1.2.3", block_key="mcpServers", project="/w/two")["undo_token"]
        self.act("pin_mcp", version="1.2.3", block_key="mcpServers", project="/w/one")
        self.assertTrue(self.r.undo(token)["ok"])
        self.assertEqual(self.args(), ["top", "one@1.2.3", "two"])

    def test_a_fleet_reference_names_one_entry_here(self):
        ref = agent.mcp_entry_ref(self.cfg, "mcpServers", "/w/two", "fetch")
        self.assertRegex(ref, r"^mcp-[0-9a-f]{24}$")
        self.assertTrue(self.run_action("pin_mcp", {"ref": ref, "server": "fetch", "version": "1.2.3"})["ok"])
        self.assertEqual(self.args(), ["top", "one", "two@1.2.3"])
        self.assertTrue(self.run_action("unpin_mcp", {"ref": ref})["ok"])
        self.assertTrue(self.run_action("quarantine_mcp", {"ref": ref})["ok"])
        self.assertEqual(self.args(), ["top", "one", None])
        self.assertTrue(self.run_action("restore_mcp", {"ref": ref})["ok"])      # found among what was removed
        self.assertEqual(self.load(), self.data)
        self.assertFalse(self.run_action("quarantine_mcp", {"ref": ref, "server": "other"})["ok"])
        self.assertFalse(self.run_action("quarantine_mcp", {"ref": "mcp-" + "0" * 24})["ok"])
        with mock.patch.object(agent, "MCP_REF_KEY_FILE", os.path.join(self.dir, "other-host.key")):
            self.assertNotEqual(agent.mcp_entry_ref(self.cfg, "mcpServers", "/w/two", "fetch"), ref)
        self.assertEqual(stat.S_IMODE(os.stat(agent.MCP_REF_KEY_FILE).st_mode), 0o600)

    def test_the_inventory_and_findings_carry_the_entry(self):
        c = agent.AISurfaceCollector(enabled=True, endpoints=None)
        rows = [(s["name"], s["block_key"], s["project"]) for s in c._gather_mcp()]
        self.assertEqual(sorted(rows, key=str), sorted([("fetch", "mcpServers", None), ("fetch", "mcpServers", "/w/one"),
                                                        ("fetch", "mcpServers", "/w/two")], key=str))
        keys = {agent.MCPSupplyChain.server_key(s) for s in c._gather_mcp()}
        self.assertEqual(len(keys), 3)
        node = {"type": "ai-mcp", "severity": "high", "detail": {
            "finding": "mcp-malicious-package", "path": self.cfg, "server": "fetch", "client": "Claude Code",
            "block_key": "mcpServers", "project": "/w/two"}}
        rec = agent.recommend_response(node)
        self.assertEqual((rec["action"], rec["target"]["project"]), ("quarantine_mcp", "/w/two"))


class PolicyOnDisk(Base):
    """The policy, the collector's reader and the real responder together, on a config a client also writes
    (second 1.18 follow-up review, findings 2 and 3)."""

    def setUp(self):
        super().setUp()
        self.now = [1_800_000_000.0]
        self.s = agent.MCPSupplyChain(state_file=os.path.join(self.dir, "sc.json"), lookups=False,
                                      fetch=lambda url, timeout=15: b"{}", cert_fetch=lambda h, p: b"",
                                      clock=lambda: self.now[0])
        self.s.responder, self.rescans = self.r, []
        self.r.mcp_rescan = lambda: self.rescans.append(1)
        self.r.mcp_policy_gen = self.s.policy_gen
        self.r.auto_mode = "live"
        self.s.set_policy({"allowlist": ["npm:good"], "mode": "quarantine"})

    def scan(self, after=0, before_acting=None):
        """One collector pass; before_acting runs between the policy's decision and its edit."""
        self.now[0] += after
        raw = []
        agent.AISurfaceCollector(supply=self.s)._gather_mcp(raw)
        act = self.s._policy_act

        def late(*a):
            if before_acting:
                before_acting()
            act(*a)
        with mock.patch.object(self.s, "_policy_act", late):
            return self.s.process(raw, self.dir)

    def servers(self):
        return self.load()["mcpServers"]

    def test_a_replacement_made_after_the_decision_is_not_removed(self):
        self.save({"mcpServers": {"fetch": fetch("bad")}})
        good = {"mcpServers": {"fetch": fetch("good")}}
        self.scan(before_acting=lambda: self.save(good))
        self.assertEqual((self.load(), self.r.ledger, self.rescans), (good, {}, [1]))
        self.scan()                                            # judged again, as what it is now
        self.assertEqual((self.load(), self.r.ledger), (good, {}))
        self.save({"mcpServers": {"fetch": fetch("worse")}})   # no leftover pause from the refused edit
        self.scan()
        self.assertEqual((self.servers(), len(self.r.ledger)), ({}, 1))

    def test_a_policy_change_cancels_what_was_already_planned(self):
        """Third review, finding A: the definition is the same, the policy that objected to it is gone."""
        bad = {"mcpServers": {"fetch": fetch("bad")}}
        strict = {"allowlist": ["npm:good"], "mode": "quarantine", "auto_pin": True}
        for source in ("local", "mesh"):
            for change in ({"mode": "advisory"}, {"allowlist": ["npm:good", "npm:bad"]},
                           {"allowlist": ["npm:bad"], "mode": "advisory"}, {"allowlist": []}):
                self.s.set_policy(strict)
                self.save(bad)
                before = self.raw()
                self.scan(before_acting=lambda: self.assertTrue(self.s.set_policy(change, source=source)["ok"]))
                self.assertEqual((self.raw(), self.r.ledger), (before, {}), change)
                self.scan(after=agent.SC_POLICY_RETRY_MAX)
                self.assertEqual((self.raw(), self.r.ledger), (before, {}), change)
        self.s.set_policy(strict)
        self.scan(before_acting=lambda: self.s.set_policy({"lookups": False}))      # still strict: decided anew
        self.assertEqual(self.raw(), before)
        self.scan()                                            # and at once, with no pause from the dropped one
        self.assertEqual((self.servers(), len(self.r.ledger)), ({}, 1))

    def planned_pin(self, before_acting):
        with mock.patch.object(self.s, "_policy_todo", lambda key, rec, sdef, *a: [
                ("pin_mcp", {"path": rec["source"], "server": rec["name"], "block_key": "mcpServers", "version": "1.2.3"},
                 key, None, agent.sc_def_digest(sdef))]):
            self.scan(before_acting=before_acting)

    def test_turning_auto_pin_off_cancels_a_planned_pin(self):
        off = {"policy": lambda: self.s.set_policy({"auto_pin": False}), "auto": lambda: self.r.set_auto_mode("dry-run"),
               "disarm": lambda: self.r.set_mode("scouting"), "cool-down": lambda: self.s.set_cooldown(200)}
        for how, change in off.items():
            self.r.mode, self.r.auto_mode = "defensive", "live"
            self.save({"mcpServers": {"fetch": fetch("good")}})
            before = self.raw()
            self.planned_pin(change)
            self.assertEqual((self.raw(), self.r.ledger), (before, {}), how)
        self.r.mode, self.r.auto_mode = "defensive", "live"
        self.planned_pin(None)
        self.assertEqual(self.servers()["fetch"]["args"][-1], "good@1.2.3")

    def npx_install(self, name, version):
        d = os.path.join(self.dir, ".npm", "_npx", "abc123")
        pkg = {"name": name, "version": version}
        for path, data in (("node_modules/%s/package.json" % name, pkg), ("package.json", {"dependencies": {name: version}}),
                           ("package-lock.json", {"lockfileVersion": 3, "packages": {
                               "": {"dependencies": {name: version}},
                               "node_modules/" + name: dict(pkg, integrity="sha512-AAA", resolved=(
                                   "https://registry.npmjs.org/%s/-/x-%s.tgz" % (name, version)))}})):
            os.makedirs(os.path.dirname(os.path.join(d, path)), exist_ok=True)
            self.save(data, os.path.join(d, path))

    def test_a_planned_action_does_not_survive_switching_off_and_on_again(self):
        """Fifth review: the real planner picks it, the setting leaves and comes back, then it would be written."""
        def cycle(leave, back):
            self.assertTrue(leave()["ok"])
            self.assertTrue(back()["ok"])
        auto = lambda: cycle(lambda: self.r.set_auto_mode("off"), lambda: self.r.set_auto_mode("live"))     # noqa: E731
        arm = lambda: cycle(lambda: self.r.set_mode("scouting"), lambda: self.r.set_mode("defensive"))      # noqa: E731
        self.npx_install("good", "1.2.3")
        good, bad = {"mcpServers": {"fetch": fetch("good")}}, {"mcpServers": {"fetch": fetch("bad")}}
        self.save(good)
        before = self.raw()
        self.scan(before_acting=auto)
        self.assertEqual((self.raw(), self.r.ledger, self.r.auto_mode), (before, {}, "live"))
        self.scan(before_acting=arm)                           # disarming drops live to dry-run, so no pin either
        self.r.set_auto_mode("live")
        self.assertEqual((self.raw(), self.r.ledger), (before, {}))
        self.scan()                                            # a new pass under the setting in force now
        self.assertEqual((self.servers()["fetch"]["args"][-1], len(self.r.ledger)), ("good@1.2.3", 1))
        self.r.ledger.clear()
        self.save(bad)
        before = self.raw()
        self.scan(before_acting=arm)                           # the site's quarantine is tied to arming alone
        self.assertEqual((self.raw(), self.r.ledger, self.r.mode), (before, {}, "defensive"))
        self.scan(before_acting=auto)
        self.assertEqual((self.servers(), len(self.r.ledger)), ({}, 1))

    def test_changes_between_two_attempts_at_the_write(self):
        """The gate in act() has been passed: the edit itself has to look again."""
        for change in (lambda: self.s.set_policy({"mode": "advisory"}), lambda: self.r.set_mode("scouting")):
            self.s.set_policy({"allowlist": ["npm:good"], "mode": "quarantine"})
            self.r.mode = "defensive"
            self.save({"mcpServers": {"fetch": fetch("bad")}})
            real, n = agent._MCPConfigFile.replace, []

            def racing(f, *a):
                if not n:
                    n.append(1)
                    self.save({"mcpServers": {"fetch": fetch("bad")}, "touched": 1})
                    change()
                return real(f, *a)
            with mock.patch.object(agent._MCPConfigFile, "replace", racing):
                self.scan()
            self.assertEqual((n, self.servers(), self.r.ledger, self.stray()), ([1], {"fetch": fetch("bad")}, {}, []))

    def test_a_change_waits_for_an_edit_that_is_being_written(self):
        """From another thread: when the change returns, the edit is either in the config or will never be."""
        self.save({"mcpServers": {"fetch": fetch("bad")}})
        real, seen, threads = agent._MCPConfigFile.replace, [], []

        def change():
            self.s.set_policy({"mode": "advisory"})
            seen.append(self.servers())

        def slow(f, *a):
            threads.append(threading.Thread(target=change))
            threads[0].start()
            time.sleep(0.3)
            self.assertEqual(seen, [])
            return real(f, *a)
        with mock.patch.object(agent._MCPConfigFile, "replace", slow):
            self.scan()
        threads[0].join(10)
        self.assertEqual((seen, len(self.r.ledger)), ([{}], 1))
        self.assertEqual(self.s.policy()["mode"], "advisory")

    def test_a_finding_raised_by_the_allowlist_goes_with_its_policy(self):
        self.r.mode = "scouting"
        self.save({"mcpServers": {"fetch": fetch("bad")}})
        before = self.raw()
        node = next(n for n in self.scan().values() if n["detail"]["finding"] == "mcp-unapproved")
        self.r.mode = "defensive"
        self.s.set_policy({"allowlist": ["npm:bad"]})
        for target in (agent.recommend_response(node)["target"],
                       agent.derive_action_target("quarantine_mcp", node, self.r.registry)):
            self.assertTrue(self.r.act("quarantine_mcp", target, confirm=True, auto=True).get("changed"))
        self.assertEqual((self.raw(), self.r.ledger), (before, {}))

    def test_the_count_survives_a_restart_and_a_refused_change_leaves_it(self):
        g = self.s.policy_gen()
        self.assertFalse(self.s.set_policy({"allowlist": ["npm:"]})["ok"])
        self.assertFalse(self.s.set_policy({"cooldown_hours": 0, "mode": "advisory"})["ok"])
        self.assertEqual((self.s.policy_gen(), self.s.policy()["mode"]), (g, "quarantine"))
        self.s.set_policy({"cooldown_hours": 24})
        self.assertEqual((self.s.policy_gen(), self.s.cooldown_hours()), (g + 1, 24))
        self.assertEqual(agent.MCPSupplyChain(state_file=self.s.state_file).policy_gen(), g + 1)

    # -- fourth review, finding 1: what an automatic stage decided ends with that stage --
    def bad_node(self, finding="mcp-malicious-package"):
        """An alert the evaluator may act on, as the snapshot hands it over, about the entry in the config now."""
        d = {"finding": finding, "path": self.cfg, "server": "fetch", "client": "Claude Code",
             "block_key": "mcpServers", "project": None, "def": agent.sc_def_digest(self.servers()["fetch"])}
        n = {"id": "ai:%s:fetch" % finding, "type": "ai-mcp", "label": "fetch", "severity": "critical", "detail": d}
        n["rec"] = dict(agent.recommend_response(n), confidence="certain", confidence_rank=5, reversible=True)
        n["plan"] = {"source": "test", "actions": [n["rec"]]}
        return n

    def switches(self):
        def trip():
            """Another automatic choice, with no slot left in the breaker."""
            self.r._auto_acts.extend([time.time()] * self.r.BREAKER_MAX)
            self.assertIsNone(self.r._auto_act(self.r.auto_stage("auto_mode"), lambda: self.fail("it was carried out")))
        return {"off": lambda: self.r.set_auto_mode("off"), "dry-run": lambda: self.r.set_auto_mode("dry-run"),
                "disarm": lambda: self.r.set_mode("scouting"), "breaker": trip}

    def test_an_alert_response_ends_with_the_live_mode_it_was_chosen_under(self):
        """Through the evaluator. The switch lands after the alert was selected: before the action starts, or
        between the edit's read and its write."""
        real_act, real_replace = self.r.act, agent._MCPConfigFile.replace
        for how in self.switches():
            for when in ("dispatch", "write"):
                self.r.mode, self.r.auto_mode = "defensive", "live"
                self.r._auto_acts.clear()
                self.save({"mcpServers": {"fetch": fetch("bad")}})
                before, node, n = self.raw(), self.bad_node(), []

                def act(*a, **kw):
                    if when == "dispatch":
                        n.append(1)
                        self.switches()[how]()
                    return real_act(*a, **kw)

                def replace(f, *a):
                    if when == "write" and not n:
                        n.append(1)
                        self.save({"mcpServers": {"fetch": fetch("bad")}, "touched": 1})    # so it has to try again
                        self.switches()[how]()
                    return real_replace(f, *a)
                with mock.patch.object(self.r, "act", act), mock.patch.object(agent._MCPConfigFile, "replace", replace):
                    self.r.auto_evaluate([node])
                self.assertEqual((n, self.r.ledger, self.stray()), ([1], {}, []), (how, when))
                if when == "dispatch":
                    self.assertEqual(self.raw(), before, how)
                self.assertEqual(self.servers(), {"fetch": fetch("bad")}, (how, when))
                self.assertFalse(self.r.auto_log[-1]["executed"])
        self.r._auto_acts.clear()
        self.r.mode, self.r.auto_mode = "defensive", "live"     # switched back on: the same alert is taken up again
        with mock.patch.object(agent, "notify_all", lambda *a, **kw: None):
            self.r.auto_evaluate([node])
        self.assertEqual((self.servers(), len(self.r.ledger)), ({}, 1))

    def test_the_rest_of_a_pass_stops_when_it_is_switched_off(self):
        self.save({"mcpServers": {"fetch": fetch("bad")}})
        nodes, logged = [self.bad_node(), dict(self.bad_node(), id="ai:other")], []
        with mock.patch.object(self.r, "act", lambda *a, **kw: self.r.set_auto_mode("off") and {"ok": False}), \
                mock.patch.object(self.r, "_auto_record", lambda n, *a, **kw: logged.append(n["id"])):
            self.r.auto_evaluate(nodes)
        self.assertEqual(logged, [nodes[0]["id"]])

    def test_every_automatic_action_waits_its_turn_with_the_switch(self):
        """Not only MCP edits: once "off" has returned, nothing an automatic stage chose before can still run."""
        target = {"path": os.path.join(self.dir, "x")}
        for stage, switch in (("auto_mode", self.r.set_auto_mode), ("ai_auto", self.r.set_ai_auto)):
            setattr(self.r, stage, "live")
            chosen = self.r.auto_stage(stage)
            ran, order, started = [], [], threading.Event()

            def handler(*a):
                started.set()
                time.sleep(0.2)
                order.append("action")
                return {"ok": True, "result": "x"}
            with mock.patch.object(self.r, "_dispatch", handler):
                t = threading.Thread(target=lambda: ran.append(
                    self.r.act("quarantine", target, confirm=True, auto=True, stage=chosen)))
                t.start()
                started.wait(5)
                self.assertTrue(switch("off")["ok"])
                order.append("off")
                t.join(5)
                late = self.r.act("quarantine", target, confirm=True, auto=True, stage=chosen)
                by_hand = self.r.act("quarantine", target, confirm=True)
            self.assertEqual((order, ran[0]["ok"]), (["action", "off", "action"], True), stage)
            self.assertEqual((late["ok"], late["changed"], by_hand["ok"]), (False, True, True), stage)

    def test_the_ai_stage_ends_with_its_own_switch(self):
        self.r.ai = mock.Mock()
        self.r.ai.available.return_value = True
        self.r.set_ai_auto("live")
        victim = os.path.join(self.dir, "dropper")
        self.save({}, victim)
        node = {"id": "file:x", "type": "file", "label": "x", "severity": "high", "detail": {"path": victim}}

        def decide(decision, off):
            def answer(payload):
                if off:
                    self.r.set_ai_auto("off")
                return {"ok": True, "decision": decision, "assessment": "", "confidence": "high"}
            return answer
        real_act, real_undo = self.r.act, self.r.undo

        def late(real):
            def call(*a, **kw):
                self.r.set_ai_auto("off")
                return real(*a, **kw)
            return call
        with mock.patch.object(agent, "notify_all", lambda *a, **kw: None):
            for patch, off in ((real_act, True), (late(real_act), False)):
                self.r.ai_auto = "live"
                self.r.ai.decide_response = decide("act", off)
                with mock.patch.object(self.r, "act", patch):
                    self.r._process_ai_job(node)
                self.assertTrue(os.path.exists(victim))
                self.assertEqual(self.r.ledger, {})
            self.r.ai_auto, self.r.ai.decide_response = "live", decide("act", False)
            self.r._process_ai_job(node)                       # the positive control
            self.assertFalse(os.path.exists(victim))
            self.assertEqual(len(self.r.ledger), 1)
            token = next(iter(self.r.ledger))
            with mock.patch.object(self.r, "_active_token_for_node", lambda n: token), \
                    mock.patch.object(self.r, "_auto_act", late(self.r._auto_act)):
                self.r.ai.decide_response = decide("undo", False)
                self.r._process_ai_job(node)
            self.assertFalse(os.path.exists(victim))           # nor does a release the AI chose
        self.assertEqual((real_undo(token)["ok"], os.path.exists(victim)), (True, True))

    def test_the_sites_quarantine_mode_needs_an_armed_host_not_live_response(self):
        self.save({"mcpServers": {"fetch": fetch("bad")}})
        self.r.auto_mode = "live"
        self.scan(before_acting=lambda: self.r.set_auto_mode("off"))
        self.assertEqual((self.servers(), len(self.r.ledger)), ({}, 1))

    # -- fourth review, finding 2: the console's own button --
    def press(self, node, action="quarantine_mcp"):
        """What the shipped console posts when the operator presses the button on this alert."""
        page = open(os.path.join(AGENT_DIR, "index.html"), encoding="utf-8").read()
        js = [re.search(r"^function %s\(.*?^}" % f, page, re.S | re.M).group(0)
              for f in ("respTarget", "respCurrentTarget", "respDo")]
        js.append(re.search(r"^function respAct\(.*$", page, re.M).group(0))
        path = os.path.join(self.dir, "press.js")
        with open(path, "w", encoding="utf-8") as f:
            f.write("const say=(typeof print==='function')?print:console.log, document={};\n"
                    "let selId='n1', histAlerts=[], respState={capabilities:[{id:%s,label:'x'}]};\n"
                    "const R=new Map([['n1',{type:'ai-mcp',data:%s}]]);\n"
                    "const alert=say, confirm=()=>true, respAfterAction=()=>{}, toastShow=()=>{};\n"
                    "const fetch=(u,o)=>{ say(o.body); return {then(){return this},catch(){return this}}; };\n%s\nrespAct(%s);\n"
                    % (json.dumps(action), json.dumps(node), "\n".join(js), json.dumps(action)))
        out = subprocess.run([JS_ENGINE, path], capture_output=True, text=True, timeout=60)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        return json.loads(out.stdout)

    @unittest.skipUnless(JS_ENGINE, "no JavaScript engine here")
    def test_the_button_on_an_old_allowlist_finding_is_refused(self):
        for gen in (0, None):                                  # 0: decided before any policy change was counted
            self.s.set_policy({"allowlist": ["npm:good"], "mode": "quarantine"})
            if gen == 0:
                self.s.state["policy_gen"] = 0
            self.r.mode = "scouting"
            self.save({"mcpServers": {"fetch": fetch("bad")}})
            before = self.raw()
            node = next(n for n in self.scan().values() if n["detail"]["finding"] == "mcp-unapproved")
            self.r.mode = "defensive"
            body = self.press(node)
            self.assertEqual(body["target"]["policy_gen"], node["detail"]["policy_gen"])
            self.s.set_policy({"allowlist": ["npm:good", "npm:bad"]})
            res = self.r.act(body["action"], body["target"], body["confirm"], node_id=body["node_id"])
            self.assertEqual((res["ok"], res["changed"], self.raw(), self.r.ledger), (False, True, before, {}))
            self.assertIn("policy was changed", res["error"])
        self.s.set_policy({"allowlist": ["npm:good"], "mode": "advisory"})
        node = next(n for n in self.scan().values() if n["detail"]["finding"] == "mcp-unapproved")
        body = self.press(node)                                # the policy still stands: the button works
        self.assertTrue(self.r.act(body["action"], body["target"], body["confirm"])["ok"])
        self.assertEqual(self.servers(), {})

    @unittest.skipUnless(JS_ENGINE, "no JavaScript engine here")
    def test_a_malicious_package_does_not_depend_on_the_allowlist(self):
        self.save({"mcpServers": {"fetch": fetch("bad")}})
        node = self.bad_node()
        node["detail"]["policy_gen"] = self.s.policy_gen()
        body = self.press(node)
        self.assertNotIn("policy_gen", body["target"])
        self.s.set_policy({"allowlist": ["npm:bad"]})
        self.assertTrue(self.r.act(body["action"], body["target"], body["confirm"])["ok"])

    # -- fourth review, finding 3: a policy that could not be saved --
    def audited(self):
        with open(self.r.audit_file, encoding="utf-8") as f:
            return [json.loads(line) for line in f]

    def reloaded(self):
        s = agent.MCPSupplyChain(state_file=self.s.state_file)
        return s.policy(), s.cooldown_hours(), s.policy_gen()

    def test_a_policy_that_cannot_be_saved_is_not_applied(self):
        self.assertTrue(self.s.set_policy({"allowlist": ["npm:good"], "mode": "quarantine", "cooldown_hours": 24},
                                          source="mesh", by="site-a", rev="1" * 24)["ok"])
        before = self.reloaded()
        real = {"replace": os.replace, "fsync": agent._fsync_file}

        def refuse(*a):
            if len(a) == 2 and a[1] != self.s.state_file:
                return real["replace"](*a)
            raise OSError(28, "No space left on device")
        new = {"allowlist": ["npm:good", "npm:bad"], "mode": "advisory", "cooldown_hours": 96}
        for broken in (mock.patch.object(agent.os, "replace", refuse), mock.patch.object(agent, "_fsync_file", refuse)):
            for change in (lambda: self.s.set_policy(new, source="mesh", by="site-b", rev="2" * 24),
                           lambda: self.s.set_cooldown(96)):
                with broken:
                    res = change()
                self.assertEqual((res["ok"], res["saved"]), (False, False))
                self.assertIn("No space left on device", res["error"])
                now = (self.s.policy(), self.s.cooldown_hours(), self.s.policy_gen())
                self.assertEqual((now, self.reloaded()), (before, before))      # in force = what a restart loads
                line = self.audited()[-1]
                self.assertTrue(line["result"].startswith("error:not saved"), line)
                self.assertFalse(os.path.exists(self.s.state_file + ".tmp"))
        self.assertEqual(self.s.policy()["rev"], "1" * 24)         # so the mesh sees it has not arrived and sends it again
        self.save({"mcpServers": {"fetch": fetch("bad")}})
        self.scan()                                            # and the policy that stayed is still enforced
        self.assertEqual(self.servers(), {})
        res = self.s.set_policy(new, source="mesh", by="site-b", rev="2" * 24)
        policy, hours, gen = self.reloaded()
        self.assertEqual((res["ok"], policy["mode"], policy["rev"], policy["by"], hours, gen),
                         (True, "advisory", "2" * 24, "site-b", 96, before[2] + 1))
        self.assertEqual(self.audited()[-1]["result"], "ok")

    def test_a_posture_that_cannot_be_saved_says_so(self):
        self.r.launch_policy = "restore"
        self.assertNotIn("warning", self.r.set_auto_mode("live"))
        self.r.settings_file = os.path.join(self.dir, "missing", "settings.json")
        res = self.r.set_auto_mode("off")                      # switching off works on a full disk as well
        self.assertEqual((res["ok"], res["saved"], self.r.auto_mode), (True, False, "off"))
        self.assertIn("a restart can bring the earlier setting back", res["warning"])
        self.assertTrue(self.audited()[-1]["result"].startswith("applied, not saved"))
        self.assertFalse(self.r.set_launch_policy("scouting")["ok"])
        self.assertEqual(self.r.launch_policy, "restore")
        self.r.settings_file = os.path.join(self.dir, "settings.json")      # so that the retry ends
        self.assertTrue(self.r.set_launch_policy("scouting")["ok"])

    def test_every_part_that_starts_the_server_counts(self):
        for change in ({"args": ["-y", "bad2"]}, {"command": "bunx"}, {"cwd": "/srv"}, {"url": "https://x.example"},
                       {"env": {"API_TOKEN": TOKEN, "NODE_OPTIONS": "-r x"}},
                       {"env": {"API_TOKEN": TOKEN, "npm_config_registry": "https://npm.corp.example"}}):
            self.assertNotEqual(agent.sc_def_digest(dict(fetch("bad"), **change)), agent.sc_def_digest(fetch("bad")), change)
        self.assertEqual(agent.sc_def_digest(dict(fetch("bad"), env={"API_TOKEN": "rotated"})),
                         agent.sc_def_digest(fetch("bad")))

    def test_both_edits_check_again_on_every_attempt(self):
        for action in ("quarantine_mcp", "pin_mcp"):
            self.save({"mcpServers": {"fetch": fetch("bad")}})
            want, replaced = agent.sc_def_digest(fetch("bad")), {"mcpServers": {"fetch": fetch("other")}}
            real, n = agent._MCPConfigFile.replace, []

            def racing(f, *a):
                if not n:
                    n.append(1)
                    self.save(replaced)                        # the client saves between our read and our write
                return real(f, *a)
            with mock.patch.object(agent._MCPConfigFile, "replace", racing):
                res = self.act(action, version="1.2.3", **{"def": want})
            self.assertTrue(res.get("changed"), res)
            self.assertEqual((self.load(), self.r.ledger, self.stray()), (replaced, {}, []), action)
            self.assertFalse(self.act(action, version="1.2.3", **{"def": want})["ok"])
            self.assertTrue(self.act(action, version="1.2.3", **{"def": agent.sc_def_digest(fetch("other"))})["ok"])
            self.r.ledger.clear()

    def test_auto_response_to_a_finding_is_bound_to_it_too(self):
        self.save({"mcpServers": {"fetch": fetch("bad")}})
        node = next(n for n in self.scan().values())
        self.assertEqual(node["detail"]["def"], agent.sc_def_digest(fetch("bad")))
        target = agent.derive_action_target("quarantine_mcp", node, self.r.registry)
        self.save({"mcpServers": {"fetch": fetch("good")}})
        self.r.ledger.clear()
        self.assertTrue(self.r.act("quarantine_mcp", target, confirm=True, auto=True).get("changed"))
        self.assertEqual(self.servers(), {"fetch": fetch("good")})

    def test_the_console_sends_the_findings_definition(self):
        with open(os.path.join(AGENT_DIR, "index.html"), encoding="utf-8") as f:
            page = f.read()
        i = page.index("function respTarget(")
        self.assertIn("det.def?{def:det.def}", page[i:page.index("function respCurrentTarget(", i)])

    def test_one_undo_answers_a_repeated_quarantine(self):
        bad = {"mcpServers": {"fetch": fetch("bad")}}
        for how in ("newest", "oldest", "name"):
            self.save(bad)
            self.s.state["servers"].clear()
            self.scan()
            self.save(bad)                                     # the client writes its own copy back
            self.scan(after=700)
            self.assertEqual((self.servers(), len(self.r.ledger)), ({}, 2))
            t = sorted(self.r.ledger, key=lambda k: self.r.ledger[k]["since"])
            res = self.act("restore_mcp") if how == "name" else self.r.undo(t[-1] if how == "newest" else t[0])
            self.assertTrue(res["ok"], res)
            self.assertEqual((self.load(), self.r.ledger), (bad, {}))
            for _ in range(3):
                self.scan(after=agent.SC_POLICY_RETRY_MAX + 1)
            self.assertEqual((self.load(), self.r.ledger), (bad, {}), how)
        self.save({"mcpServers": {"fetch": fetch("worse")}})   # something else under that name is judged afresh
        self.scan()
        self.assertEqual((self.servers(), len(self.r.ledger)), ({}, 1))

    def test_an_undo_keeps_the_record_of_another_definition(self):
        self.save({"mcpServers": {"fetch": fetch("one")}})
        self.scan()
        self.save({"mcpServers": {"fetch": fetch("two")}})
        self.scan()
        t = sorted(self.r.ledger, key=lambda k: self.r.ledger[k]["since"])
        self.assertTrue(self.r.undo(t[1])["ok"])
        self.assertEqual((self.servers()["fetch"], list(self.r.ledger)), (fetch("two"), [t[0]]))
        self.scan(after=agent.SC_POLICY_RETRY_MAX + 1)         # the older record is about another definition
        self.assertEqual(self.servers()["fetch"], fetch("two"))

    def test_a_restore_by_name_keeps_it_too(self):
        """Third review, finding C: what a managing server's Allow does, with no token."""
        one, two = fetch("one"), fetch("two")
        for d in (one, two, two):                              # the second definition was put back and removed twice
            self.save({"mcpServers": {"fetch": d}})
            self.assertTrue(self.act("quarantine_mcp")["ok"])
        ref = agent.mcp_entry_ref(self.cfg, "mcpServers", None, "fetch")
        self.assertTrue(self.run_action("restore_mcp", {"ref": ref})["ok"])
        self.assertEqual(self.servers(), {"fetch": two})
        self.assertEqual([e["target"]["removed"] for e in self.r.ledger.values()], [one])
        self.assertIn("again", self.run_action("restore_mcp", {"ref": ref})["error"])     # never over the live one
        self.assertEqual((self.servers(), len(self.r.ledger)), ({"fetch": two}, 1))
        self.save({"mcpServers": {}})
        self.assertTrue(self.act("restore_mcp")["ok"])
        self.assertEqual((self.servers(), self.r.ledger), ({"fetch": one}, {}))

    def test_one_undo_answers_a_repeated_pin(self):
        self.save({"mcpServers": {"fetch": fetch("a")}})
        for _ in range(2):
            self.act("pin_mcp", version="1.2.3")
            last = self.act("pin_mcp", version="1.2.3")
            self.assertFalse(last["ok"])                       # already pinned
            self.save({"mcpServers": {"fetch": fetch("a")}})
        self.act("pin_mcp", version="1.2.3")
        self.assertEqual(len(self.r.ledger), 3)
        who = {"path": self.cfg, "server": "fetch", "block_key": "mcpServers", "def": agent.sc_def_digest(fetch("a"))}
        self.assertTrue(self.r.mcp_held("pin_mcp", who))
        self.assertTrue(self.r.undo(list(self.r.ledger)[-1])["ok"])
        self.assertEqual((self.servers()["fetch"], self.r.ledger), (fetch("a"), {}))
        self.assertFalse(self.r.mcp_held("pin_mcp", who))

    def test_a_retried_fleet_command_still_finds_its_receipt(self):
        self.save({"mcpServers": {"fetch": fetch("bad")}})
        who = {"path": self.cfg, "server": "fetch"}
        self.r._accepts_remote = lambda: True
        self.assertTrue(self.r.execute_remote("quarantine_mcp", who, command_id="c1")["ok"])
        self.save({"mcpServers": {"fetch": fetch("bad")}})
        self.assertTrue(self.act("quarantine_mcp")["ok"])
        self.r.undo(list(self.r.ledger)[-1])
        self.assertEqual(list(self.r.receipts), ["c1"])


class PinsOfEarlierBuilds(Base):
    """A pin saved without its project or server map (second 1.18 follow-up review, finding 6)."""

    def pinned(self, *places, **extra):
        data = {"mcpServers": {}, "projects": {"/w/one": {"mcpServers": {}}, "/w/two": {"mcpServers": {}}}}
        for p in places:
            (data["projects"][p] if p else data)["mcpServers"]["fetch"] = fetch("a@1.2.3")
        self.save(data)
        self.r.ledger = {"t1": {"token": "t1", "action": "pin_mcp", "undo": "unpin_mcp", "kind": "ai-mcp",
                                "match": self.cfg + "::fetch::pin", "name": "fetch", "since": 1.0,
                                "target": dict({"path": self.cfg, "server": "fetch", "client": "Claude Code",
                                                "version": "1.2.3", "orig_args": ["-y", "a"],
                                                "pinned_args": ["-y", "a@1.2.3"]}, **extra)}}
        return data

    def args(self, project=None):
        d = self.load()
        return (d["projects"][project] if project else d)["mcpServers"]["fetch"]["args"][-1]

    def test_the_one_entry_that_fits_is_found(self):
        for settle in (True, False):                           # at the start, or only when it is undone
            for place in (None, "/w/one"):
                self.pinned(place)
                if settle:
                    self.r._mcp_settle_ledger()
                    t = self.r.ledger["t1"]["target"]
                    self.assertEqual((t["block_key"], t["project"]), ("mcpServers", place))
                res = self.r.undo("t1")
                self.assertTrue(res["ok"], res)
                self.assertEqual((self.args(place), self.r.ledger), ("a", {}))

    def test_other_entries_with_that_name_do_not_confuse_it(self):
        data = self.pinned("/w/two")
        data["mcpServers"]["fetch"] = fetch("a")
        self.save(data)
        self.assertTrue(self.r.undo("t1")["ok"])
        self.assertEqual((self.args(), self.args("/w/two")), ("a", "a"))

    def test_several_that_fit_ask_which(self):
        data = self.pinned("/w/one", "/w/two")
        self.r._mcp_settle_ledger()
        res = self.r.undo("t1")
        self.assertFalse(res["ok"])
        self.assertEqual(res["choices"], [{"block_key": "mcpServers", "project": "/w/one"},
                                          {"block_key": "mcpServers", "project": "/w/two"}])
        self.assertEqual((self.load(), list(self.r.ledger)), (data, ["t1"]))
        self.assertFalse(self.r.undo("t1", {"block_key": "mcpServers", "project": None})["ok"])
        self.assertEqual((self.load(), list(self.r.ledger)), (data, ["t1"]))
        self.assertTrue(self.r.undo("t1", res["choices"][1])["ok"])
        self.assertEqual((self.args("/w/one"), self.args("/w/two"), self.r.ledger), ("a@1.2.3", "a", {}))

    def test_a_fleet_reference_says_which(self):
        self.pinned("/w/one", "/w/two")
        ref = agent.mcp_entry_ref(self.cfg, "mcpServers", "/w/one", "fetch")
        self.assertTrue(self.run_action("unpin_mcp", {"ref": ref})["ok"])
        self.assertEqual((self.args("/w/one"), self.args("/w/two")), ("a", "a@1.2.3"))

    def test_an_edited_entry_is_left_alone(self):
        data = self.pinned("/w/one")
        data["projects"]["/w/one"]["mcpServers"]["fetch"]["args"] = ["-y", "a@9"]
        self.save(data)
        self.r._mcp_settle_ledger()
        self.assertIn("changed after the pin", self.r.undo("t1")["error"])
        self.assertEqual((self.load(), list(self.r.ledger)), (data, ["t1"]))

    def test_it_does_not_pass_for_the_record_of_a_new_pin(self):
        self.pinned("/w/one", "/w/two")
        self.assertFalse(self.r.mcp_held("pin_mcp", {"path": self.cfg, "server": "fetch", "block_key": "mcpServers",
                                                     "project": "/w/one"}))


class LedgerSecrets(Base):
    def test_saved_definitions_stay_in_the_ledger_file(self):
        self.save({"mcpServers": {"fetch": fetch(), "b": fetch()}})
        out = [self.act("quarantine_mcp"), self.act("pin_mcp", "b", version="1.2.3"), self.r.status()]
        self.assertNotIn(TOKEN, json.dumps(out))
        self.assertEqual(sorted(e["target"]["server"] for e in self.r.status()["active"]), ["b", "fetch"])
        with open(self.r.audit_file) as f:
            self.assertNotIn(TOKEN, f.read())
        with open(self.r.state_file) as f:
            self.assertIn(TOKEN, f.read())                     # that is where the undo comes from
        self.assertEqual(stat.S_IMODE(os.stat(self.r.state_file).st_mode) & 0o077, 0)

    def test_a_request_cannot_supply_the_definition_to_restore(self):
        self.save({"mcpServers": {}})
        res = self.act("restore_mcp", "evil", removed={"command": "/tmp/evil"}, block_key="mcpServers")
        self.assertFalse(res["ok"])
        self.assertEqual(self.load(), {"mcpServers": {}})
        self.save({"mcpServers": {"fetch": fetch()}})
        self.act("quarantine_mcp")
        self.act("restore_mcp", removed={"command": "/tmp/evil"})
        self.assertEqual(self.load(), {"mcpServers": {"fetch": fetch()}})

    def test_a_server_added_again_is_not_overwritten(self):
        self.save({"mcpServers": {"fetch": fetch()}})
        self.act("quarantine_mcp")
        self.save({"mcpServers": {"fetch": fetch("by-hand")}})
        self.assertIn("again", self.act("restore_mcp")["error"])
        self.assertEqual(self.load(), {"mcpServers": {"fetch": fetch("by-hand")}})
        self.assertEqual(len(self.r.ledger), 1)


class SharedBlock(unittest.TestCase):
    def test_byte_identical_in_both_agents(self):
        root = AGENT_DIR if os.path.isdir(os.path.join(AGENT_DIR, "linux")) else os.path.dirname(AGENT_DIR)
        blocks = []
        for p in ("agent.py", os.path.join("linux", "agent.py")):
            full = os.path.join(root, p)
            if not os.path.isfile(full):
                self.skipTest("only one agent here")
            with open(full, encoding="utf-8") as f:
                src = f.read()
            for name in ("mcp config edit", "fleet view"):
                self.assertEqual((src.count("# >>> " + name), src.count("# <<< " + name)), (1, 1), p)
            blocks.append([src[src.index("# >>> " + n):src.index("# <<< " + n)] for n in ("mcp config edit", "fleet view")])
        self.assertEqual(blocks[0], blocks[1])


if __name__ == "__main__":
    unittest.main()
