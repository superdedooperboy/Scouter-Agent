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
import stat
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
AGENT_DIR = os.path.dirname(HERE)
sys.path.insert(0, AGENT_DIR)
import agent  # noqa: E402

TOKEN = "tok-dummy-5f1c9a"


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
