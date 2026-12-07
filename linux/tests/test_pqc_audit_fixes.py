#!/usr/bin/env python3
"""Quantum readiness (1.18): regression tests for the external audit's findings.

- P1  An SSH connection's client key exchange is the EFFECTIVE config for that connection (the user's
      ~/.ssh/config, -o KexAlgorithms / -F on the command line); confidence drops when it can't be pinned.
- P2  One switch (--no-pqc-probe, the runtime setting the console and the Mesh drive, or host isolation)
      stops ALL outbound PQC activity, DNS re-resolution included.
- P2  CBOM listener bom-refs are unique across bind addresses.
- --  CBOM exports redact every user's home directory, not only the agent's own.

Round 2 (below): the recorded SSH session decides, an unsaved or mid-lookup pause, CBOM references built
from redacted paths, and a bounded truncation notice. Round 3: an SSH connection is tied to the process
INSTANCE that made it (time window / start time), and overlapping Pause / Resume requests are serialized.
Round 4: every Host / Match policy that could apply is judged against the server, and a destination row
never borrows 'verified' from part of its traffic (connections with no pid, sessions past the cap).
Round 5: command lines are parsed the way OpenSSH's getopt does (the remote command's words are never
ssh options, and what lost word boundaries could change is a doubt); a policy read only in part says so;
a config changed after the connection started never yields 'verified'. Round 6: the policy is read fresh
for every exposure pass; Include / KexAlgorithms follow ssh's quoting and an Include restores the Host /
Match scope; each connection is judged by its own ssh binary's version; scp / sftp's ssh children aren't
doubted for their fixed single-keyword options. Round 7: an Include's enclosing Host / Match condition
carries into the included file; the SET of policy files and each ssh binary's identity are tracked with
when Scouter first saw them in their current form, so a removal, a moved-in file or a replaced binary
after a session started withholds 'verified'. Round 8: `~` in an Include is the SSH user's home (a
system-level one makes the policy per-user); caps apply to storage and display only, never to what a
verdict reads; one file identity for every binary cache and the change tracker. Round 9: the downgrade
watch gets the full policy and an alert resolves only when its target is seen undone; a `~` Include
outside a user's own config is invalid, as in OpenSSH (ssh refuses to run), so the client is unknown.
(The TLS 40/71 finding is covered in test_pqc_core.py, the alert-evidence cap in test_alert_evidence.py.)
Pure stdlib; the same file runs in both agents' test folders.
"""
import json
import os
import plistlib
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import agent  # noqa: E402

SYSTEM = {"verdict": "pq", "kex": ["mlkem768x25519-sha256", "curve25519-sha256"], "source": "OpenSSH default",
          "overrides": []}
SSH_INV = {"version": {"openssh": "10.0"}, "client": SYSTEM, "client_users": []}
BASE = {"name": "OpenSSH 10.0", "stack": "openssh", "status": "pq-default", "kex": SYSTEM["kex"],
        "via": "ssh config (OpenSSH default)", "confidence": "high"}


def refine(inv=None, **kw):
    return agent.pqc_ssh_client_refine(dict(BASE), inv or SSH_INV, home_of=lambda u: "/Users/" + u, **kw)


class SshEffectiveConfig(unittest.TestCase):
    def test_system_config_alone_is_high(self):
        r = refine(user="alice", cmdline="ssh host")
        self.assertEqual((r["status"], r["confidence"]), ("pq-default", "high"))
        self.assertNotIn("doubt", r)

    def test_the_users_own_config_is_used(self):
        alice = {"verdict": "classical", "kex": ["curve25519-sha256"], "source": "/Users/alice/.ssh/config:3",
                 "overrides": [], "home": "/Users/alice"}
        inv = dict(SSH_INV, client_users=[alice])
        r = refine(inv, user="alice", cmdline="ssh host")
        self.assertEqual((r["status"], r["kex"], r["confidence"]), ("classical", ["curve25519-sha256"], "high"))
        self.assertIn("alice's ssh config", r["via"])
        r = refine(inv, user="bob", cmdline="ssh host")              # bob has no config of his own
        self.assertEqual((r["status"], r["confidence"]), ("pq-default", "high"))

    def test_unknown_user_with_per_user_configs_is_medium(self):
        inv = dict(SSH_INV, client_users=[{"verdict": "classical", "kex": ["curve25519-sha256"],
                                           "home": "/Users/alice", "overrides": []}])
        r = refine(inv, user=None)
        self.assertEqual(r["confidence"], "medium")
        self.assertIn("own ssh config", r["doubt"])

    def test_command_line_kex_beats_every_config(self):
        # (ps shows argv joined by spaces, never shell quoting: the space form is covered in round 5)
        for cmd in ("ssh -o KexAlgorithms=curve25519-sha256 host", "ssh -oKexAlgorithms=curve25519-sha256 host",
                    "scp -o kexalgorithms=curve25519-sha256 a b:"):
            r = refine(user="alice", cmdline=cmd)
            self.assertEqual((r["status"], r["kex"], r["confidence"]), ("classical", ["curve25519-sha256"], "high"), cmd)
        r = refine(user="alice", cmdline="ssh -o KexAlgorithms=-mlkem* host")   # removal relative to the default
        self.assertNotIn("mlkem768x25519-sha256", r["kex"])

    def test_custom_config_file_is_low(self):
        for cmd in ("ssh -F /tmp/other host", "ssh -F/tmp/other host"):
            r = refine(user="alice", cmdline=cmd)
            self.assertEqual(r["confidence"], "low", cmd)
            self.assertIn("-F", r["doubt"])

    def test_host_block_with_a_different_verdict_is_medium(self):
        sysc = dict(SYSTEM, overrides=[{"verdict": "classical", "scope": "Host legacy", "source": "x:1"}])
        r = refine(dict(SSH_INV, client=sysc), user="alice", cmdline="ssh legacy")
        self.assertEqual(r["confidence"], "medium")
        self.assertIn("Host or Match", r["doubt"])
        same = dict(SYSTEM, overrides=[{"verdict": "pq", "scope": "Host x", "source": "x:1"}])
        self.assertEqual(refine(dict(SSH_INV, client=same), user="alice", cmdline="ssh x")["confidence"], "high")

    def test_shared_cache_entry_is_not_mutated(self):
        base = dict(BASE)
        agent.pqc_ssh_client_refine(base, SSH_INV, cmdline="ssh -o KexAlgorithms=curve25519-sha256 h")
        self.assertEqual(base, BASE)

    def test_non_ssh_results_pass_through(self):
        r = {"name": "curl", "stack": "libressl", "status": "classical"}
        self.assertIs(agent.pqc_ssh_client_refine(r, SSH_INV, cmdline="curl -o x"), r)


class OneSwitchStopsDnsToo(unittest.TestCase):
    DNS = [{"qname": "a.example", "qtype": "A"}, {"qname": "b.example", "qtype": "A"},
           {"qname": "c.example", "qtype": "A", "resolved_ip": "192.0.2.3"}]

    def test_no_lookups_when_not_allowed(self):
        calls = []

        def resolve(n):
            calls.append(n)
            return {"192.0.2.1"}
        cache = {"b.example": (0, ["192.0.2.2"])}          # stale, but usable when lookups are off
        m = agent.pqc_name_map(self.DNS, resolve=resolve, cache=cache, now=10 ** 6, allow_resolve=False)
        self.assertEqual(calls, [])
        self.assertEqual(m, {"192.0.2.2": "b.example", "192.0.2.3": "c.example"})

    def test_lookups_stop_once_every_destination_is_named(self):
        calls = []

        def resolve(n):
            calls.append(n)
            return {"192.0.2.1"} if n == "a.example" else {"192.0.2.9"}
        m = agent.pqc_name_map(self.DNS, resolve=resolve, cache={}, wanted={"192.0.2.1", "192.0.2.3"})
        self.assertEqual(calls, ["a.example"])
        self.assertEqual(m["192.0.2.1"], "a.example")
        calls.clear()
        agent.pqc_name_map(self.DNS, resolve=resolve, cache={}, wanted={"192.0.2.3"})
        self.assertEqual(calls, [])                         # the captured answer already names it

    def _collector(self, **kw):
        d = tempfile.mkdtemp()
        h = agent.HistoryDB(path=os.path.join(d, "h.db"))
        return h, agent.PQCCollector(h, enabled=True, **kw)

    def test_exposure_does_no_dns_when_probes_are_off_or_isolated(self):
        for kw, off in (({"probe_enabled": False}, None), ({}, "isolate"), ({}, "setting")):
            iso = {"on": off == "isolate"}
            h, c = self._collector(is_isolated=lambda: iso["on"], **kw)
            if off == "setting":
                self.assertTrue(c.set_probe(False)["ok"])
            h.pqc_outbound = lambda days: [{"raddr": "192.0.2.1", "rport": 443, "proto": "TCP", "exe": "/usr/bin/curl"}]
            h.recent_dns = lambda days, limit: [{"qname": "a.example", "qtype": "A"}]
            seen = []
            orig = agent.socket.getaddrinfo
            agent.socket.getaddrinfo = lambda *a, **k: seen.append(a) or []
            try:
                c._default_exposure(c)
            finally:
                agent.socket.getaddrinfo = orig
            self.assertEqual(seen, [], (kw, off))
            self.assertFalse(c.status()["outbound_allowed"])

    def test_runtime_switch_persists_and_cannot_lift_the_command_line_floor(self):
        h, c = self._collector()
        self.assertTrue(c.status()["outbound_allowed"])
        self.assertTrue(c.set_probe(False)["ok"])
        self.assertIsNone(c.probe("tls", "192.0.2.1", 443))
        self.assertIsNone(c.learn_name("192.0.2.1", 443))
        c2 = agent.PQCCollector(h, enabled=True)                       # restart: the setting is kept
        self.assertFalse(c2.probe_enabled)
        self.assertTrue(c2.set_probe(True)["ok"])
        self.assertTrue(agent.PQCCollector(h, enabled=True).probe_enabled)
        _h, forced = self._collector(probe_enabled=False)
        r = forced.set_probe(True)
        self.assertFalse(r["ok"])
        self.assertIn("--no-pqc-probe", r["error"])
        self.assertTrue(forced.status()["probe_forced_off"])
        self.assertFalse(c.set_probe("yes")["ok"])                    # booleans only

    def test_the_mesh_may_drive_the_switch_but_not_rescans(self):
        wl = agent.MeshReporter.WRITE_WHITELIST
        self.assertIn("/api/pqc-probe", wl)
        self.assertNotIn("/api/pqc", wl)


INV = {"collected_at": 1796537000, "libraries": [
           {"stack": "openssl", "version": "3.5.1", "status": "pq-default", "name": "OpenSSL",
            "path": "/Users/bob/.pyenv/versions/3.13/lib/libssl.3.dylib", "note": "used by /home/carol/bin/x"},
           {"stack": "openssl", "version": "3.0.2", "status": "classical", "name": "OpenSSL",
            "path": "/Users/agent/lib/libssl.dylib"},
           {"stack": "openssl", "version": "3.0.3", "status": "classical", "name": "OpenSSL",
            "path": "/Users/Shared/lib/libssl.dylib"}],
       "runtimes": [], "ssh": None, "certificates": [], "vpn": [], "safe": [], "errors": [],
       "listeners": [
           {"port": 8443, "addresses": ["127.0.0.1"], "exposed": False, "processes": ["a"], "service": "tls",
            "verdict": "pq", "group": "X25519MLKEM768", "confidence": "high"},
           {"port": 8443, "addresses": ["192.0.2.10"], "exposed": True, "processes": ["b"], "service": "tls",
            "verdict": "classical", "confidence": "high"}]}


class CbomListenerIdsAndRedaction(unittest.TestCase):
    def bom(self):
        return agent.pqc_cbom(INV, None, agent.PQC_CATALOG, host="h", home="/Users/agent", now=1796540000)

    def test_every_bom_ref_is_unique(self):
        refs = [c["bom-ref"] for c in self.bom()["components"]]
        self.assertEqual(len(refs), len(set(refs)), refs)
        listeners = [c for c in self.bom()["components"] if "listener-" in c["bom-ref"]]
        self.assertEqual(len(listeners), 2)

    def test_dependencies_point_at_real_components(self):
        b = self.bom()
        refs = {c["bom-ref"] for c in b["components"]} | {"host"}
        for d in b["dependencies"]:
            for r in d.get("dependsOn", []) + d.get("provides", []):
                self.assertIn(r, refs)

    def test_no_username_survives(self):
        text = json.dumps(self.bom())
        for name in ("/Users/bob", "/home/carol", "/Users/agent"):
            self.assertNotIn(name, text)
        self.assertIn("~user1/.pyenv", text)
        self.assertIn("~user2/bin/x", text)
        self.assertIn("~/lib/libssl.dylib", text)                  # the agent's own home
        self.assertIn("/Users/Shared/lib", text)                   # not a home

    def test_redaction_is_consistent_within_one_export(self):
        b = agent.pqc_cbom_redact({"a": "/Users/bob/x", "b": ["/Users/bob/y", "/Users/eve/z"]})
        self.assertEqual(b, {"a": "~user1/x", "b": ["~user1/y", "~user2/z"]})


# ---------------------------------------------------------------------------------------------------
# Review round 2
# ---------------------------------------------------------------------------------------------------
SSH_SERVER = {"proto": "ssh", "verdict": "pq", "group": "mlkem768x25519-sha256", "confidence": "high",
              "kex": ["mlkem768x25519-sha256", "curve25519-sha256"], "sni": None}
PQ_CMD = "ssh -o KexAlgorithms=mlkem768x25519-sha256 other.example"
CLASSICAL_CMD = "ssh -o KexAlgorithms=curve25519-sha256 target.example"


class SshJudgesTheRecordedSession(unittest.TestCase):
    """Round 2, P1: with two SSH sessions running, the destination's row used whichever ssh process
    came first, so a classical session to the target was reported 'protected / verified' because of
    another session's PQ override. Round 3, P1: a session is tied to its process INSTANCE (pids are
    reused, often by another ssh), and an unidentified session never yields 'verified'."""

    NOW = None

    def _exposure(self, rows, procs, past=None):
        d = tempfile.mkdtemp()
        h = agent.HistoryDB(path=os.path.join(d, "h.db"))
        c = agent.PQCCollector(h, enabled=True)
        c.inventory = {"ssh": SSH_INV}
        c._ssh_fn = lambda col: None                 # keep SSH_INV (never this host's real config)
        c._ssh_version_fn = lambda exe: "10.0"       # the fixture's ssh, whatever /usr/bin/ssh is here
        c._ssh_binary_fp_fn = lambda exe: None       # don't track this host's real ssh binary
        c.probe = lambda proto, host, port, sni=None, **kw: dict(SSH_SERVER, host=host, port=port)
        h.pqc_outbound = lambda days: rows
        h.recent_dns = lambda days, limit: []
        h.pqc_process_records = past or (lambda pid, exe, start, end: [])
        orig = agent.collect_processes
        agent.collect_processes = lambda: {k: dict(v) for k, v in procs.items()}
        try:
            exp = c._default_exposure(c)
        finally:
            agent.collect_processes = orig
        return [r for r in exp["rows"] if r["kind"] == "ssh"]

    @staticmethod
    def _row(pid, first_ago=600, last_ago=60):
        now = int(time.time())
        return {"raddr": "203.0.113.5", "rport": 22, "proto": "TCP", "exe": "/usr/bin/ssh", "proc_name": "ssh",
                "public": 1, "times_seen": 1, "first_seen": now - first_ago, "last_seen": now - last_ago, "pid": pid}

    @staticmethod
    def _proc(cmd, elapsed="20:00"):                         # started 20 minutes ago: before the connection
        return {"exe": "/usr/bin/ssh", "user": "alice", "cmdline": cmd, "elapsed": elapsed}

    def test_the_recorded_session_decides_not_the_first_live_one(self):
        procs = {100: self._proc(PQ_CMD), 200: self._proc(CLASSICAL_CMD)}
        (r,) = self._exposure([self._row(200)], procs)
        self.assertEqual((r["outcome"], r["negotiated"], r["confidence"]),
                         ("harvestable", "curve25519-sha256", "verified"))

    def test_sessions_that_disagree_are_reported_as_ambiguous(self):
        procs = {100: self._proc(PQ_CMD), 200: self._proc(CLASSICAL_CMD)}
        (r,) = self._exposure([self._row(100), self._row(200)], procs)
        self.assertEqual((r["outcome"], r["confidence"]), ("unknown", "low"))
        self.assertIn("different key-exchange settings", r["note"])
        self.assertEqual(r["client"]["status"], "mixed")

    def test_an_exited_session_uses_its_recorded_process(self):
        past = lambda pid, exe, start, end: [{"user": "alice", "cmdline": CLASSICAL_CMD}] if pid == 300 else []
        (r,) = self._exposure([self._row(300)], {}, past)
        self.assertEqual((r["outcome"], r["confidence"]), ("harvestable", "verified"))

    def test_an_unattributable_session_is_never_verified(self):
        (r,) = self._exposure([self._row(300)], {})
        self.assertEqual(r["outcome"], "protected")             # the system config (PQ) still applies…
        self.assertEqual(r["confidence"], "expected")            # …but it can't be verified for that session
        self.assertIn("couldn't be identified", r["note"])

    def test_a_reused_pid_running_another_program_is_not_trusted(self):
        procs = {200: dict(self._proc(PQ_CMD), exe="/bin/zsh")}
        past = lambda pid, exe, start, end: [{"user": "alice", "cmdline": CLASSICAL_CMD}]
        (r,) = self._exposure([self._row(200)], procs, past)
        self.assertEqual(r["negotiated"], "curve25519-sha256")

    # ---- round 3 ----
    def test_a_connection_with_no_recorded_pid_is_never_verified(self):
        """Round 3 repro 1: no pid -> the system config was used with full confidence."""
        (r,) = self._exposure([self._row(None)], {100: self._proc(PQ_CMD)})
        self.assertEqual((r["outcome"], r["confidence"]), ("protected", "expected"))
        self.assertIn("no process was recorded", r["note"])

    def test_a_later_ssh_that_reused_the_pid_is_not_the_session(self):
        """Round 3 repro 2: a later ssh session got the same pid (same program); its PQ override was
        used for the earlier, classical connection. It started after the connection, so it isn't it."""
        later = self._proc(PQ_CMD, elapsed="00:30")            # started 30 s ago; the connection 10 min ago
        (r,) = self._exposure([self._row(200)], {200: later})
        self.assertNotEqual(r["confidence"], "verified")
        self.assertIn("started after the connection", r["note"])
        # …and with the recorded instance in history, that instance decides
        past = lambda pid, exe, start, end: [{"user": "alice", "cmdline": CLASSICAL_CMD}]
        (r,) = self._exposure([self._row(200)], {200: later}, past)
        self.assertEqual((r["outcome"], r["negotiated"], r["confidence"]),
                         ("harvestable", "curve25519-sha256", "verified"))

    def test_history_picks_the_instance_seen_during_the_connection_not_the_newest(self):
        """Round 3 repro 3: the history fallback took the newest process with that pid and program."""
        d = tempfile.mkdtemp()
        h = agent.HistoryDB(path=os.path.join(d, "h.db"))
        now = int(time.time())
        for cmd, first, last in ((CLASSICAL_CMD, now - 900, now - 50),      # held the connection
                                 (PQ_CMD, now - 30, now - 5)):              # newer, reused pid
            h.conn.execute("INSERT INTO processes(key,pid,ppid,user,name,exe,cmdline,first_seen,last_seen,times_seen)"
                           " VALUES(?,?,?,?,?,?,?,?,?,1)", (cmd, 200, 1, "alice", "ssh", "/usr/bin/ssh", cmd, first, last))
        h.conn.commit()
        self.assertEqual(h.pqc_process_records(200, "/usr/bin/ssh", now - 600, now - 60),
                         [{"user": "alice", "cmdline": CLASSICAL_CMD}])
        self.assertEqual(h.pqc_process_records(200, "/usr/bin/ssh", now - 20, now - 10),
                         [{"user": "alice", "cmdline": PQ_CMD}])
        self.assertEqual(h.pqc_process_records(200, "/bin/zsh", now - 600, now - 60), [])
        (r,) = self._exposure([self._row(200)], {}, h.pqc_process_records)
        self.assertEqual((r["outcome"], r["negotiated"], r["confidence"]),
                         ("harvestable", "curve25519-sha256", "verified"))

    def test_two_recorded_instances_in_one_window_are_ambiguous(self):
        past = lambda pid, exe, start, end: [{"user": "alice", "cmdline": CLASSICAL_CMD},
                                             {"user": "alice", "cmdline": PQ_CMD}]
        (r,) = self._exposure([self._row(200)], {}, past)
        self.assertNotEqual(r["confidence"], "verified")
        self.assertIn("more than one recorded ssh process", r["note"])

    def test_a_live_process_without_a_start_time_is_not_trusted(self):
        (r,) = self._exposure([self._row(200)], {200: dict(self._proc(CLASSICAL_CMD), elapsed=None)})
        self.assertNotEqual(r["confidence"], "verified")

    def test_history_records_processes_and_connections_together(self):
        """The history writer records both in the same snapshot, which is what the window match relies on."""
        d = tempfile.mkdtemp()
        h = agent.HistoryDB(path=os.path.join(d, "h.db"))
        proc = {"id": "proc:300", "type": "process", "label": "ssh", "severity": "info", "score": 0,
                "detail": {"pid": 300, "ppid": 1, "user": "alice", "exe": "/usr/bin/ssh", "cmdline": CLASSICAL_CMD}}
        rem = {"id": "remote:x", "type": "remote", "label": "203.0.113.5:22", "severity": "info", "score": 0,
               "detail": {"raddr": "203.0.113.5", "rport": 22, "proto": "TCP", "public": True}}
        now = int(time.time())
        h._record({"nodes": [proc, rem], "edges": [{"source": "proc:300", "target": "remote:x",
                                                     "rel": "connects_to"}]}, now)
        (row,) = h.pqc_outbound(7)
        self.assertEqual((row["pid"], row["first_seen"], row["last_seen"]), (300, now, now))
        self.assertEqual(h.pqc_process_records(300, "/usr/bin/ssh", row["first_seen"], row["last_seen"]),
                         [{"user": "alice", "cmdline": CLASSICAL_CMD}])


class PauseIsHonestAndImmediate(unittest.TestCase):
    """Round 2, P2: Pause reported success with a read-only history database (and the next start came
    up with probes on), and a pause during a DNS lookup didn't stop the next one."""

    def test_an_unsaved_pause_says_so(self):
        import sqlite3
        d = tempfile.mkdtemp()
        path = os.path.join(d, "h.db")
        h = agent.HistoryDB(path=path)
        h.conn.close()
        h.conn = sqlite3.connect("file:%s?mode=ro" % path, uri=True, check_same_thread=False)
        c = agent.PQCCollector(h, enabled=True)
        r = c.set_probe(False)
        self.assertTrue(r["ok"])
        self.assertFalse(r["persisted"])
        self.assertIn("until the agent restarts", r["warning"])
        self.assertFalse(c.outbound_allowed())                  # in effect now…
        self.assertTrue(c.status()["probe_unsaved"])            # …and visibly not saved
        self.assertTrue(agent.PQCCollector(h, enabled=True).probe_enabled)   # what a restart would do

    def test_a_saved_pause_says_so(self):
        h = agent.HistoryDB(path=os.path.join(tempfile.mkdtemp(), "h.db"))
        r = agent.PQCCollector(h, enabled=True).set_probe(False)
        self.assertTrue(r["persisted"])
        self.assertNotIn("warning", r)

    def test_a_pause_mid_lookup_stops_the_next_lookup(self):
        gate, calls = {"open": True}, []

        def resolve(n):
            calls.append(n)
            gate["open"] = False                                # the operator pauses during this lookup
            return {"192.0.2.1"}
        dns = [{"qname": "a.example", "qtype": "A"}, {"qname": "b.example", "qtype": "A"}]
        agent.pqc_name_map(dns, resolve=resolve, cache={}, allow_resolve=lambda: gate["open"])
        self.assertEqual(calls, ["a.example"])

    def test_overlapping_pause_and_resume_save_what_they_show(self):
        """Round 3, P2: Pause's write was delayed, Resume completed, then Pause's write landed. Both said
        'persisted' and probes showed enabled, but a fresh start loaded the saved Pause."""
        import threading
        h = agent.HistoryDB(path=os.path.join(tempfile.mkdtemp(), "h.db"))
        c = agent.PQCCollector(h, enabled=True)
        real, inside, release = h.meta_set, threading.Event(), threading.Event()

        def slow_first_write(key, value):
            if value == "off" and not release.is_set():
                inside.set()
                release.wait(5)
            return real(key, value)
        h.meta_set = slow_first_write
        out = {}
        pause = threading.Thread(target=lambda: out.__setitem__("pause", c.set_probe(False)))
        resume = threading.Thread(target=lambda: out.__setitem__("resume", c.set_probe(True)))
        pause.start()
        self.assertTrue(inside.wait(5))
        resume.start()
        resume.join(0.3)
        self.assertTrue(resume.is_alive())                      # Resume waits for Pause to finish
        release.set()
        pause.join(5)
        resume.join(5)
        self.assertEqual((out["pause"]["probe_enabled"], out["resume"]["probe_enabled"]), (False, True))
        self.assertTrue(out["pause"]["persisted"] and out["resume"]["persisted"])
        self.assertEqual(c.probe_enabled, h.meta_get("pqc_probe_setting") == "on")   # live == saved
        self.assertTrue(agent.PQCCollector(h, enabled=True).probe_enabled)           # a restart agrees

    def test_the_collector_passes_a_live_gate(self):
        with open(agent.__file__, encoding="utf-8") as f:
            src = f.read()
        self.assertIn("allow_resolve=collector.outbound_allowed, wanted=wanted", src)


class CbomRefsFromRedactedPaths(unittest.TestCase):
    """Round 2, P2: references were hashed from the raw path, so changing only the username changed a
    library's bom-ref even though its displayed path stayed ~user1/lib/libssl.so."""

    def _refs(self, user):
        inv = dict(INV, libraries=[{"stack": "openssl", "version": "3.0.2", "status": "classical", "name": "OpenSSL",
                                    "path": "/home/%s/lib/libssl.so" % user}],
                   vpn=[{"name": "wg0", "kind": "wireguard", "path": "/home/%s/wg0.conf" % user, "status": "classical"}],
                   runtimes=[{"kind": "python", "name": "Python", "path": "/home/%s/py/bin/python3" % user,
                              "stack": "openssl", "version": "3.0.2", "status": "classical"}])
        bom = agent.pqc_cbom(inv, None, agent.PQC_CATALOG, host="h", home="/root", now=1796540000)
        return sorted(c["bom-ref"] for c in bom["components"]), json.dumps(bom)

    def test_refs_do_not_depend_on_the_username(self):
        a, text_a = self._refs("bob")
        b, text_b = self._refs("carol")
        self.assertEqual(a, b)
        self.assertNotIn("bob", text_a)
        self.assertNotIn("carol", text_b)

    def test_two_users_same_relative_path_still_get_distinct_refs(self):
        inv = dict(INV, libraries=[{"stack": "openssl", "version": "3.0.2", "status": "classical", "name": "OpenSSL",
                                    "path": "/home/%s/lib/libssl.so" % u} for u in ("bob", "carol")])
        refs = [c["bom-ref"] for c in agent.pqc_cbom(inv, None, agent.PQC_CATALOG, home="/root")["components"]
                if c["bom-ref"].startswith("software/openssl/")]
        self.assertEqual(len(refs), len(set(refs)))
        self.assertEqual(len(refs), 2)


class TruncationNoticeIsBounded(unittest.TestCase):
    """Round 2, P3: a long field name, once dropped, made the evidence_truncated notice itself push the
    record over the cap (70,028 bytes)."""

    def test_a_long_dropped_field_name_does_not_break_the_cap(self):
        det = {"cmdline": "curl x", "A" * 70000: "y", "big": "z" * 7000}
        ev = agent.alert_evidence({"detail": det})
        self.assertLessEqual(len(json.dumps(ev)), agent.ALERT_EVIDENCE_MAX_BYTES)
        self.assertTrue(all(len(n) <= agent.ALERT_TRUNCATED_NAME_CHARS + 1 for n in ev["evidence_truncated"]))

    def test_many_long_names_stay_within_the_notice_budget(self):
        det = {"cmdline": "c", **{("k%03d" % i) + "N" * 900: "v" * 900 for i in range(120)}}
        ev = agent.alert_evidence({"detail": det})
        self.assertLessEqual(len(json.dumps(ev)), agent.ALERT_EVIDENCE_MAX_BYTES)
        self.assertLessEqual(len(json.dumps(ev["evidence_truncated"])), agent.ALERT_TRUNCATED_NOTICE_BYTES)

    def test_the_last_resort_always_terminates(self):
        """Found while checking the round-2 tests against the old code: halving a 2-character clamped
        string ("c…") gave the same length back, so the last-resort loop could spin forever."""
        for det in ({"cmdline": "c", "exe": "e", "evidence_truncated": ["N" * 70000]},
                    {"cmdline": "curl x", "A" * 70000: "y"}):
            for cap in (60, 4000, agent.ALERT_EVIDENCE_MAX_BYTES):
                ev = agent.fit_alert_evidence(dict(det), cap=cap)
                self.assertLessEqual(len(json.dumps(ev)), cap, cap)

    def test_long_nested_keys_are_cut(self):
        ev = agent.alert_evidence({"detail": {"env": {"K" * 5000: "v"}}})
        self.assertEqual([len(k) for k in ev["env"]], [agent.ALERT_EVIDENCE_KEY_CAP])


# ---------------------------------------------------------------------------- round 4
LEGACY_PQ = ["sntrup761x25519-sha512", "curve25519-sha256"]      # also 'pq', but not what the server offers


def ssh_dest():
    return {"kind": "ssh", "ip": "203.0.113.5", "port": 22}


class EveryHostPolicyIsJudgedAgainstTheServer(unittest.TestCase):
    """Round 4, P1a: the check compared policy LABELS. A Host block that is also 'pq' but shares only a
    classical algorithm with the server went unnoticed, and the row read 'protected / verified'."""

    def _judge(self, overrides):
        inv = dict(SSH_INV, client=dict(SYSTEM, overrides=overrides))
        client = refine(inv, user="alice", cmdline="ssh target.example")
        return client, agent.pqc_outcome(ssh_dest(), SSH_SERVER, client)

    def test_a_same_label_override_that_negotiates_classical_withholds_verified(self):
        """The auditor's fixture: both policies count as 'pq'; only the global one shares a PQ algorithm
        with the server, the Host block would pick X25519."""
        ov = {"verdict": "pq", "scope": "Host legacy", "source": "/etc/ssh/ssh_config:9", "kex": LEGACY_PQ}
        client, o = self._judge([ov])
        self.assertEqual((o["outcome"], o["confidence"]), ("protected", "expected"))
        self.assertIn("Host legacy block would negotiate curve25519-sha256", o["note"])

    def test_an_override_with_no_common_algorithm_is_named(self):
        ov = {"verdict": "pq", "scope": "Match host *.lab", "source": "x:2", "kex": ["sntrup761x25519-sha512"]}
        _, o = self._judge([ov])
        self.assertEqual(o["confidence"], "expected")
        self.assertIn("no key exchange in common", o["note"])

    def test_a_different_list_that_negotiates_the_same_keeps_verified(self):
        """Precision: a block that differs on paper but lands on the same algorithm with THIS server
        can't change the answer, so it doesn't cost 'verified' (the old label check would have, had the
        labels differed)."""
        ov = {"verdict": "classical-preferred", "scope": "Host x", "source": "x:3",
              "kex": ["mlkem768x25519-sha256"]}
        _, o = self._judge([ov])
        self.assertEqual((o["outcome"], o["confidence"]), ("protected", "verified"))

    def test_a_block_after_the_global_value_is_shadowed(self):
        """ssh keeps the first value it reads, so a Host block AFTER a global KexAlgorithms never applies;
        one BEFORE it does."""
        glob = ("/etc/ssh/ssh_config", 1, "kexalgorithms", "mlkem768x25519-sha256,curve25519-sha256")
        host = [("/etc/ssh/ssh_config", 5, "host", "legacy"),
                ("/etc/ssh/ssh_config", 6, "kexalgorithms", ",".join(LEGACY_PQ))]
        default = agent.pqc_ssh_default_kex("10.0")
        after = agent.pqc_ssh_effective([glob] + host, default)
        self.assertTrue(after["overrides"][0]["shadowed"])
        self.assertEqual(after["overrides"][0]["kex"], LEGACY_PQ)
        _, o = self._judge(after["overrides"])
        self.assertEqual(o["confidence"], "verified")
        before = agent.pqc_ssh_effective(host + [("/etc/ssh/ssh_config", 8, "host", "*"),
                                                 ("/etc/ssh/ssh_config", 9) + glob[2:]], default)
        self.assertFalse(before["overrides"][0]["shadowed"])
        _, o = self._judge(before["overrides"])
        self.assertEqual(o["confidence"], "expected")

    def test_a_command_line_kex_still_beats_every_block(self):
        ov = {"verdict": "pq", "scope": "Host legacy", "source": "x:1", "kex": LEGACY_PQ}
        inv = dict(SSH_INV, client=dict(SYSTEM, overrides=[ov]))
        client = refine(inv, user="alice", cmdline="ssh -o KexAlgorithms=mlkem768x25519-sha256 legacy")
        self.assertNotIn("alternatives", client)
        self.assertEqual(agent.pqc_outcome(ssh_dest(), SSH_SERVER, client)["confidence"], "verified")


class TheRowCoversAllItsTraffic(unittest.TestCase):
    """Round 4, P1b: rows with no pid counted toward the destination's traffic but not its attribution,
    so 1 identified session made all 81 observations 'protected / verified'. Sessions past the 20-session
    cap were dropped the same way."""

    _exposure = SshJudgesTheRecordedSession._exposure                  # same fixtures, without re-running
    _row = staticmethod(SshJudgesTheRecordedSession._row)               # the round-3 tests
    _proc = staticmethod(SshJudgesTheRecordedSession._proc)

    def test_unattributed_observations_withhold_verified(self):
        """The auditor's fixture: 1 attributed observation, 80 with no pid."""
        rows = [self._row(200), dict(self._row(None), times_seen=80)]
        (r,) = self._exposure(rows, {200: self._proc(PQ_CMD)})
        self.assertEqual(r["volume"], 81)
        self.assertEqual((r["outcome"], r["confidence"]), ("protected", "expected"))
        self.assertIn("80 of 81 connections", r["note"])

    def test_every_observation_attributed_stays_verified(self):
        (r,) = self._exposure([self._row(200)], {200: self._proc(PQ_CMD)})
        self.assertEqual((r["outcome"], r["confidence"]), ("protected", "verified"))

    def test_sessions_past_the_cap_withhold_verified(self):
        pids = list(range(1000, 1000 + agent.PQC_SSH_PIDS_CAP + 5))
        procs = {p: self._proc(PQ_CMD) for p in pids}
        (r,) = self._exposure([self._row(p) for p in pids], procs)
        self.assertEqual(r["confidence"], "expected")
        self.assertIn("only the latest %d of its %d sessions" % (agent.PQC_SSH_PIDS_CAP, len(pids)), r["note"])
        r = agent.pqc_ssh_refine_for_pids(dict(BASE), SSH_INV, "/usr/bin/ssh",
                                          [(p, time.time() - 600, time.time() - 60) for p in pids],
                                          {p: dict(v, start=time.time() - 1200) for p, v in procs.items()},
                                          home_of=lambda u: "/Users/" + u)
        self.assertEqual(r["confidence"], "medium")
        self.assertIn("sessions were checked", r["doubt"])


# ---------------------------------------------------------------------------- round 5
CLASSICAL_SYS = {"verdict": "classical", "kex": ["curve25519-sha256"], "source": "/etc/ssh/ssh_config:1",
                 "overrides": []}
CLASSICAL_INV = dict(SSH_INV, client=CLASSICAL_SYS)


def fake_run(argv, timeout=None):
    if argv[:2] == ["ssh", "-V"]:
        return 0, "", "OpenSSH_10.0p2, LibreSSL 3.3.6"
    if argv[:2] == ["ssh", "-Q"]:
        return 0, "mlkem768x25519-sha256\nsntrup761x25519-sha512\ncurve25519-sha256\n", ""
    return 1, "", ""


class CommandLinesAreReadLikeOpenSSH(unittest.TestCase):
    """Round 5, P1: the parser scanned the whole command line, so a `-oKexAlgorithms=` in the REMOTE
    command was taken as an ssh option (ssh -G kept the classical policy; both agents said protected,
    high)."""

    def test_an_option_in_the_remote_command_is_not_an_ssh_option(self):
        """The auditor's fixture."""
        r = refine(CLASSICAL_INV, user="alice",
                   cmdline="ssh target.example echo -oKexAlgorithms=mlkem768x25519-sha256")
        self.assertEqual((r["status"], r["kex"], r["confidence"]), ("classical", ["curve25519-sha256"], "medium"))
        self.assertIn("after where ssh stops reading options", r["doubt"])
        o = agent.pqc_outcome(ssh_dest(), SSH_SERVER, r)
        self.assertEqual((o["outcome"], o["confidence"]), ("harvestable", "expected"))

    def test_options_right_after_the_destination_still_apply(self):
        """OpenSSH reads options again after the destination (`ssh host -oX=…`)."""
        r = refine(user="alice", cmdline="ssh target.example -oKexAlgorithms=curve25519-sha256")
        self.assertEqual((r["status"], r["confidence"]), ("classical", "high"))
        r = refine(user="alice", cmdline="ssh -- target.example -oKexAlgorithms=curve25519-sha256")
        self.assertEqual((r["status"], r["confidence"]), ("pq-default", "medium"))   # after `--`: a command

    def test_getopt_clusters_and_option_values(self):
        for cmd in ("ssh -vvoKexAlgorithms=curve25519-sha256 host", "ssh -p 2222 -o KexAlgorithms=curve25519-sha256 h",
                    "ssh -4Cp2222 -l alice -oKexAlgorithms=curve25519-sha256 h",
                    "/usr/bin/ssh -i /k -J jump -oKexAlgorithms=curve25519-sha256 h ls -l"):
            r = refine(user="alice", cmdline=cmd)
            self.assertEqual((r["status"], r["confidence"]), ("classical", "high"), cmd)
        r = refine(user="alice", cmdline="ssh -l -oKexAlgorithms=curve25519-sha256 h")   # that's -l's value
        self.assertEqual(r["status"], "pq-default")

    def test_lost_spaces_withhold_high(self):
        r = refine(user="alice", cmdline="ssh -o KexAlgorithms curve25519-sha256 host")   # argv "KexAlgorithms x"
        self.assertEqual((r["status"], r["confidence"]), ("classical", "medium"))
        self.assertIn("held spaces", r["doubt"])
        r = refine(user="alice", cmdline="ssh -o ProxyCommand=ssh -oKexAlgorithms=curve25519-sha256 -W %h:%p "
                                         "jump target")                # the inner ssh's option, or the outer's?
        self.assertEqual(r["confidence"], "medium")

    def test_an_unreadable_command_line_withholds_high(self):
        for cmd in ("ssh: /Users/alice/.ssh/cm-alice@target:22 [mux]", "ssh -Z host", "", None):
            r = refine(user="alice", cmdline=cmd)
            self.assertEqual(r["confidence"], "medium", cmd)

    def test_scp_and_sftp_stop_at_their_first_operand(self):
        r = refine(user="alice", cmdline="scp -P 2222 -o KexAlgorithms=curve25519-sha256 a b:")
        self.assertEqual((r["status"], r["confidence"]), ("classical", "high"))
        r = refine(user="alice", cmdline="scp a -oKexAlgorithms=curve25519-sha256 b:")
        self.assertEqual((r["status"], r["confidence"]), ("pq-default", "medium"))
        r = refine(user="alice", cmdline="sftp -b batch -oKexAlgorithms=curve25519-sha256 host")
        self.assertEqual((r["status"], r["confidence"]), ("classical", "high"))


def _lines(text, path="/etc/ssh/ssh_config"):
    out = []
    for n, raw in enumerate(text.splitlines(), 1):
        k, _, v = raw.strip().partition(" ")
        out.append((path, n, k.lower(), v.strip()))
    return out


class APolicyReadInPartSaysSo(unittest.TestCase):
    """Round 5, P2: blocks past the 40-block cap were dropped silently. With the destination's classical
    block 41st (before the global PQ value), both agents said protected / verified. Include limits and
    unreadable files dropped policy the same way."""

    DEFAULT = agent.pqc_ssh_default_kex("10.0")

    def _config(self, n_before, target_kex="curve25519-sha256"):
        text = ""
        for i in range(n_before):
            text += "Host h%d\nKexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n" % i
        text += "Host target.example\nKexAlgorithms %s\n" % target_kex
        text += "Host *\nKexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n"
        return agent.pqc_ssh_effective(_lines(text), self.DEFAULT)

    def test_the_41st_block_is_flagged_not_dropped_silently(self):
        """The auditor's fixture."""
        eff = self._config(40)
        self.assertEqual(len(eff["overrides"]), 40)
        self.assertIn("41 Host or Match blocks", eff["incomplete"][0])
        client = refine(dict(SSH_INV, client=eff), user="alice", cmdline="ssh target.example")
        o = agent.pqc_outcome(ssh_dest(), SSH_SERVER, client)
        self.assertEqual((o["outcome"], o["confidence"]), ("protected", "expected"))
        self.assertIn("only 40 were checked", o["note"])

    def test_under_the_cap_the_block_is_judged(self):
        eff = self._config(10)
        self.assertNotIn("incomplete", eff)
        client = refine(dict(SSH_INV, client=eff), user="alice", cmdline="ssh target.example")
        self.assertIn("Host target.example block would negotiate curve25519-sha256",
                      agent.pqc_outcome(ssh_dest(), SSH_SERVER, client)["note"])

    def test_shadowed_blocks_dont_use_up_the_cap(self):
        text = "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n" + "".join(
            "Host h%d\nKexAlgorithms curve25519-sha256\n" % i for i in range(60))
        eff = agent.pqc_ssh_effective(_lines(text), self.DEFAULT)
        self.assertNotIn("incomplete", eff)

    def test_includes_too_deep_unreadable_or_unexpandable_are_flagged(self):
        d = tempfile.mkdtemp()
        for i in range(5):                                            # config -> i0 -> i1 -> i2 -> i3 -> i4
            with open(os.path.join(d, "i%d" % i), "w") as f:
                f.write("Include i%d\n" % (i + 1) if i < 4 else "KexAlgorithms curve25519-sha256\n")
        with open(os.path.join(d, "config"), "w") as f:
            f.write("Include i0\n")
        meta = {}
        agent.pqc_ssh_config_lines(os.path.join(d, "config"), d, meta=meta)
        self.assertIn("more than 3 deep", " ".join(meta["incomplete"]))
        os.mkdir(os.path.join(d, "conf.d"))
        with open(os.path.join(d, "config2"), "w") as f:
            f.write("Include conf.d\nInclude ssh.d/%h.conf\n")
        meta = {}
        agent.pqc_ssh_config_lines(os.path.join(d, "config2"), d, meta=meta)
        self.assertIn("couldn't be read (conf.d", " ".join(meta["incomplete"]))
        self.assertIn("can't expand", " ".join(meta["incomplete"]))
        self.assertGreater(meta["mtime"], 0)

    def test_inventory_carries_it_to_the_users_config(self):
        """A user whose config only Includes a file that can't be read now has an entry (it may set
        KexAlgorithms), flagged incomplete."""
        etc, home = tempfile.mkdtemp(), tempfile.mkdtemp()
        os.makedirs(os.path.join(home, ".ssh", "secret.d"))
        with open(os.path.join(home, ".ssh", "config"), "w") as f:
            f.write("Include secret.d\n")
        inv = agent.pqc_ssh_inventory([home], run_cmd=fake_run, euid=501, etc=etc)
        (u,) = inv["client_users"]
        self.assertEqual(u["home"], home)
        self.assertIn("couldn't be read", u["incomplete"][0])
        self.assertIn(home, inv["client_config_mtime"])
        r = agent.pqc_ssh_client_refine(dict(BASE), inv, user="alice", cmdline="ssh host", home_of=lambda u: home)
        self.assertEqual(r["confidence"], "medium")


class AConfigChangedAfterTheConnection(unittest.TestCase):
    """Round 5, found while checking: the client policy is the config as it is NOW. A connection that
    started before an edit may have used other settings, so it is never 'verified'."""

    def _judge(self, inv, start):
        now = time.time()
        procs = {200: {"exe": "/usr/bin/ssh", "user": "alice", "cmdline": "ssh target.example", "start": start}}
        return agent.pqc_ssh_refine_for_pids(dict(BASE), inv, "/usr/bin/ssh", [(200, now - 600, now - 60)], procs,
                                             home_of=lambda u: "/Users/" + u)

    def test_a_system_config_edited_after_the_session_started(self):
        now = time.time()
        r = self._judge(dict(SSH_INV, client=dict(SYSTEM, changed_at=int(now - 300))), now - 1200)
        self.assertEqual(r["confidence"], "medium")
        self.assertIn("changed after this connection started", r["doubt"])
        r = self._judge(dict(SSH_INV, client=dict(SYSTEM, changed_at=int(now - 86400))), now - 1200)
        self.assertEqual(r["confidence"], "high")

    def test_the_users_own_config_edited_after_counts_even_without_kex_settings(self):
        now = time.time()
        inv = dict(SSH_INV, client_config_mtime={"/Users/alice": int(now - 120)})
        self.assertEqual(self._judge(inv, now - 1200)["confidence"], "medium")
        inv = dict(SSH_INV, client_config_mtime={"/Users/bob": int(now - 120)})       # someone else's
        self.assertEqual(self._judge(inv, now - 1200)["confidence"], "high")

    def test_a_command_line_kex_doesnt_depend_on_the_config(self):
        now = time.time()
        inv = dict(SSH_INV, client=dict(SYSTEM, changed_at=int(now)))
        r = agent.pqc_ssh_client_refine(dict(BASE), inv, user="alice", since=now - 600,
                                        cmdline="ssh -oKexAlgorithms=curve25519-sha256 h",
                                        home_of=lambda u: "/Users/" + u)
        self.assertEqual(r["confidence"], "high")


# ---------------------------------------------------------------------------- round 6
from unittest import mock  # noqa: E402


def _exposure_with(inv_cached, inv_now=None, version="10.0", procs=None, rows=None):
    """The exposure step with a cached inventory and (optionally) what a fresh read finds now."""
    d = tempfile.mkdtemp()
    h = agent.HistoryDB(path=os.path.join(d, "h.db"))
    c = agent.PQCCollector(h, enabled=True)
    c.inventory = {"ssh": inv_cached}
    c._ssh_fn = lambda col: inv_now
    c._ssh_version_fn = lambda exe: version
    c._ssh_binary_fp_fn = lambda exe: None
    c.probe = lambda proto, host, port, sni=None, **kw: dict(SSH_SERVER, host=host, port=port)
    now = int(time.time())
    h.pqc_outbound = lambda days: rows or [{"raddr": "203.0.113.5", "rport": 22, "proto": "TCP", "exe": "/usr/bin/ssh",
                                           "proc_name": "ssh", "public": 1, "times_seen": 1, "first_seen": now - 600,
                                           "last_seen": now - 60, "pid": 200}]
    h.recent_dns = lambda days, limit: []
    h.pqc_process_records = lambda pid, exe, start, end: []
    procs = procs or {200: {"exe": "/usr/bin/ssh", "user": "alice", "cmdline": "ssh target.example",
                            "elapsed": "20:00"}}
    orig = agent.collect_processes
    agent.collect_processes = lambda: {k: dict(v) for k, v in procs.items()}
    try:
        exp = c._default_exposure(c)
    finally:
        agent.collect_processes = orig
    (r,) = [r for r in exp["rows"] if r["kind"] == "ssh"]
    return c, r


class ThePolicyIsReadFreshEachPass(unittest.TestCase):
    """Round 6, P1: exposure passes reused the SSH inventory (rebuilt every 6 hours, restored after a
    restart). A policy changed in between was judged by the old one, with the old timestamps: ssh -G
    showed the new classical policy while both agents said protected / verified."""

    def test_a_policy_changed_since_the_inventory_is_judged_by_the_new_one(self):
        """The auditor's fixture."""
        now = int(time.time())
        old = dict(SSH_INV, client=dict(SYSTEM, changed_at=now - 86400))
        new = dict(CLASSICAL_INV, client=dict(CLASSICAL_SYS, changed_at=now - 120))
        c, r = _exposure_with(old, new)
        self.assertEqual(r["outcome"], "harvestable")                       # the policy in force now…
        self.assertEqual(r["confidence"], "expected")                       # …edited after the connection began
        self.assertIn("changed after this connection started", r["note"])
        self.assertIs(c.inventory["ssh"], new)                              # the inventory view is refreshed
        self.assertIs(c._cycle_ssh, new)

    def test_the_downgrade_watch_reuses_this_passs_read(self):
        c, _ = _exposure_with(SSH_INV, CLASSICAL_INV)
        with mock.patch.object(agent, "pqc_platform_watch", return_value={"ssh_homes": [], "openssl": {}}), \
                mock.patch.object(agent, "pqc_ssh_inventory", side_effect=AssertionError("read twice")):
            st = c._default_watch(c)
        self.assertEqual(st["ssh_client"]["verdict"], "classical")

    def test_an_unchanged_policy_still_verifies(self):
        now = int(time.time())
        inv = dict(SSH_INV, client=dict(SYSTEM, changed_at=now - 86400))
        _, r = _exposure_with(inv, inv)
        self.assertEqual((r["outcome"], r["confidence"]), ("protected", "verified"))


class IncludeFollowsSsh(unittest.TestCase):
    """Round 6, P2: Include was split on spaces, so a quoted path with a space never reached the reader
    and nothing was flagged (ssh -G loaded the included classical policy; the agents said protected /
    verified). Found while checking: ssh restores the including file's Host / Match scope after an
    Include; the agent didn't, so later lines could change scope."""

    DEFAULT = agent.pqc_ssh_default_kex("10.0")

    def _effective(self, main, files):
        d = tempfile.mkdtemp()
        for name, text in files.items():
            p = os.path.join(d, name)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w") as f:
                f.write(text)
        with open(os.path.join(d, "config"), "w") as f:
            f.write(main)
        meta = {}
        lines = agent.pqc_ssh_config_lines(os.path.join(d, "config"), d, meta=meta)
        return agent.pqc_ssh_effective(lines, self.DEFAULT, meta=meta)

    def test_a_quoted_include_path_with_a_space_is_read(self):
        """The auditor's fixture."""
        files = {"conf dir/legacy.conf": "KexAlgorithms curve25519-sha256\n"}
        tail = "Host *\nKexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n"
        for inc in ('Include "conf dir/legacy.conf"\n', "Include 'conf dir/legacy.conf'\n",
                    "Include conf\\ dir/legacy.conf\n"):
            eff = self._effective(inc + tail, files)
            self.assertEqual((eff["verdict"], eff["kex"]), ("classical", ["curve25519-sha256"]), inc)
            self.assertNotIn("incomplete", eff)

    def test_a_line_ssh_would_reject_marks_the_policy_incomplete(self):
        eff = self._effective('Include "conf dir/legacy.conf\nKexAlgorithms mlkem768x25519-sha256\n', {})
        self.assertIn("couldn't be read as ssh reads it", eff["incomplete"][0])

    def test_a_quoted_kexalgorithms_value(self):
        eff = self._effective('KexAlgorithms "curve25519-sha256"\n', {})
        self.assertEqual(eff["kex"], ["curve25519-sha256"])

    def test_an_include_restores_the_including_files_scope(self):
        files = {"hosts.conf": "Host legacy\nKexAlgorithms sntrup761x25519-sha512\n"}
        eff = self._effective("Include hosts.conf\nKexAlgorithms curve25519-sha256\n", files)
        self.assertEqual(eff["configured"], "curve25519-sha256")          # global again after the Include
        self.assertEqual([o["scope"] for o in eff["overrides"]], ["Host legacy"])


class EachConnectionUsesItsOwnSsh(unittest.TestCase):
    """Round 6, found while checking: every SSH connection got the defaults of the `ssh` on the agent's
    PATH, even one made by another ssh binary (Homebrew, a vendored one) with different defaults."""

    def test_the_version_is_read_from_the_binary_without_running_it(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "ssh")
        with open(p, "wb") as f:                     # own version + an older-peer compatibility table
            f.write(b"\x7fELF...OpenSSH_6.6.1*\x00OpenSSH_7.4*\x00OpenSSH_8.9p1\x00OpenSSH_8.9\x00rest")
        os.chmod(p, 0o644)                           # not executable: it is only read
        self.assertEqual(agent.pqc_ssh_binary_version(p, {}), "8.9p1")
        self.assertIsNone(agent.pqc_ssh_binary_version(os.path.join(d, "missing"), {}))

    def _policy(self, homes, default, etc="/etc/ssh"):
        return {"client": dict(agent.pqc_ssh_effective([], default), scope="system"), "client_users": [],
                "client_config_mtime": {}}

    def test_an_older_ssh_is_judged_by_its_own_defaults(self):
        with mock.patch.object(agent, "pqc_ssh_client_policy", side_effect=self._policy):
            _, r = _exposure_with(SSH_INV, version="8.4p1")                  # before PQ defaults (9.0)
        self.assertEqual((r["outcome"], r["negotiated"]), ("harvestable", "curve25519-sha256"))
        _, r = _exposure_with(SSH_INV, version="10.0p2")                    # same defaults: no re-read
        self.assertEqual((r["outcome"], r["confidence"]), ("protected", "verified"))

    def test_an_unreadable_version_withholds_verified(self):
        _, r = _exposure_with(SSH_INV, version=None)
        self.assertEqual((r["outcome"], r["confidence"]), ("protected", "expected"))
        self.assertIn("version of the ssh program", r["note"])


class ScpAndSftpChildrenAreReadable(unittest.TestCase):
    """Round 6, a round-5 regression: scp and sftp start an ssh child with fixed options
    (-oRemoteCommand=none; "-oForwardX11 no" as ONE argument), which round 5 took for lost spaces, so
    every scp / sftp connection was capped at 'expected'."""

    def test_scps_ssh_child(self):
        r = refine(user="alice", cmdline="/usr/bin/ssh -x -oPermitLocalCommand=no -oClearAllForwardings=yes "
                                         "-oRemoteCommand=none -oRequestTTY=no -oForwardAgent=no -l alice -- "
                                         "target.example scp -t /tmp")
        self.assertEqual((r["status"], r["confidence"]), ("pq-default", "high"))

    def test_sftps_ssh_child(self):
        r = refine(user="alice", cmdline="/usr/bin/ssh -oForwardX11 no -oPermitLocalCommand no "
                                         "-oClearAllForwardings yes -oForwardAgent no -l alice -s -- "
                                         "target.example sftp")
        self.assertEqual((r["status"], r["confidence"]), ("pq-default", "high"))

    def test_other_values_are_still_doubted(self):
        for cmd in ("ssh -oRemoteCommand=uptime host", "ssh -o LocalForward 8080 localhost:80 host"):
            self.assertEqual(refine(user="alice", cmdline=cmd)["confidence"], "medium", cmd)


# ---------------------------------------------------------------------------- round 7
import pwd  # noqa: E402

ME = pwd.getpwuid(os.getuid())              # a real user, so the exposure step can find the home


class AnIncludeKeepsItsCondition(unittest.TestCase):
    """Round 7, P1: an Include inside `Host legacy.example` applies only to that host, so a `Host *`
    inside the included file is conditional too. The agent took it as global (ssh -G showed classical
    for another host; both agents said Verified · Protected)."""

    DEFAULT = agent.pqc_ssh_default_kex("10.0")

    def _effective(self, main, files):
        d = tempfile.mkdtemp()
        for name, text in files.items():
            with open(os.path.join(d, name), "w") as f:
                f.write(text)
        with open(os.path.join(d, "config"), "w") as f:
            f.write(main)
        meta = {}
        return agent.pqc_ssh_effective(agent.pqc_ssh_config_lines(os.path.join(d, "config"), d, meta=meta),
                                       self.DEFAULT, meta=meta)

    def test_a_host_star_inside_a_conditional_include_is_not_global(self):
        """The auditor's fixture."""
        eff = self._effective("Host legacy.example\n  Include legacy.conf\nHost *\n  KexAlgorithms curve25519-sha256\n",
                              {"legacy.conf": "Host *\nKexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n"})
        self.assertEqual((eff["configured"], eff["verdict"]), ("curve25519-sha256", "classical"))
        self.assertEqual([o["scope"] for o in eff["overrides"]], ["Host legacy.example"])
        client = refine(dict(SSH_INV, client=eff), user="alice", cmdline="ssh other.example")
        o = agent.pqc_outcome(ssh_dest(), SSH_SERVER, client)
        self.assertEqual((o["outcome"], o["confidence"]), ("harvestable", "expected"))
        self.assertIn("Host legacy.example block would negotiate mlkem768x25519-sha256", o["note"])

    def test_nested_conditions_combine(self):
        eff = self._effective("Host legacy.example\n  Include legacy.conf\n",
                              {"legacy.conf": "Match user alice\nKexAlgorithms curve25519-sha256\n"})
        self.assertEqual(eff["overrides"][0]["scope"], "Host legacy.example → Match user alice")

    def test_a_global_include_keeps_its_host_star_global(self):
        eff = self._effective("Include all.conf\n", {"all.conf": "Host *\nKexAlgorithms curve25519-sha256\n"})
        self.assertEqual(eff["configured"], "curve25519-sha256")


class ThePolicyFilesAreTracked(unittest.TestCase):
    """Round 7, P2: the change check compared a session's start with the timestamps of files that still
    exist. Removing a user's classical config flipped a recorded session from Verified · Harvestable to
    Verified · Protected. Found while checking: a file moved in keeps its old mtime, and an ssh binary
    replaced under a running session reads as the new version."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.h = agent.HistoryDB(path=os.path.join(self.d, "h.db"))

    def _pass(self, c, inv):
        now = int(time.time())
        c.inventory = {"ssh": inv}
        c._ssh_fn = lambda col: inv
        c._ssh_version_fn = lambda exe: "10.0"
        c.probe = lambda proto, host, port, sni=None, **kw: dict(SSH_SERVER, host=host, port=port)
        self.h.pqc_outbound = lambda days: [{"raddr": "203.0.113.5", "rport": 22, "proto": "TCP", "exe": "/usr/bin/ssh",
                                            "proc_name": "ssh", "public": 1, "times_seen": 1, "first_seen": now - 600,
                                            "last_seen": now - 60, "pid": 200}]
        self.h.recent_dns = lambda days, limit: []
        self.h.pqc_process_records = lambda pid, exe, start, end: []
        orig = agent.collect_processes
        agent.collect_processes = lambda: {200: {"exe": "/usr/bin/ssh", "user": ME.pw_name,
                                                 "cmdline": "ssh target.example", "elapsed": "20:00"}}
        try:
            exp = c._default_exposure(c)
        finally:
            agent.collect_processes = orig
        (r,) = [r for r in exp["rows"] if r["kind"] == "ssh"]
        return r

    def _invs(self):
        old = int(time.time()) - 86400
        mine = dict(CLASSICAL_SYS, home=ME.pw_dir, changed_at=old)
        with_cfg = dict(SSH_INV, client=dict(SYSTEM, changed_at=old), client_users=[mine],
                        client_policy_fp={"system": "S", ME.pw_dir: "A"})
        removed = dict(SSH_INV, client=dict(SYSTEM, changed_at=old), client_users=[],
                       client_policy_fp={"system": "S", ME.pw_dir: "EMPTY"})
        return with_cfg, removed, old

    def test_removing_the_users_config_doesnt_flip_the_session_to_protected(self):
        """The auditor's fixture: the user's classical config is removed between two passes."""
        with_cfg, removed, old = self._invs()
        c = agent.PQCCollector(self.h, enabled=True, ssh_binary_fp_fn=lambda exe: None)
        c._ssh_policy_seen = {"system": ["S", old], ME.pw_dir: ["A", old]}       # seen for a day already
        r = self._pass(c, with_cfg)
        self.assertEqual((r["outcome"], r["confidence"]), ("harvestable", "verified"))
        r = self._pass(c, removed)
        self.assertNotEqual(r["confidence"], "verified")
        self.assertIn("added, removed or replaced", r["note"])

    def test_the_record_survives_a_restart(self):
        with_cfg, removed, old = self._invs()
        c = agent.PQCCollector(self.h, enabled=True, ssh_binary_fp_fn=lambda exe: None)
        c._ssh_policy_seen = {"system": ["S", old], ME.pw_dir: ["A", old]}
        self._pass(c, with_cfg)
        c2 = agent.PQCCollector(self.h, enabled=True, ssh_binary_fp_fn=lambda exe: None)    # agent restarted
        self.assertEqual(c2._ssh_policy_seen[ME.pw_dir], ["A", old])
        r = self._pass(c2, removed)
        self.assertNotEqual(r["confidence"], "verified")

    def test_a_policy_first_seen_after_the_session_started_isnt_verified(self):
        with_cfg, _, _ = self._invs()
        c = agent.PQCCollector(self.h, enabled=True, ssh_binary_fp_fn=lambda exe: None)  # nothing seen yet
        r = self._pass(c, with_cfg)
        self.assertEqual(r["confidence"], "expected")

    def test_the_files_of_a_policy_are_fingerprinted_with_removals_and_moves(self):
        etc, home = tempfile.mkdtemp(), tempfile.mkdtemp()
        os.makedirs(os.path.join(home, ".ssh"))
        cfg = os.path.join(home, ".ssh", "config")
        default = agent.pqc_ssh_default_kex("10.0")
        none = agent.pqc_ssh_client_policy([home], default, etc)["client_policy_fp"][home]
        with open(cfg, "w") as f:
            f.write("KexAlgorithms curve25519-sha256\n")
        one = agent.pqc_ssh_client_policy([home], default, etc)
        self.assertNotEqual(one["client_policy_fp"][home], none)
        # an older file moved into place: same mtime, but a new inode and a new change time
        other = os.path.join(home, "old-config")
        with open(other, "w") as f:
            f.write("KexAlgorithms curve25519-sha256\n")
        os.utime(other, (1_000_000_000, 1_000_000_000))
        os.replace(other, cfg)
        moved = agent.pqc_ssh_client_policy([home], default, etc)
        self.assertNotEqual(moved["client_policy_fp"][home], one["client_policy_fp"][home])
        self.assertGreater(moved["client_config_mtime"][home], time.time() - 60)   # ctime, not the old mtime
        os.remove(cfg)
        self.assertEqual(agent.pqc_ssh_client_policy([home], default, etc)["client_policy_fp"][home], none)

    def test_a_users_config_scouter_doesnt_read_isnt_verified(self):
        now = time.time()
        inv = dict(SSH_INV, client_policy_since={"system": int(now - 86400), "/Users/bob": int(now - 86400)})
        r = agent.pqc_ssh_client_refine(dict(BASE), inv, user="alice", cmdline="ssh h", since=now - 600,
                                        home_of=lambda u: "/Users/" + u)
        self.assertEqual(r["confidence"], "medium")
        self.assertIn("isn't one Scouter reads", r["doubt"])

    def test_a_replaced_ssh_binary(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "ssh")
        with open(p, "wb") as f:
            f.write(b"OpenSSH_9.8p1")
        seen, t0 = {}, int(time.time()) - 3600
        fp = agent.pqc_ssh_binary_fp(p)
        self.assertEqual(agent.pqc_ssh_track_since(seen, {"bin:" + p: fp}, t0)["bin:" + p], t0)
        self.assertEqual(agent.pqc_ssh_track_since(seen, {"bin:" + p: agent.pqc_ssh_binary_fp(p)}, t0 + 60)["bin:" + p], t0)
        new = os.path.join(d, "ssh.new")                 # an upgrade: a new file put in place
        with open(new, "wb") as f:
            f.write(b"OpenSSH_10.0p1")
        os.utime(new, (1_000_000_000, 1_000_000_000))    # with an old (build-time) timestamp
        os.replace(new, p)
        self.assertEqual(agent.pqc_ssh_track_since(seen, {"bin:" + p: agent.pqc_ssh_binary_fp(p)}, t0 + 120)["bin:" + p],
                         t0 + 120)
        now = time.time()
        inv = dict(SSH_INV, binary_since=int(now - 60))
        r = agent.pqc_ssh_client_refine(dict(BASE), inv, user="alice", cmdline="ssh h", since=now - 600,
                                        home_of=lambda u: "/Users/" + u)
        self.assertIn("ssh program was replaced", r["doubt"])
        self.assertEqual(r["confidence"], "medium")
        r = agent.pqc_ssh_client_refine(dict(BASE), inv, user="alice", since=now - 600,
                                        cmdline="ssh -oKexAlgorithms=curve25519-sha256 h",
                                        home_of=lambda u: "/Users/" + u)
        self.assertEqual(r["confidence"], "high")                    # a plain list doesn't use the defaults
        r = agent.pqc_ssh_client_refine(dict(BASE), inv, user="alice", since=now - 600,
                                        cmdline="ssh -oKexAlgorithms=-sntrup* h", home_of=lambda u: "/Users/" + u)
        self.assertEqual(r["confidence"], "medium")


# ---------------------------------------------------------------------------- round 8
def _rewrite_in_place(path, data):
    """Change a file's contents keeping its inode, size and modification time (only ctime moves)."""
    st = os.stat(path)
    time.sleep(0.02)
    with open(path, "r+b") as f:
        f.write(data)
    os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))
    st2 = os.stat(path)
    assert (st2.st_ino, st2.st_size, st2.st_mtime_ns) == (st.st_ino, st.st_size, st.st_mtime_ns)


class TildeIsTheSshUsersHome(unittest.TestCase):
    """Round 8, P1: `Include ~/…` was expanded against the AGENT's home (os.path.expanduser), so with the
    agent running as another account the user's included policy was silently missed (ssh -G loaded it
    and chose classical; both agents said Verified · Protected)."""

    DEFAULT = agent.pqc_ssh_default_kex("10.0")

    def setUp(self):
        self.etc, self.home = tempfile.mkdtemp(), tempfile.mkdtemp()
        os.makedirs(os.path.join(self.home, ".ssh"))

    def _write(self, path, text):
        with open(path, "w") as f:
            f.write(text)

    def _refine(self, policy, user="alice", cmdline="ssh target.example"):
        inv = dict(SSH_INV, **policy)
        return agent.pqc_ssh_client_refine(dict(BASE), inv, user=user, cmdline=cmdline,
                                           home_of=lambda u: self.home)

    def test_a_users_tilde_include_is_read_from_their_home(self):
        """The auditor's fixture."""
        self._write(os.path.join(self.home, ".ssh", "config"), "Include ~/.ssh/legacy.conf\n")
        self._write(os.path.join(self.home, ".ssh", "legacy.conf"), "KexAlgorithms curve25519-sha256\n")
        policy = agent.pqc_ssh_client_policy([self.home], self.DEFAULT, self.etc)
        (u,) = policy["client_users"]
        self.assertEqual((u["home"], u["configured"]), (self.home, "curve25519-sha256"))
        r = self._refine(policy)
        self.assertEqual((r["status"], r["confidence"]), ("classical", "high"))

    def test_tilde_user_in_a_users_config_uses_the_password_database(self):
        self._write(os.path.join(self.home, ".ssh", "config"),
                    "Include ~%s/.scouter-test-no-such-file\n" % ME.pw_name)
        meta = {}
        agent.pqc_ssh_config_lines(os.path.join(self.home, ".ssh", "config"), self.home, meta=meta,
                                   home=self.home, conf="user")
        self.assertNotIn("invalid", meta)
        self.assertNotIn("incomplete", meta)


class CapsAreForDisplayOnly(unittest.TestCase):
    """Round 8, P2: the 50-user cap dropped the 51st user's policy, and the verdict fell back to the
    system one (users 50 and 51 had the same classical policy; 50 was Verified · Harvestable, 51 Verified
    · Protected). The 200-entry caps on the config times and file sets did the same."""

    DEFAULT = agent.pqc_ssh_default_kex("10.0")

    def test_the_51st_user_keeps_their_policy(self):
        """The auditor's fixture."""
        etc, homes = tempfile.mkdtemp(), []
        for i in range(51):
            h = tempfile.mkdtemp()
            os.makedirs(os.path.join(h, ".ssh"))
            with open(os.path.join(h, ".ssh", "config"), "w") as f:
                f.write("KexAlgorithms curve25519-sha256\n")
            homes.append(h)
        policy = agent.pqc_ssh_client_policy(homes, self.DEFAULT, etc)
        self.assertEqual(len(policy["client_users"]), 51)
        for h in (homes[49], homes[50]):
            r = agent.pqc_ssh_client_refine(dict(BASE), dict(SSH_INV, **policy), user="u", cmdline="ssh t",
                                            home_of=lambda u, h=h: h)
            self.assertEqual((r["status"], r["confidence"]), ("classical", "high"), h)
        # the stored / shown copy is capped, and says who it left out
        shown = agent.pqc_ssh_display(dict(SSH_INV, **policy))
        self.assertEqual(len(shown["client_users"]), 50)
        self.assertEqual(shown["client_omitted"], [homes[50]])
        r = agent.pqc_ssh_client_refine(dict(BASE), shown, user="u", cmdline="ssh t", home_of=lambda u: homes[50])
        self.assertEqual(r["confidence"], "medium")
        self.assertIn("wasn't kept", r["doubt"])

    def test_the_200_entry_caps_list_what_they_leave_out(self):
        mt = {"/home/u%03d" % i: 1 for i in range(205)}
        fps = dict({"system": "S"}, **{h: "F" for h in mt})
        shown = agent.pqc_ssh_display(dict(SSH_INV, client_config_mtime=mt, client_policy_fp=fps))
        self.assertEqual(len(shown["client_config_mtime"]), 200)
        self.assertEqual(shown["client_omitted"], ["/home/u%03d" % i for i in range(200, 205)])
        self.assertEqual(shown["client_policy_fp"]["system"], "S")

    def test_the_exposure_pass_judges_the_full_read_and_stores_the_capped_one(self):
        users = [dict(CLASSICAL_SYS, home="/nonexistent/u%02d" % i) for i in range(59)]
        users.append(dict(CLASSICAL_SYS, home=ME.pw_dir))                      # the session's user, 60th
        now = dict(SSH_INV, client_users=users)
        procs = {200: {"exe": "/usr/bin/ssh", "user": ME.pw_name, "cmdline": "ssh target.example",
                       "elapsed": "20:00"}}
        c, r = _exposure_with(SSH_INV, now, procs=procs)
        self.assertEqual((r["outcome"], r["confidence"]), ("harvestable", "verified"))
        self.assertEqual(len(c.inventory["ssh"]["client_users"]), 50)
        self.assertIn(ME.pw_dir, c.inventory["ssh"]["client_omitted"])


class OneFileIdentity(unittest.TestCase):
    """Round 8, P2: the version cache keyed on (path, mtime, size, inode) while the tracker also used
    ctime, so an in-place change from OpenSSH 9.9 to 9.8 (same inode, size and mtime) was tracked as a
    change yet still read as 9.9. Found while checking: the Go build-info and client-stack caches keyed
    on whole-second mtime and size only."""

    def _file(self, data):
        p = os.path.join(tempfile.mkdtemp(), "bin")
        with open(p, "wb") as f:
            f.write(data)
        return p

    def test_the_ssh_version_cache_sees_an_in_place_change(self):
        """The auditor's fixture."""
        p, cache = self._file(b"\x00OpenSSH_9.9p1\x00"), {}
        self.assertEqual(agent.pqc_ssh_binary_version(p, cache), "9.9p1")
        fp = agent.pqc_ssh_binary_fp(p)
        _rewrite_in_place(p, b"\x00OpenSSH_9.8p1\x00")
        self.assertNotEqual(agent.pqc_ssh_binary_fp(p), fp)                 # the tracker sees it…
        self.assertEqual(agent.pqc_ssh_binary_version(p, cache), "9.8p1")   # …and so does the cache

    def test_the_go_cache_sees_an_in_place_change(self):
        p, cache, calls = self._file(b"go1.22.0 buildinfo"), {}, []
        with mock.patch.object(agent, "pqc_go_version", side_effect=lambda exe: calls.append(exe)):
            agent.pqc_go_inventory({1: {"exe": p}}, cache=cache)
            _rewrite_in_place(p, b"go1.24.3 buildinfo")
            agent.pqc_go_inventory({1: {"exe": p}}, cache=cache)
        self.assertEqual(len(calls), 2)

    def test_the_client_stack_cache_sees_an_in_place_change(self):
        p, cache = self._file(b"\x00some program\x00"), {}
        agent.pqc_client_stack(p, cache=cache)
        _rewrite_in_place(p, b"\x00else program\x00")
        agent.pqc_client_stack(p, cache=cache)
        self.assertEqual(len(cache), 2)


# ---------------------------------------------------------------------------- round 9
class TildeOnlyInAUsersOwnConfig(unittest.TestCase):
    """Round 9, P2: round 8 expanded a `~` Include in the SYSTEM ssh_config per user, but OpenSSH
    (readconf.c) rejects an Include starting with `~` outside a user's own config, and ssh then refuses
    to run. Both agents inferred a high-confidence PQ policy from a config OpenSSH rejects."""

    DEFAULT = agent.pqc_ssh_default_kex("10.0")

    def setUp(self):
        self.etc, self.home = tempfile.mkdtemp(), tempfile.mkdtemp()
        os.makedirs(os.path.join(self.home, ".ssh"))

    def _write(self, path, text):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)

    def _verdict(self, policy, user="alice"):
        r = agent.pqc_ssh_client_refine(dict(BASE), dict(SSH_INV, **policy), user=user, cmdline="ssh t.example",
                                        home_of=lambda u: self.home)
        return r, agent.pqc_outcome(ssh_dest(), SSH_SERVER, r)

    def test_a_tilde_include_in_the_system_config_is_invalid(self):
        """The auditor's fixture."""
        self._write(os.path.join(self.etc, "ssh_config"),
                    "Include ~/.ssh/extra.conf\nHost *\nKexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n")
        self._write(os.path.join(self.home, ".ssh", "extra.conf"), "KexAlgorithms curve25519-sha256\n")
        policy = agent.pqc_ssh_client_policy([self.home], self.DEFAULT, self.etc)
        self.assertIn("refuses to run", policy["client"]["invalid"])
        r, o = self._verdict(policy)
        self.assertEqual((r["status"], r["confidence"]), ("unknown", "low"))
        self.assertEqual((o["outcome"], o["confidence"]), ("unknown", "low"))
        self.assertIn("refuses to run", o["note"])

    def test_tilde_user_and_nested_includes_are_invalid_too(self):
        for main, files in (("Include ~root/x.conf\n", {}),
                            ("Include conf.d/*.conf\n", {"conf.d/a.conf": "Include ~/.ssh/y.conf\n"})):
            for name, text in files.items():
                self._write(os.path.join(self.etc, name), text)
            self._write(os.path.join(self.etc, "ssh_config"), main)
            policy = agent.pqc_ssh_client_policy([], self.DEFAULT, self.etc)
            self.assertIn("invalid", policy["client"], main)

    def test_every_users_policy_is_invalid_with_it(self):
        self._write(os.path.join(self.etc, "ssh_config"), "Include ~/.ssh/extra.conf\n")
        self._write(os.path.join(self.home, ".ssh", "config"), "KexAlgorithms mlkem768x25519-sha256\n")
        policy = agent.pqc_ssh_client_policy([self.home], self.DEFAULT, self.etc)
        (u,) = policy["client_users"]
        self.assertIn("invalid", u)
        r, _ = self._verdict(policy, user="alice")
        self.assertEqual(r["status"], "unknown")
        r = agent.pqc_ssh_client_refine(dict(BASE), dict(SSH_INV, **policy), user="alice", home_of=lambda u: self.home,
                                        cmdline="ssh -oKexAlgorithms=mlkem768x25519-sha256 t")   # ssh still exits
        self.assertEqual(r["status"], "unknown")

    def test_a_users_own_tilde_include_still_works(self):
        self._write(os.path.join(self.home, ".ssh", "config"), "Include ~/.ssh/legacy.conf\n")
        self._write(os.path.join(self.home, ".ssh", "legacy.conf"), "KexAlgorithms curve25519-sha256\n")
        policy = agent.pqc_ssh_client_policy([self.home], self.DEFAULT, self.etc)
        self.assertNotIn("invalid", policy["client"])
        r, _ = self._verdict(policy)
        self.assertEqual((r["status"], r["confidence"]), ("classical", "high"))

    def test_a_tilde_include_in_sshd_config_lowers_the_servers_confidence(self):
        self._write(os.path.join(self.etc, "sshd_config"), "Include ~/x.conf\nKexAlgorithms mlkem768x25519-sha256\n")
        inv = agent.pqc_ssh_inventory([], run_cmd=fake_run, euid=501, etc=self.etc)
        self.assertEqual(inv["server"]["confidence"], "low")


class TheDowngradeWatchSeesEveryUser(unittest.TestCase):
    """Round 9, P2: the downgrade watch was fed the 50-user display copy. A downgrade for the 50th user
    was marked resolved once an unrelated account moved that user to 51st, though the classical policy
    stayed. Found while checking: any target missing from a pass resolved its alert the same way."""

    PQ = dict(SYSTEM, verdict="pq")

    def setUp(self):
        d = tempfile.mkdtemp()
        self.h = agent.HistoryDB(path=os.path.join(d, "h.db"))
        self.h.pqc_outbound = lambda days: []
        self.h.recent_dns = lambda days, limit: []
        self.c = agent.PQCCollector(self.h, enabled=True, ssh_binary_fp_fn=lambda exe: None)
        self.c.inventory = {"ssh": SSH_INV}

    def _users(self, homes, classical=()):
        return dict(SSH_INV, client_users=[dict(CLASSICAL_SYS if h in classical else self.PQ, home=h) for h in homes])

    def _pass(self, inv):
        self.c._ssh_fn = lambda col: inv
        with mock.patch.object(agent, "pqc_platform_watch", return_value={"ssh_homes": [], "openssl": {}}):
            self.c._default_exposure(self.c)
            self.c.check_watch()
            self.c._cycle_ssh = None
        return [d for d in self.c.downgrades if d["target"] == "ssh_user:/home/u49"]

    def test_moving_a_downgraded_user_past_the_display_cap_keeps_the_alert(self):
        """The auditor's fixture."""
        homes = ["/home/u%02d" % i for i in range(50)]
        self._pass(self._users(homes))                                          # baseline
        (ev,) = self._pass(self._users(homes, classical={"/home/u49"}))          # the 50th user downgrades
        self.assertTrue(ev["active"])
        (ev,) = self._pass(self._users(["/home/a-new-user"] + homes, classical={"/home/u49"}))   # now 51st
        self.assertTrue(ev["active"])
        self.assertEqual(len(self.c.inventory["ssh"]["client_users"]), 50)     # the display copy is still capped

    def test_a_missing_target_keeps_the_alert_until_it_is_seen_undone(self):
        homes = ["/home/u%02d" % i for i in range(50)]
        self._pass(self._users(homes))
        self._pass(self._users(homes, classical={"/home/u49"}))
        (ev,) = self._pass(self._users(homes[:49]))                               # u49 unreadable this pass
        self.assertTrue(ev["active"])
        self.assertIn("unchecked_at", ev)
        (ev,) = self._pass(self._users(homes))                                    # seen PQ again: undone
        self.assertFalse(ev["active"])


class _WatchFixture(unittest.TestCase):
    """A temp /etc/ssh and home, and a collector whose downgrade watch reads them (never this host's)."""

    DEFAULT = agent.pqc_ssh_default_kex("10.0")
    PQ = "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n"
    CLASSICAL = "KexAlgorithms curve25519-sha256\n"

    def setUp(self):
        self.etc, self.home = tempfile.mkdtemp(), tempfile.mkdtemp()
        os.makedirs(os.path.join(self.home, ".ssh"))
        self.homes = [self.home]
        self.c = agent.PQCCollector(None, enabled=True, ssh_binary_fp_fn=lambda exe: None,
                                    watch_fn=lambda col: agent.pqc_watch_state(
                                        agent.pqc_ssh_client_policy(self.homes, self.DEFAULT, self.etc)))

    def _write(self, path, text):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)

    def system(self, text):
        self._write(os.path.join(self.etc, "ssh_config"), text)

    def user(self, text):
        self._write(os.path.join(self.home, ".ssh", "config"), text)

    def events(self, target="ssh_client"):
        self.c.check_watch()
        return [d for d in self.c.downgrades if d["target"] == target]


OVER_1MIB = "# padding\n" * (110 * 1024)          # comments only, just over the 1 MiB read limit


class AnUnreadablePolicyIsNotAnObservation(_WatchFixture):
    """Round 10, P2: a config read only in part (here: padded past the 1 MiB limit with comments) was
    judged as OpenSSH's defaults. The watch took that for an observation and resolved a downgrade alert
    though the configured key exchange never changed; the baseline then forgot the last real value."""

    def test_padding_a_classical_config_keeps_the_alert(self):
        """The auditor's fixture."""
        self.system(self.PQ)
        self.events()                                                        # baseline
        self.system(self.CLASSICAL)
        (ev,) = self.events()
        self.assertTrue(ev["active"])
        self.system(self.CLASSICAL + OVER_1MIB)                              # same policy, now unreadable
        (ev,) = self.events()
        self.assertTrue(ev["active"])
        self.assertIn("unchecked_at", ev)
        self.assertIn("ssh_client", self.c.watch["unchecked"])
        self.system(self.CLASSICAL)                                          # readable again: still classical
        (ev,) = self.events()
        self.assertTrue(ev["active"])
        self.system(self.PQ)                                                 # undone
        (ev,) = self.events()
        self.assertFalse(ev["active"])

    def test_the_baseline_keeps_the_last_reliable_value(self):
        """With defaults that are classical, the old code raised a false alert on the unreadable pass and
        then measured the real change against the defaults."""
        self.DEFAULT = agent.pqc_ssh_default_kex("8.0")
        self.system(self.PQ)
        self.events()
        self.system(self.PQ + OVER_1MIB)
        self.assertEqual(self.events(), [])                                  # nothing was observed
        self.assertEqual(self.c.watch_baseline["ssh_client"]["pq"], ["mlkem768x25519-sha256"])
        self.system(self.CLASSICAL)                                          # the real downgrade
        (ev,) = self.events()
        self.assertTrue(ev["active"])
        self.assertEqual(ev["removed"], ["mlkem768x25519-sha256"])

    def test_a_users_policy_read_in_part_is_unchecked_too(self):
        self.system("")
        self.user(self.PQ)
        self.events("ssh_user:" + self.home)
        self.user(self.CLASSICAL)
        (ev,) = self.events("ssh_user:" + self.home)
        self.user(self.CLASSICAL + OVER_1MIB)                                # unreadable: defaults are PQ
        (ev,) = self.events("ssh_user:" + self.home)
        self.assertTrue(ev["active"])
        self.assertIn("ssh_user:" + self.home, self.c.watch["unchecked"])

    def test_an_invalid_or_partly_read_server_or_client_is_unchecked(self):
        st = agent.pqc_watch_state({"client": dict(SYSTEM, invalid="ssh refuses to run"),
                                    "server": dict(SYSTEM, partly_read=True)})
        self.assertEqual((st["ssh_client"], st["ssh_server"]), (None, None))
        self.assertEqual(sorted(st["unchecked"]), ["ssh_client", "ssh_server"])

    def test_the_host_match_cap_alone_leaves_the_global_value_judged(self):
        self.system("".join("Host h%d\nKexAlgorithms curve25519-sha256\n" % i for i in range(45)) +
                    "Host *\n" + self.PQ)
        pol = agent.pqc_ssh_client_policy([], self.DEFAULT, self.etc)
        self.assertIn("incomplete", pol["client"])
        self.assertNotIn("partly_read", pol["client"])
        self.assertEqual(agent.pqc_watch_state(pol)["unchecked"], [])


class TildeIsCheckedBeforeTokens(unittest.TestCase):
    """Round 10, P2: `Include ~/.ssh/%h.conf` in the system ssh_config hit the %-token skip before the
    `~` check, so ssh's refusal to run was missed and an explicit -o KexAlgorithms verified."""

    DEFAULT = agent.pqc_ssh_default_kex("10.0")
    CLASSICAL_SERVER = {"proto": "ssh", "verdict": "classical", "group": "curve25519-sha256", "confidence": "high",
                        "kex": ["curve25519-sha256"], "note": "no post-quantum key exchange"}

    def setUp(self):
        self.etc = tempfile.mkdtemp()

    def _policy(self, text):
        with open(os.path.join(self.etc, "ssh_config"), "w") as f:
            f.write(text)
        return agent.pqc_ssh_client_policy([], self.DEFAULT, self.etc)

    def _refine(self, policy, cmdline):
        return agent.pqc_ssh_client_refine(dict(BASE), dict(SSH_INV, **policy), user="alice", cmdline=cmdline,
                                           home_of=lambda u: None)

    def test_a_tokenized_tilde_include_is_invalid(self):
        """The auditor's fixture."""
        policy = self._policy("Include ~/.ssh/%h.conf\n")
        self.assertIn("refuses to run", policy["client"].get("invalid", ""))
        r = self._refine(policy, "ssh -o KexAlgorithms=mlkem768x25519-sha256 t.example")
        o = agent.pqc_outcome(ssh_dest(), SSH_SERVER, r)
        self.assertEqual((o["outcome"], o["confidence"]), ("unknown", "low"))

    def test_environment_variables_after_a_tilde_too(self):
        self.assertIn("invalid", self._policy("Include ~/${CONF}\n")["client"])

    def test_a_classical_server_stays_harvestable_and_says_the_config_is_invalid(self):
        """Harvestable rests on the server's offer, so it keeps its server-side confidence; the invalid
        client config is reported alongside it."""
        r = self._refine(self._policy("Include ~/.ssh/extra.conf\n"), "ssh t.example")
        o = agent.pqc_outcome(ssh_dest(), self.CLASSICAL_SERVER, r)
        self.assertEqual((o["outcome"], o["confidence"]), ("harvestable", "verified"))
        self.assertIn("invalid", o["note"])
        self.assertIn("refuses to run", o["note"])


class RemovingAUsersSettingAlerts(_WatchFixture):
    """Round 10, found while checking: a user was only watched while their own config set KexAlgorithms.
    Deleting that setting fell back to the system policy silently: the target just disappeared."""

    def test_removing_a_post_quantum_setting_alerts(self):
        self.system(self.CLASSICAL)
        self.user(self.PQ)
        self.events()
        os.remove(os.path.join(self.home, ".ssh", "config"))
        (ev,) = self.events("ssh_user:" + self.home)
        self.assertTrue(ev["active"])
        self.assertEqual(ev["removed"], ["mlkem768x25519-sha256"])
        self.assertIn("removed", ev["what"])
        self.user(self.PQ)                                                   # restored
        (ev,) = self.events("ssh_user:" + self.home)
        self.assertFalse(ev["active"])

    def test_removing_the_line_alerts_too(self):
        """With a system config that doesn't set KexAlgorithms, the user dropped out of the watch. (When
        it does, as on macOS, the user stayed listed with the system's value, and that already alerted.)"""
        self.DEFAULT = agent.pqc_ssh_default_kex("8.0")                     # classical defaults
        self.system("")
        self.user("Host *\n" + self.PQ)
        self.events()
        self.user("Host *\nServerAliveInterval 30\n")
        (ev,) = self.events("ssh_user:" + self.home)
        self.assertTrue(ev["active"])

    def test_a_config_without_its_own_setting_is_reported_once(self):
        """A user whose ~/.ssh/config sets no KexAlgorithms took the system's value as their own, so a
        system downgrade raised one alert per such user as well as the system's."""
        self.system(self.PQ)
        self.user("Host *\nServerAliveInterval 30\n")
        self.events()
        self.system(self.CLASSICAL)
        self.c.check_watch()
        self.assertEqual([d["target"] for d in self.c.downgrades], ["ssh_client"])

    def test_a_system_downgrade_alerts_once(self):
        """A user who now follows the system policy is reported through the system's own target."""
        self.system(self.PQ)
        self.user(self.PQ)
        self.events()
        os.remove(os.path.join(self.home, ".ssh", "config"))
        self.assertEqual(self.events("ssh_user:" + self.home), [])          # PQ -> PQ: nothing to say
        self.system(self.CLASSICAL)
        self.assertEqual(len(self.events("ssh_client")), 1)
        self.assertEqual(self.events("ssh_user:" + self.home), [])

    def test_users_who_never_had_a_setting_are_not_added(self):
        self.system(self.PQ)
        self.events()
        self.system(self.CLASSICAL)
        self.c.check_watch()
        self.assertEqual([d["target"] for d in self.c.downgrades], ["ssh_client"])

    def test_a_home_that_is_no_longer_read_is_not_guessed(self):
        self.system(self.CLASSICAL)
        self.user(self.PQ)
        self.events()
        self.homes = []
        self.assertEqual(self.events("ssh_user:" + self.home), [])


AS_ROOT = os.geteuid() == 0                  # root ignores permissions, so these can't be set up


def _lock(test, path):
    """chmod 000 `path` for the rest of the test (restored on cleanup)."""
    os.chmod(path, 0)
    test.addCleanup(os.chmod, path, 0o700)


@unittest.skipIf(AS_ROOT, "permission tests need a non-root user")
class PermissionDeniedIsNotAbsence(_WatchFixture):
    """Round 11, P2: the existence check took EACCES for a missing file, so a user whose .ssh couldn't be
    looked into was given the post-quantum system policy and their downgrade alert cleared."""

    def test_an_unreadable_ssh_dir_keeps_the_alert(self):
        """The auditor's fixture."""
        self.system(self.PQ)
        self.user(self.PQ)
        self.events()
        self.user(self.CLASSICAL)
        (ev,) = self.events("ssh_user:" + self.home)
        self.assertTrue(ev["active"])
        _lock(self, os.path.join(self.home, ".ssh"))                         # config intact, can't be seen
        (ev,) = self.events("ssh_user:" + self.home)
        self.assertTrue(ev["active"])
        self.assertIn("ssh_user:" + self.home, self.c.watch["unchecked"])
        os.chmod(os.path.join(self.home, ".ssh"), 0o700)
        (ev,) = self.events("ssh_user:" + self.home)                         # still classical
        self.assertTrue(ev["active"])
        self.user(self.PQ)
        (ev,) = self.events("ssh_user:" + self.home)
        self.assertFalse(ev["active"])

    def test_the_policy_says_it_couldnt_check(self):
        self.system(self.PQ)
        absent = agent.pqc_ssh_client_policy([self.home], self.DEFAULT, self.etc)
        self.user(self.CLASSICAL)
        _lock(self, os.path.join(self.home, ".ssh"))
        pol = agent.pqc_ssh_client_policy([self.home], self.DEFAULT, self.etc)
        (u,) = pol["client_users"]
        self.assertTrue(u["partly_read"])
        self.assertIn("couldn't be checked", " ".join(u["incomplete"]))
        self.assertNotEqual(pol["client_policy_fp"][self.home], absent["client_policy_fp"][self.home])

    def test_an_unreadable_etc_ssh_is_not_no_config(self):
        """Found while checking: the top-level ssh_config and sshd_config made the same mistake."""
        self.system(self.CLASSICAL)
        with open(os.path.join(self.etc, "sshd_config"), "w") as f:
            f.write(self.CLASSICAL)
        _lock(self, self.etc)
        pol = agent.pqc_ssh_client_policy([], self.DEFAULT, self.etc)
        self.assertTrue(pol["client"].get("partly_read"))
        inv = agent.pqc_ssh_inventory([], run_cmd=fake_run, euid=501, etc=self.etc)
        self.assertIsNotNone(inv["server"])
        self.assertEqual(inv["server"]["confidence"], "low")

    def test_a_missing_config_is_still_no_config(self):
        self.assertEqual(agent.pqc_path_state(os.path.join(self.home, ".ssh", "config")), "absent")
        self.assertEqual(agent.pqc_path_state(os.path.join(self.home, "file", "below-a-file")), "absent")
        self.user(self.PQ)
        _lock(self, os.path.join(self.home, ".ssh"))
        self.assertEqual(agent.pqc_path_state(os.path.join(self.home, ".ssh", "config")), "unknown")


class AMissingHomeKeepsItsBaseline(_WatchFixture):
    """Round 11, P2: a home left out of one pass lost its last reliable value, so a downgrade made while
    it was missing went unseen when it came back."""

    def test_a_downgrade_made_while_the_home_was_missing_alerts(self):
        """The auditor's fixture."""
        self.system(self.PQ)
        self.user(self.PQ)
        self.events()
        self.homes = []                                                      # omitted for one pass
        self.assertEqual(self.events("ssh_user:" + self.home), [])
        self.assertIn("ssh_user:" + self.home, self.c.watch["unchecked"])
        self.user(self.CLASSICAL)
        self.homes = [self.home]
        (ev,) = self.events("ssh_user:" + self.home)
        self.assertTrue(ev["active"])
        self.assertEqual(ev["removed"], ["mlkem768x25519-sha256"])

    def test_a_home_missing_for_30_days_is_dropped(self):
        pq = {"pq": ["mlkem768x25519-sha256"], "verdict": "pq", "source": "x"}
        base = {"ssh_users": {"/home/a": pq}, "ssh_absent": {"/home/a": 1000}}
        cur = {"ssh_users": {}, "ssh_homes": [], "unchecked": []}
        kept = agent.pqc_watch_settle(base, cur, now=1000 + 29 * 86400)
        self.assertEqual(kept["ssh_users"]["/home/a"], pq)
        self.assertEqual(kept["ssh_absent"], {"/home/a": 1000})
        self.assertIn("ssh_user:/home/a", kept["unchecked"])
        gone = agent.pqc_watch_settle(base, cur, now=1000 + 31 * 86400)
        self.assertNotIn("/home/a", gone["ssh_users"])
        self.assertEqual(gone["ssh_absent"], {})

    def test_a_returning_home_clears_its_absence(self):
        self.system(self.PQ)
        self.user(self.PQ)
        self.events()
        self.homes = []
        self.events()
        self.assertIn(self.home, self.c.watch_baseline["ssh_absent"])
        self.homes = [self.home]
        self.events()
        self.assertEqual(self.c.watch_baseline["ssh_absent"], {})


@unittest.skipIf(AS_ROOT, "permission tests need a non-root user")
class OpenSslConfigsThatCantBeChecked(unittest.TestCase):
    """Round 11, found while checking: an OpenSSL config in a directory Scouter can't look into read as
    deleted, so the watch forgot its groups."""

    PQ2 = "Groups = X25519MLKEM768:SecP256r1MLKEM768:X25519\n"
    PQ1 = "Groups = X25519MLKEM768:X25519\n"

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.sub = os.path.join(self.d, "openssl@3")
        os.makedirs(self.sub)
        self.cnf = os.path.join(self.sub, "openssl.cnf")
        self.write(self.PQ2)

    def write(self, text):
        with open(self.cnf, "w") as f:
            f.write(text)

    def test_an_unreadable_directory_is_unreadable_not_deleted(self):
        _lock(self, self.sub)
        self.assertEqual(agent.pqc_openssl_cnf_texts([self.cnf]), {self.cnf: None})
        self.assertEqual(agent.pqc_openssl_cnf_texts([os.path.join(self.d, "openssl*", "openssl.cnf")]),
                         {self.cnf: None})

    def test_a_directory_a_pattern_cant_search_is_reported(self):
        _lock(self, self.d)
        unlisted = []
        self.assertEqual(agent.pqc_openssl_cnf_texts([os.path.join(self.d, "openssl*", "openssl.cnf")], unlisted), {})
        self.assertEqual(unlisted, [self.d])

    def test_groups_removed_while_unreadable_alert(self):
        pat = os.path.join(self.d, "openssl*", "openssl.cnf")

        def state(col):
            unl = []
            return agent.pqc_watch_state(None, agent.pqc_openssl_cnf_texts([pat], unl), None, unl)
        c = agent.PQCCollector(None, enabled=True, ssh_binary_fp_fn=lambda exe: None, watch_fn=state)
        c.check_watch()                                                      # baseline: two PQ groups
        os.chmod(self.d, 0)
        self.addCleanup(os.chmod, self.d, 0o700)
        c.check_watch()                                                      # can't search the directory
        self.assertEqual(c.downgrades, [])
        os.chmod(self.d, 0o700)
        self.write(self.PQ1)                                                 # one PQ group removed meanwhile
        c.check_watch()
        (ev,) = c.downgrades
        self.assertEqual(ev["removed"], ["SecP256r1MLKEM768"])


@unittest.skipIf(AS_ROOT, "permission tests need a non-root user")
@unittest.skipUnless(hasattr(agent, "_pqc_mac_tls_fallback"), "macOS agent only")
class TheFallbackSwitchStaysOnUntilSeenOff(unittest.TestCase):
    """Round 11, found while checking: a plist that couldn't be read (or a home missing for a pass) read
    as "switch off" and resolved an active fallback alert."""

    def setUp(self):
        self.home = tempfile.mkdtemp()
        self.prefs = os.path.join(self.home, "Library", "Preferences")
        os.makedirs(self.prefs)
        self.homes = [self.home]
        p = mock.patch.object(agent, "PQC_MAC_TLS_SYSTEM_PREFS", os.path.join(self.home, "no-such.plist"),
                              create=True)
        p.start()
        self.addCleanup(p.stop)
        self.c = agent.PQCCollector(None, enabled=True, ssh_binary_fp_fn=lambda exe: None,
                                    watch_fn=lambda col: agent.pqc_watch_state(
                                        None, {}, agent._pqc_mac_tls_fallback(self.homes)))

    def switch(self, on):
        with open(os.path.join(self.prefs, "com.apple.network.tls.plist"), "wb") as f:
            plistlib.dump({"AllowPQTLSFallback": on}, f)

    def alert(self):
        self.c.check_watch()
        (ev,) = [d for d in self.c.downgrades if d["target"] == "tls_fallback"]
        return ev

    def test_an_unreadable_plist_keeps_the_alert(self):
        self.switch(False)
        self.c.check_watch()
        self.switch(True)
        self.assertTrue(self.alert()["active"])
        _lock(self, self.prefs)
        self.assertTrue(self.alert()["active"])
        os.chmod(self.prefs, 0o700)
        self.assertTrue(self.alert()["active"])
        self.switch(False)
        self.assertFalse(self.alert()["active"])

    def test_a_missing_home_keeps_the_alert(self):
        self.switch(False)
        self.c.check_watch()
        self.switch(True)
        self.alert()
        self.homes = []
        self.assertTrue(self.alert()["active"])
        self.assertTrue(self.c.watch_baseline["tls_fallback"]["on"])



@unittest.skipIf(AS_ROOT, "permission tests need a non-root user")
class IncludesThatCantBeSearched(_WatchFixture):
    """Round 12, P2: Include expansion used glob, which drops a directory it can't search, so the policy
    read as complete without it, fell back to the post-quantum default and cleared the alert."""

    def setUp(self):
        super().setUp()
        self.pol = os.path.join(self.etc, "policy.d")
        os.makedirs(self.pol)

    def policy(self, text):
        self._write(os.path.join(self.pol, "a.conf"), text)

    def test_an_unsearchable_include_directory_keeps_the_alert(self):
        """The auditor's fixture."""
        self.system("Include policy.d/*.conf\n")
        self.policy(self.PQ)
        self.events()
        self.policy(self.CLASSICAL)
        (ev,) = self.events()
        self.assertTrue(ev["active"])
        _lock(self, self.pol)                                                # classical policy intact
        (ev,) = self.events()
        self.assertTrue(ev["active"])
        self.assertIn("ssh_client", self.c.watch["unchecked"])
        os.chmod(self.pol, 0o700)
        self.policy(self.PQ)
        (ev,) = self.events()
        self.assertFalse(ev["active"])

    def test_a_literal_include_that_cant_be_looked_up_is_read_in_part(self):
        self.system("Include policy.d/a.conf\n")
        self.policy(self.CLASSICAL)
        _lock(self, self.pol)
        pol = agent.pqc_ssh_client_policy([], self.DEFAULT, self.etc)
        self.assertTrue(pol["client"].get("partly_read"))

    def test_a_missing_include_is_still_skipped_silently(self):
        self.system("Include nothere/*.conf\nInclude nothere.conf\nInclude policy.d/*.conf\n" + self.PQ)
        pol = agent.pqc_ssh_client_policy([], self.DEFAULT, self.etc)
        self.assertNotIn("incomplete", pol["client"])
        self.assertEqual(pol["client"]["verdict"], "pq")


@unittest.skipUnless(hasattr(agent, "_pqc_mac_tls_fallback"), "macOS agent only")
class ADamagedPlistIsUnchecked(unittest.TestCase):
    """Round 12, P2: a truncated XML plist raised ExpatError through the fallback reader, and the SSH
    refresh called that reader just to list homes."""

    TRUNCATED = b'<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0"><dict><key>AllowPQTLSFallback</key>'

    def setUp(self):
        TheFallbackSwitchStaysOnUntilSeenOff.setUp(self)

    switch = TheFallbackSwitchStaysOnUntilSeenOff.switch
    alert = TheFallbackSwitchStaysOnUntilSeenOff.alert

    def damage(self):
        with open(os.path.join(self.prefs, "com.apple.network.tls.plist"), "wb") as f:
            f.write(self.TRUNCATED)

    def test_the_reader_never_raises(self):
        """The auditor's fixture."""
        self.damage()
        f = os.path.join(self.prefs, "com.apple.network.tls.plist")
        self.assertEqual(agent._pqc_plist(f), {})
        self.assertIsNone(agent._pqc_plist(f, strict=True))
        fb = agent._pqc_mac_tls_fallback([self.home])
        self.assertNotIn(f, fb["checked"])

    def test_a_damaged_plist_keeps_the_alert(self):
        self.switch(False)
        self.c.check_watch()
        self.switch(True)
        self.assertTrue(self.alert()["active"])
        self.damage()
        self.assertTrue(self.alert()["active"])
        self.switch(False)
        self.assertFalse(self.alert()["active"])

    def test_the_ssh_refresh_lists_homes_itself(self):
        c = agent.PQCCollector(None, enabled=True, ssh_binary_fp_fn=lambda exe: None)
        c.inventory = {"ssh": SSH_INV}
        with mock.patch.object(agent, "pqc_platform_watch", side_effect=AssertionError("not for homes")), \
                mock.patch.object(agent.RemoteAccessCollector, "_ssh_homes", return_value=[self.home]), \
                mock.patch.object(agent, "pqc_ssh_inventory", return_value=SSH_INV) as inv:
            self.assertEqual(c._default_ssh(c), SSH_INV)
        self.assertEqual(inv.call_args[0][0], [self.home])


class TheCycleSurvivesAFailedStep(unittest.TestCase):
    """Round 12, found while checking: an exception in the exposure step (such as the SSH re-read)
    aborted the whole pass, so the downgrade watch and findings never ran."""

    def _row(self, c, cmdline):
        procs = {200: {"exe": "/usr/bin/ssh", "user": "alice", "cmdline": cmdline, "elapsed": "20:00"}}
        orig = agent.collect_processes
        agent.collect_processes = lambda: {k: dict(v) for k, v in procs.items()}
        try:
            exp = c._default_exposure(c)
        finally:
            agent.collect_processes = orig
        (r,) = [r for r in exp["rows"] if r["kind"] == "ssh"]
        return r

    def test_a_failed_ssh_read_marks_the_policy_read_in_part(self):
        def boom(col):
            raise RuntimeError("disk on fire")
        c, r = _exposure_with(SSH_INV, SSH_INV)
        self.assertEqual(r.get("confidence"), "verified")                    # read fine: verified
        c._ssh_fn = boom
        r = self._row(c, "ssh target.example")                               # relies on the config
        self.assertNotEqual(r.get("confidence"), "verified")
        r = self._row(c, PQ_CMD)                     # a full -o list wins over every config file
        self.assertEqual(r.get("confidence"), "verified")
        ssh = c.inventory["ssh"]
        self.assertIn("disk on fire", ssh["read_error"])
        self.assertTrue(ssh["client"]["partly_read"])
        self.assertEqual(agent.pqc_watch_state(ssh)["unchecked"], ["ssh_client"])

    def test_the_watch_and_findings_still_run(self):
        def boom(col):
            raise RuntimeError("exposure broke")
        watched = []
        c = agent.PQCCollector(None, enabled=True, ssh_binary_fp_fn=lambda exe: None, inventory_fn=lambda col: {},
                               exposure_fn=boom, watch_fn=lambda col: watched.append(1) or agent.pqc_watch_state())
        c.run_once()
        self.assertEqual(watched, [1])
        self.assertIn("exposure broke", c.exposure_error)
        self.assertEqual(c.note, "ready")
        self.assertIsNotNone(c.last_run)


class AlertsSettleWhenTheirTargetComesBack(_WatchFixture):
    """Round 12, P3: a home whose baseline expired after 30 days away left its alert open for good when
    it came back, because only homes still in the baseline were offered the system policy."""

    def _at(self, t, target="ssh_user"):
        with mock.patch.object(agent.time, "time", return_value=t):
            return self.events(target + (":" + self.home if target == "ssh_user" else ""))

    def test_a_home_back_after_expiry_settles_against_the_system_policy(self):
        """The auditor's fixture."""
        t0 = 2_000_000_000
        self.system(self.PQ)
        self.user(self.PQ)
        self._at(t0)
        self.user(self.CLASSICAL)
        (ev,) = self._at(t0 + 60)
        self.assertTrue(ev["active"])
        self.homes = []
        self._at(t0 + 120)
        self._at(t0 + 120 + 31 * 86400)                                      # baseline expired
        self.assertNotIn(self.home, self.c.watch_baseline["ssh_users"])
        os.remove(os.path.join(self.home, ".ssh", "config"))                # back with no setting of its own
        self.homes = [self.home]
        (ev,) = self._at(t0 + 121 + 31 * 86400)
        self.assertFalse(ev["active"])                                       # the system policy is PQ

    def test_it_stays_open_if_the_system_policy_is_classical(self):
        t0 = 2_000_000_000
        self.system(self.CLASSICAL)
        self.user(self.PQ)
        self._at(t0)
        os.remove(os.path.join(self.home, ".ssh", "config"))
        (ev,) = self._at(t0 + 60)
        self.homes = []
        self._at(t0 + 120)
        self._at(t0 + 120 + 31 * 86400)
        self.homes = [self.home]
        (ev,) = self._at(t0 + 121 + 31 * 86400)
        self.assertTrue(ev["active"])
        self.assertEqual(len(self.c.downgrades), 1)                          # no new alert on return

    def test_a_deleted_openssl_config_resolves_its_alert(self):
        """Found while checking: the library default applies again, which the watch treats as undone,
        but the target was gone so it was never compared."""
        d = tempfile.mkdtemp()
        cnf = os.path.join(d, "openssl.cnf")

        def write(text):
            with open(cnf, "w") as f:
                f.write(text)
        c = agent.PQCCollector(None, enabled=True, ssh_binary_fp_fn=lambda exe: None,
                               watch_fn=lambda col: agent.pqc_watch_state(None, agent.pqc_openssl_cnf_texts([cnf])))
        write(OpenSslConfigsThatCantBeChecked.PQ2)
        c.check_watch()
        write(OpenSslConfigsThatCantBeChecked.PQ1)
        c.check_watch()
        (ev,) = c.downgrades
        self.assertTrue(ev["active"])
        os.remove(cnf)
        c.check_watch()
        (ev,) = c.downgrades
        self.assertFalse(ev["active"])



class AWildcardIncludeIsWalkedLiterally(unittest.TestCase):
    """Round 13, P2: the glob helper escaped a matched directory, then read the escaped brackets as a
    new wildcard and matched the same directory again until RecursionError. Found while checking: it
    ordered matches per directory, where ssh sorts the whole list by full path."""

    DEFAULT = agent.pqc_ssh_default_kex("10.0")
    PQ = "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n"
    CLASSICAL = "KexAlgorithms curve25519-sha256\n"

    def setUp(self):
        self.etc = tempfile.mkdtemp()

    def _write(self, rel, text):
        path = os.path.join(self.etc, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)

    def _policy(self):
        return agent.pqc_ssh_client_policy([], self.DEFAULT, self.etc)["client"]

    def test_a_bracketed_directory_name(self):
        """The auditor's fixture: OpenSSH loads it and selects classical key exchange."""
        self._write("ssh_config", "Include fragments/*/*.conf\n")
        self._write("fragments/pool[old]/a.conf", self.CLASSICAL)
        c = self._policy()
        self.assertEqual(c["verdict"], "classical")
        self.assertNotIn("incomplete", c)
        self.assertTrue(c["source"].endswith("pool[old]/a.conf:1"))

    def test_matches_are_ordered_by_full_path_as_ssh_does(self):
        """ssh's glob(3) sorts a-b/x.conf before a/x.conf ("-" sorts before "/"), and the first value
        read wins."""
        self._write("ssh_config", "Include fragments/*/x.conf\n")
        self._write("fragments/a/x.conf", self.PQ)
        self._write("fragments/a-b/x.conf", self.CLASSICAL)
        c = self._policy()
        self.assertEqual(c["verdict"], "classical")
        self.assertTrue(c["source"].endswith("a-b/x.conf:1"))

    def test_nested_wildcards_under_bracketed_names(self):
        for rel in ("f/p[1]/q*/x.conf", "f/p[1]/q2/x.conf", "f/p2/q[a]/x.conf"):
            self._write(rel, "")
        got = agent._pqc_glob_checked(os.path.join(self.etc, "f", "*", "*", "x.conf"), [])
        self.assertEqual([g[len(self.etc):] for g in got],
                         ["/f/p2/q[a]/x.conf", "/f/p[1]/q*/x.conf", "/f/p[1]/q2/x.conf"])


class OpenSslAliasesAreTheSameFile(unittest.TestCase):
    """Round 13, P2: discovery kept only the first path to each file. A symlink found before an alerted
    config hid the original path, which round 12 took for a deletion, so the alert resolved though the
    file and its downgraded Groups were unchanged."""

    PQ2 = "Groups = X25519MLKEM768:SecP256r1MLKEM768:X25519\n"
    PQ1 = "Groups = X25519MLKEM768:X25519\n"

    def setUp(self):
        self.d = tempfile.mkdtemp()
        os.makedirs(os.path.join(self.d, "real"))
        self.cnf = os.path.join(self.d, "real", "openssl.cnf")
        self.write(self.cnf, self.PQ2)
        self.cands = [os.path.join(self.d, "*", "openssl.cnf")]

        def state(col):
            unl, files = [], {}
            texts = agent.pqc_openssl_cnf_texts(self.cands, unl, files)
            return agent.pqc_watch_state(None, texts, None, unl, files)
        self.c = agent.PQCCollector(None, enabled=True, ssh_binary_fp_fn=lambda exe: None, watch_fn=state)

    def write(self, path, text):
        with open(path, "w") as f:
            f.write(text)

    def alias(self, name="a-alias", to=None):
        os.makedirs(os.path.join(self.d, name))
        p = os.path.join(self.d, name, "openssl.cnf")
        os.symlink(to or self.cnf, p)
        return p

    def test_adding_an_alias_keeps_the_alert(self):
        """The auditor's fixture: the alias sorts first."""
        self.c.check_watch()
        self.write(self.cnf, self.PQ1)
        self.c.check_watch()
        (ev,) = self.c.downgrades
        self.alias()
        self.c.check_watch()
        (ev,) = self.c.downgrades                                            # no new alert for the alias
        self.assertTrue(ev["active"])
        self.write(self.cnf, self.PQ2)                                       # undone through the file
        self.c.check_watch()
        self.assertFalse(ev["active"])

    def test_one_file_seen_through_two_paths_is_one_alert(self):
        a = self.alias()
        self.c.check_watch()
        self.write(self.cnf, self.PQ1)
        self.c.check_watch()
        (ev,) = self.c.downgrades
        self.assertEqual(sorted(ev["where"]), sorted([a, self.cnf]))

    def test_a_path_left_out_but_still_on_disk_keeps_the_alert(self):
        self.cands = [self.cnf]
        self.c.check_watch()
        self.write(self.cnf, self.PQ1)
        self.c.check_watch()
        self.cands = []                                                      # not discovered this pass
        self.c.check_watch()
        (ev,) = self.c.downgrades
        self.assertTrue(ev["active"])
        os.remove(self.cnf)                                                  # now confirmed absent
        self.c.check_watch()
        self.assertFalse(ev["active"])

    def test_a_repointed_symlink_is_compared_with_its_new_file(self):
        other = os.path.join(self.d, "other.cnf")
        self.write(other, self.PQ1)
        link = os.path.join(self.d, "link.cnf")
        os.symlink(self.cnf, link)
        self.cands = [link]
        self.c.check_watch()
        os.remove(link)
        os.symlink(other, link)                                              # the location now loads PQ1
        self.c.check_watch()
        (ev,) = self.c.downgrades
        self.assertEqual(ev["removed"], ["SecP256r1MLKEM768"])
        os.remove(link)
        os.symlink(self.cnf, link)
        self.c.check_watch()
        self.assertFalse(ev["active"])



class ASharedAlertRecoversPathByPath(unittest.TestCase):
    """Round 14, P2: an alert shared by two paths to one config was resolved by looking only at the first
    path, so removing or repointing it cleared the alert while the other path still loaded the
    downgraded config. Found while checking: an alias added after the alert never joined it."""

    PQ2, PQ1 = OpenSslAliasesAreTheSameFile.PQ2, OpenSslAliasesAreTheSameFile.PQ1

    def setUp(self):
        self.d = tempfile.mkdtemp()
        os.makedirs(os.path.join(self.d, "store"))
        self.f = os.path.join(self.d, "store", "f.cnf")                     # not itself a candidate
        self.ok = os.path.join(self.d, "store", "ok.cnf")
        self.write(self.f, self.PQ2)
        self.write(self.ok, self.PQ2)

        def state(col):
            unl, files = [], {}
            texts = agent.pqc_openssl_cnf_texts([os.path.join(self.d, "*", "openssl.cnf")], unl, files)
            return agent.pqc_watch_state(None, texts, None, unl, files)
        self.c = agent.PQCCollector(None, enabled=True, ssh_binary_fp_fn=lambda exe: None, watch_fn=state)

    def write(self, path, text):
        with open(path, "w") as f:
            f.write(text)

    def link(self, name, to=None):
        p = os.path.join(self.d, name, "openssl.cnf")
        os.makedirs(os.path.dirname(p), exist_ok=True)
        if os.path.lexists(p):
            os.remove(p)
        os.symlink(to or self.f, p)
        return p

    def alert(self):
        self.c.check_watch()
        (ev,) = self.c.downgrades
        return ev

    def downgrade_with(self, *names):
        paths = [self.link(n) for n in names]
        self.c.check_watch()
        self.write(self.f, self.PQ1)
        ev = self.alert()
        self.assertEqual(sorted(ev["where"]), sorted(paths))
        return paths

    def test_removing_the_first_path_keeps_the_alert(self):
        """The auditor's fixture."""
        first, second = self.downgrade_with("a-link", "b-link")
        os.remove(first)
        ev = self.alert()
        self.assertTrue(ev["active"])
        self.assertEqual(ev["where"], [second])
        self.assertTrue(self.alert()["active"])                              # and on the next scan

    def test_repointing_the_first_path_keeps_the_alert(self):
        """The auditor's other fixture."""
        first, second = self.downgrade_with("a-link", "b-link")
        self.link("a-link", self.ok)
        ev = self.alert()
        self.assertTrue(ev["active"])
        self.assertEqual(ev["where"], [second])

    def test_an_alias_added_after_the_alert_keeps_it(self):
        (first,) = self.downgrade_with("b-link")
        later = self.link("c-link")                                          # loads the same file
        self.assertTrue(self.alert()["active"])
        os.remove(first)
        ev = self.alert()
        self.assertTrue(ev["active"])
        self.assertEqual(ev["where"], [later])

    def test_fixing_the_file_resolves(self):
        self.downgrade_with("a-link", "b-link")
        self.write(self.f, self.PQ2)
        self.assertFalse(self.alert()["active"])

    def test_every_path_gone_resolves(self):
        first, second = self.downgrade_with("a-link", "b-link")
        os.remove(first)
        os.remove(second)
        self.assertFalse(self.alert()["active"])

    def test_every_path_repointed_resolves(self):
        self.downgrade_with("a-link", "b-link")
        self.link("a-link", self.ok)
        self.link("b-link", self.ok)
        self.assertFalse(self.alert()["active"])



class AnAliasStaysPartOfItsAlert(ASharedAlertRecoversPathByPath):
    """Round 15. P2: an alias that couldn't be read lost its file identity, so removing the original path
    cleared the alert, and it stayed cleared once the alias was readable again. Found while checking: a
    location whose file can't be identified at all may be an alias too. P3: a path returning to the
    downgraded file raised a second alert for the same change."""

    # the inherited tests already ran under ASharedAlertRecoversPathByPath
    for _name in [n for n in dir(ASharedAlertRecoversPathByPath) if n.startswith("test_")]:
        locals()[_name] = None
    del _name

    @unittest.skipIf(AS_ROOT, "permission tests need a non-root user")
    def test_an_unreadable_new_alias_keeps_the_alert(self):
        """The auditor's fixture."""
        (first,) = self.downgrade_with("b-link")
        later = self.link("c-link")                                          # added while unreadable
        _lock(self, self.f)
        os.remove(first)
        ev = self.alert()
        self.assertTrue(ev["active"])
        self.assertEqual(ev["where"], [later])
        os.chmod(self.f, 0o600)                                              # readable again, still PQ1
        ev = self.alert()
        self.assertTrue(ev["active"])
        self.assertEqual(ev["where"], [later])
        self.write(self.f, self.PQ2)
        self.assertFalse(self.alert()["active"])

    @unittest.skipIf(AS_ROOT, "permission tests need a non-root user")
    def test_a_location_that_cant_be_identified_holds_the_alert(self):
        (first,) = self.downgrade_with("a-link")
        hidden = self.link("c-dir")                                          # an alias Scouter can't see
        _lock(self, os.path.dirname(hidden))
        os.remove(first)
        ev = self.alert()
        self.assertTrue(ev["active"])
        self.assertIn("unchecked_at", ev)
        os.chmod(os.path.dirname(hidden), 0o700)                             # it was an alias after all
        ev = self.alert()
        self.assertTrue(ev["active"])
        self.assertEqual(ev["where"], [hidden])

    def test_a_returning_path_joins_the_alert(self):
        """The auditor's P3 fixture: the second path leaves and comes back."""
        first, second = self.downgrade_with("a-link", "b-link")
        self.link("b-link", self.ok)
        self.assertEqual(self.alert()["where"], [first])
        self.link("b-link")
        ev = self.alert()                                                    # exactly one alert
        self.assertTrue(ev["active"])
        self.assertEqual(sorted(ev["where"]), sorted([first, second]))

    def test_the_alerts_own_path_returning_is_one_alert_too(self):
        first, second = self.downgrade_with("a-link", "b-link")
        self.link("a-link", self.ok)
        self.alert()
        self.link("a-link")
        self.assertTrue(self.alert()["active"])

    def test_a_different_downgrade_of_the_same_file_is_its_own_alert(self):
        self.downgrade_with("a-link", "b-link")
        self.write(self.f, "Groups = X25519\n")                              # now the last PQ group goes too
        self.c.check_watch()
        self.assertEqual(sorted(tuple(d["removed"]) for d in self.c.downgrades if d["active"]),
                         [("SecP256r1MLKEM768",), ("X25519MLKEM768",)])

    def test_it_resolves_once_everything_is_readable_and_fixed(self):
        self.downgrade_with("a-link", "b-link")
        self.link("c-link")
        self.write(self.f, self.PQ2)
        self.assertFalse(self.alert()["active"])



class AnotherFilesChangeIsItsOwnAlert(ASharedAlertRecoversPathByPath):
    """Round 16, P2: the duplicate check matched on path and removed groups only, so after a symlink was
    repointed to a second file, that file losing the same group was dropped as a duplicate of the first
    file's alert. Found while checking: the first alert kept judging the moved path, so it stayed open
    on the second file's account."""

    for _name in [n for n in dir(ASharedAlertRecoversPathByPath) if n.startswith("test_")]:
        locals()[_name] = None
    del _name

    def setUp(self):
        super().setUp()
        self.f2 = os.path.join(self.d, "store", "f2.cnf")
        self.write(self.f2, self.PQ2)

    def active(self):
        self.c.check_watch()
        return sorted((d for d in self.c.downgrades if d["active"]), key=lambda d: d.get("file") or "")

    def setup_two_files(self):
        a, b = self.downgrade_with("a-link", "b-link")                      # alert X on f (a, b)
        c = self.link("c-link", self.f2)
        self.c.check_watch()
        self.link("a-link", self.f2)                                         # a now loads healthy f2
        self.c.check_watch()
        self.write(self.f2, self.PQ1)                                        # f2 loses the same group
        return a, b, c

    def test_a_change_to_another_file_at_the_same_path_alerts(self):
        """The auditor's fixture."""
        a, b, c = self.setup_two_files()
        self.assertEqual(len(self.active()), 2)
        self.write(self.f, self.PQ2)                                         # f restored
        os.remove(a)                                                         # the repointed symlink removed
        (y,) = self.active()
        self.assertEqual(y["file"], os.path.realpath(self.f2))
        self.assertEqual(y["where"], [c])

    def test_a_moved_path_is_handed_to_its_new_files_alert(self):
        a, b, c = self.setup_two_files()
        x, y = self.active()
        self.assertEqual((x["file"], x["where"]), (os.path.realpath(self.f), [b]))
        self.assertEqual((y["file"], sorted(y["where"])), (os.path.realpath(self.f2), sorted([a, c])))
        self.write(self.f, self.PQ2)                                         # f fixed: X resolves, Y stays
        (y,) = self.active()
        self.assertEqual(y["file"], os.path.realpath(self.f2))

    def test_a_path_moved_to_a_downgraded_file_without_an_alert_keeps_it(self):
        """With no alert on the new file, the location is still judged by what it loads."""
        a, b = self.downgrade_with("a-link", "b-link")
        g = os.path.join(self.d, "store", "g.cnf")
        self.write(g, self.PQ1)                                              # downgraded, never alerted
        self.link("a-link", g)
        os.remove(b)
        self.write(self.f, self.PQ2)
        (x,) = self.active()
        self.assertEqual(x["where"], [a])



class AHandoverNeedsAnAlertThatCoversThePath(AnotherFilesChangeIsItsOwnAlert):
    """Round 17, P2: round 16 handed a path to another file's alert whenever that alert was active at the
    moment it was looked at. Processed first, an alert could hand a path to one about to resolve in the
    same pass, or to one tracking a different group, and both cleared while the path still lacked the
    first alert's group. The outcome depended on which alert was raised first."""

    for _name in [n for n in dir(AnotherFilesChangeIsItsOwnAlert) if n.startswith("test_")]:
        locals()[_name] = None
    del _name

    G1, G2, G3, X = "SecP256r1MLKEM768", "X25519MLKEM768", "SecP384r1MLKEM1024", "X25519"

    @staticmethod
    def groups(*g):
        return "Groups = " + ":".join(g) + "\n"

    def run_scenario(self, x_first):
        """X: f loses G1. Y: f2 loses G2. Then, in one pass, l-link moves from f to f2 and f2 gets G2
        back; f2 still lacks G1."""
        g = self.groups
        self.write(self.f, g(self.G2, self.G1, self.X))
        self.write(self.f2, g(self.G2, self.X))
        link = self.link("l-link")
        self.link("c-link", self.f2)
        self.c.check_watch()
        steps = [lambda: self.write(self.f, g(self.G2, self.X)), lambda: self.write(self.f2, g(self.X))]
        for step in (steps if x_first else steps[::-1]):
            step()
            self.c.check_watch()
        self.link("l-link", self.f2)
        self.write(self.f2, g(self.G2, self.X))
        self.c.check_watch()
        self.c.check_watch()
        return link, {tuple(d["removed"]): d for d in self.c.downgrades}

    def test_the_outcome_doesnt_depend_on_which_alert_came_first(self):
        """The auditor's fixture, both ways round."""
        for x_first in (True, False):
            with self.subTest(x_first=x_first):
                self.setUp()
                link, by = self.run_scenario(x_first)
                self.assertTrue(by[(self.G1,)]["active"])                    # l-link still lacks G1
                self.assertEqual(by[(self.G1,)]["where"], [link])
                self.assertFalse(by[(self.G2,)]["active"])                   # f2 has G2 back

    def test_partial_coverage_keeps_the_path(self):
        """Y tracks only one of the two groups l-link lacks for X: X keeps it, and both list it."""
        g = self.groups
        self.write(self.f, g(self.G2, self.G1, self.G3, self.X))
        self.write(self.f2, g(self.G2, self.G1, self.X))
        link = self.link("l-link")
        self.link("c-link", self.f2)
        self.c.check_watch()
        self.write(self.f, g(self.G2, self.X))                               # X: G1 and G3 removed
        self.c.check_watch()
        self.write(self.f2, g(self.G2, self.X))                              # Y: G1 removed
        self.c.check_watch()
        self.link("l-link", self.f2)
        self.c.check_watch()
        by = {tuple(sorted(d["removed"])): d for d in self.c.downgrades}
        x, y = by[tuple(sorted((self.G1, self.G3)))], by[(self.G1,)]
        self.assertTrue(x["active"])
        self.assertEqual(x["where"], [link])
        self.assertTrue(y["active"])
        self.assertIn(link, y["where"] + pqc_affected(y, self.c))


def pqc_affected(d, c):
    return agent.pqc_watch_affected(d, c.watch)



class AnAlertRecoversByWhatItNamed(unittest.TestCase):
    """Round 18, P3: recovery compared with the whole configuration before the alert, so an alert stayed
    open after the group it names came back when a different group was lost meanwhile (which raises its
    own alert). Found while checking: SSH alerts did the same."""

    def run_states(self, states):
        it = iter(states)
        c = agent.PQCCollector(None, enabled=True, ssh_binary_fp_fn=lambda exe: None, watch_fn=lambda col: next(it))
        for _ in states:
            c.check_watch()
        return {tuple(d["removed"]): d["active"] for d in c.downgrades}

    @staticmethod
    def openssl(groups):
        return agent.pqc_watch_state(None, {"/etc/ssl/x.cnf": "Groups = %s\n" % groups})

    @staticmethod
    def ssh(*kex):
        return agent.pqc_watch_state({"client": dict(agent.pqc_ssh_client_verdict(list(kex)), kex=list(kex),
                                                     source="ssh_config:1")})

    def test_an_openssl_alert_resolves_when_its_group_returns(self):
        """The auditor's fixture."""
        got = self.run_states([self.openssl("X25519MLKEM768:SecP256r1MLKEM768:X25519"),
                               self.openssl("X25519MLKEM768:X25519"),                 # SecP256r1MLKEM768 lost
                               self.openssl("SecP256r1MLKEM768:X25519")])             # back; X25519MLKEM768 lost
        self.assertEqual(got, {("SecP256r1MLKEM768",): False, ("X25519MLKEM768",): True})

    def test_an_ssh_alert_resolves_when_its_algorithm_returns(self):
        got = self.run_states([self.ssh("mlkem768x25519-sha256", "sntrup761x25519-sha512", "curve25519-sha256"),
                               self.ssh("sntrup761x25519-sha512", "curve25519-sha256"),
                               self.ssh("mlkem768x25519-sha256", "curve25519-sha256")])
        self.assertEqual(got, {("mlkem768x25519-sha256",): False, ("sntrup761x25519-sha512",): True})

    def test_an_ssh_alert_stays_while_its_worse_verdict_does(self):
        """ML-KEM back, but listed after a classical algorithm: still classical-preferred, so the
        downgrade isn't undone."""
        got = self.run_states([self.ssh("mlkem768x25519-sha256", "curve25519-sha256"),
                               self.ssh("curve25519-sha256"),
                               self.ssh("curve25519-sha256", "mlkem768x25519-sha256")])
        self.assertEqual(got, {("mlkem768x25519-sha256",): True})

    def test_settings_without_named_groups_resolve_as_before(self):
        got = self.run_states([agent.pqc_watch_state(None, {}), self.openssl("X25519"), self.openssl("X25519MLKEM768")])
        self.assertEqual(list(got.values()), [False])


class AStaleAlertDoesntHoldItsPaths(ASharedAlertRecoversPathByPath):
    """Round 18: the per-path judgement behind recovery and handover uses the alert's named groups."""

    for _name in [n for n in dir(ASharedAlertRecoversPathByPath) if n.startswith("test_")]:
        locals()[_name] = None
    del _name

    def test_a_shared_alert_resolves_when_its_group_returns(self):
        a, b = self.downgrade_with("a-link", "b-link")                      # f loses SecP256r1MLKEM768
        self.write(self.f, "Groups = SecP256r1MLKEM768:X25519\n")
        self.c.check_watch()
        by = {tuple(d["removed"]): d for d in self.c.downgrades}
        self.assertFalse(by[("SecP256r1MLKEM768",)]["active"])
        self.assertTrue(by[("X25519MLKEM768",)]["active"])
        self.assertEqual(sorted(by[("X25519MLKEM768",)]["where"]), sorted([a, b]))


if __name__ == "__main__":
    unittest.main()
