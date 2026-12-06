#!/usr/bin/env python3
"""Quantum readiness (1.18): regression tests for the external audit's findings.

- P1  An SSH connection's client key exchange is the EFFECTIVE config for that connection (the user's
      ~/.ssh/config, -o KexAlgorithms / -F on the command line); confidence drops when it can't be pinned.
- P2  One switch (--no-pqc-probe, the runtime setting the console and the Mesh drive, or host isolation)
      stops ALL outbound PQC activity, DNS re-resolution included.
- P2  CBOM listener bom-refs are unique across bind addresses.
- --  CBOM exports redact every user's home directory, not only the agent's own.

(The TLS 40/71 finding is covered in test_pqc_core.py, the alert-evidence cap in test_alert_evidence.py.)
Pure stdlib; the same file runs in both agents' test folders.
"""
import json
import os
import sys
import tempfile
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
        for cmd in ("ssh -o KexAlgorithms=curve25519-sha256 host", "ssh -oKexAlgorithms=curve25519-sha256 host",
                    "ssh -o 'KexAlgorithms curve25519-sha256' host", "scp -o kexalgorithms=curve25519-sha256 a b:"):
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
        self.assertEqual(refine(dict(SSH_INV, client=same), user="alice")["confidence"], "high")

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


if __name__ == "__main__":
    unittest.main()
