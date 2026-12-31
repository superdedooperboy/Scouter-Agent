#!/usr/bin/env python3
"""Quantum readiness (1.18), Phase 4: posture findings, the downgrade watch and its alert, and the
operator actions (rescan, re-probe) behind the PQC Coverage tab. Pure stdlib; the same file runs in
both agents' test folders.

Run from the agent folder:  python3 -m unittest discover -s tests -v
"""
import json
import os
import sys
import tempfile
import threading
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import agent  # noqa: E402


def _db():
    d = tempfile.mkdtemp()
    h = agent.HistoryDB(path=os.path.join(d, "h.db"))
    assert h.enabled
    return h


def keys(findings):
    return {f["key"]: f for f in findings}


SSH_PQ_DEFAULT = ["mlkem768x25519-sha256", "sntrup761x25519-sha512", "curve25519-sha256", "ecdh-sha2-nistp256"]
SSH_MAC_STOCK = ["ecdh-sha2-nistp256", "mlkem768x25519-sha256", "sntrup761x25519-sha512", "curve25519-sha256"]


def ssh_inv(client_kex, client_verdict, users=(), server_kex=None):
    inv = {"client": {"kex": list(client_kex), "verdict": client_verdict, "source": "/etc/ssh/crypto.conf:9",
                      "note": "n"},
           "client_users": list(users)}
    if server_kex is not None:
        inv["server"] = {"kex": list(server_kex), "verdict": agent.pqc_ssh_verdict(server_kex)["verdict"],
                         "source": "/etc/ssh/sshd_config"}
    return inv


def row(dest, port, kind, outcome, note="", internal=False, server=None, client=None, process="p", exe="/usr/bin/p"):
    return {"process": process, "exe": exe, "dest": dest, "ip": dest, "port": port, "kind": kind,
            "outcome": outcome, "note": note, "internal": internal, "server": server, "client": client or {}}


class Findings(unittest.TestCase):
    def test_exposed_classical_listener_is_medium_loopback_is_not(self):
        inv = {"listeners": [
            {"service": "ssh", "port": 22, "verdict": "classical", "exposed": True, "processes": ["sshd"],
             "addresses": ["0.0.0.0"]},
            {"service": "tls", "port": 8443, "verdict": "classical", "exposed": False, "processes": ["x"]},
            {"service": "tls", "port": 9443, "verdict": "pq", "exposed": True, "processes": ["y"]}]}
        f = keys(agent.pqc_findings(inv, None))
        self.assertEqual(f["listener:ssh:22"]["severity"], "medium")
        self.assertEqual(f["listener:ssh:22"]["deadline"]["date"], "2028-12-31")
        self.assertIn("OpenSSH", f["listener:ssh:22"]["remediation"])
        self.assertNotIn("listener:tls:8443", f)
        self.assertNotIn("listener:tls:9443", f)

    def test_tls12_only_listener_gets_the_tls13_deadline(self):
        inv = {"listeners": [{"service": "tls", "port": 443, "verdict": "no-tls13", "exposed": True,
                              "processes": ["nginx"]}]}
        f = keys(agent.pqc_findings(inv, None))
        self.assertEqual(f["listener:tls:443"]["severity"], "medium")
        self.assertEqual(f["tls12:listener:443"]["severity"], "low")
        self.assertEqual(f["tls12:listener:443"]["deadline"]["id"], "omb-tls13")
        self.assertEqual(f["tls12:listener:443"]["deadline"]["date"], "2030-01-02")

    def test_ssh_client_preference_low_then_medium_when_sessions_are_affected(self):
        inv = {"ssh": ssh_inv(SSH_MAC_STOCK, "classical-preferred")}
        f = keys(agent.pqc_findings(inv, None))
        self.assertEqual(f["ssh-client"]["severity"], "low")
        self.assertIn("KexAlgorithms mlkem768x25519-sha256", f["ssh-client"]["remediation"])
        self.assertIn("crypto.conf", f["ssh-client"]["detail"])
        exp = {"rows": [row("git.example", 22, "ssh", "harvestable",
                            "negotiates ecdh-sha2-nistp256: the client prefers it although the server offers x")]}
        f = keys(agent.pqc_findings(inv, exp))
        self.assertEqual(f["ssh-client"]["severity"], "medium")
        self.assertEqual(f["ssh-out:git.example:22"]["severity"], "medium")
        self.assertIn("preference order", f["ssh-out:git.example:22"]["remediation"])

    def test_ssh_client_finding_is_info_when_every_user_overrides_it(self):
        users = [{"home": "/Users/a", "kex": SSH_PQ_DEFAULT, "verdict": "pq", "source": "/Users/a/.ssh/config:1"}]
        f = keys(agent.pqc_findings({"ssh": ssh_inv(SSH_MAC_STOCK, "classical-preferred", users)}, None))
        self.assertEqual(f["ssh-client"]["severity"], "info")
        self.assertIn("/Users/a", f["ssh-client"]["detail"])

    def test_pq_ssh_client_raises_nothing_but_a_bad_user_override_does(self):
        users = [{"home": "/home/b", "kex": SSH_MAC_STOCK, "verdict": "classical-preferred", "source": "x:2"}]
        f = keys(agent.pqc_findings({"ssh": ssh_inv(SSH_PQ_DEFAULT, "pq", users)}, None))
        self.assertNotIn("ssh-client", f)
        self.assertEqual(f["ssh-client:/home/b"]["severity"], "low")

    def test_server_side_ssh_exposure_points_at_the_server(self):
        exp = {"rows": [row("old.example", 22, "ssh", "harvestable",
                            "negotiates curve25519-sha256: the server offers no post-quantum key exchange")]}
        f = keys(agent.pqc_findings({}, exp))
        self.assertIn("server's owner", f["ssh-out:old.example:22"]["remediation"])

    def test_vpn_findings(self):
        inv = {"vpn": [
            agent.pqc_wireguard_row("wg0", "/etc/wireguard/wg0.conf", "[Peer]\nPublicKey = a\n"),
            agent.pqc_wireguard_row("wg1", "/etc/wireguard/wg1.conf", "[Peer]\nPresharedKey = s\n"),
            agent.pqc_ike_proposals_row("corp", "/etc/swanctl/conf.d/corp.conf", ["aes256-sha256-x25519"]),
            agent.pqc_ike_proposals_row("lab", "/etc/swanctl/conf.d/lab.conf", ["aes256-sha256-kyber768"])]}
        f = keys(agent.pqc_findings(inv, None))
        self.assertEqual(f["vpn:wg:wg0"]["severity"], "medium")
        self.assertIn("wg genpsk", f["vpn:wg:wg0"]["remediation"])
        self.assertNotIn("vpn:wg:wg1", f)
        self.assertEqual(f["vpn:ipsec:corp"]["severity"], "medium")
        self.assertIn("RFC 9370", f["vpn:ipsec:corp"]["remediation"])
        self.assertEqual(f["vpn-kyber:lab"]["severity"], "low")

    def test_classical_client_used_externally_is_low_and_unused_libraries_are_one_info(self):
        vm = {"name": "VMware Fusion", "stack": "openssl", "version": "3.0.19", "status": "classical",
              "via": "bundled OpenSSL"}
        exp = {"rows": [
            row("1.1.1.1", 443, "tls", "harvestable", client=vm, exe="/Applications/VMware Fusion.app/Contents/MacOS/x"),
            row("10.0.0.5", 443, "tls", "harvestable", internal=True, client=vm)]}
        inv = {"libraries": [
            {"name": "VMware Fusion (bundled OpenSSL 3.0.19)", "stack": "openssl", "version": "3.0.19",
             "status": "classical", "path": "/Applications/VMware Fusion.app/Contents/Frameworks/libcrypto.3.dylib"},
            {"name": "System LibreSSL 3.3.6", "stack": "libressl", "version": "3.3.6", "status": "classical",
             "path": "/usr/bin/openssl"},
            {"name": "Homebrew OpenSSL 3.6.4", "stack": "openssl", "version": "3.6.4", "status": "pq-default"}],
            "runtimes": [{"name": "Python 3.9.6", "stack": "libressl", "version": "2.8.3", "status": "classical",
                          "path": "/usr/bin/python3"}]}
        f = keys(agent.pqc_findings(inv, exp))
        self.assertEqual(f["client:VMware Fusion"]["severity"], "low")
        self.assertIn("1 external server", f["client:VMware Fusion"]["title"])   # the internal row doesn't count
        info = f["unused-classical"]
        self.assertEqual(info["severity"], "info")
        self.assertEqual(sorted(info["evidence"]["items"]), ["Python 3.9.6", "System LibreSSL 3.3.6"])

    def test_pre_standard_kyber_library_and_server(self):
        inv = {"libraries": [{"name": "BoringSSL (old)", "status": "pre-standard", "path": "/x"}]}
        exp = {"rows": [row("k.example", 443, "tls", "harvestable", server={"verdict": "pre-standard"})]}
        f = keys(agent.pqc_findings(inv, exp))
        self.assertEqual(f["kyber:/x"]["severity"], "low")
        self.assertEqual(f["server-kyber:k.example:443"]["severity"], "low")

    def test_internal_tls12_server_only(self):
        exp = {"rows": [row("10.1.1.1", 443, "tls", "harvestable", internal=True, server={"verdict": "no-tls13"}),
                        row("8.8.8.8", 443, "tls", "harvestable", server={"verdict": "no-tls13"})]}
        f = keys(agent.pqc_findings({}, exp))
        self.assertEqual(f["tls12:internal:10.1.1.1:443"]["deadline"]["id"], "omb-tls13")
        self.assertNotIn("tls12:internal:8.8.8.8:443", f)

    def test_certificates_past_their_nist_date(self):
        inv = {"certificates": [
            {"subject": "api.corp", "key_alg": "RSA", "key_bits": 2048, "not_after": "2031-06-01",
             "past_deprecation": True, "source": "served on port 443"},
            {"subject": "short", "key_alg": "RSA", "key_bits": 2048, "not_after": "2027-06-01"}]}
        f = keys(agent.pqc_findings(inv, None, today="2026-12-31"))
        self.assertEqual(f["cert:api.corp:2031-06-01"]["deadline"]["id"], "nist-deprecated")
        self.assertIn("RSA 2048", f["cert:api.corp:2031-06-01"]["title"])
        self.assertEqual(len(f), 1)

    def test_apple_fallback_switch(self):
        f = keys(agent.pqc_findings({}, None, watch={"tls_fallback": {"on": True, "where": ["/Users/a/x.plist"]}}))
        self.assertEqual(f["apple-pq-fallback"]["severity"], "medium")
        self.assertIn("defaults delete com.apple.network.tls AllowPQTLSFallback", f["apple-pq-fallback"]["remediation"])

    def test_sorted_medium_first_and_tallied(self):
        inv = {"ssh": ssh_inv(SSH_MAC_STOCK, "classical-preferred"),
               "vpn": [agent.pqc_wireguard_row("wg0", "/p", "[Peer]\n")],
               "runtimes": [{"name": "old", "status": "classical"}]}
        out = agent.pqc_findings(inv, None)
        sev = [f["severity"] for f in out]
        self.assertEqual(sev, sorted(sev, key=agent.PQC_SEV_RANK.get))
        self.assertEqual(agent.pqc_findings_tally(out), {"medium": 1, "low": 1, "info": 1})

    def test_empty_inputs(self):
        self.assertEqual(agent.pqc_findings(None, None), [])
        self.assertEqual(agent.pqc_findings({}, {"rows": []}), [])


class OpenSSLGroups(unittest.TestCase):
    def test_parse(self):
        self.assertIsNone(agent.pqc_openssl_groups("[system_default_sect]\nMinProtocol = TLSv1.2\n"))
        self.assertEqual(agent.pqc_openssl_groups("Groups = ?X25519MLKEM768:*X25519/secp256r1 # pq first\n"),
                         ["X25519MLKEM768", "X25519", "secp256r1"])
        self.assertEqual(agent.pqc_openssl_groups("Groups = DEFAULT:-X25519MLKEM768\n"), ["DEFAULT"])
        self.assertEqual(agent.pqc_openssl_groups("# Groups = X25519MLKEM768\nCurves = X25519, P-256\n"),
                         ["X25519", "P-256"])

    def test_config_texts_dedupe_and_missing(self):
        """Each location is kept once (round 13: an alias is a location of its own, and `files` says it
        is the same file); a missing path is left out."""
        with tempfile.TemporaryDirectory() as d:
            a = os.path.join(d, "a.cnf")
            with open(a, "w") as f:
                f.write("Groups = X25519\n")
            b = os.path.join(d, "b.cnf")
            os.symlink(a, b)
            files = {}
            got = agent.pqc_openssl_cnf_texts([a, b, os.path.join(d, "*.cnf"), os.path.join(d, "missing.cnf")],
                                              None, files)
            self.assertEqual(list(got), [a, b])
            self.assertEqual(files[a], files[b])


def state(client=SSH_PQ_DEFAULT, verdict="pq", server=None, openssl=None, fallback=False, users=()):
    return agent.pqc_watch_state(ssh_inv(client, verdict, users, server), openssl or {},
                                 {"on": fallback, "where": ["/Library/Preferences/x.plist"] if fallback else []})


class WatchCompare(unittest.TestCase):
    def test_no_baseline_no_events(self):
        self.assertEqual(agent.pqc_watch_compare(None, state()), [])

    def test_ssh_algorithm_removed(self):
        ev = agent.pqc_watch_compare(state(), state(client=["curve25519-sha256"], verdict="classical"))
        self.assertEqual([e["target"] for e in ev], ["ssh_client"])
        self.assertEqual(ev[0]["removed"], ["mlkem768x25519-sha256", "sntrup761x25519-sha512"])

    def test_ssh_client_reordered_to_prefer_classical(self):
        ev = agent.pqc_watch_compare(state(), state(client=SSH_MAC_STOCK, verdict="classical-preferred"))
        self.assertEqual(len(ev), 1)
        self.assertEqual(ev[0]["removed"], [])
        self.assertIn("prefers classical", ev[0]["what"])

    def test_sshd_algorithm_removed(self):
        ev = agent.pqc_watch_compare(state(server=SSH_PQ_DEFAULT), state(server=["curve25519-sha256"]))
        self.assertEqual([e["target"] for e in ev], ["ssh_server"])

    def test_improvement_is_not_an_event(self):
        self.assertEqual(agent.pqc_watch_compare(state(client=SSH_MAC_STOCK, verdict="classical-preferred"),
                                                 state()), [])

    def test_openssl_groups(self):
        pq = {"/etc/ssl/openssl.cnf": "Groups = X25519MLKEM768:X25519\n"}
        classical = {"/etc/ssl/openssl.cnf": "Groups = X25519:secp256r1\n"}
        unset = {"/etc/ssl/openssl.cnf": "# nothing\n"}
        ev = agent.pqc_watch_compare(state(openssl=pq), state(openssl=classical))
        self.assertEqual(ev[0]["removed"], ["X25519MLKEM768"])
        ev = agent.pqc_watch_compare(state(openssl=unset), state(openssl=classical))
        self.assertIn("without post-quantum groups was added", ev[0]["what"])
        self.assertEqual(agent.pqc_watch_compare(state(openssl=pq), state(openssl=unset)), [])
        ev = agent.pqc_watch_compare(state(), state(openssl=classical))       # a new file
        self.assertEqual(len(ev), 1)
        self.assertEqual(agent.pqc_watch_compare(state(), state(openssl={"/x.cnf": None})), [])   # unreadable

    def test_fallback_switch_turned_on(self):
        ev = agent.pqc_watch_compare(state(), state(fallback=True))
        self.assertEqual([e["target"] for e in ev], ["tls_fallback"])
        self.assertEqual(agent.pqc_watch_compare(state(fallback=True), state(fallback=True)), [])

    def test_user_override_removed_pq(self):
        u_pq = [{"home": "/home/a", "kex": SSH_PQ_DEFAULT, "verdict": "pq"}]
        u_bad = [{"home": "/home/a", "kex": ["curve25519-sha256"], "verdict": "classical"}]
        ev = agent.pqc_watch_compare(state(users=u_pq), state(users=u_bad))
        self.assertEqual([e["target"] for e in ev], ["ssh_user:/home/a"])
        self.assertIn("/home/a", ev[0]["what"])


class DowngradeCollector(unittest.TestCase):
    def setUp(self):
        self.h = _db()
        self.cur = {"s": state()}
        self.col = self._col()

    def _col(self):
        return agent.PQCCollector(history=self.h, watch_fn=lambda c: self.cur["s"],
                                  inventory_fn=lambda c: {"collected_at": int(time.time())},
                                  exposure_fn=lambda c: {"rows": [], "counts": {}, "headline": "h", "generated": 1})

    def test_learn_first_then_alert_until_undone(self):
        self.col.run_once()
        self.assertEqual(self.col.snapshot(), [])                      # first check only learns
        self.cur["s"] = state(client=["curve25519-sha256"], verdict="classical")
        self.col.run_once()
        nodes = self.col.snapshot()
        self.assertEqual(len(nodes), 1)
        n = nodes[0]
        self.assertEqual((n["type"], n["severity"]), ("config", "low"))
        self.assertEqual(n["reasons"][0]["mitre"], "T1600")
        hit = n["detail"]["rule_hits"][0]
        self.assertEqual((hit["id"], hit["builtin"]), ("b-pqc-downgrade", True))
        if hasattr(agent, "_is_low_signal"):
            self.assertFalse(agent._is_low_signal(n))                  # never auto-closed as noise
        self.col.run_once()                                            # still downgraded: same alert, no duplicate
        self.assertEqual([x["id"] for x in self.col.snapshot()], [n["id"]])
        self.assertEqual(self.col.summary()["downgrades_active"], 1)
        # survives a restart
        again = self._col()
        self.assertEqual([x["id"] for x in again.snapshot()], [n["id"]])
        self.cur["s"] = state()                                        # undone
        self.col.run_once()
        self.assertEqual(self.col.snapshot(), [])
        self.assertTrue(any(d.get("resolved_at") for d in self.col.downgrades))
        self.cur["s"] = state(client=["curve25519-sha256"], verdict="classical")
        time.sleep(1.01)
        self.col.run_once()                                            # downgraded again: a new alert
        self.assertNotEqual(self.col.snapshot()[0]["id"], n["id"])

    def test_watch_failure_keeps_the_cycle(self):
        def boom(c):
            raise OSError("nope")
        col = agent.PQCCollector(history=None, watch_fn=boom, inventory_fn=lambda c: None,
                                 exposure_fn=lambda c: None)
        col.run_once()
        self.assertEqual(col.note, "ready")
        self.assertIn("nope", col.status()["watch_error"])

    def test_detail_summary_status(self):
        self.cur["s"] = state(fallback=True)
        self.col.run_once()
        d = self.col.detail()
        for k in ("findings", "findings_tally", "downgrades", "watch"):
            self.assertIn(k, d)
        self.assertIn("apple-pq-fallback", [f["key"] for f in d["findings"]])
        s = self.col.summary()
        self.assertEqual(s["by_severity"]["medium"], 1)
        self.assertEqual(self.col.status()["phase"], 4)
        self.assertTrue(self.col.status()["watch_learned"])
        off = agent.PQCCollector(history=None, enabled=False)
        self.assertEqual(off.snapshot(), [])
        self.assertEqual(off.summary(), {"enabled": False})


class OperatorActions(unittest.TestCase):
    def _col(self, **kw):
        self.probed = []

        def tls(host, port, sni=None):
            self.probed.append((host, port, sni))
            return {"proto": "tls", "host": host, "port": port, "sni": sni, "verdict": "pq", "probed_at": int(time.time())}
        kw.setdefault("watch_fn", lambda c: None)
        col = agent.PQCCollector(history=None, probe_tls=tls, inventory_fn=lambda c: None,
                                 exposure_fn=lambda c: c.exposure, **kw)
        col.exposure = {"rows": [
            {"ip": "1.2.3.4", "port": 443, "kind": "quic", "dest": "a.example", "server": {"sni": "a.example"}},
            {"ip": "5.6.7.8", "port": 8443, "kind": "tls", "dest": "5.6.7.8", "server": None},
            {"ip": "9.9.9.9", "port": 8788, "kind": "other", "dest": "9.9.9.9"}]}
        return col

    def test_reprobe_only_listed_destinations(self):
        col = self._col()
        col.budget = 0                                   # an operator re-probe isn't held back by the budget
        self.assertTrue(col.reprobe("1.2.3.4", 443, "quic", "a.example", background=False)["ok"])
        self.assertEqual(self.probed, [("1.2.3.4", 443, "a.example")])
        self.assertTrue(col.reprobe("5.6.7.8", "8443", "tls", "evil.example", background=False)["ok"])
        self.assertEqual(self.probed[-1], ("5.6.7.8", 8443, None))    # a name the map doesn't hold is not sent
        self.assertFalse(col.reprobe("4.4.4.4", 443, "tls", background=False)["ok"])
        self.assertFalse(col.reprobe("9.9.9.9", 8788, "other", background=False)["ok"])
        self.assertFalse(col.reprobe("1.2.3.4", "x", "quic", background=False)["ok"])
        self.assertEqual(len(self.probed), 2)

    def test_reprobe_respects_probe_gates(self):
        for col in (self._col(probe_enabled=False), self._col(is_isolated=lambda: True)):
            self.assertFalse(col.reprobe("1.2.3.4", 443, "quic", background=False)["ok"])
        self.assertEqual(self.probed, [])

    def test_rescan_busy_and_disabled(self):
        col = self._col()
        self.assertTrue(col.rescan(background=False)["ok"])
        with col.run_lock:
            self.assertTrue(col.rescan()["busy"])
        self.assertFalse(agent.PQCCollector(history=None, enabled=False).rescan()["ok"])

    def test_concurrent_runs_serialize(self):
        col = self._col()
        order = []

        def slow(c):
            order.append("start")
            time.sleep(0.2)
            order.append("end")
        col._inventory_fn = slow
        ts = [threading.Thread(target=col.run_once, kwargs={"force_inventory": True}) for _ in range(2)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        self.assertEqual(order, ["start", "end", "start", "end"])


class Wiring(unittest.TestCase):
    def setUp(self):
        with open(agent.__file__, encoding="utf-8") as f:
            self.src = f.read()

    def test_graph_meta_and_post(self):
        self.assertIn("for item in pqc.snapshot():", self.src)
        self.assertIn('"pqc": pqc.summary() if pqc else {"enabled": False},', self.src)
        self.assertIn('elif u.path == "/api/pqc":', self.src)
        self.assertIn("accepted=accepted, pqc=pqc)", self.src)

    def test_mesh_cannot_trigger_probes(self):
        self.assertNotIn("/api/pqc", agent.MeshReporter.WRITE_WHITELIST)

    def test_platform_watch_shape(self):
        w = agent.pqc_platform_watch()
        self.assertEqual(set(w), {"ssh_homes", "openssl", "openssl_unlisted", "openssl_files", "tls_fallback"})
        st = agent.pqc_watch_state(None, w["openssl"], w["tls_fallback"])
        json.dumps(st)

    def test_console_tab(self):
        with open(os.path.join(os.path.dirname(agent.__file__), "index.html"), encoding="utf-8") as f:
            html = f.read()
        for needle in ('id="tabPqc"', '<div id="pqc">', "['pqc','tabPqc']", "if(t==='pqc') renderPqc();",
                       "exp:['vulns','aisurface','pqc']", "pqcVulnLink()", "updatePqcBadge();"):
            self.assertIn(needle, html)


if __name__ == "__main__":
    unittest.main()
