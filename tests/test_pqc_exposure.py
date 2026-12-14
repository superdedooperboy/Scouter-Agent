#!/usr/bin/env python3
"""Quantum readiness (1.18), Phase 3: the quantum-exposed traffic map.

Covers destination classification and ranking, naming destinations (captured DNS answers, re-resolved
queries, and the server's own certificate), client-stack identification (SSH config, inventoried
runtimes, Go, the OS-specific detectors), the server x client outcome matrix including exact SSH
negotiation, rank-ordered probing under the budget, and the collector's cadence and persistence.
Pure stdlib; the same file runs in both agents' test folders.

Run from the agent folder:  python3 -m unittest discover -s tests -v
"""
import base64
import json
import os
import plistlib
import struct
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
import agent  # noqa: E402
from test_pqc_inventory import _go_binary  # noqa: E402

IS_MAC = hasattr(agent, "_pqc_mac_vpn")
# A P-256 certificate (OpenSSL 4.0.3, key discarded) whose subjectAltName is *.svc.example, svc.example
# and IP 192.0.2.1.
SAN_B64 = (
    "MIIBsDCCAVWgAwIBAgIUfHoveD5RYhWIjzrKsvbm6LT3iEgwCgYIKoZIzj0EAwIwFjEUMBIGA1UEAwwLc3ZjLmV4YW1wbGUwHhcN"
    "MjYxMjA2MDQyNjE5WhcNMjcwMTA1MDQyNjE5WjAWMRQwEgYDVQQDDAtzdmMuZXhhbXBsZTBZMBMGByqGSM49AgEGCCqGSM49AwEH"
    "A0IABAw0vwbOL04PpXQzNTnrjAynelw0VbdRCyALNf7/r+mnCkuhXyXe/S4jYQOnWO0I1pfYWEOh9Wn0F47gct0s2b2jgYAwfjAd"
    "BgNVHQ4EFgQUxLqmwjnIqffWRZZEPYzK/AMKq3AwHwYDVR0jBBgwFoAUxLqmwjnIqffWRZZEPYzK/AMKq3AwDwYDVR0TAQH/BAUw"
    "AwEB/zArBgNVHREEJDAigg0qLnN2Yy5leGFtcGxlggtzdmMuZXhhbXBsZYcEwAACATAKBggqhkjOPQQDAgNJADBGAiEA9CDX4Wq0"
    "iQhVjefOV8PXXMwRGbKNJyUgJvNqnJFXh9MCIQDzyVvsC/DqyQdnjVZ9oxt2N9U8zh1LWlHh0r2gdCVU8A=="
)
SAN_CERT = base64.b64decode(SAN_B64)


def conn(ip, port, exe="/usr/bin/app", proto="TCP", seen=1, pid=100, last=None):
    return {"raddr": ip, "rport": str(port), "proto": proto, "exe": exe, "proc_name": os.path.basename(exe),
            "public": 0, "times_seen": seen, "last_seen": last or int(time.time()), "pid": pid}


class Classification(unittest.TestCase):
    def test_kinds(self):
        k = agent.pqc_dest_kind
        self.assertEqual(k("TCP", 443), "tls")
        self.assertEqual(k("TCP", "993"), "tls")
        self.assertEqual(k("TCP", 22), "ssh")
        self.assertEqual(k("UDP", 443), "quic")
        self.assertEqual(k("UDP", 51820), "vpn:wireguard")
        self.assertEqual(k("UDP", 4500), "vpn:ipsec")
        self.assertEqual(k("TCP", 80), "unencrypted:HTTP")
        self.assertEqual(k("TCP", 5432), "other")
        self.assertEqual(k("UDP", 53), "other")
        self.assertEqual(k("TCP", "x"), "other")

    def test_destinations_aggregate_per_program_and_skip_unroutable(self):
        rows = [conn("203.0.113.5", 443, seen=3, pid=1), conn("203.0.113.5", 443, seen=2, pid=2),
                conn("203.0.113.5", 443, exe="/usr/bin/other"), conn("127.0.0.1", 443), conn("fe80::1%en0", 443),
                conn("224.0.0.251", 5353, proto="UDP"), conn("255.255.255.255", 12345, proto="UDP"),
                conn("10.0.0.4", 22), conn("[2001:db8::1]", 443)]
        d = {(x["exe"], x["ip"], x["port"]): x for x in agent.pqc_destinations(rows, {"203.0.113.5": "svc.example"})}
        self.assertEqual(len(d), 4)
        a = d[("/usr/bin/app", "203.0.113.5", 443)]
        self.assertEqual((a["volume"], a["pids"], a["name"], a["internal"]), (5, [1, 2], "svc.example", False))
        self.assertTrue(d[("/usr/bin/app", "10.0.0.4", 22)]["internal"])
        self.assertIn(("/usr/bin/app", "2001:db8::1", 443), d)

    def test_ranking(self):
        ds = [{"kind": "tls", "internal": False, "volume": 50}, {"kind": "tls", "internal": True, "volume": 1},
              {"kind": "ssh", "internal": False, "volume": 1}, {"kind": "vpn:wireguard", "internal": True, "volume": 1},
              {"kind": "tls", "internal": False, "volume": 90}, {"kind": "other", "internal": True, "volume": 999}]
        order = [(x["kind"], x["internal"], x["volume"]) for x in sorted(ds, key=agent.pqc_dest_order)]
        self.assertEqual(order, [("vpn:wireguard", True, 1), ("ssh", False, 1), ("tls", True, 1),
                                 ("tls", False, 90), ("tls", False, 50), ("other", True, 999)])


class Naming(unittest.TestCase):
    def test_name_sources_and_cache(self):
        dns = [{"qname": "api.example.com.", "qtype": "A", "resolved_ip": "203.0.113.9"},
               {"qname": "cdn.example.net", "qtype": "AAAA"}, {"qname": "<private>"},
               {"qname": "4.3.2.1.in-addr.arpa", "qtype": "PTR"}, {"qname": "printer.local"},
               {"qname": "cdn.example.net", "qtype": "A"}, {"qname": "txt.example.org", "qtype": "TXT"}]
        calls = []

        def resolve(name):
            calls.append(name)
            return {"198.51.100.7", "2001:db8::7"} if name == "cdn.example.net" else {"203.0.113.9"}
        cache = {}
        m = agent.pqc_name_map(dns, resolve=resolve, cache=cache, now=1000)
        self.assertEqual(m["203.0.113.9"], "api.example.com")       # the captured answer wins
        self.assertEqual(m["198.51.100.7"], "cdn.example.net")
        self.assertEqual(m["2001:db8::7"], "cdn.example.net")
        self.assertEqual(sorted(calls), ["api.example.com", "cdn.example.net"])
        agent.pqc_name_map(dns, resolve=resolve, cache=cache, now=2000)
        self.assertEqual(len(calls), 2)                               # cached for an hour
        agent.pqc_name_map(dns, resolve=resolve, cache=cache, now=5000)
        self.assertEqual(len(calls), 4)

    def test_resolver_failure_and_cap(self):
        def bad(name):
            raise OSError("nxdomain")
        dns = [{"qname": "h%d.example" % i, "qtype": "A"} for i in range(10)]
        self.assertEqual(agent.pqc_name_map(dns, resolve=bad, cache={}, cap=3), {})

    def test_cert_sni(self):
        s = agent.pqc_cert_summary(SAN_CERT)
        self.assertEqual(s["dns_names"], ["*.svc.example", "svc.example"])
        self.assertEqual(agent.pqc_cert_sni(s), "svc.example")
        self.assertEqual(agent.pqc_cert_sni({"dns_names": ["*.only.example"]}), "only.example")
        self.assertIsNone(agent.pqc_cert_sni({"dns_names": ["localhost"]}))
        self.assertIsNone(agent.pqc_cert_sni({}))


class ClientStack(unittest.TestCase):
    INV = {"ssh": {"version": {"openssh": "10.2p1"},
                   "client": {"verdict": "classical-preferred", "kex": ["ecdh-sha2-nistp256", "mlkem768x25519-sha256"],
                              "source": "/etc/ssh/crypto.conf:9"}},
           "runtimes": [{"name": "Python 3.12.9", "kind": "python", "path": "/opt/py/bin/python3",
                         "also": ["/opt/py/Python.app/Contents/MacOS/Python"], "status": "classical",
                         "stack": "openssl", "version": "3.0.15", "lib": "OpenSSL 3.0.15"}],
           "libraries": [{"stack": "gnutls", "version": "3.8.9", "status": "pq-capable"}]}

    def test_ssh_client_uses_the_effective_config(self):
        c = agent.pqc_client_stack("/usr/bin/ssh", inventory=self.INV, cache={})
        self.assertEqual((c["status"], c["kex"][0], c["confidence"]), ("classical-preferred", "ecdh-sha2-nistp256", "high"))

    def test_runtime_by_path_and_alias(self):
        for exe in ("/opt/py/bin/python3", "/opt/py/Python.app/Contents/MacOS/Python"):
            self.assertEqual(agent.pqc_client_stack(exe, inventory=self.INV, cache={})["status"], "classical")

    def test_go_binary(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "agent-go")
            _go_binary(p, "go1.24.3")
            c = agent.pqc_client_stack(p, inventory={}, cache={})
        self.assertEqual((c["stack"], c["status"]), ("go", "pq-default"))

    def test_platform_detector_and_library_fill_in(self):
        calls = []

        def plat(exe, pid, catalog):
            calls.append((exe, pid))
            return {"name": "x", "stack": "gnutls", "version": None, "status": None, "via": "loaded libgnutls",
                    "confidence": "high"}
        cache = {}
        c = agent.pqc_client_stack("/usr/bin/x", 42, inventory=self.INV, platform_fn=plat, cache=cache)
        self.assertEqual((c["status"], c["version"]), ("pq-capable", "3.8.9"))
        agent.pqc_client_stack("/usr/bin/x", 42, inventory=self.INV, platform_fn=plat, cache=cache)
        self.assertEqual(calls, [("/usr/bin/x", 42)])                  # cached per binary

    def test_unknown_and_broken_detector(self):
        def boom(exe, pid, catalog):
            raise RuntimeError("x")
        c = agent.pqc_client_stack("/nonexistent/bin", inventory={}, platform_fn=boom, cache={})
        self.assertEqual((c["status"], c["confidence"]), ("unknown", "low"))


def _srv(verdict, group=None, sni="svc.example", conf="high", **kw):
    d = {"verdict": verdict, "group": group, "sni": sni, "confidence": conf, "note": kw.pop("note", "")}
    d.update(kw)
    return d


class Outcome(unittest.TestCase):
    PQ_CLIENT = {"status": "pq-default", "confidence": "high"}

    def o(self, kind, server, client=None):
        return agent.pqc_outcome({"kind": kind}, server, client if client is not None else self.PQ_CLIENT)

    def test_non_assessable(self):
        self.assertEqual(self.o("unencrypted:HTTP", None)["outcome"], "unencrypted")
        self.assertEqual(self.o("vpn:wireguard", None)["outcome"], "not-assessed")
        self.assertEqual(self.o("other", None)["outcome"], "not-assessed")
        self.assertEqual(self.o("tls", None)["outcome"], "pending")

    def test_server_side(self):
        self.assertEqual(self.o("tls", _srv("classical")), {"outcome": "harvestable", "confidence": "verified",
                                                            "note": "server side: no post-quantum key exchange"})
        self.assertEqual(self.o("tls", _srv("no-tls13"))["outcome"], "harvestable")
        self.assertEqual(self.o("tls", _srv("pre-standard", "X25519Kyber768Draft00"))["outcome"], "harvestable")
        self.assertEqual(self.o("tls", _srv("unknown", note="could not connect: refused"))["note"],
                         "could not connect: refused")

    def test_nameless_negative_is_not_conclusive(self):
        self.assertEqual(self.o("tls", _srv("classical", sni=None))["outcome"], "unknown")
        self.assertEqual(self.o("tls", _srv("pq", "X25519MLKEM768", sni=None))["outcome"], "protected")

    def test_client_side(self):
        pq = _srv("pq", "X25519MLKEM768")
        r = self.o("tls", pq)
        self.assertEqual((r["outcome"], r["confidence"]), ("protected", "verified"))
        self.assertEqual(self.o("tls", pq, {"status": "pq-default", "confidence": "medium"})["confidence"], "expected")
        for st in ("classical", "pq-capable", "pre-standard", "classical-preferred"):
            self.assertEqual(self.o("tls", pq, {"status": st})["outcome"], "harvestable", st)
        self.assertEqual(self.o("tls", pq, {"status": "unknown"})["outcome"], "unknown")
        self.assertIn("QUIC", self.o("quic", pq)["note"])

    def test_ssh_negotiation_is_exact(self):
        server = _srv("pq", "mlkem768x25519-sha256", sni=None,
                      kex=["mlkem768x25519-sha256", "curve25519-sha256", "ecdh-sha2-nistp256"])
        mac = {"status": "classical-preferred", "kex": ["ecdh-sha2-nistp256", "mlkem768x25519-sha256"],
               "confidence": "high"}
        r = self.o("ssh", server, mac)
        self.assertEqual((r["outcome"], r["negotiated"], r["confidence"]), ("harvestable", "ecdh-sha2-nistp256", "verified"))
        # a client side that isn't pinned to this connection's effective config is only "expected"
        guess = dict(mac, confidence="medium", doubt="a Host or Match block sets a different key exchange")
        r = self.o("ssh", server, guess)
        self.assertEqual(r["confidence"], "expected")
        self.assertIn("Host or Match", r["note"])
        # nothing in common: not "harvestable, verified" (auditor finding, 1.18)
        r = self.o("ssh", server, {"status": "classical", "kex": ["diffie-hellman-group14-sha1"], "confidence": "high"})
        self.assertEqual((r["outcome"], r["negotiated"], r["confidence"]), ("unknown", None, "low"))
        fixed = {"status": "pq-default", "kex": ["mlkem768x25519-sha256", "curve25519-sha256"]}
        self.assertEqual(self.o("ssh", server, fixed)["outcome"], "protected")
        # a server without ecdh-sha2-nistp256 still ends up post-quantum with the Mac client
        server2 = dict(server, kex=["mlkem768x25519-sha256", "curve25519-sha256"])
        self.assertEqual(self.o("ssh", server2, mac)["negotiated"], "mlkem768x25519-sha256")
        self.assertEqual(agent.pqc_negotiated_ssh(["ext-info-c", "a"], ["ext-info-c", "a"]), "a")
        self.assertIsNone(agent.pqc_negotiated_ssh(["a"], ["b"]))


class BuildExposure(unittest.TestCase):
    def test_rank_ordered_probing_and_sharing(self):
        calls = []

        def probe(proto, host, port, sni=None):
            calls.append((proto, host, port, sni))
            if proto == "ssh":
                return _srv("pq", "mlkem768x25519-sha256", sni=None, kex=["mlkem768x25519-sha256"])
            return _srv("pq", "X25519MLKEM768", sni=sni)
        rows = [conn("203.0.113.5", 443, seen=9), conn("203.0.113.5", 443, exe="/usr/bin/b", seen=1),
                conn("10.0.0.8", 443), conn("203.0.113.9", 22), conn("203.0.113.5", 443, proto="UDP"),
                conn("203.0.113.7", 80)]
        exp = agent.pqc_build_exposure(rows, {"203.0.113.5": "svc.example"}, probe,
                                       client_fn=lambda exe, pid: {"status": "pq-default", "confidence": "high"})
        self.assertEqual(calls, [("ssh", "203.0.113.9", 22, None), ("tls", "10.0.0.8", 443, None),
                                 ("tls", "203.0.113.5", 443, "svc.example")])      # shared, QUIC reuses TCP 443
        self.assertEqual(exp["counts"], {"protected": 5})
        self.assertEqual([(u["dest"], u["port"]) for u in exp["unencrypted"]], [("203.0.113.7", 80)])
        self.assertEqual(exp["headline"], "5 of 5 destinations are post-quantum protected")
        json.dumps(exp)

    def test_name_learning_and_budget(self):
        calls, learned = [], []

        def probe(proto, host, port, sni=None):
            calls.append(sni)
            if host == "198.51.100.1":
                return None                                             # budget spent
            return _srv("classical", sni=sni)

        def learn(ip, port):
            learned.append(ip)
            return "svc.example"
        rows = [conn("203.0.113.5", 443), conn("198.51.100.1", 443)]
        exp = agent.pqc_build_exposure(rows, {}, probe, client_fn=lambda e, p: {"status": "pq-default"},
                                       learn_name=learn)
        by = {r["ip"]: r for r in exp["rows"]}
        self.assertEqual(calls, [None, "svc.example", None])
        self.assertEqual(learned, ["203.0.113.5"])
        self.assertEqual((by["203.0.113.5"]["outcome"], by["203.0.113.5"]["dest"], by["203.0.113.5"]["name_source"]),
                         ("harvestable", "svc.example", "server certificate"))
        self.assertEqual(by["198.51.100.1"]["outcome"], "pending")
        self.assertIn("svc.example:443", exp["top"][0])

    def test_harvestable_first_and_truncation(self):
        def probe(proto, host, port, sni=None):
            return _srv("classical" if host.endswith(".1") else "pq", "X25519MLKEM768", sni="n.example")
        rows = [conn("203.0.113.%d" % i, 443) for i in range(1, 12)]
        with mock.patch.object(agent, "PQC_EXPOSURE_ROWS", 3):
            exp = agent.pqc_build_exposure(rows, {}, probe, client_fn=lambda e, p: {"status": "pq-default"})
        self.assertEqual(exp["rows"][0]["outcome"], "harvestable")
        self.assertEqual((len(exp["rows"]), exp["truncated"]), (3, 8))


class CollectorExposure(unittest.TestCase):
    def _db(self):
        d = tempfile.mkdtemp()
        return agent.HistoryDB(path=os.path.join(d, "h.db"))

    def _seed(self, h, rows):
        now = int(time.time())
        with h.lock:
            for i, (ip, port, direction, age) in enumerate(rows):
                h.conn.execute("INSERT INTO connections(key,pid,proc_name,exe,direction,proto,laddr,lport,raddr,rport,"
                               "state,public,first_seen,last_seen,times_seen) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                               ("k%d" % i, 7, "curl", "/usr/bin/curl", direction, "TCP", "10.0.0.2", "5000", ip,
                                str(port), "ESTABLISHED", 1, now - age, now - age, 3))
            h.conn.commit()

    def test_outbound_query(self):
        h = self._db()
        self._seed(h, [("203.0.113.5", 443, "outbound", 0), ("203.0.113.6", 443, "inbound", 0),
                       ("203.0.113.7", 443, "outbound", 30 * 86400)])
        self.assertEqual([r["raddr"] for r in h.pqc_outbound(7)], ["203.0.113.5"])

    def test_default_exposure_end_to_end_and_persistence(self):
        h = self._db()
        self._seed(h, [("203.0.113.5", 443, "outbound", 0)])
        probes = []

        def tls(host, port, sni=None):
            probes.append((host, sni))
            return {"proto": "tls", "host": host, "port": port, "sni": sni, "verdict": "classical", "confidence": "high",
                    "probed_at": int(time.time())}
        inv = {"collected_at": int(time.time()), "runtimes": [
            {"name": "curl 8.7.1", "kind": "curl", "path": "/usr/bin/curl", "status": "classical", "stack": "libressl"}]}
        c = agent.PQCCollector(history=h, probe_tls=tls, watch_fn=lambda col: None, inventory_fn=lambda col: inv,
                               fetch_cert=lambda ip, port: (SAN_CERT, "TLSv1.3"))
        with mock.patch.object(agent, "pqc_name_map", return_value={}):
            c.run_once()
        exp = c.detail()["exposure"]
        self.assertEqual(probes, [("203.0.113.5", None), ("203.0.113.5", "svc.example")])
        r = exp["rows"][0]
        self.assertEqual((r["outcome"], r["dest"], r["client"]["status"]), ("harvestable", "svc.example", "classical"))
        self.assertEqual(c.status()["phase"], 4)
        c2 = agent.PQCCollector(history=h, watch_fn=lambda col: None, inventory_fn=lambda col: None)
        self.assertEqual(c2.detail()["exposure"]["rows"][0]["dest"], "svc.example")

    def test_inventory_cadence(self):
        runs = []
        c = agent.PQCCollector(history=None, watch_fn=lambda col: None, inventory_fn=lambda col: runs.append(1) or {"collected_at": time.time()},
                               exposure_fn=lambda col: {"generated": 1})
        c.run_once()
        c.run_once()
        self.assertEqual(len(runs), 1)                                # inventory every 6 hours, not every cycle
        c.run_once(force_inventory=True)
        self.assertEqual(len(runs), 2)
        c.inventory["collected_at"] = time.time() - 7 * 3600
        c.run_once()
        self.assertEqual(len(runs), 3)

    def test_learn_name_is_gated_budgeted_and_cached(self):
        fetched = []

        def fetch(ip, port):
            fetched.append(ip)
            return SAN_CERT, "TLSv1.3"
        c = agent.PQCCollector(history=None, fetch_cert=fetch, watch_fn=lambda col: None, inventory_fn=lambda col: None)
        self.assertEqual(c.learn_name("203.0.113.5", 443), "svc.example")
        self.assertEqual(c.learn_name("203.0.113.5", 443), "svc.example")
        self.assertEqual(fetched, ["203.0.113.5"])
        self.assertEqual(c.budget, agent.PQC_PROBE_BUDGET - 1)
        c.budget = 0
        self.assertIsNone(c.learn_name("203.0.113.6", 443))
        off = agent.PQCCollector(history=None, probe_enabled=False, fetch_cert=fetch, watch_fn=lambda col: None, inventory_fn=lambda col: None)
        iso = agent.PQCCollector(history=None, is_isolated=lambda: True, fetch_cert=fetch, watch_fn=lambda col: None, inventory_fn=lambda col: None)
        self.assertIsNone(off.learn_name("203.0.113.7", 443))
        self.assertIsNone(iso.learn_name("203.0.113.7", 443))
        self.assertEqual(fetched, ["203.0.113.5"])

        def broken(ip, port):
            raise OSError("reset")
        c3 = agent.PQCCollector(history=None, fetch_cert=broken, watch_fn=lambda col: None, inventory_fn=lambda col: None)
        self.assertIsNone(c3.learn_name("203.0.113.8", 443))


def _thin_macho(dylibs):
    cmds = b""
    for name in dylibs:
        raw = name.encode() + b"\x00"
        size = (24 + len(raw) + 7) // 8 * 8
        cmds += struct.pack("<IIIIII", 0xC, size, 24, 0, 0, 0) + raw.ljust(size - 24, b"\x00")
    return struct.pack("<IiiIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, len(dylibs), len(cmds), 0, 0) + cmds


@unittest.skipUnless(IS_MAC, "macOS agent")
class MacClientStack(unittest.TestCase):
    def _app(self, d, bid, ver, electron=None):
        app = os.path.join(d, "Thing.app")
        os.makedirs(os.path.join(app, "Contents", "MacOS"))
        with open(os.path.join(app, "Contents", "Info.plist"), "wb") as f:
            plistlib.dump({"CFBundleIdentifier": bid, "CFBundleShortVersionString": ver}, f)
        if electron:
            res = os.path.join(app, "Contents", "Frameworks", "Electron Framework.framework", "Resources")
            os.makedirs(res)
            with open(os.path.join(res, "Info.plist"), "wb") as f:
                plistlib.dump({"CFBundleVersion": electron}, f)
        exe = os.path.join(app, "Contents", "MacOS", "Thing")
        with open(exe, "wb") as f:
            f.write(b"\x00" * 64)
        return exe

    def test_browsers_and_electron(self):
        f = agent.pqc_platform_client_stack
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(f(self._app(d, "com.google.Chrome", "143.0.7499.40"))["status"], "pq-default")
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(f(self._app(d, "org.mozilla.firefox", "128.0"))["status"], "classical")
        with tempfile.TemporaryDirectory() as d:
            r = f(self._app(d, "com.example.chat", "2.0", electron="33.2.1"))
            self.assertEqual((r["version"], r["status"]), ("130", "pre-standard"))
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(f(self._app(d, "com.example.chat", "2.0", electron="39.0.0"))["status"], "pq-default")
        self.assertEqual(f("/System/Library/PrivateFrameworks/X.framework/Support/cloudd")["stack"], "apple-network")

    def test_macho_linking_a_bundled_openssl(self):
        with tempfile.TemporaryDirectory() as d:
            app = os.path.join(d, "Tool.app")
            fw = os.path.join(app, "Contents", "Frameworks")
            os.makedirs(fw)
            os.makedirs(os.path.join(app, "Contents", "MacOS"))
            with open(os.path.join(fw, "libcrypto.3.dylib"), "wb") as f:
                f.write(b"\x00" * 100 + b"OpenSSL 3.0.19 27 Jan 2026\x00")
            with open(os.path.join(fw, "libssl.3.dylib"), "wb") as f:
                f.write(b"\x00" * 100)
            with open(os.path.join(app, "Contents", "Info.plist"), "wb") as f:
                plistlib.dump({"CFBundleIdentifier": "com.example.tool"}, f)
            exe = os.path.join(app, "Contents", "MacOS", "Tool")
            with open(exe, "wb") as f:
                f.write(_thin_macho(["/usr/lib/libSystem.B.dylib", "@rpath/libssl.3.dylib"]))
            self.assertEqual(agent.pqc_macho_dylibs(exe), ["/usr/lib/libSystem.B.dylib", "@rpath/libssl.3.dylib"])
            r = agent.pqc_platform_client_stack(exe)
        self.assertEqual((r["stack"], r["version"], r["status"]), ("openssl", "3.0.19", "classical"))

    def test_universal_binary_and_network_framework(self):
        thin = _thin_macho(["/System/Library/Frameworks/Network.framework/Versions/A/Network"])
        fat = struct.pack(">II", 0xCAFEBABE, 1) + struct.pack(">iiIII", 0x0100000C, 0, 4096, len(thin), 12)
        with tempfile.TemporaryDirectory() as d:
            exe = os.path.join(d, "tool")
            with open(exe, "wb") as f:
                f.write(fat.ljust(4096, b"\x00") + thin)
            self.assertEqual(len(agent.pqc_macho_dylibs(exe)), 1)
            with mock.patch.object(agent.platform, "machine", return_value="arm64"):
                self.assertEqual(agent.pqc_platform_client_stack(exe)["stack"], "apple-network")

    def test_real_system_binary(self):
        libs = agent.pqc_macho_dylibs("/usr/bin/curl")
        self.assertTrue(any("libcurl" in x for x in libs), libs)


@unittest.skipIf(IS_MAC, "Linux agent")
class LinuxClientStack(unittest.TestCase):
    def test_mapped_libraries(self):
        with tempfile.TemporaryDirectory() as root:
            libdir = os.path.join(root, "lib")
            os.makedirs(libdir)
            crypto = os.path.join(libdir, "libcrypto.so.3")
            with open(crypto, "wb") as f:
                f.write(b"\x00" * 64 + b"OpenSSL 3.5.1 1 Jul 2025\x00")
            os.makedirs(os.path.join(root, "42"))
            with open(os.path.join(root, "42", "maps"), "w") as f:
                f.write("7f00-7f01 r-xp 00000000 08:01 1 /usr/bin/app\n"
                        "7f02-7f03 r-xp 00000000 08:01 2 %s/libssl.so.3\n"
                        "7f04-7f05 r-xp 00000000 08:01 3 %s\n" % (libdir, crypto))
            os.makedirs(os.path.join(root, "43"))
            with open(os.path.join(root, "43", "maps"), "w") as f:
                f.write("7f02-7f03 r-xp 00000000 08:01 2 %s/libgnutls.so.30.37.1\n" % libdir)   # not on disk
            with mock.patch.object(agent, "PQC_PROC_ROOT", root):
                self.assertEqual([s for s, _p in agent.pqc_mapped_tls_libs(42)], ["openssl", "openssl"])
                r = agent.pqc_platform_client_stack("/usr/bin/app", 42)
                self.assertEqual((r["stack"], r["version"], r["status"]), ("openssl", "3.5.1", "pq-default"))
                g = agent.pqc_platform_client_stack("/usr/bin/wget", 43)
                self.assertEqual((g["stack"], g["status"]), ("gnutls", None))      # version comes from packages
                self.assertIsNone(agent.pqc_platform_client_stack("/usr/bin/app", 99))
        self.assertIsNone(agent.pqc_platform_client_stack("/usr/bin/app", None))


if __name__ == "__main__":
    unittest.main()
