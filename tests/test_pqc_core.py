#!/usr/bin/env python3
"""Quantum readiness (1.18), Phase 1: the shared PQC core.

Covers the post-quantum handshake probes (TLS empty-key-share ClientHello -> HelloRetryRequest, SSH
KEXINIT read), the capability catalog, the probe cache in HistoryDB and the PQCCollector gates
(outbound-probe opt-out, isolation, per-cycle budget). Servers are scripted fakes; one optional test
runs a real `openssl s_server` when OpenSSL 3.5+ is installed. The same file lives in both agents'
test folders and also checks that the shared block is byte-identical across the two agents.

Pure stdlib. Run from the agent folder:  python3 -m unittest discover -s tests -v
"""
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
AGENT_DIR = os.path.dirname(HERE)
sys.path.insert(0, AGENT_DIR)
import agent  # noqa: E402

# The repo root holds the macOS agent; linux/ holds the Linux one. This file runs from either.
REPO = AGENT_DIR if os.path.exists(os.path.join(AGENT_DIR, "linux", "agent.py")) else os.path.dirname(AGENT_DIR)


# ---------------------------------------------------------------------------- fixtures
def _server_hello(group=None, hrr=False, tls13=True, extra_exts=b""):
    random = agent.PQC_HRR_RANDOM if hrr else os.urandom(32)
    exts = b""
    if tls13:
        exts += struct.pack(">HHH", 43, 2, 0x0304)
    if group is not None:
        ks = struct.pack(">H", group) if hrr else struct.pack(">HH", group, 32) + os.urandom(32)
        exts += struct.pack(">HH", 51, len(ks)) + ks
    exts += extra_exts
    body = b"\x03\x03" + random + b"\x20" + os.urandom(32) + struct.pack(">H", 0x1301 if tls13 else 0xC02F) + b"\x00"
    if tls13 or extra_exts:
        body += struct.pack(">H", len(exts)) + exts
    hs = b"\x02" + struct.pack(">I", len(body))[1:] + body
    return b"\x16\x03\x03" + struct.pack(">H", len(hs)) + hs


def _alert(code):
    return b"\x15\x03\x03\x00\x02\x02" + bytes([code])


def _ssh_kexinit_packet(kex):
    names = ",".join(kex).encode()
    payload = b"\x14" + os.urandom(16) + struct.pack(">I", len(names)) + names
    for lst in (b"ssh-ed25519", b"aes128-ctr", b"aes128-ctr", b"hmac-sha2-256", b"hmac-sha2-256",
                b"none", b"none", b"", b""):
        payload += struct.pack(">I", len(lst)) + lst
    payload += b"\x00" + b"\x00\x00\x00\x00"
    pad = 8 - ((5 + len(payload)) % 8)
    pad = pad + 8 if pad < 4 else pad
    return struct.pack(">IB", 1 + len(payload) + pad, pad) + payload + b"\x00" * pad


class FakeSock:
    """A socket that replays scripted chunks and records what the client sent."""

    def __init__(self, chunks):
        self.chunks = list(chunks)
        self.sent = b""
        self.closed = False

    def settimeout(self, t):
        pass

    def sendall(self, b):
        self.sent += b

    def recv(self, n):
        if not self.chunks:
            return b""
        c = self.chunks[0]
        if isinstance(c, Exception):
            self.chunks.pop(0)
            raise c
        out, rest = c[:n], c[n:]
        if rest:
            self.chunks[0] = rest
        else:
            self.chunks.pop(0)
        return out

    def close(self):
        self.closed = True


def _connector(*responses):
    """connect() replacement: each call hands out the next scripted FakeSock."""
    socks = [FakeSock(r) for r in responses]
    made = []

    def connect(addr, timeout):
        s = socks[len(made)]
        made.append((addr, s))
        return s
    connect.made = made
    return connect


def _hello_exts(hello):
    """{ext_type: body} of a ClientHello record the probe built."""
    hs = hello[5:]
    p = 4 + 2 + 32
    p += 1 + hs[p]
    p += 2 + struct.unpack(">H", hs[p:p + 2])[0]
    p += 1 + hs[p]
    end = p + 2 + struct.unpack(">H", hs[p:p + 2])[0]
    p += 2
    out = {}
    while p < end:
        t, n = struct.unpack(">HH", hs[p:p + 4])
        out[t] = hs[p + 4:p + 4 + n]
        p += 4 + n
    return out


# ---------------------------------------------------------------------------- tests
class SharedBlockIsIdentical(unittest.TestCase):
    def test_both_agents_carry_the_same_pqc_core(self):
        pat = re.compile(r"^# >>> PQC core.*?^# <<< PQC core\n", re.S | re.M)
        blocks = []
        for p in (os.path.join(REPO, "agent.py"), os.path.join(REPO, "linux", "agent.py")):
            with open(p, encoding="utf-8") as f:
                m = pat.findall(f.read())
            self.assertEqual(len(m), 1, p)
            blocks.append(m[0])
        self.assertEqual(blocks[0], blocks[1], "the PQC core block differs between the two agents")


class ClientHello(unittest.TestCase):
    def test_offers_only_pq_groups_with_an_empty_key_share(self):
        exts = _hello_exts(agent.pqc_tls_client_hello("example.com"))
        groups = exts[10][2:]
        offered = {struct.unpack(">H", groups[i:i + 2])[0] for i in range(0, len(groups), 2)}
        self.assertEqual(offered, set(agent.PQC_TLS_GROUPS))
        self.assertEqual(exts[51], b"\x00\x00")                 # empty client_shares
        self.assertEqual(exts[43], b"\x02\x03\x04")             # TLS 1.3 only
        self.assertIn(b"example.com", exts[0])

    def test_no_sni_for_ip_literals(self):
        self.assertNotIn(0, _hello_exts(agent.pqc_tls_client_hello("192.0.2.7")))
        self.assertNotIn(0, _hello_exts(agent.pqc_tls_client_hello(None)))

    def test_fallback_hello_carries_an_x25519_share(self):
        share = os.urandom(32)
        exts = _hello_exts(agent.pqc_tls_client_hello("a.test", groups=list(agent.PQC_TLS_GROUPS) + [0x1D],
                                                      x25519_share=share))
        self.assertEqual(exts[51], struct.pack(">HHH", 36, 0x1D, 32) + share)


class ParseAndVerdict(unittest.TestCase):
    def v(self, data, fallback=False):
        return agent.pqc_tls_verdict(agent.pqc_parse_tls_response(data), fallback=fallback)

    def test_hrr_naming_ml_kem_is_pq(self):
        v = self.v(_server_hello(0x11EC, hrr=True))
        self.assertEqual((v["verdict"], v["group"], v["family"], v["confidence"], v["tls13"]),
                         ("pq", "X25519MLKEM768", "ml-kem", "high", True))

    def test_server_hello_with_ml_kem_is_pq(self):
        self.assertEqual(self.v(_server_hello(0x11EB))["group"], "SecP256r1MLKEM768")

    def test_kyber_draft_is_pre_standard(self):
        self.assertEqual(self.v(_server_hello(0x6399, hrr=True))["verdict"], "pre-standard")

    def test_handshake_failure_alone_is_provisional(self):
        """Auditor finding (1.18): alert 40/71 on the first probe is not proof — it must be confirmed."""
        for code in (40, 71):
            v = self.v(_alert(code))
            self.assertEqual((v["verdict"], v["confidence"], v["ambiguous"]), ("classical", "low", True))

    def test_handshake_failure_on_the_fallback_concludes_nothing(self):
        v = self.v(_alert(40), fallback=True)
        self.assertEqual(v["verdict"], "unknown")

    def test_protocol_version_alert_means_no_tls13(self):
        self.assertEqual(self.v(_alert(70))["verdict"], "no-tls13")

    def test_tls12_server_hello_means_no_tls13(self):
        v = self.v(_server_hello(tls13=False))
        self.assertEqual(v["verdict"], "no-tls13")
        self.assertIn("1.2", v["note"])

    def test_classical_choice_on_fallback_is_medium(self):
        v = self.v(_server_hello(0x001D), fallback=True)
        self.assertEqual((v["verdict"], v["confidence"], v["group"]), ("classical", "medium", "x25519"))

    def test_odd_alerts_are_ambiguous(self):
        for code in (47, 50, 80):
            self.assertTrue(self.v(_alert(code))["ambiguous"], code)

    def test_garbage_never_raises(self):
        for data in (b"", b"\x16\x03", b"HTTP/1.1 400 Bad Request\r\n", b"\x16\x03\x03\x00\x10\x02\x00",
                     b"\x16\x03\x03\x00\x05\x01\x00\x00\x01\x00", os.urandom(64)):
            v = self.v(data)
            self.assertIn(v["verdict"], ("unknown",), data)


class TLSProbe(unittest.TestCase):
    def test_hrr_answer(self):
        c = _connector([_server_hello(0x11EC, hrr=True)])
        r = agent.pqc_probe_tls("svc.example", 443, sni="svc.example", connect=c)
        self.assertEqual((r["verdict"], r["group"], r["fallback"]), ("pq", "X25519MLKEM768", False))
        self.assertEqual(len(c.made), 1)
        self.assertTrue(c.made[0][1].closed)
        self.assertEqual(c.made[0][1].sent[0], 0x16)

    def test_record_split_across_reads(self):
        rec = _server_hello(0x11EC, hrr=True)
        c = _connector([rec[:3], rec[3:9], rec[9:]])
        self.assertEqual(agent.pqc_probe_tls("h", 443, connect=c)["verdict"], "pq")

    def test_ambiguous_alert_retries_with_x25519_share(self):
        c = _connector([_alert(47)], [_server_hello(0x11EC, hrr=True)])
        r = agent.pqc_probe_tls("h", 443, connect=c)
        self.assertEqual((r["verdict"], r["confidence"], r["fallback"]), ("pq", "medium", True))
        self.assertEqual(len(c.made), 2)
        self.assertEqual(len(_hello_exts(c.made[1][1].sent)[51]), 2 + 4 + 32)

    def test_fallback_classical(self):
        c = _connector([_alert(50)], [_server_hello(0x001D)])
        r = agent.pqc_probe_tls("h", 443, connect=c)
        self.assertEqual((r["verdict"], r["fallback"]), ("classical", True))

    def test_group_alert_then_classical_fallback_is_only_medium(self):
        """Auditor round 2: the fallback also carries an x25519 key share, and a PQ-capable server may
        pick the group it already has a share for (RFC 8446 4.2.8). x25519 there shows its choice, not
        that it lacks PQ support, so the verdict stays medium (harvestable 'expected', not 'verified')."""
        c = _connector([_alert(40)], [_server_hello(0x001D)])
        r = agent.pqc_probe_tls("h", 443, connect=c)
        self.assertEqual((r["verdict"], r["confidence"], r["fallback"]), ("classical", "medium", True))
        self.assertEqual(len(c.made), 2)
        self.assertIn("not that it lacks", r["note"])
        o = agent.pqc_outcome({"kind": "tls"}, dict(r, sni="h"), {"status": "pq-default", "confidence": "high"})
        self.assertEqual((o["outcome"], o["confidence"]), ("harvestable", "expected"))

    def test_group_alert_then_pq_on_fallback_is_pq(self):
        c = _connector([_alert(71)], [_server_hello(0x11EC, hrr=True)])
        r = agent.pqc_probe_tls("h", 443, connect=c)
        self.assertEqual((r["verdict"], r["fallback"]), ("pq", True))

    def test_group_alert_refused_again_is_unknown(self):
        c = _connector([_alert(40)], [_alert(40)])
        r = agent.pqc_probe_tls("h", 443, connect=c)
        self.assertEqual((r["verdict"], r["confidence"]), ("unknown", "low"))
        self.assertIn("cipher suites", r["note"])

    def test_group_alert_with_no_fallback_answer_is_unknown(self):
        c = _connector([_alert(40)], [b""])
        r = agent.pqc_probe_tls("h", 443, connect=c)
        self.assertEqual(r["verdict"], "unknown")

    def test_connection_refused_is_unknown(self):
        def refuse(addr, timeout):
            raise ConnectionRefusedError(61, "Connection refused")
        r = agent.pqc_probe_tls("h", 443, connect=refuse)
        self.assertEqual((r["verdict"], r["confidence"]), ("unknown", "low"))
        self.assertIn("could not connect", r["note"])

    def test_timeout_mid_read_is_unknown(self):
        c = _connector([socket.timeout("timed out")])
        self.assertEqual(agent.pqc_probe_tls("h", 443, connect=c)["verdict"], "unknown")

    def test_real_socket_on_loopback(self):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        got = {}

        def serve():
            conn, _ = srv.accept()
            got["hello"] = conn.recv(4096)
            conn.sendall(_server_hello(0x11ED, hrr=True))
            conn.close()
        t = threading.Thread(target=serve, daemon=True)
        t.start()
        r = agent.pqc_probe_tls("127.0.0.1", port, timeout=3)
        t.join(3)
        srv.close()
        self.assertEqual((r["verdict"], r["group"]), ("pq", "SecP384r1MLKEM1024"))
        self.assertEqual(got["hello"][:1], b"\x16")


class SSHProbe(unittest.TestCase):
    def test_mlkem_server(self):
        pkt = _ssh_kexinit_packet(["mlkem768x25519-sha256", "sntrup761x25519-sha512", "curve25519-sha256"])
        c = _connector([b"SSH-2.0-OpenSSH_10.0\r\n" + pkt[:7], pkt[7:]])
        r = agent.pqc_probe_ssh("h", 22, connect=c)
        self.assertEqual((r["verdict"], r["family"], r["group"]), ("pq", "ml-kem", "mlkem768x25519-sha256"))
        self.assertEqual(r["banner"], "SSH-2.0-OpenSSH_10.0")
        self.assertEqual(c.made[0][1].sent, agent.PQC_SSH_BANNER)

    def test_sntrup_only(self):
        pkt = _ssh_kexinit_packet(["sntrup761x25519-sha512@openssh.com", "curve25519-sha256"])
        r = agent.pqc_probe_ssh("h", 22, connect=_connector([b"SSH-2.0-OpenSSH_9.6\r\n", pkt]))
        self.assertEqual((r["verdict"], r["family"]), ("pq", "sntrup"))

    def test_classical_server_with_pre_banner_lines(self):
        pkt = _ssh_kexinit_packet(["curve25519-sha256", "diffie-hellman-group14-sha256"])
        r = agent.pqc_probe_ssh("h", 22, connect=_connector([b"welcome\r\nSSH-2.0-dropbear\r\n" + pkt]))
        self.assertEqual((r["verdict"], r["banner"]), ("classical", "SSH-2.0-dropbear"))

    def test_not_ssh_is_unknown(self):
        r = agent.pqc_probe_ssh("h", 22, connect=_connector([b"HTTP/1.1 400 Bad Request\r\n\r\n"]))
        self.assertEqual(r["verdict"], "unknown")

    def test_absurd_packet_length_is_rejected(self):
        bad = b"SSH-2.0-x\r\n" + struct.pack(">IB", 10 ** 8, 4) + b"\x14"
        self.assertEqual(agent.pqc_probe_ssh("h", 22, connect=_connector([bad]))["verdict"], "unknown")


class Catalog(unittest.TestCase):
    def test_version_parsing(self):
        self.assertEqual(agent.pqc_version_key("10.2p1"), (10, 2, 1))
        self.assertEqual(agent.pqc_version_key("go1.24.3"), (1, 24, 3))
        self.assertEqual(agent.pqc_version_key("LibreSSL 3.3.6"), (3, 3, 6))
        self.assertEqual(agent.pqc_version_key(None), ())

    def test_classification(self):
        c = agent.pqc_classify_stack
        self.assertEqual(c("openssl", "3.5.7")["status"], "pq-default")
        self.assertEqual(c("openssl", "4.0.3")["status"], "pq-default")
        self.assertEqual(c("openssl", "3.0.15")["status"], "classical")
        self.assertEqual(c("libressl", "2.8.3")["status"], "classical")
        self.assertEqual(c("libressl", "4.3.1")["status"], "pq-capable")
        self.assertEqual(c("libressl", "4.4.0")["status"], "pq-default")
        self.assertEqual(c("openssh", "9.6p1")["family"], "sntrup")
        self.assertEqual(c("openssh", "10.0p2")["family"], "ml-kem")
        self.assertEqual(c("openssh", "8.4p1")["status"], "classical")
        self.assertEqual(c("go", "go1.23.4")["status"], "pre-standard")
        self.assertEqual(c("rustls", "0.23")["status"], "unknown")
        self.assertEqual(c("openssl", "")["status"], "unknown")

    def test_every_row_is_well_formed(self):
        for row in agent.PQC_CATALOG["stacks"]:
            self.assertIn(row["status"], agent.PQC_STATUS, row)
            self.assertTrue(row.get("source"), row)
            self.assertIn(row.get("basis"), ("primary", "secondary"), row)
        for d in agent.PQC_CATALOG["deadlines"]:
            time.strptime(d["date"], "%Y-%m-%d")

    def test_ranges_do_not_overlap(self):
        by = {}
        for row in agent.PQC_CATALOG["stacks"]:
            by.setdefault(row["stack"], []).append(row)
        for stack, rows in by.items():
            for probe in ("0.1", "1.0", "1.23", "1.24", "3.0", "3.5", "4.3.1", "4.4", "8.5", "9.0", "9.9",
                          "10.0", "24", "26", "27", "124", "131", "200"):
                vk = agent.pqc_version_key(probe)
                hits = [r for r in rows
                        if (r.get("min") is None or vk >= agent.pqc_version_key(r["min"]))
                        and (r.get("max") is None or vk < agent.pqc_version_key(r["max"]))]
                self.assertLessEqual(len(hits), 1, (stack, probe, hits))

    def test_override_file(self):
        with tempfile.TemporaryDirectory() as d:
            good = os.path.join(d, "good.json")
            with open(good, "w") as f:
                json.dump({"version": "test", "stacks": [{"stack": "x", "status": "classical"}]}, f)
            bad = os.path.join(d, "bad.json")
            with open(bad, "w") as f:
                f.write("{not json")
            self.assertEqual(agent.pqc_load_catalog(good)["version"], "test")
            self.assertIs(agent.pqc_load_catalog(bad), agent.PQC_CATALOG)
            self.assertIs(agent.pqc_load_catalog(os.path.join(d, "missing.json")), agent.PQC_CATALOG)


def _db():
    d = tempfile.mkdtemp()
    h = agent.HistoryDB(path=os.path.join(d, "h.db"))
    assert h.enabled
    return h


class Collector(unittest.TestCase):
    def _col(self, **kw):
        calls = []

        def fake_tls(host, port, sni=None):
            calls.append(("tls", host, port, sni))
            return {"proto": "tls", "host": host, "port": port, "sni": sni, "verdict": "pq",
                    "group": "X25519MLKEM768", "probed_at": int(time.time())}

        def fake_ssh(host, port):
            calls.append(("ssh", host, port))
            return {"proto": "ssh", "host": host, "port": port, "sni": None, "verdict": "classical",
                    "group": None, "probed_at": int(time.time())}
        kw.setdefault("history", _db())
        kw.setdefault("watch_fn", lambda col: None)
        kw.setdefault("inventory_fn", lambda col: None)      # Phase 2's inventory has its own tests
        col = agent.PQCCollector(probe_tls=fake_tls, probe_ssh=fake_ssh, **kw)
        return col, calls

    def test_results_are_cached(self):
        col, calls = self._col()
        a = col.probe("tls", "Svc.Example", 443, sni="svc.example")
        b = col.probe("tls", "svc.example", 443, sni="SVC.example")
        self.assertEqual(a["verdict"], "pq")
        self.assertEqual(b["verdict"], "pq")
        self.assertEqual(len(calls), 1)
        self.assertEqual(col.counts["cache_hits"], 1)
        col.probe("tls", "svc.example", 443, sni="svc.example", force=True)
        self.assertEqual(len(calls), 2)

    def test_stale_cache_is_reprobed(self):
        col, calls = self._col()
        col.probe("ssh", "h.example", 22)
        key = col.cache_key("ssh", "h.example", 22)
        old = col.history.pqc_probe_get(key)
        old["probed_at"] = int(time.time()) - agent.PQC_PROBE_TTL - 5
        col.history.pqc_probe_put(old)
        col.probe("ssh", "h.example", 22)
        self.assertEqual(len(calls), 2)

    def test_outbound_opt_out_still_allows_own_listeners(self):
        col, calls = self._col(probe_enabled=False)
        self.assertIsNone(col.probe("tls", "svc.example", 443))
        self.assertIsNotNone(col.probe("tls", "127.0.0.1", 8443))
        self.assertIsNotNone(col.probe("ssh", "::1", 22))
        self.assertEqual([c[1] for c in calls], ["127.0.0.1", "::1"])

    def test_isolated_host_sends_no_outbound_probes(self):
        col, calls = self._col(is_isolated=lambda: True)
        self.assertIsNone(col.probe("tls", "svc.example", 443))
        self.assertIsNotNone(col.probe("tls", "localhost", 443))
        self.assertEqual(len(calls), 1)

    def test_budget_caps_outbound_probes_per_cycle(self):
        col, calls = self._col()
        for i in range(agent.PQC_PROBE_BUDGET + 5):
            col.probe("tls", "h%d.example" % i, 443)
        self.assertEqual(len(calls), agent.PQC_PROBE_BUDGET)
        col.probe("tls", "127.0.0.1", 443)                     # loopback isn't budgeted
        self.assertEqual(len(calls), agent.PQC_PROBE_BUDGET + 1)
        col.run_once()
        col.probe("tls", "late.example", 443)
        self.assertEqual(len(calls), agent.PQC_PROBE_BUDGET + 2)

    def test_disabled_does_nothing(self):
        col, calls = self._col(enabled=False)
        self.assertIsNone(col.probe("tls", "127.0.0.1", 443))
        self.assertEqual(col.detail()["probes"], [])
        self.assertFalse(col.detail()["status"]["enabled"])
        self.assertEqual(calls, [])

    def test_unknown_protocol_is_refused(self):
        col, calls = self._col()
        self.assertIsNone(col.probe("quic", "h", 443))

    def test_prune_and_detail(self):
        col, _ = self._col()
        col.probe("tls", "a.example", 443)
        col.probe("ssh", "b.example", 22)
        old = col.history.pqc_probe_get(col.cache_key("ssh", "b.example", 22))
        old["probed_at"] = int(time.time()) - 5 * agent.PQC_PROBE_TTL
        col.history.pqc_probe_put(old)
        col.run_once()
        d = col.detail()
        self.assertEqual([p["host"] for p in d["probes"]], ["a.example"])
        self.assertEqual(d["by_verdict"], {"pq": 1})
        self.assertEqual(d["catalog"]["version"], agent.PQC_CATALOG["version"])
        json.dumps(d)

    def test_no_history_still_probes(self):
        col, calls = self._col(history=None)
        self.assertEqual(col.probe("tls", "a.example", 443)["verdict"], "pq")
        self.assertEqual(col.detail()["probes"], [])


class Wiring(unittest.TestCase):
    def setUp(self):
        with open(agent.__file__, encoding="utf-8") as f:
            self.src = f.read()

    def test_mesh_can_read_the_view(self):
        self.assertIn("/api/pqc", agent.MeshReporter.VIEW_WHITELIST)

    def test_flags_and_endpoint(self):
        self.assertIn('"--no-pqc"', self.src)
        self.assertIn('"--no-pqc-probe"', self.src)
        self.assertIn('path == "/api/pqc"', self.src)
        self.assertIn("cache.pqc = pqc", self.src)

    def test_schema_has_probe_table(self):
        self.assertIn("CREATE TABLE IF NOT EXISTS pqc_probes(", agent.HISTORY_SCHEMA)


def _openssl_35():
    for exe in ("/opt/homebrew/opt/openssl@3/bin/openssl", "/usr/local/opt/openssl@3/bin/openssl",
                shutil.which("openssl")):
        if not exe or not os.path.exists(exe):
            continue
        try:
            out = subprocess.run([exe, "version"], capture_output=True, text=True, timeout=10).stdout
        except (OSError, subprocess.SubprocessError):
            continue
        m = re.match(r"OpenSSL (\d+)\.(\d+)", out)
        if m and (int(m.group(1)), int(m.group(2))) >= (3, 5):
            return exe
    return None


class RealOpenSSLServer(unittest.TestCase):
    """End to end against `openssl s_server` (skipped without OpenSSL 3.5+)."""

    @classmethod
    def setUpClass(cls):
        cls.exe = _openssl_35()
        if not cls.exe:
            raise unittest.SkipTest("OpenSSL 3.5+ not installed")
        cls.dir = tempfile.mkdtemp()
        cls.key, cls.crt = os.path.join(cls.dir, "k.pem"), os.path.join(cls.dir, "c.pem")
        subprocess.run([cls.exe, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                        "-nodes", "-keyout", cls.key, "-out", cls.crt, "-days", "1", "-subj", "/CN=localhost"],
                       capture_output=True, check=True, timeout=30)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dir, ignore_errors=True)

    def _serve(self, groups, *extra):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        p = subprocess.Popen([self.exe, "s_server", "-accept", "127.0.0.1:%d" % port, "-key", self.key,
                              "-cert", self.crt, "-groups", groups, "-naccept", "3", "-quiet", *extra],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(lambda: (p.kill(), p.wait(5)))
        deadline = time.time() + 10
        while time.time() < deadline:
            try:
                socket.create_connection(("127.0.0.1", port), 0.2).close()
                return port
            except OSError:
                time.sleep(0.1)
        self.skipTest("s_server did not start")

    def test_pq_server(self):
        port = self._serve("X25519MLKEM768:X25519")
        r = agent.pqc_probe_tls("127.0.0.1", port, sni="localhost")
        self.assertEqual((r["verdict"], r["group"], r["confidence"]), ("pq", "X25519MLKEM768", "high"), r)

    def test_classical_server(self):
        port = self._serve("X25519:P-256")
        r = agent.pqc_probe_tls("127.0.0.1", port, sni="localhost")
        # refuses the PQ-only offer, then picks x25519 once it has an x25519 share: its choice, medium
        self.assertEqual((r["verdict"], r["confidence"], r["fallback"]), ("classical", "medium", True), r)

    def test_tls12_only_server(self):
        port = self._serve("X25519", "-tls1_2")
        r = agent.pqc_probe_tls("127.0.0.1", port, sni="localhost")
        self.assertEqual(r["verdict"], "no-tls13", r)


if __name__ == "__main__":
    unittest.main()
