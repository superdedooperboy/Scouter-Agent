#!/usr/bin/env python3
"""Quantum readiness (1.18), Phase 2: the host crypto inventory.

Covers the certificate reader (fixtures made with OpenSSL 4.0: RSA-2048, RSA-1024, P-256, Ed25519 and
ML-DSA-65), library/runtime/Go version detection, SSH config semantics (Include, first value wins,
Host scopes, +/-/^ operators, client preference order), key-type counts, listener discovery and
probing, VPN config readers that never keep key values, the inventory assembly and its persistence,
and each agent's OS-specific half. Pure stdlib; the same file runs in both agents' test folders.

Run from the agent folder:  python3 -m unittest discover -s tests -v
"""
import base64
import hashlib
import json
import os
import socket
import stat
import struct
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import agent  # noqa: E402

IS_MAC = hasattr(agent, "_pqc_mac_vpn")


def der(name):
    return base64.b64decode("".join(CERTS[name]))


def pem(name):
    b = base64.b64encode(der(name)).decode()
    return "-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----\n" % "\n".join(
        b[i:i + 64] for i in range(0, len(b), 64))


def _exe(d, name):
    p = os.path.join(d, name)
    with open(p, "w") as f:
        f.write("#!/bin/sh\n")
    os.chmod(p, os.stat(p).st_mode | stat.S_IXUSR)
    return p


class FakeRun:
    """run() replacement: maps a command's first one or two words to (rc, stdout, stderr)."""

    def __init__(self, table):
        self.table = table
        self.calls = []

    def __call__(self, cmd, timeout=15, env=None):
        self.calls.append(list(cmd))
        for k in (" ".join(cmd[:2]), os.path.basename(cmd[0]) + " " + (cmd[1] if len(cmd) > 1 else ""),
                  os.path.basename(cmd[0]), cmd[0]):
            if k in self.table:
                v = self.table[k]
                return v(cmd) if callable(v) else v
        return 1, "", "not found"


# Certificates generated with OpenSSL 4.0.3 (`openssl req -x509 -newkey ...`); their keys were discarded.
CERTS = {
    "rsa2048": (
        "MIIDPTCCAiWgAwIBAgIUXLC3GZfKkgoa8fYyVy0Xr0MXzzMwDQYJKoZIhvcNAQELBQAwLjEVMBMGA1UEAwwMcnNhMjA0OC50ZXN0"
        "MRUwEwYDVQQKDAxTY291dGVyIFRlc3QwHhcNMjYxMjA2MDQwNTM1WhcNMzcxMTE4MDQwNTM1WjAuMRUwEwYDVQQDDAxyc2EyMDQ4"
        "LnRlc3QxFTATBgNVBAoMDFNjb3V0ZXIgVGVzdDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAL8MYcq4VWegt4fnJsDF"
        "+vYfWP3228n243ts4mVoOW6tLhXG3IV79SGFJW7SLmTir/z3xKTyrWmR/hzqOrJRJMQhduGuC1enWIJQkTt/cnOJRXLn1pOsFOSe"
        "D7BI9Y7wwSuf5rLJcdhGgv2pJMGDaL2w0cVoNXlwmQl2+smUhiCleq0o1+fJ5dRrvaixW2exhr8/WdVEcCXiOkHvRXQNH98iU3Dv"
        "Nd/mX4sa4BNIhTRG9CNfyXgyRYCpCNQO5t0sxUDGobUzXVs/FZ7RLBI8eh58P985uwIU2u2zpvIV6jkSQ/63dkFAvX10kQYeDdpp"
        "e3dwiUySTdfDUOZdPDXbXN0CAwEAAaNTMFEwHQYDVR0OBBYEFHoZ7KmPLxBOE677LyAN29hJkw+7MB8GA1UdIwQYMBaAFHoZ7KmP"
        "LxBOE677LyAN29hJkw+7MA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEBAAryGrOGPHguPXeZLag+yNX/VjvuxNzu"
        "uArcBxmbzuZEf57DRM971ynC3xri1nUphu1wQHwACWxPHXm57h5r8p34pzbwjr3cZuaNxV7z9D+JisphtcDp5CTPTs+0pjgi6XTm"
        "pqip+RAcDdmtoDXbnMRIxEsP+bLak56fHlHsw1e8Ch/SSHJrAKwtotwt8qMw+xgH2gsSQ8gsWhcWi9ad0SvSQ9nKdqZjHYKnb/MO"
        "WPzSjbyVazHlt7oh7XuFSbQghaoSvI3UnUnpx/XI2/RdiQHNksiu0g1ILQlbTjh3HOO5qY8cnEywE4xHs49NBZ4bhUcj9XtVl9eD"
        "BSnfzBu+m2g="
    ),
    "rsa1024": (
        "MIICODCCAaGgAwIBAgIUY9UeYN/LwHywUt6hC6GBiy7ALjMwDQYJKoZIhvcNAQELBQAwLjEVMBMGA1UEAwwMcnNhMTAyNC50ZXN0"
        "MRUwEwYDVQQKDAxTY291dGVyIFRlc3QwHhcNMjYxMjA2MDQwNTM1WhcNMjcwMTA1MDQwNTM1WjAuMRUwEwYDVQQDDAxyc2ExMDI0"
        "LnRlc3QxFTATBgNVBAoMDFNjb3V0ZXIgVGVzdDCBnzANBgkqhkiG9w0BAQEFAAOBjQAwgYkCgYEAp8qI0OWaElrUEfyzdUFK05Hq"
        "oMKCiLYwDRNh7IuyddPoYHZkv3iwdIP4SH6PgI2+OEjFfdfjZsRhVq1k7bL+sqhegiy7jN5sXjqmybZuSpuiVmmdX/rw2Ejp2TFe"
        "yHofr7be5sY2FGSo55FpV2hik2GcnK2oNWzYPMRtYnefT8UCAwEAAaNTMFEwHQYDVR0OBBYEFD/CoD6DyXAGg7X11yV/BIIoGoqy"
        "MB8GA1UdIwQYMBaAFD/CoD6DyXAGg7X11yV/BIIoGoqyMA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADgYEAY308bujG"
        "1Qhsd4fZU7pnDr39dQFX7niA0xE3gDic/g9dcXq3fixzNXd4HDOoGmJ+MJ/F1RmzfjYTtBKKwbC0MnMAn7MO6aCrAsmw/t3FIdW2"
        "rQqv7ictSY3631YT9nc1G1rP+hl9onK4876U6lk5Ht0LMQu5HIvwiEII6E1WLzc="
    ),
    "p256": (
        "MIIBqzCCAVGgAwIBAgIUDZcX4Vvz3GqPSqmkA6M2n0edvHAwCgYIKoZIzj0EAwIwKzESMBAGA1UEAwwJcDI1Ni50ZXN0MRUwEwYD"
        "VQQKDAxTY291dGVyIFRlc3QwHhcNMjYxMjA2MDQwNTQxWhcNMjcwMTA1MDQwNTQxWjArMRIwEAYDVQQDDAlwMjU2LnRlc3QxFTAT"
        "BgNVBAoMDFNjb3V0ZXIgVGVzdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABMhVgjpIpOAoQkr9337tKGEkvyL9M3JTJDaFJ0Li"
        "gz+Mx4KUEIAi77gS/YQ4ky1UvF5/BMnVHdmAVUzdsMnWOuyjUzBRMB0GA1UdDgQWBBSTKHzAADtk54LMe5VcPvMox4EnATAfBgNV"
        "HSMEGDAWgBSTKHzAADtk54LMe5VcPvMox4EnATAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0gAMEUCICD0qf5/JJYqvm9w"
        "OR6OYwEXeOqTqzN4oBGNModnfsWzAiEA2VKVQ+YCHYysE45ZxveMZtvdGYjftSuAAGWM9G8W7lk="
    ),
    "ed25519": (
        "MIIBcTCCASOgAwIBAgIUKvx7+Rq0OjrsRpBCx2WB2gm7aYMwBQYDK2VwMC4xFTATBgNVBAMMDGVkMjU1MTkudGVzdDEVMBMGA1UE"
        "CgwMU2NvdXRlciBUZXN0MB4XDTI2MTIwNjA0MDUzNVoXDTI3MDEwNTA0MDUzNVowLjEVMBMGA1UEAwwMZWQyNTUxOS50ZXN0MRUw"
        "EwYDVQQKDAxTY291dGVyIFRlc3QwKjAFBgMrZXADIQC5Qb3ff3IWJrjTmD3x0zduZ9p4VGPTVa1LJxwvNisu4aNTMFEwHQYDVR0O"
        "BBYEFNAHYEN+z5pDrsMcULj7ut2c6Ic0MB8GA1UdIwQYMBaAFNAHYEN+z5pDrsMcULj7ut2c6Ic0MA8GA1UdEwEB/wQFMAMBAf8w"
        "BQYDK2VwA0EA8LUbLYpwiHBqDCiAMwenc/pFMaz9GqXYOnDpCEGtcih/KaIiGAdlDiNCr+5q/9hBIbGna4nQnwkXJKvdtb3uBw=="
    ),
    "mldsa65": (
        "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"
        "AAAAAAAABA4VGSIp"
    ),
}


# ---------------------------------------------------------------------------- certificates
class CertificateReader(unittest.TestCase):
    def test_rsa_2048_valid_past_2028(self):
        c = agent.pqc_cert_summary(der("rsa2048"))
        self.assertEqual((c["key_alg"], c["key_bits"], c["quantum"]), ("RSA", 2048, "vulnerable"))
        self.assertEqual(c["subject"], "rsa2048.test")
        self.assertTrue(c["self_signed"])
        self.assertTrue(c["past_deprecation"])
        self.assertFalse(c["weak"])
        self.assertEqual(c["not_after"][:4], "2037")
        self.assertEqual(c["sig_alg"], "sha256WithRSAEncryption")
        self.assertEqual(c["sha256"], hashlib.sha256(der("rsa2048")).hexdigest())

    def test_rsa_1024_is_weak(self):
        c = agent.pqc_cert_summary(der("rsa1024"))
        self.assertEqual(c["key_bits"], 1024)
        self.assertTrue(c["weak"])
        self.assertTrue(c["past_deprecation"])               # NIST already disallows this size
        self.assertEqual((c["nist_group"], c["past_date"]), ("legacy", "2026-12-30"))

    def test_p256(self):
        c = agent.pqc_cert_summary(der("p256"))
        self.assertEqual((c["key_alg"], c["curve"], c["key_bits"], c["sig_alg"]),
                         ("EC", "P-256", 256, "ecdsa-with-SHA256"))

    def test_ed25519(self):
        c = agent.pqc_cert_summary(der("ed25519"))
        self.assertEqual((c["key_alg"], c["sig_alg"], c["quantum"]), ("Ed25519", "Ed25519", "vulnerable"))

    def test_ml_dsa_is_post_quantum(self):
        c = agent.pqc_cert_summary(der("mldsa65"))
        self.assertEqual((c["key_alg"], c["sig_alg"], c["quantum"]), ("ML-DSA-65", "ML-DSA-65", "pq"))
        self.assertFalse(c["past_deprecation"])

    def test_garbage_raises_value_error(self):
        for bad in (b"", b"\x30", b"\x30\x82\xff\xff", os.urandom(200), der("p256")[:100], b"\x02\x01\x00"):
            with self.assertRaises(ValueError):
                agent.pqc_cert_summary(bad)

    def test_pem_reader_takes_certificates_only(self):
        text = ("-----BEGIN PRIVATE KEY-----\nTUlJU0VDUkVU\n-----END PRIVATE KEY-----\n" + pem("p256")
                + "junk\n" + pem("ed25519"))
        got = agent.pqc_pem_certificates(text)
        self.assertEqual(got, [der("p256"), der("ed25519")])
        self.assertEqual(agent.pqc_pem_certificates("-----BEGIN CERTIFICATE-----\n!!\n-----END CERTIFICATE-----"), [])


# ---------------------------------------------------------------------------- libraries and runtimes
class Versions(unittest.TestCase):
    def test_lib_version_strings(self):
        p = agent.pqc_parse_lib_version
        self.assertEqual(p("OpenSSL 3.5.7 9 Jun 2026"), ("openssl", "3.5.7"))
        self.assertEqual(p("LibreSSL 2.8.3"), ("libressl", "2.8.3"))
        self.assertEqual(p("curl 8.7.1 (x86_64-apple-darwin25.0) libcurl/8.7.1 (SecureTransport) LibreSSL/3.3.6"),
                         ("libressl", "3.3.6"))
        self.assertEqual(p("OpenSSL 1.1.1w  11 Sep 2023"), ("openssl", "1.1.1w"))
        self.assertEqual(p("libcurl/8.5.0 GnuTLS/3.8.3"), ("gnutls", "3.8.3"))
        self.assertEqual(p("nothing here"), (None, None))

    def test_binary_scan(self):
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(os.urandom(5000) + b"OpenSSL 3.0.13 30 Jan 2024\x00" + os.urandom(100))
        self.addCleanup(os.unlink, f.name)
        self.assertEqual(agent.pqc_binary_lib_version(f.name), ("openssl", "3.0.13"))
        self.assertEqual(agent.pqc_binary_lib_version("/nonexistent"), (None, None))

    def test_row_classification(self):
        r = agent.pqc_lib_row("x", "openssl", "3.0.15")
        self.assertEqual((r["status"], r["confidence"]), ("classical", "expected"))
        self.assertEqual(agent.pqc_lib_row("x", None, None)["confidence"], "unknown")


def _go_binary(path, version="go1.24.3", marker=True, inline=True):
    head = (b"\xcf\xfa\xed\xfe" + b"\x00" * 60 + (b"__go_buildinfo\x00\x00" if marker else b"")).ljust(70000, b"\x00")
    info = agent.PQC_GO_MAGIC + bytes([8, 2 if inline else 0]) + b"\x00" * 16
    v = version.encode()
    with open(path, "wb") as f:
        f.write(head + os.urandom(1000) + info + bytes([len(v)]) + v + bytes([0]) + os.urandom(500))


class GoBinaries(unittest.TestCase):
    def test_build_info(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "svc")
            _go_binary(p)
            self.assertEqual(agent.pqc_go_version(p), "go1.24.3")
            _go_binary(p, marker=False)
            self.assertIsNone(agent.pqc_go_version(p))
            _go_binary(p, inline=False)
            self.assertIsNone(agent.pqc_go_version(p))

    def test_elf_note_marker(self):
        head = b"\x7fELF" + b"\x00" * 100 + struct.pack("<III", 4, 83, 4) + b"Go\x00\x00"
        self.assertTrue(agent.pqc_looks_like_go(head))
        self.assertFalse(agent.pqc_looks_like_go(b"\x7fELF" + b"\x00" * 200))

    def test_inventory_from_running_processes_with_cache(self):
        with tempfile.TemporaryDirectory() as d:
            a, b = os.path.join(d, "old"), os.path.join(d, "new")
            _go_binary(a, "go1.22.5")
            _go_binary(b, "go1.25.1")
            procs = {1: {"exe": a}, 2: {"exe": b}, 3: {"exe": a}, 4: {"exe": "relative"}, 5: {"exe": "/System/x"}}
            cache = {}
            rows = agent.pqc_go_inventory(procs, skip_prefixes=("/System/",), cache=cache)
            got = {r["name"]: r["status"] for r in rows}
            self.assertEqual(got, {"old": "classical", "new": "pq-default"})
            self.assertEqual(len(cache), 2)
            with mock.patch.object(agent, "pqc_go_version", side_effect=AssertionError("cache missed")):
                self.assertEqual(len(agent.pqc_go_inventory(procs, cache=cache)), 2)


class Runtimes(unittest.TestCase):
    def test_each_runtime_kind(self):
        with tempfile.TemporaryDirectory() as d:
            py, py2, node, java, java8, curl = (_exe(d, n) for n in ("python3", "python3b", "node", "java",
                                                                       "java8", "curl"))
            table = {
                py: (0, "OpenSSL 3.0.15 3 Sep 2024\n3.12.9\n", ""),
                py2: (0, "OpenSSL 3.0.15 3 Sep 2024\n3.12.9\n", ""),
                node: (0, "v24.1.0 3.5.0+quic\n", ""),
                java: (0, "", 'openjdk version "27.0.1" 2026-10-20\n'),
                java8: (0, "", 'java version "1.8.0_392"\n'),
                curl: (0, "curl 8.7.1 (x86_64-apple-darwin25.0) libcurl/8.7.1 LibreSSL/3.3.6 zlib/1.2.12\n", ""),
            }
            rows = agent.pqc_runtime_inventory({"python": [py, py2, py], "node": [node], "java": [java, java8],
                                                "curl": [curl, "/nonexistent/curl"]},
                                               run_cmd=lambda cmd, timeout=15: table[cmd[0]])
            rows = agent.pqc_dedup_runtimes(rows)
            got = {(r["kind"], r["name"]): r["status"] for r in rows}
            self.assertEqual(got, {("python", "Python 3.12.9"): "classical", ("node", "Node.js v24.1.0"): "pq-default",
                                   ("java", "Java 27"): "pq-default", ("java", "Java 8"): "classical",
                                   ("curl", "curl 8.7.1"): "classical"})
            pyrow = [r for r in rows if r["kind"] == "python"][0]
            self.assertEqual(pyrow["also"], [py2])


# ---------------------------------------------------------------------------- SSH
class SSHConfig(unittest.TestCase):
    def test_version_and_defaults(self):
        v = agent.pqc_ssh_version("OpenSSH_9.6p1 Ubuntu-3ubuntu13.5, OpenSSL 3.0.13 30 Jan 2024")
        self.assertEqual(v, {"openssh": "9.6p1", "lib_stack": "openssl", "lib_version": "3.0.13"})
        self.assertEqual(agent.pqc_ssh_default_kex("10.2p1")[0], "mlkem768x25519-sha256")
        self.assertEqual(agent.pqc_ssh_default_kex("9.6p1")[0], "sntrup761x25519-sha512@openssh.com")
        self.assertEqual(agent.pqc_ssh_default_kex("8.4p1")[0], "curve25519-sha256")

    def test_kex_operators(self):
        d = ["a", "b-sha256", "c"]
        self.assertEqual(agent.pqc_apply_kex("+x,a", d), ["a", "b-sha256", "c", "x"])
        self.assertEqual(agent.pqc_apply_kex("^c,x", d), ["c", "x", "a", "b-sha256"])
        self.assertEqual(agent.pqc_apply_kex("-b-*", d), ["a", "c"])
        self.assertEqual(agent.pqc_apply_kex("y,z", d), ["y", "z"])
        self.assertEqual(agent.pqc_apply_kex("", d), d)

    def test_include_and_first_value_wins(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "conf.d"))
            with open(os.path.join(d, "conf.d", "10-pq.conf"), "w") as f:
                f.write("KexAlgorithms -mlkem*\n")
            with open(os.path.join(d, "ssh_config"), "w") as f:
                f.write("# comment\nInclude conf.d/*.conf\nKexAlgorithms curve25519-sha256\n"
                        "Host legacy.example\n  KexAlgorithms diffie-hellman-group14-sha256\n"
                        "Host *\n  KexAlgorithms=+ignored\n")
            lines = agent.pqc_ssh_config_lines(os.path.join(d, "ssh_config"), d)
            e = agent.pqc_ssh_effective(lines, agent.pqc_ssh_default_kex("10.0p2"))
        self.assertEqual(e["configured"], "-mlkem*")
        self.assertTrue(e["source"].endswith("10-pq.conf:1"))
        self.assertEqual((e["verdict"], e["family"]), ("pq", "sntrup"))
        self.assertEqual(len(e["overrides"]), 1)
        self.assertEqual((e["overrides"][0]["scope"], e["overrides"][0]["verdict"]),
                         ("Host legacy.example", "classical"))

    def test_client_preference_order(self):
        # macOS 26 ships `KexAlgorithms ^ecdh-sha2-nistp256` in /etc/ssh/crypto.conf.
        eff = agent.pqc_apply_kex("^ecdh-sha2-nistp256", agent.pqc_ssh_default_kex("10.2p1"))
        v = agent.pqc_ssh_client_verdict(eff)
        self.assertEqual((v["verdict"], v["group"]), ("classical-preferred", "ecdh-sha2-nistp256"))
        self.assertEqual(agent.pqc_ssh_verdict(eff)["verdict"], "pq")         # a server offering the same is fine
        self.assertEqual(agent.pqc_ssh_client_verdict(["ext-info-c", "mlkem768x25519-sha256"])["verdict"], "pq")
        lines = [("f", 1, "kexalgorithms", "^ecdh-sha2-nistp256")]
        default = agent.pqc_ssh_default_kex("10.2p1")
        self.assertEqual(agent.pqc_ssh_effective(lines, default)["verdict"], "classical-preferred")
        self.assertEqual(agent.pqc_ssh_effective(lines, default, client=False)["verdict"], "pq")

    def test_key_type_counts(self):
        text = ('# c\nfrom="10.0.0.1",no-pty ssh-ed25519 AAAAC3Nz user@a\nssh-rsa AAAAB3Nz b\n'
                '|1|abc=|def= ecdsa-sha2-nistp256 AAAAE2Vj\n'
                'sk-ssh-ed25519@openssh.com AAAAGnNr k\nssh-ed25519-cert-v01@openssh.com AAAAIHNz c\nbroken line\n')
        self.assertEqual(agent.pqc_ssh_key_types(text),
                         {"ssh-ed25519": 1, "ssh-rsa": 1, "ecdsa-sha2-nistp256": 1,
                          "sk-ssh-ed25519@openssh.com": 1, "ssh-ed25519-cert-v01@openssh.com": 1})


class SSHInventory(unittest.TestCase):
    def _tree(self, d):
        etc = os.path.join(d, "etc")
        home = os.path.join(d, "home", "u")
        os.makedirs(etc)
        os.makedirs(os.path.join(home, ".ssh"))
        files = {
            os.path.join(etc, "ssh_config"): "KexAlgorithms ^ecdh-sha2-nistp256\n",
            os.path.join(etc, "sshd_config"): "KexAlgorithms curve25519-sha256\n",
            os.path.join(etc, "ssh_host_ed25519_key.pub"): "ssh-ed25519 AAAAC3Nz root@h\n",
            os.path.join(etc, "ssh_host_ed25519_key"): "-----BEGIN OPENSSH PRIVATE KEY-----\nx\n",
            os.path.join(home, ".ssh", "config"): "Host old\n  KexAlgorithms diffie-hellman-group14-sha256\n",
            os.path.join(home, ".ssh", "authorized_keys"): "ssh-rsa AAAAB3Nz a\nssh-ed25519 AAAAC3Nz b\n",
            os.path.join(home, ".ssh", "known_hosts"): "gh ssh-ed25519 AAAAC3Nz\ngl ecdsa-sha2-nistp256 AAAAE2Vj\n",
            os.path.join(home, ".ssh", "id_ed25519.pub"): "ssh-ed25519 AAAAC3Nz me\n",
            os.path.join(home, ".ssh", "id_ed25519"): "-----BEGIN OPENSSH PRIVATE KEY-----\nx\n",
        }
        for p, t in files.items():
            with open(p, "w") as f:
                f.write(t)
        return etc, home

    def test_inventory_counts_and_never_opens_private_keys(self):
        with tempfile.TemporaryDirectory() as d:
            etc, home = self._tree(d)
            opened = []
            real = agent._pqc_read_small

            def spy(path, *a, **k):
                opened.append(path)
                return real(path, *a, **k)
            fake = FakeRun({"ssh -V": (0, "", "OpenSSH_10.2p1, OpenSSL 3.5.7 9 Jun 2026\n"),
                            "ssh -Q": (0, "\n".join(["ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "curve25519-sha256",
                                                   "curve25519-sha256@libssh.org", "mlkem768x25519-sha256"]), "")})
            with mock.patch.object(agent, "_pqc_read_small", spy):
                inv = agent.pqc_ssh_inventory([home], run_cmd=fake, euid=501, etc=etc)
        self.assertEqual(inv["status"], "pq-default")
        self.assertEqual(inv["client"]["verdict"], "classical-preferred")
        self.assertEqual(inv["server"]["verdict"], "classical")          # sshd_config replaces the list
        self.assertEqual(inv["server"]["confidence"], "medium")
        self.assertEqual(inv["supported_pq"], ["mlkem768x25519-sha256"])
        self.assertEqual(inv["client_users"][0]["overrides"][0]["verdict"], "classical")
        self.assertEqual(inv["keys"]["authorized_keys"], {"ssh-rsa": 1, "ssh-ed25519": 1})
        self.assertEqual(inv["keys"]["known_hosts"], {"ssh-ed25519": 1, "ecdsa-sha2-nistp256": 1})
        self.assertEqual(inv["keys"]["user_keys"], {"ssh-ed25519": 1})
        self.assertEqual(inv["keys"]["host_keys"], {"ssh-ed25519": 1})
        self.assertFalse([p for p in opened if p.endswith(("id_ed25519", "_key"))], opened)
        self.assertNotIn("AAAA", json.dumps(inv))                         # counts only, never key material

    def test_sshd_t_when_root(self):
        with tempfile.TemporaryDirectory() as d:
            etc, home = self._tree(d)
            fake = FakeRun({"ssh -V": (0, "", "OpenSSH_10.0p2, OpenSSL 3.5.0\n"), "ssh -Q": (0, "", ""),
                            "sshd -T": (0, "port 22\nkexalgorithms mlkem768x25519-sha256,curve25519-sha256\n", "")})
            with mock.patch.object(agent.os.path, "exists",
                                   side_effect=lambda p: p == "/usr/sbin/sshd" or os.access(p, os.F_OK)):
                inv = agent.pqc_ssh_inventory([home], run_cmd=fake, euid=0, etc=etc)
        self.assertEqual((inv["server"]["verdict"], inv["server"]["source"]), ("pq", "sshd -T"))

    def test_no_openssh(self):
        inv = agent.pqc_ssh_inventory([], run_cmd=FakeRun({}), euid=501, etc="/nonexistent")
        self.assertEqual(inv["status"], "unknown")


# ---------------------------------------------------------------------------- listeners
class ListenerTargets(unittest.TestCase):
    NET = {
        10: [{"proto": "TCP", "laddr": "*", "lport": "22", "state": "LISTEN"},
             {"proto": "TCP", "laddr": "::", "lport": "22", "state": "LISTEN"}],
        11: [{"proto": "TCP", "laddr": "127.0.0.1", "lport": "8787", "state": "LISTEN"},
             {"proto": "TCP", "laddr": "127.0.0.1", "lport": "50000", "raddr": "1.2.3.4", "rport": "443",
              "state": "ESTABLISHED"},
             {"proto": "UDP", "laddr": "*", "lport": "5353", "state": ""}],
        12: [{"proto": "TCP", "laddr": "192.0.2.10", "lport": "8443", "state": "LISTEN"},
             {"proto": "TCP", "laddr": "[::1]", "lport": "631", "state": "LISTEN"},
             {"proto": "TCP", "laddr": "0.0.0.0", "lport": "x", "state": "LISTEN"}],
    }
    PROCS = {10: {"exe": "/usr/sbin/sshd"}, 11: {"exe": "/opt/scouter/python3"}, 12: {"exe": "/usr/bin/svc"}}

    def test_targets(self):
        rows = {r["port"]: r for r in agent.pqc_listener_targets(self.NET, self.PROCS)}
        self.assertEqual(sorted(rows), [22, 631, 8443, 8787])
        self.assertEqual(rows[22]["targets"], ["127.0.0.1", "::1"])
        self.assertTrue(rows[22]["exposed"])
        self.assertEqual(rows[22]["processes"], ["sshd"])
        self.assertFalse(rows[8787]["exposed"])
        self.assertEqual(rows[8443]["targets"], ["192.0.2.10"])
        self.assertTrue(rows[8443]["exposed"])
        self.assertEqual((rows[631]["targets"], rows[631]["exposed"]), (["::1"], False))
        order = [r["port"] for r in agent.pqc_listener_targets(self.NET, self.PROCS)]
        self.assertEqual(order[:2], [22, 8443])                           # exposed first


class ListenerInventory(unittest.TestCase):
    def test_probe_flow(self):
        net = {1: [{"proto": "TCP", "laddr": "*", "lport": p, "state": "LISTEN"} for p in ("22", "443", "80", "9")]}
        sniffed = {22: "ssh", 443: "silent", 80: "silent", 9: "closed"}
        calls = []

        def probe(proto, host, port, own=False, force=False, sni=None):
            calls.append((proto, port, own, force))
            if proto == "ssh":
                return {"verdict": "pq", "group": "mlkem768x25519-sha256", "family": "ml-kem", "banner": "SSH-2.0-x"}
            if port == 443:
                return {"verdict": "classical", "tls": True, "group": None, "tls13": True}
            return {"verdict": "unknown", "tls": False}
        rows, other = agent.pqc_listener_inventory(
            net, {1: {"exe": "/x/srv"}}, probe, sniff=lambda h, p: sniffed[p],
            fetch_cert=lambda h, p: (der("rsa2048"), "TLSv1.3"))
        got = {r["port"]: r for r in rows}
        self.assertEqual(sorted(got), [22, 443])
        self.assertEqual(other, 2)
        self.assertEqual((got[22]["service"], got[22]["verdict"]), ("ssh", "pq"))
        self.assertEqual((got[443]["service"], got[443]["tls13"]), ("tls", True))
        self.assertEqual(got[443]["cert"]["key_alg"], "RSA")
        self.assertTrue(all(own and force for _p, _port, own, force in calls))

    def test_cert_fetch_failure_is_recorded(self):
        net = {1: [{"proto": "TCP", "laddr": "*", "lport": "443", "state": "LISTEN"}]}

        def boom(h, p):
            raise ssl_error()
        rows, _ = agent.pqc_listener_inventory(net, {}, lambda *a, **k: {"verdict": "pq", "tls": True},
                                               sniff=lambda h, p: "silent", fetch_cert=boom)
        self.assertIn("cert_error", rows[0])


def ssl_error():
    import ssl
    return ssl.SSLError("handshake failure")


class Sniff(unittest.TestCase):
    def _server(self, behaviour):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(2)
        port = srv.getsockname()[1]

        def serve():
            try:
                conn, _ = srv.accept()
                if behaviour:
                    conn.sendall(behaviour)
                else:
                    time.sleep(1.5)
                conn.close()
            except OSError:
                pass
        threading.Thread(target=serve, daemon=True).start()
        self.addCleanup(srv.close)
        return port

    def test_kinds(self):
        self.assertEqual(agent.pqc_sniff("127.0.0.1", self._server(b"SSH-2.0-OpenSSH_10.0\r\n"), 1.0), "ssh")
        self.assertEqual(agent.pqc_sniff("127.0.0.1", self._server(b"220 mail ESMTP\r\n"), 1.0), "server-first")
        self.assertEqual(agent.pqc_sniff("127.0.0.1", self._server(None), 0.3), "silent")
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        self.assertEqual(agent.pqc_sniff("127.0.0.1", port, 0.5), "closed")


# ---------------------------------------------------------------------------- VPN readers
class VPNReaders(unittest.TestCase):
    SECRET = "c2VjcmV0LXZhbHVlLXRoYXQtbXVzdC1ub3QtbGVhaw=="

    def test_wireguard(self):
        conf = ("[Interface]\nPrivateKey = %s\nAddress = 10.0.0.2/32\n\n[Peer]\nPublicKey = abc\n"
                "PresharedKey = %s\nEndpoint = vpn.example:51820\n\n[Peer]\nPublicKey = def\n" % (self.SECRET, self.SECRET))
        r = agent.pqc_wireguard_row("wg0", "/etc/wireguard/wg0.conf", conf)
        self.assertEqual((r["peers"], r["peers_with_psk"], r["status"]), (2, 1, "classical"))
        self.assertNotIn(self.SECRET, json.dumps(r))
        full = conf.replace("PublicKey = def\n", "PublicKey = def\nPresharedKey=%s\n" % self.SECRET)
        self.assertEqual(agent.pqc_wireguard_row("wg0", "p", full)["status"], "pq")
        self.assertEqual(agent.pqc_wireguard_summary("[Peer]\nPresharedKey =\n"), {"peers": 1, "peers_with_psk": 0})

    def test_ike_proposals(self):
        self.assertEqual(agent.pqc_ike_proposals_row("s", "p", ["aes256-sha384-x25519-ke1_mlkem768"])["status"], "pq")
        self.assertEqual(agent.pqc_ike_proposals_row("s", "p", ["aes256-sha256-modp2048"])["status"], "classical")
        self.assertEqual(agent.pqc_ike_proposals_row("s", "p", [])["note"], "default proposals (no ML-KEM)")

    def test_config_values_skip_inline_blocks(self):
        text = ("client\ntls-groups X25519:P-256\n<key>\ntls-groups X25519MLKEM768\n%s\n</key>\n"
                "proposals = aes256-sha384-mlkem768\n; tls-groups commented\n" % self.SECRET)
        self.assertEqual(agent.pqc_config_values(text, ("tls-groups",)), ["X25519:P-256"])
        self.assertEqual(agent.pqc_config_values(text, ("proposals",)), ["aes256-sha384-mlkem768"])


# ---------------------------------------------------------------------------- assembly + collector
class Assembly(unittest.TestCase):
    def test_sections_fail_independently(self):
        def plat(procs, catalog=None):
            return {"libraries": [agent.pqc_lib_row("lib", "openssl", "3.0.2")], "vpn": [], "safe": [{"name": "FV"}],
                    "certificates": [dict(agent.pqc_cert_summary(der("rsa2048")), source="keychain identity")],
                    "runtime_candidates": {}, "ssh_homes": [], "errors": [{"section": "vpn", "error": "x"}]}
        with mock.patch.object(agent, "pqc_ssh_inventory", side_effect=RuntimeError("boom")):
            inv = agent.pqc_collect_inventory({}, {}, platform=plat, probe=None, run_cmd=FakeRun({}))
        self.assertIsNone(inv["ssh"])
        self.assertEqual({e["section"] for e in inv["errors"]}, {"ssh", "vpn"})
        s = agent.pqc_inventory_summary(inv)
        self.assertEqual(s["libraries"], {"classical": 1})
        self.assertEqual(s["certificates"], {"total": 1, "quantum_vulnerable": 1, "valid_past_nist_date": 1})
        self.assertEqual((s["safe"], s["errors"]), (1, 2))
        json.dumps(inv)

    def test_listener_certs_join_the_certificate_list(self):
        rows = [{"port": 443, "exposed": True, "cert": agent.pqc_cert_summary(der("p256"))}]
        with mock.patch.object(agent, "pqc_listener_inventory", return_value=(rows, 3)), \
                mock.patch.object(agent, "pqc_ssh_inventory", return_value=None):
            inv = agent.pqc_collect_inventory({}, {}, platform=None, probe=lambda *a, **k: None,
                                              run_cmd=FakeRun({}))
        self.assertEqual(inv["other_listeners"], 3)
        self.assertEqual(inv["certificates"][0]["source"], "served on port 443")

    def test_broken_platform_is_contained(self):
        def plat(procs, catalog=None):
            raise OSError("nope")
        with mock.patch.object(agent, "pqc_ssh_inventory", return_value=None):
            inv = agent.pqc_collect_inventory({}, {}, platform=plat, run_cmd=FakeRun({}))
        self.assertEqual(inv["errors"][0]["section"], "platform")


class CollectorInventory(unittest.TestCase):
    def test_inventory_is_persisted_and_reloaded(self):
        d = tempfile.mkdtemp()
        h = agent.HistoryDB(path=os.path.join(d, "h.db"))
        seen = []

        def inv_fn(col):
            seen.append(col)
            return {"collected_at": 123, "libraries": [agent.pqc_lib_row("l", "openssl", "3.5.1")]}
        c = agent.PQCCollector(history=h, watch_fn=lambda col: None, inventory_fn=inv_fn)
        c.run_once()
        self.assertIs(seen[0], c)
        d1 = c.detail()
        self.assertGreaterEqual(d1["status"]["phase"], 2)
        self.assertEqual(d1["status"]["inventory_at"], 123)
        self.assertEqual(d1["summary"]["libraries"], {"pq-default": 1})
        c2 = agent.PQCCollector(history=h, watch_fn=lambda col: None, inventory_fn=inv_fn)       # restart: last inventory is served at once
        self.assertEqual(c2.detail()["inventory"]["collected_at"], 123)

    def test_disabled_collects_nothing(self):
        c = agent.PQCCollector(history=None, enabled=False, watch_fn=lambda col: None, inventory_fn=lambda col: self.fail("ran"))
        c.run_once()
        self.assertIsNone(c.detail()["inventory"])

    def test_own_listener_probe_skips_outbound_gates(self):
        calls = []
        c = agent.PQCCollector(history=None, probe_enabled=False, is_isolated=lambda: True,
                               probe_tls=lambda h, p, sni=None: calls.append(h) or {"verdict": "pq"},
                               inventory_fn=lambda col: None)
        c.budget = 0
        self.assertEqual(c.probe("tls", "192.0.2.10", 8443, own=True)["own"], True)
        self.assertIsNone(c.probe("tls", "192.0.2.10", 8443))
        self.assertEqual(calls, ["192.0.2.10"])


# ---------------------------------------------------------------------------- OS-specific halves
@unittest.skipUnless(IS_MAC, "macOS agent")
class MacPlatform(unittest.TestCase):
    def test_vpn_services(self):
        out = ('Available network connection services in the current set (*=enabled):\n'
               '* (Disconnected)   7C2E-1   IPSec              "Office"   [IPSec]\n'
               '  (Disconnected)   7C2E-2   VPN (com.wireguard.macos) "Home WG" [VPN/com.wireguard.macos]\n'
               '* (Connected)      7C2E-3   VPN (com.apple.neplugin.IKEv2) "Corp" [VPN/IKEv2]\n'
               '* (Disconnected)   7C2E-4   VPN (com.vendor.vpn) "Vendor" [VPN/com.vendor.vpn]\n')
        with mock.patch.object(agent, "run", FakeRun({"scutil --nc": (0, out, "")})), \
                mock.patch.object(agent.glob, "glob", return_value=[]):
            rows = {r["name"]: r for r in agent._pqc_mac_vpn()}
        self.assertEqual(rows["Office"]["status"], "classical")
        self.assertEqual(rows["Home WG"]["status"], "unknown")
        self.assertFalse(rows["Home WG"]["enabled"])
        self.assertEqual(rows["Corp"]["status"], "classical")
        self.assertEqual(rows["Vendor"]["status"], "unknown")

    def test_keychain_identities(self):
        sha1 = hashlib.sha1(der("p256")).hexdigest().upper()
        other = hashlib.sha1(der("ed25519")).hexdigest().upper()
        ident = 'Policy: X.509 Basic\n  Matching identities\n  1) %s "Dev Cert"\n     1 identities found\n' % sha1
        certs = ("SHA-256 hash: AA\nSHA-1 hash: %s\n%sSHA-256 hash: BB\nSHA-1 hash: %s\n%s"
                 % (other, pem("ed25519"), sha1, pem("p256")))
        fake = FakeRun({"security find-identity": (0, ident, ""), "security find-certificate": (0, certs, "")})
        with mock.patch.object(agent, "run", fake):
            rows = agent._pqc_mac_identities()
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]["label"], rows[0]["curve"]), ("Dev Cert", "P-256"))

    def test_no_developer_tools_means_no_usr_bin_python(self):
        with mock.patch.object(agent, "run", FakeRun({"xcode-select -p": (2, "", "")})), \
                mock.patch.object(agent.glob, "glob", return_value=[]):
            c = agent._pqc_mac_runtime_candidates({})
        self.assertNotIn("/usr/bin/python3", c["python"])
        with mock.patch.object(agent, "run", FakeRun({"xcode-select -p": (0, "/Library/Developer\n", "")})), \
                mock.patch.object(agent.glob, "glob", return_value=[]):
            self.assertIn("/usr/bin/python3", agent._pqc_mac_runtime_candidates({})["python"])

    def test_platform_entry_point_shape(self):
        with mock.patch.object(agent, "run", FakeRun({})), mock.patch.object(agent.glob, "glob", return_value=[]), \
                mock.patch.object(agent, "get_filevault_on", return_value=True):
            out = agent.pqc_platform_inventory({})
        self.assertEqual(out["safe"][0]["name"], "FileVault")
        self.assertEqual(out["errors"], [])
        for k in ("libraries", "certificates", "vpn", "runtime_candidates", "ssh_homes", "go_skip_prefixes"):
            self.assertIn(k, out)


@unittest.skipIf(IS_MAC, "Linux agent")
class LinuxPlatform(unittest.TestCase):
    def test_upstream_version(self):
        u = agent.pqc_upstream_version
        self.assertEqual(u("2:3.98-1ubuntu1"), "3.98")
        self.assertEqual(u("3.0.13-0ubuntu3.5"), "3.0.13")
        self.assertEqual(u("1.1.1w-0+deb11u1"), "1.1.1w")
        self.assertEqual(u("3.5.1"), "3.5.1")

    def test_dpkg_packages(self):
        out = ("openssl 3.0.13-0ubuntu3.5 ii \nlibssl3t64 3.0.13-0ubuntu3.5 ii \n"
               "libgnutls30t64 3.8.3-1.1ubuntu3.3 ii \nlibssl1.1 1.1.1f-1ubuntu2 rc \n")
        with mock.patch.object(agent, "run", FakeRun({"dpkg-query -W": (0, out, "")})), \
                mock.patch.object(agent.shutil, "which", return_value=None):
            rows = agent._pqc_linux_packages()
        self.assertEqual([(r["package"], r["version"], r["status"]) for r in rows],
                         [("openssl", "3.0.13", "classical"), ("libssl3t64", "3.0.13", "classical"),
                          ("libgnutls30t64", "3.8.3", "classical")])        # Ubuntu 24.04: before 3.8.8

    def test_luks(self):
        fake = FakeRun({"lsblk -rno": (0, "sda3 part\nsda3_crypt crypt\nswap_crypt crypt\n", ""),
                        "cryptsetup status": lambda cmd: (0, "  cipher:  aes-xts-plain64\n  keysize: %s bits\n"
                                                          % ("512" if cmd[2] == "sda3_crypt" else "128"), "")})
        with mock.patch.object(agent, "run", fake):
            rows = {r["name"]: r for r in agent._pqc_linux_safe()}
        self.assertEqual(rows["LUKS volume sda3_crypt"]["status"], "safe")
        self.assertEqual(rows["LUKS volume swap_crypt"]["status"], "check")

    def test_platform_entry_point_shape(self):
        with mock.patch.object(agent, "run", FakeRun({})), mock.patch.object(agent.glob, "glob", return_value=[]), \
                mock.patch.object(agent, "get_disk_encryption_on", return_value=None), \
                mock.patch.object(agent, "PQC_LINUX_BUNDLE_ROOTS", ()):
            out = agent.pqc_platform_inventory({})
        self.assertEqual(out["errors"], [])
        for k in ("libraries", "certificates", "vpn", "safe", "runtime_candidates", "ssh_homes"):
            self.assertIn(k, out)


# ---------------------------------------------------------------------------- end to end (OpenSSL 3.5+)
class RealListener(unittest.TestCase):
    """A real `openssl s_server` as the host's own listener: sniff -> TLS probe -> served certificate."""

    def test_end_to_end(self):
        import re
        import shutil
        import subprocess
        exe = None
        for cand in ("/opt/homebrew/opt/openssl@3/bin/openssl", "/usr/local/opt/openssl@3/bin/openssl",
                     shutil.which("openssl")):
            if cand and os.path.exists(cand):
                out = subprocess.run([cand, "version"], capture_output=True, text=True).stdout
                m = re.match(r"OpenSSL (\d+)\.(\d+)", out)
                if m and (int(m.group(1)), int(m.group(2))) >= (3, 5):
                    exe = cand
                    break
        if not exe:
            self.skipTest("OpenSSL 3.5+ not installed")
        d = tempfile.mkdtemp()
        key, crt = os.path.join(d, "k.pem"), os.path.join(d, "c.pem")
        subprocess.run([exe, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                        "-keyout", key, "-out", crt, "-days", "1", "-subj", "/CN=localhost"],
                       capture_output=True, check=True, timeout=30)
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        p = subprocess.Popen([exe, "s_server", "-accept", "127.0.0.1:%d" % port, "-key", key, "-cert", crt,
                              "-groups", "X25519MLKEM768:X25519", "-naccept", "4", "-quiet"],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(lambda: (p.kill(), p.wait(5)))
        deadline = time.time() + 10
        while time.time() < deadline:
            try:
                socket.create_connection(("127.0.0.1", port), 0.2).close()
                break
            except OSError:
                time.sleep(0.1)
        col = agent.PQCCollector(history=None, probe_enabled=False, watch_fn=lambda col: None, inventory_fn=lambda c: None)
        net = {1: [{"proto": "TCP", "laddr": "127.0.0.1", "lport": str(port), "state": "LISTEN"}]}
        rows, other = agent.pqc_listener_inventory(net, {1: {"exe": "/usr/bin/openssl"}}, col.probe)
        self.assertEqual(len(rows), 1, (rows, other))
        r = rows[0]
        self.assertEqual((r["service"], r["verdict"], r["group"]), ("tls", "pq", "X25519MLKEM768"))
        self.assertEqual((r["cert"]["key_alg"], r["cert"]["curve"], r["tls13"]), ("EC", "P-256", True))
        self.assertNotIn("tls_version", r)          # the fetch's version describes our ssl build, not the server


if __name__ == "__main__":
    unittest.main()
