#!/usr/bin/env python3
"""NIST's algorithm transition schedule of December 30, 2026, everywhere Scouter applies it: the dates in the
catalog, the group each algorithm falls in, and the findings, VPN rows, CBOM and console text built on them.
Every check that depends on the date passes one in. Pure stdlib; the same file runs in both agents' test folders.

Run from the agent folder:  python3 -m unittest discover -s tests -v
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import agent  # noqa: E402

DAY = "2026-12-31"
JSC = "/System/Library/Frameworks/JavaScriptCore.framework/Versions/Current/Helpers/jsc"


def findings(inv=None, exposure=None, catalog=None, today=DAY):
    return {f["key"]: f for f in agent.pqc_findings(inv or {}, exposure, catalog=catalog, today=today)}


def cert(name, alg, not_after, bits=None, curve=None, **kw):
    return dict({"label": name, "key_alg": alg, "key_bits": bits, "curve": curve, "not_after": not_after}, **kw)


class Schedule(unittest.TestCase):
    def test_the_catalog_has_the_new_dates(self):
        dates = {d["id"]: d["date"] for d in agent.PQC_CATALOG["deadlines"]}
        self.assertEqual({k: dates[k] for k in ("nist-legacy", "nist-small-curves", "nist-deprecated",
                                                "nist-disallowed", "ncsc-priority")},
                         {"nist-legacy": "2026-12-30", "nist-small-curves": "2027-12-31",
                          "nist-deprecated": "2028-12-31", "nist-disallowed": "2032-12-31",
                          "ncsc-priority": "2031-01-01"})

    def test_every_algorithm_lands_in_its_group(self):
        want = {
            "legacy": ["DSA", "ssh-dss", ("RSA", 1024), "rsa-1024", "P-192", "ecp192", "modp1024", "modp1536",
                       "K-163", "B-163", "sha1WithRSAEncryption", "ecdsa-with-SHA1",
                       "modp1024s160", "modp2048s224", "modp2048s256", "diffie-hellman-group1-sha1"],
            "early-curve": ["P-256", "nistp256", "ecdsa-sha2-nistp256", "sk-ecdsa-sha2-nistp256@openssh.com",
                            "secp256r1", "ecp256", "ecp224", "Ed25519", "ssh-ed25519",
                            "sk-ssh-ed25519@openssh.com", "ssh-ed25519-cert-v01@openssh.com",
                            "ecdh-sha2-nistp256", "K-233", "sect233r1", "B-283", ("EC", 233, "K-233"), "prime256v1"],
            "binary-curve": ["K-409", "B-409", "K-571", "sect571r1", ("EC", 409, "B-409"), "EC K-409"],
            "unlisted": ["X25519", "X448", "curve25519-sha256", "ecp384bp", "brainpoolP384r1", "secp256k1", "secp160r1",
                         "EC", "EC unknown curve", "EC 1.2.3.4", ("EC", None, "1.2.3.4"), "sect239k1", "sect163r1"],
            "classical": ["RSA", ("RSA", 2048), "ssh-rsa", "P-384", "P-521", "ecdsa-sha2-nistp384", "secp384r1",
                          "ecp384", "ecp521", "Ed448", "modp2048", "modp3072", "ffdhe3072",
                          "diffie-hellman-group14-sha256", "diffie-hellman-group16-sha512",
                          "diffie-hellman-group-exchange-sha256"],
            "pq": ["ML-KEM-768", "mlkem768", "X25519MLKEM768", "mlkem768x25519-sha256", "ML-DSA-65",
                   "ssh-mldsa44-ed25519", "ssh-mldsa87-p384", "ssh-mldsa87-p384-cert", "SLH-DSA"],
            "pq-unapproved": ["sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com", "X25519Kyber768Draft00"],
            None: ["", None, "1.2.840.113549.1.1.1", "AES-256-GCM", "sha256", "none"]}
        for group, names in want.items():
            for n in names:
                a = n if isinstance(n, tuple) else (n,)
                self.assertEqual(agent.pqc_nist_group(*a), group, n)

    def test_the_status_changes_the_day_after_each_date(self):
        def st(group, day):
            return agent.pqc_nist_status(group, None, day)
        self.assertEqual(st("early-curve", "2027-12-31"),
                         {"status": "deprecated", "next": "disallowed", "date": "2027-12-31", "id": "nist-small-curves"})
        self.assertEqual(st("early-curve", "2028-01-01"), {"status": "disallowed"})
        self.assertEqual(st("classical", "2028-12-31")["status"], "acceptable")
        self.assertEqual(st("classical", "2029-01-01"),
                         {"status": "deprecated", "next": "disallowed", "date": "2032-12-31", "id": "nist-disallowed"})
        for day in (DAY, "2029-01-01", "2032-12-31"):
            self.assertEqual(st("binary-curve", day)["status"], "deprecated")
        self.assertEqual(st("binary-curve", "2033-01-01"), {"status": "disallowed"})
        self.assertEqual(st("unlisted", DAY), {})
        self.assertEqual(st("classical", "2033-01-01"), {"status": "disallowed"})
        self.assertEqual(st("legacy", DAY), {"status": "disallowed"})
        self.assertEqual(st(None, DAY), {})

    def test_an_older_catalog_file_still_gets_the_dates_it_lacks(self):
        old = {"deadlines": [{"id": "nist-deprecated", "date": "2030-12-31", "label": "x"}, {"id": "nist-legacy"},
                             "junk"]}
        self.assertEqual(agent._pqc_deadline(old, "nist-deprecated")["date"], "2028-12-31")   # replaced by NIST since
        self.assertEqual(agent._pqc_deadline(old, "nist-small-curves")["date"], "2027-12-31")
        self.assertEqual(agent._pqc_deadline(old, "nist-legacy")["date"], "2026-12-30")
        self.assertEqual(agent.pqc_cert_schedule(cert("a", "RSA", "2030-01-01", 2048), old, DAY)["past_date"], "2028-12-31")
        self.assertIsNone(agent._pqc_deadline(old, "nope"))


class Certificates(unittest.TestCase):
    def test_each_key_type_is_held_to_its_own_date(self):
        f = findings({"certificates": [
            cert("p256", "EC", "2029-06-01", 256, "P-256"), cert("web", "EC", "2029-06-01", 256, "P-256", exposed=True),
            cert("p384", "EC", "2028-12-31", 384, "P-384"), cert("rsa", "RSA", "2029-01-01", 3072),
            cert("dsa", "DSA", "2027-06-01", 2048), cert("small", "RSA", "2027-06-01", 1024),
            cert("expired", "DSA", "2026-12-30", 1024), cert("pq", "ML-DSA-65", "2040-01-01"),
            cert("odd", "1.2.3.4", "2040-01-01")]})
        self.assertEqual({k: v["severity"] for k, v in f.items()},
                         {"cert:p256:2029-06-01": "low", "cert:web:2029-06-01": "medium", "cert:rsa:2029-01-01": "low",
                          "cert:dsa:2027-06-01": "medium", "cert:small:2027-06-01": "medium"})
        self.assertIn("valid past 2027", f["cert:p256:2029-06-01"]["title"])
        self.assertIn("P-384", f["cert:p256:2029-06-01"]["remediation"])
        self.assertIn("valid past 2028", f["cert:rsa:2029-01-01"]["title"])
        self.assertEqual(f["cert:dsa:2027-06-01"]["deadline"]["id"], "nist-legacy")

    def test_the_smallest_curves_are_known_by_name(self):
        self.assertEqual([agent.PQC_CURVE_OIDS[o] for o in ("1.2.840.10045.3.1.1", "1.3.132.0.33")],
                         [("P-192", 192), ("P-224", 224)])
        self.assertIn("cert:o:2027-06-01", findings({"certificates": [cert("o", "EC", "2027-06-01", 192, "P-192")]}))

    def test_early_curves_that_expire_in_time_are_one_note(self):
        f = findings({"certificates": [cert("c%d" % i, "EC", "2027-06-01", 256, "P-256") for i in range(12)]})
        self.assertEqual(list(f), ["cert-curves"])
        self.assertEqual((f["cert-curves"]["severity"], len(f["cert-curves"]["evidence"]["items"])), ("info", 12))
        self.assertIn("(+4 more)", f["cert-curves"]["detail"])


class Ssh(unittest.TestCase):
    def test_key_types_become_findings_but_known_hosts_do_not(self):
        f = findings({"ssh": {"keys": {"host_keys": {"ssh-ed25519": 1, "ecdsa-sha2-nistp256": 1, "ssh-rsa": 1},
                                       "authorized_keys": {"ssh-dss": 2, "ssh-mldsa44-ed25519": 1},
                                       "user_keys": {"ecdsa-sha2-nistp384": 1},
                                       "known_hosts": {"ssh-ed25519": 40, "ssh-dss": 3}}}})
        self.assertEqual(set(f), {"ssh-keys-dsa", "ssh-keys-curves"})
        self.assertEqual(f["ssh-keys-dsa"]["severity"], "medium")
        self.assertEqual(f["ssh-keys-dsa"]["evidence"]["keys"], ["ssh-dss in authorized_keys: 2"])
        self.assertEqual(f["ssh-keys-curves"]["severity"], "low")
        self.assertEqual(f["ssh-keys-curves"]["evidence"]["keys"], ["ecdsa-sha2-nistp256 in host keys: 1",
                                                        "ssh-ed25519 in host keys: 1"])
        self.assertIn("ssh-keygen -t mldsa44-ed25519", f["ssh-keys-curves"]["remediation"])

    def test_post_quantum_keys_are_counted_and_watched(self):
        line = "ssh-mldsa44-ed25519 AAAAE3NzaC1tbGRzYTQ0LWVkMjU1MTk a@b"
        self.assertEqual(agent.pqc_ssh_key_types(line + "\nssh-ed25519 AAAAC3Nz x\n"),
                         {"ssh-mldsa44-ed25519": 1, "ssh-ed25519": 1})
        k = agent.parse_authorized_keys('from="10.0.0.1" ' + line)
        self.assertEqual([(x["type"], x["comment"], x["options"]) for x in k],
                         [("ssh-mldsa44-ed25519", "a@b", 'from="10.0.0.1"')])

    def test_default_order_follows_the_version(self):
        first = {v: agent.pqc_ssh_default_kex(v)[0] for v in ("8.9", "9.0", "9.9", "10.0", "10.7")}
        self.assertEqual(first["9.0"], "sntrup761x25519-sha512@openssh.com")
        self.assertEqual(first["9.9"], "sntrup761x25519-sha512")          # ML-KEM was added behind NTRU Prime
        self.assertEqual(first["10.0"], "mlkem768x25519-sha256")
        self.assertFalse(first["8.9"].startswith(("sntrup", "mlkem")))
        k = agent.pqc_ssh_default_kex("10.7")
        self.assertLess(k.index("ecdh-sha2-nistp384"), k.index("curve25519-sha256"))
        self.assertEqual(sorted(k), sorted(agent.pqc_ssh_default_kex("10.6")))

    def test_disallowed_groups_in_the_ssh_settings(self):
        kex = ["mlkem768x25519-sha256", "curve25519-sha256", "diffie-hellman-group1-sha1"]
        f = findings({"ssh": {"client": {"kex": kex, "verdict": "pq", "family": "mlkem", "source": "/etc/ssh/x"},
                              "server": {"kex": kex[:2], "verdict": "pq", "family": "mlkem"}}})
        self.assertEqual(list(f), ["ssh-dh:client"])
        self.assertEqual((f["ssh-dh:client"]["severity"], f["ssh-dh:client"]["evidence"]["kex"]), ("medium", kex[2:]))

    def test_ntru_prime_is_protected_but_said_to_be_unapproved(self):
        rows = [{"dest": "git.example", "port": 22, "kind": "ssh", "outcome": "protected", "nist_approved": False},
                {"dest": "b.example", "port": 22, "kind": "ssh", "outcome": "protected"}]
        f = findings({"ssh": {"client": {"kex": [], "verdict": "pq", "family": "sntrup"}}}, {"rows": rows})
        self.assertEqual((f["pq-unapproved"]["severity"], f["pq-unapproved"]["evidence"]["destinations"]),
                         ("info", ["git.example:22"]))
        self.assertNotIn("pq-unapproved", findings({"ssh": {"client": {"verdict": "pq", "family": "mlkem"}}},
                                                   {"rows": rows[1:]}))


class Vpn(unittest.TestCase):
    def test_old_groups_are_named_even_beside_ml_kem(self):
        r = agent.pqc_ike_proposals_row("office", "/etc/x", ["aes256-sha256-modp2048s256-ke1_mlkem768!",
                                                              "aes128-sha1-modp1024,aes256-sha384-ecp384"])
        self.assertEqual(r["legacy_groups"], ["modp2048s256", "modp1024"])
        self.assertEqual(r["groups"], ["modp2048s256", "mlkem768", "modp1024", "ecp384"])
        f = findings({"vpn": [r]})["vpn-dh:office"]
        self.assertEqual((f["severity"], f["deadline"]["id"]), ("medium", "nist-legacy"))
        self.assertIn("modp2048s256 (IKE group 24)", f["detail"])

    def test_current_groups_raise_nothing_about_old_ones(self):
        r = agent.pqc_ike_proposals_row("office", "/etc/x", ["aes256-sha384-ecp384-modp3072"])
        self.assertEqual(r["legacy_groups"], [])
        self.assertNotIn("vpn-dh:office", findings({"vpn": [r]}))


class Order(unittest.TestCase):
    def test_same_severity_sorts_by_date(self):
        f = agent.pqc_findings({"certificates": [cert("a", "EC", "2030-01-01", 256, "P-256", exposed=True),
                                                 cert("z", "DSA", "2030-01-01", 1024)]}, None, today=DAY)
        self.assertEqual([x["deadline"]["id"] for x in f], ["nist-legacy", "nist-small-curves"])

    def test_a_key_exchange_is_held_to_the_date_of_its_group(self):
        def of(group):
            inv = {"listeners": [{"service": "tls", "port": 443, "verdict": "classical", "exposed": True,
                                  "group": group}]}
            return findings(inv)["listener:tls:443"]["deadline"]["id"]
        self.assertEqual([of(g) for g in ("X25519", "secp256r1", "secp384r1", None)],
                         ["scouter-curves", "nist-small-curves", "nist-deprecated", "nist-deprecated"])


    def test_each_finding_about_key_exchange_uses_its_own_group(self):
        f = findings({"ssh": {"client": {"kex": ["ecdh-sha2-nistp256"], "verdict": "classical"}},
                      "vpn": [agent.pqc_ike_proposals_row("mixed", "/x", ["aes256-modp1024-modp3072"]),
                              {"name": "wg", "kind": "wireguard", "status": "classical"}]},
                     {"rows": [{"dest": "g", "port": 22, "kind": "ssh", "outcome": "harvestable",
                                "negotiated": "curve25519-sha256"},
                               {"dest": "h", "port": 22, "kind": "ssh", "outcome": "harvestable",
                                "negotiated": "ecdh-sha2-nistp384"}]})
        got = {k: v["deadline"]["id"] for k, v in f.items() if v["deadline"]}
        ids = {k: [d for x, d in sorted(got.items()) if k in x and not x.startswith("vpn-dh")]
               for k in ("ssh-client", "wg", "mixed", "g:22", "h:22")}
        self.assertEqual(ids, {"ssh-client": ["nist-small-curves"], "wg": ["scouter-curves"],
                               "mixed": ["nist-deprecated"],        # its old group has a finding of its own
                               "g:22": ["scouter-curves"], "h:22": ["nist-deprecated"]}, got)


class Traffic(unittest.TestCase):
    def test_unapproved_methods_are_counted_apart(self):
        rows = [{"raddr": "203.0.113.%d" % i, "rport": "22", "proto": "TCP", "exe": "/usr/bin/ssh", "proc_name": "ssh",
                 "public": 0, "times_seen": 1, "last_seen": 1, "pid": 1} for i in (5, 6)]
        kex = {"203.0.113.5": ["sntrup761x25519-sha512"], "203.0.113.6": ["mlkem768x25519-sha256"]}

        def probe(proto, ip, port, sni=None):
            return dict(agent.pqc_ssh_verdict(kex[ip]), kex=kex[ip])

        client = {"name": "OpenSSH", "stack": "openssh", "status": "pq", "confidence": "high",
                  "kex": ["mlkem768x25519-sha256", "sntrup761x25519-sha512"]}
        e = agent.pqc_build_exposure(rows, {}, probe, client_fn=lambda exe, pid: dict(client))
        got = {r["ip"]: (r["outcome"], r.get("nist_approved")) for r in e["rows"]}
        self.assertEqual(got, {"203.0.113.5": ("protected", False), "203.0.113.6": ("protected", None)})
        self.assertEqual((e["counts"], e["protected_unapproved"]), ({"protected": 2}, 1))
        self.assertIn("(1 with a method NIST hasn't approved)", e["headline"])

    def test_a_client_that_puts_ntru_prime_first_is_said_to_use_it(self):
        v = agent.pqc_ssh_client_verdict(["sntrup761x25519-sha512", "mlkem768x25519-sha256", "curve25519-sha256"])
        self.assertEqual((v["verdict"], v["family"], v["group"]), ("pq", "sntrup", "sntrup761x25519-sha512"))
        self.assertIn("mlkem768", v["note"])

    def test_the_inventory_judges_certificates_by_the_catalog_in_use(self):
        def plat(procs, catalog=None):
            return {"certificates": [cert("a", "RSA", "2031-01-01", 2048)], "ssh_homes": []}
        cat = dict(agent.PQC_CATALOG, deadlines=[{"id": "nist-deprecated", "date": "2035-12-31", "label": "later"}])
        with mock.patch.object(agent, "pqc_ssh_inventory", return_value=None):
            past = [agent.pqc_collect_inventory({}, {}, platform=plat, run_cmd=lambda *a, **k: None, catalog=c)[
                "certificates"][0]["past_deprecation"] for c in (None, cat)]
        self.assertEqual(past, [True, True])            # a later local date hides nothing


class Cbom(unittest.TestCase):
    def test_vpn_groups_and_nist_status(self):
        r = agent.pqc_ike_proposals_row("office", "/etc/x", ["aes256-modp2048s256-modp1024s160-ecp256-ecp384bp-mlkem768"])
        c = cert("api", "RSA", "2031-01-01", 2048, sha256="ab" * 32, subject="api", issuer="ca", not_before="2026-01-01",
                 sig_alg="sha256WithRSAEncryption")
        bom = agent.pqc_cbom({"vpn": [r], "certificates": [c]}, None, agent.PQC_CATALOG, host="h", now=1798675200)
        got = {x["name"]: {p["name"].split(":")[-1]: p["value"] for p in x.get("properties") or []}
               for x in bom["components"] if x["bom-ref"].startswith("crypto/algorithm/")}
        for g in ("modp2048s256", "modp1024s160"):
            self.assertEqual(got[g], {"nist-status": "disallowed"}, sorted(got))      # later use is said of signatures only
        self.assertEqual(got["ecp256"], {"nist-status": "deprecated", "nist-change": "disallowed after 2027-12-31"})
        self.assertEqual(got["ecp384bp"], {"planning-date": "2027-12-31", "planning-source": "scouter"})
        self.assertEqual(got["ML-KEM-768"], {"nist-status": "approved"})
        self.assertNotIn("nist-status", got["sha256WithRSAEncryption"])       # the signer's key size isn't known


class ConsoleText(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(os.path.join(os.path.dirname(HERE), "index.html"), encoding="utf-8") as f:
            cls.page = f.read()

    def js(self, code):
        engine = JSC if os.path.exists(JSC) else shutil.which("node")
        if not engine:
            self.skipTest("no JavaScript engine")
        names = ("pqcChip", "pqcKexChip", "pqcNist")
        fns = [re.search(r"^function %s\(.*$" % n, self.page, re.M).group(0) for n in names]
        fns += re.findall(r"^(?:const|let|var) PQC_(?:COL|LBL) ?=.*?\};$", self.page, re.S | re.M)
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "t.js")
            with open(p, "w", encoding="utf-8") as f:
                f.write("var aiChip=(t,c)=>'['+t+']';\n%s\nvar out=JSON.stringify(%s);"
                        "(typeof print==='function'?print:console.log)(out);" % ("\n".join(fns), code))
            r = subprocess.run([engine, p], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        return json.loads(r.stdout)

    def test_the_unapproved_method_is_labeled(self):
        out = self.js("[{verdict:'pq',family:'sntrup'},{verdict:'pq',group:'sntrup761x25519-sha512'},"
                      "{verdict:'pq',family:'mlkem'},{verdict:'classical',family:'sntrup'},null].map(pqcKexChip)")
        self.assertEqual(["not NIST-approved" in x for x in out], [True, True, False, False, False])

    def test_the_old_dates_are_gone(self):
        self.assertNotIn("after 2030", self.page)
        self.assertNotIn("past 2030", self.page)
        self.assertEqual(self.js("['disallowed','deprecated','acceptable',null].map(pqcNist)"),
                         [" [NIST: disallowed]", " [NIST: deprecated]", "", ""])


if __name__ == "__main__":
    unittest.main()
