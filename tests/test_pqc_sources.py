#!/usr/bin/env python3
"""Whose word a quantum-readiness answer rests on: OpenSSH's exact method names by version, role and build; NIST's
own dates apart from Scouter's planning date and a host's local targets; advice that fits the day it is given; and
certificates signed with SHA-1. Pure stdlib; the same file runs in both agents' test folders.

Run from the agent folder:  python3 -m unittest discover -s tests -v
"""
import hashlib
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import agent  # noqa: E402

DAY = "2026-12-31"
OLD, NEW, MLKEM = "sntrup761x25519-sha512@openssh.com", "sntrup761x25519-sha512", "mlkem768x25519-sha256"
CURVES = ["curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384",
          "ecdh-sha2-nistp521"]
FINITE = ["diffie-hellman-group-exchange-sha256", "diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512",
          "diffie-hellman-group14-sha256"]
LATE = ["ecdh-sha2-nistp384", "ecdh-sha2-nistp521", "curve25519-sha256", "curve25519-sha256@libssh.org",
        "ecdh-sha2-nistp256"]


def findings(inv=None, exposure=None, catalog=None, today=DAY):
    return {f["key"]: f for f in agent.pqc_findings(inv or {}, exposure, catalog=catalog, today=today)}


def cert(name, alg, not_after, bits=None, curve=None, **kw):
    return dict({"label": name, "key_alg": alg, "key_bits": bits, "curve": curve, "not_after": not_after}, **kw)


# ---------------------------------------------------------------------------------------------- OpenSSH
class SshNames(unittest.TestCase):
    """KEX_CLIENT and KEX_SERVER of each release's myproposal.h, name by name."""
    def test_the_lists_are_upstreams(self):
        want = {("8.4", "client"): CURVES + FINITE, ("8.9", "client"): CURVES + [OLD] + FINITE,
                ("10.0", "client"): [MLKEM, NEW, OLD] + CURVES + FINITE, ("10.0", "server"): [MLKEM, NEW, OLD] + CURVES,
                ("10.7p2", "client"): [MLKEM, NEW, OLD] + LATE + FINITE, ("10.7p2", "server"): [MLKEM, NEW, OLD] + LATE}
        for v in ("9.0", "9.6p1", "9.8p1"):
            want[(v, "client")] = want[(v, "server")] = [OLD] + CURVES + FINITE
        for side in ("client", "server"):
            want[("9.9p2", side)] = [NEW, OLD, MLKEM] + CURVES + FINITE
        for (v, side), kex in want.items():
            self.assertEqual(agent.pqc_ssh_default_kex(v, side), kex, (v, side))

    def test_a_build_that_leaves_methods_out(self):
        self.assertEqual(agent.pqc_ssh_default_kex("10.0", supported=CURVES + [OLD])[:2], [OLD, CURVES[0]])
        self.assertTrue(agent.pqc_ssh_absent(NEW, "9.6"))
        self.assertFalse(agent.pqc_ssh_absent(OLD, "9.6"))
        self.assertTrue(agent.pqc_ssh_absent(MLKEM, "10.0", CURVES))
        self.assertFalse(agent.pqc_ssh_absent(NEW, "9.6", CURVES + [NEW]))


class SshVerdicts(unittest.TestCase):
    """What a connection is said to have negotiated, from the `ssh` programs on the host."""
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = os.path.realpath(t.name)
        self.etc, self.home = os.path.join(self.d, "etc"), os.path.join(self.d, "home")
        os.makedirs(self.etc)
        os.makedirs(os.path.join(self.home, ".ssh"))
        self.ssh = self.binary("ssh")

    def binary(self, name):
        p = os.path.join(self.d, name)
        with open(p, "w") as f:
            f.write(name)
        return p

    def inventory(self, version, supported, config=None, sshd=None):
        for name, text in (("ssh_config", config), ("sshd_config", sshd)):
            if text is not None:
                with open(os.path.join(self.etc, name), "w") as f:
                    f.write(text)

        def run(cmd, timeout=0):
            if cmd[1:] == ["-V"]:
                return 0, "", "OpenSSH_%s, OpenSSL 3.0.13 30 Jan 2024\n" % version
            return (0, "\n".join(supported), "") if supported else (1, "", "unknown option")
        with mock.patch.object(agent.shutil, "which", return_value=self.ssh):
            return agent.pqc_ssh_inventory([self.home], run_cmd=run, euid=501, etc=self.etc, display=False)

    def outcome(self, inv, server, exe=None, version=None, cmdline="ssh host"):
        inv = agent.pqc_ssh_inv_for_exe(inv, version or inv["version"]["openssh"], lambda default:
                                        agent.pqc_ssh_client_policy([self.home], default, self.etc), exe or self.ssh)
        res = {"name": "OpenSSH", "stack": "openssh", "status": "pq-default", "confidence": "high", "kex": []}
        cli = agent.pqc_ssh_client_refine(res, inv, user="u", cmdline=cmdline, home_of=lambda u: self.home)
        srv = dict(agent.pqc_ssh_verdict(server), kex=server)
        out = agent.pqc_outcome({"kind": "ssh"}, srv, cli)
        return out["outcome"], out["confidence"], out.get("negotiated"), out["note"]

    def test_each_spelling_against_9_6_and_9_9(self):
        had = {"9.6p1": CURVES + FINITE + [OLD], "9.9p2": CURVES + FINITE + [OLD, NEW, MLKEM]}
        want = {("9.6p1", OLD): ("protected", "verified", OLD), ("9.6p1", NEW): ("harvestable", "verified", CURVES[0]),
                ("9.6p1", MLKEM): ("harvestable", "verified", CURVES[0]), ("9.9p2", OLD): ("protected", "verified", OLD),
                ("9.9p2", NEW): ("protected", "verified", NEW), ("9.9p2", MLKEM): ("protected", "verified", MLKEM)}
        for (v, peer), exp in want.items():
            for asked in (True, False):                     # with the program's own list, and with the version alone
                got = self.outcome(self.inventory(v, had[v] if asked else None), [peer] + CURVES)
                if not asked and exp[0] == "protected":     # nothing confirmed that this build has it
                    self.assertEqual(got[:3], (exp[0], "expected", exp[2]), (v, peer))
                    self.assertIn("couldn't be checked", got[3])
                else:
                    self.assertEqual(got[:3], exp, (v, peer, asked))

    def test_a_reduced_build_is_judged_by_what_it_has(self):
        inv = self.inventory("10.2p1", CURVES + FINITE)
        self.assertEqual(self.outcome(inv, [MLKEM, NEW, OLD] + CURVES)[:3], ("harvestable", "verified", CURVES[0]))
        self.assertEqual((inv["client"]["verdict"], inv["supported_pq"]), ("classical", []))
        self.assertIn("leaves out", inv["build_note"])

    def test_another_program_of_the_same_version_isnt_vouched_for(self):
        inv = self.inventory("10.2p1", CURVES + FINITE + [OLD, NEW, MLKEM])
        self.assertEqual(self.outcome(inv, [MLKEM] + CURVES)[:2], ("protected", "verified"))
        other = self.outcome(inv, [MLKEM] + CURVES, exe=self.binary("other-ssh"))
        self.assertEqual(other[:3], ("protected", "expected", MLKEM))
        self.assertIn("couldn't be checked", other[3])
        # …but a classical answer from a server without one doesn't depend on it
        self.assertEqual(self.outcome(inv, CURVES, exe=self.binary("third-ssh"))[:2], ("harvestable", "verified"))

    def test_a_reduced_list_isnt_lent_to_another_program(self):
        inv = self.inventory("10.2p1", CURVES + FINITE)
        self.assertEqual(self.outcome(inv, [MLKEM] + CURVES, exe=self.binary("other-ssh"))[:3],
                         ("protected", "expected", MLKEM))

    def test_a_patched_build_keeps_the_doubt_visible(self):
        inv = self.inventory("9.6p1", CURVES + FINITE + [OLD, MLKEM])
        out = self.outcome(inv, [OLD] + CURVES)
        self.assertEqual(out[:2], ("protected", "expected"))
        self.assertIn("defaults may differ", out[3])

    def test_settings_that_name_what_the_program_doesnt_have(self):
        inv = self.inventory("9.6p1", CURVES + FINITE + [OLD], config="KexAlgorithms ^%s\n" % MLKEM)
        self.assertIn("refuses to run", inv["client"]["invalid"])
        self.assertEqual(self.outcome(inv, [MLKEM] + CURVES)[0], "unknown")
        # by version alone it is a doubt, and never the answer
        out = self.outcome(self.inventory("9.6p1", None, config="KexAlgorithms ^%s\n" % MLKEM), [MLKEM] + CURVES)
        self.assertEqual(out[:3], ("harvestable", "expected", CURVES[0]))
        self.assertIn("doesn't have", out[3])
        # and on the command line
        inv = self.inventory("9.6p1", CURVES + FINITE + [OLD], config="")
        out = self.outcome(inv, [MLKEM] + CURVES, cmdline="ssh -o KexAlgorithms=^%s host" % MLKEM)
        self.assertEqual(out[:3], ("harvestable", "expected", CURVES[0]))

    def test_the_server_falls_back_to_the_servers_list(self):
        inv = self.inventory("10.2p1", CURVES + FINITE + [OLD, NEW, MLKEM], sshd="Port 22\n")
        self.assertEqual(inv["server"]["kex"], [MLKEM, NEW, OLD] + CURVES)
        self.assertEqual(inv["client"]["kex"], [MLKEM, NEW, OLD] + CURVES + FINITE)
        old = self.inventory("10.2p1", CURVES + FINITE, sshd="Port 22\n")["server"]
        self.assertEqual((old["verdict"], old["confidence"]), ("classical", "low"))
        self.assertIn("taken not to either", old["incomplete"][0])


# ---------------------------------------------------------------------------------------------- whose dates
class Sources(unittest.TestCase):
    INV = {"certificates": [cert("p256", "EC", "2034-01-01", 256, "P-256"), cert("p384", "EC", "2034-01-01", 384, "P-384"),
                            cert("b409", "EC", "2034-01-01", 409, "B-409"), cert("x", "X25519", "2034-01-01", 256),
                            cert("bp", "EC", "2034-01-01", 384, "brainpoolP384r1"), cert("odd", "EC", "2034-01-01")]}
    NIST = {"p256": ("deprecated", "disallowed after 2027-12-31"), "p384": ("acceptable", "deprecated after 2028-12-31"),
            "b409": ("deprecated", "disallowed after 2032-12-31"), "x": (None, None), "bp": (None, None),
            "odd": (None, None)}

    def test_nist_is_quoted_only_where_it_speaks(self):
        rows = [dict(c, sha256="%02d" % i * 32, subject=c["label"]) for i, c in enumerate(self.INV["certificates"])]
        bom = agent.pqc_cbom({"certificates": rows}, None, None, host="h", now=1798675200)
        algs = {c["bom-ref"]: {p["name"].split(":")[-1]: p["value"] for p in c.get("properties") or []}
                for c in bom["components"]}
        refs = {c["name"][14:]: c["cryptoProperties"]["relatedCryptoMaterialProperties"]["algorithmRef"]
                for c in bom["components"] if c["name"].startswith("Public key of ")}
        f = findings({"certificates": rows})
        for name, (status, change) in self.NIST.items():
            got = algs[refs[name]]
            self.assertEqual((got.get("nist-status"), got.get("nist-change")), (status, change), name)
            sch = agent.pqc_cert_schedule([c for c in rows if c["label"] == name][0], None, DAY)
            self.assertEqual((sch["nist_status"], sch["past_source"]), (status, "published" if status else "scouter"), name)
            say = f["cert:%s:2034-01-01" % name]
            self.assertEqual("That date is Scouter's own" in say["detail"], status is None, name)
            self.assertEqual("couldn't be read" in say["detail"], name == "odd", name)
            self.assertEqual(say["deadline"]["source"], "published" if status else "scouter", name)
            if status is None:
                self.assertEqual((got["planning-date"], got["planning-source"]), ("2027-12-31", "scouter"))
                self.assertNotIn("NIST has deprecated", say["detail"])

    def test_each_curve_keeps_its_name(self):
        names = {"1.3.132.0.36": ("K-409", 409), "1.3.132.0.37": ("B-409", 409), "1.3.132.0.38": ("K-571", 571),
                 "1.3.132.0.39": ("B-571", 571), "1.3.132.0.27": ("B-233", 233), "1.3.132.0.16": ("K-283", 283),
                 "1.3.36.3.3.2.8.1.1.7": ("brainpoolP256r1", 256), "1.3.36.3.3.2.8.1.1.11": ("brainpoolP384r1", 384),
                 "1.3.36.3.3.2.8.1.1.14": ("brainpoolP512t1", 512)}
        for oid, want in names.items():
            c = agent.pqc_cert_summary(x509(curve=oid))
            self.assertEqual((c["curve"], c["key_bits"]), want)
        c = agent.pqc_cert_summary(x509(curve="1.2.3.4"))
        self.assertEqual((c["curve"], c["key_bits"], c["nist_group"], c["nist_status"]), ("1.2.3.4", None, "unlisted", None))

    def test_larger_binary_curves_outlive_2027(self):
        f = findings({"certificates": [cert("b", "EC", "2031-01-01", 409, "B-409"), cert("p", "EC", "2027-01-01", 256, "P-256"),
                                       cert("x", "X25519", "2027-01-01")]})
        self.assertEqual(sorted(f), ["cert-curves", "cert-curves-unlisted"])
        self.assertEqual(len(f["cert-curves"]["evidence"]["items"]), 2)
        self.assertEqual(f["cert-curves-unlisted"]["deadline"]["source"], "scouter")
        self.assertNotIn("deprecated", f["cert-curves-unlisted"]["title"])


class Catalogs(unittest.TestCase):
    RSA = {"certificates": [cert("rsa", "RSA", "2029-06-01", 2048, sha256="ab" * 32, subject="rsa")]}
    STACK = {"stack": "openssl", "min": "3.0", "status": "pq-default", "note": "patched here"}

    def load(self, cat):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "pqc-catalog.json")
            with open(p, "w", encoding="utf-8") as f:
                json.dump(cat, f)
            return agent.pqc_load_catalog(p)

    def everywhere(self, cat):
        """{id: (date, source)} as the API (which both pages draw), the findings and the CBOM have it."""
        col = agent.PQCCollector(None)
        col.catalog = cat
        api = {d["id"]: (d["date"], d.get("source") or "published") for d in col.detail()["catalog"]["deadlines"]}
        bom = agent.pqc_cbom(self.RSA, None, cat, host="h", now=1798675200)
        said = [p["value"] for p in bom["metadata"]["properties"] if p["name"] == "scouter:pqc:deadline"]
        self.assertEqual(said, ["%s=%s (%s)" % (k, v[0], v[1]) for k, v in api.items()])
        self.assertIn({"name": "scouter:pqc:deadline-count", "value": str(len(said))}, bom["metadata"]["properties"])
        alg = [c for c in bom["components"] if c["name"] == "RSA-2048"][0]
        self.assertIn({"name": "scouter:pqc:nist-change", "value": "deprecated after 2028-12-31"}, alg["properties"])
        return api, findings(self.RSA, catalog=cat).get("cert:rsa:2029-06-01"), col.detail()["catalog"]["notes"]

    def test_stacks_only_partial_and_old_files_get_the_published_dates(self):
        built = {d["id"]: (d["date"], d.get("source") or "published") for d in agent.PQC_CATALOG["deadlines"]}
        old = [{"id": "nist-deprecated", "date": "2030-12-31", "label": "old"},
               {"id": "nist-disallowed", "date": "2035-12-31", "label": "old"}]
        for cat, notes in (({"stacks": [self.STACK]}, 0), ({"stacks": [], "deadlines": old[:1]}, 1),
                           ({"deadlines": [{"id": "nist-legacy"}, "junk", {"id": "x", "date": "2031-02-30"}]}, 1),
                           ({"version": "2026-12-05", "stacks": [self.STACK], "deadlines": old}, 3)):
            api, f, said = self.everywhere(self.load(cat))
            self.assertEqual(api, built, cat)
            self.assertEqual((f["deadline"]["date"], f["deadline"]["source"]), ("2028-12-31", "published"))
            self.assertEqual(len(said), notes, said)

    def test_a_local_target_stays_apart(self):
        cat = self.load({"version": "2027-02-01", "stacks": [], "deadlines": [
            {"id": "nist-deprecated", "date": "2027-06-30", "label": "deprecated by NIST"},
            {"id": "nist-disallowed", "date": "2034-01-01"}, {"id": "ours", "date": "2027-03-01", "label": "Our own"}]})
        api, f, said = self.everywhere(cat)
        self.assertEqual((api["nist-deprecated"], api["local:nist-deprecated"], api["local:nist-disallowed"], api["local:ours"]),
                         (("2028-12-31", "published"), ("2027-06-30", "local"), ("2034-01-01", "local"), ("2027-03-01", "local")))
        self.assertEqual({k: f["deadline"][k] for k in ("date", "source", "published")},
                         {"date": "2027-06-30", "source": "local", "published": "2028-12-31"})
        self.assertIn("2027-06-30 is this host's own target", f["detail"])
        self.assertNotIn("NIST", f["detail"])
        self.assertEqual(said, [])
        label = [d["label"] for d in cat["deadlines"] if d["id"] == "local:nist-deprecated"][0]
        self.assertTrue(label.startswith("Local target for: "))
        self.assertEqual(agent._pqc_deadline(cat, "nist-disallowed")["date"], "2032-12-31")     # a later one hides nothing

    def test_every_local_target_reaches_the_cbom_or_is_pointed_out(self):
        rows = [{"id": ("team-%02d-" % i).ljust(100, "x"), "date": "2027-04-01"} for i in range(250)]
        built = len(agent.PQC_CATALOG["deadlines"])
        for n, used, notes in ((1, 1, []), (50, 50, []), (51, 50, ["1 more were left out"]),
                               (250, 50, ["150 more were left out", "50 more weren't read"])):
            api, _, said = self.everywhere(self.load({"stacks": [], "deadlines": rows[:n]}))
            self.assertEqual((len(api), len(said)), (built + used, len(notes)), n)
            for text, want in zip(said, notes):
                self.assertIn(want, text)
        _, _, said = self.everywhere(self.load({"stacks": [], "deadlines": [dict(rows[0], id="y" * 101)]}))
        self.assertIn("an id over 100 characters", said[0])

    def test_a_long_list_keeps_whole_entries(self):
        names = ["host-%02d.%s.example" % (i, "a" * 200) for i in range(20)]
        bom = agent.pqc_cbom({"certificates": [dict(self.RSA["certificates"][0], dns_names=names)]}, None, None, host="h", now=1798675200)
        got = {p["name"]: p["value"] for c in bom["components"] if c["name"] == "rsa" for p in c["properties"]}
        kept = json.loads(got["scouter:dns-names"])
        self.assertEqual((kept, int(got["scouter:dns-names-left-out"])), (names[:len(kept)], 20 - len(kept)))
        self.assertTrue(5 < len(kept) < 20)

    def test_the_stacks_a_file_doesnt_cover_stay_known(self):
        cat = self.load({"stacks": [self.STACK, {"stack": 5}, {"stack": "x", "status": "classical", "min": "abc"}]})
        self.assertEqual(agent.pqc_classify_stack("openssl", "3.1", cat)["note"], "patched here")
        self.assertEqual(agent.pqc_classify_stack("go", "1.25", cat)["status"], "pq-default")
        self.assertEqual(agent.pqc_classify_stack("x", "1.0", cat)["status"], "unknown")

    def test_a_file_cant_say_it_was_checked_already(self):
        cat = self.load({"effective": True, "stacks": [], "deadlines": []})
        self.assertEqual(len(cat["deadlines"]), len(agent.PQC_CATALOG["deadlines"]))
        self.assertIs(agent.pqc_catalog(cat), cat)
        for odd in ([], "x", {"stacks": {}, "deadlines": 3}, {"deadlines": [[], None, {"id": [], "date": 5}]}):
            self.assertEqual(len(agent.pqc_catalog(odd)["deadlines"]), len(agent.PQC_CATALOG["deadlines"]))


# ---------------------------------------------------------------------------------------------- the day
class Advice(unittest.TestCase):
    INV = {"certificates": [cert("dsa", "DSA", "2099-01-01", 1024), cert("p256", "EC", "2099-01-01", 256, "P-256"),
                            cert("rsa", "RSA", "2099-01-01", 3072), cert("k571", "EC", "2099-01-01", 571, "K-571")],
           "ssh": {"keys": {"host_keys": {"ssh-ed25519": 1, "ssh-rsa": 1, "ssh-dss": 1}}},
           "vpn": [{"name": "v", "kind": "ipsec", "status": "classical", "groups": ["modp1024"],
                    "legacy_groups": ["modp1024"]}]}

    def test_the_advice_fits_the_day(self):
        until28, until32 = "NIST accepts through 2028", "NIST has deprecated and still allows through 2032"
        for day, until, sev, ssh in (
                ("2027-12-31", until28, {"p256": "low", "rsa": "low", "k571": "low"}, ["ssh-keys-curves:low"]),
                ("2028-01-01", until28, {"p256": "medium", "rsa": "low", "k571": "low"}, ["ssh-keys-curves:medium"]),
                ("2028-12-31", until28, {"p256": "medium", "rsa": "low", "k571": "low"}, ["ssh-keys-curves:medium"]),
                ("2029-01-01", until32, {"p256": "medium", "rsa": "low", "k571": "low"},
                 ["ssh-keys-classical:low", "ssh-keys-curves:medium"]),
                ("2032-12-31", until32, {"p256": "medium", "rsa": "low", "k571": "low"},
                 ["ssh-keys-classical:low", "ssh-keys-curves:medium"]),
                ("2033-01-01", None, {"p256": "medium", "rsa": "medium", "k571": "medium"},
                 ["ssh-keys-classical:medium", "ssh-keys-curves:medium"])):
            f = findings(self.INV, today=day)
            self.assertEqual({k: f["cert:%s:2099-01-01" % k]["severity"] for k in sev}, sev, day)
            self.assertEqual(sorted("%s:%s" % (k, v["severity"]) for k, v in f.items()
                                    if k.startswith("ssh-keys-c")), ssh, day)
            for k in ("cert:dsa:2099-01-01", "ssh-keys-dsa", "ssh-keys-curves", "vpn-dh:v"):
                text = f[k]["remediation"]
                if until:
                    self.assertIn(until, text, (day, k))
                else:
                    for gone in ("P-384", "RSA 3072", "ecdsa -b 384", "modp3072", "through 20"):
                        self.assertNotIn(gone, text, (day, k))
            everything = json.dumps(list(f.values()))
            for y in ("2027", "2028", "2032"):                   # no promise or warning about a date gone by
                if day > y + "-12-31":
                    for gone in ("through " + y, "after " + y, "valid past " + y):
                        self.assertNotIn(gone, json.dumps([[v["title"], v["detail"], v["remediation"]] for v in f.values()]),
                                         (day, gone))
            self.assertIn("cert:p256", everything)

    def test_disallowed_is_about_new_signatures(self):
        f = findings(self.INV, today="2033-01-01")["cert:rsa:2099-01-01"]
        self.assertIn("Old ones may still be checked", f["detail"])
        self.assertEqual(f["deadline"]["id"], "nist-disallowed")


# ---------------------------------------------------------------------------------------------- SHA-1
def der(tag, *parts):
    body = b"".join(parts)
    n = len(body)
    return bytes([tag]) + (bytes([n]) if n < 128 else bytes([0x82, n >> 8, n & 255])) + body


def oid(text):
    a = [int(x) for x in text.split(".")]
    out = bytes([a[0] * 40 + a[1]])
    for v in a[2:]:
        b = [v & 127]
        while v > 127:
            v >>= 7
            b.insert(0, (v & 127) | 128)
        out += bytes(b)
    return der(6, out)


def x509(curve="1.2.840.10045.3.1.7", sig=("1.2.840.10045.4.3.2",), subject="leaf", issuer="ca"):
    def name(cn):
        return der(0x30, der(0x31, der(0x30, oid("2.5.4.3"), der(0x0C, cn.encode()))))
    alg = der(0x30, oid(sig[0]), *sig[1:])
    tbs = der(0x30, der(2, b"\x01"), alg, name(issuer), der(0x30, der(0x17, b"260101000000Z"), der(0x17, b"270601000000Z")),
              name(subject), der(0x30, der(0x30, oid("1.2.840.10045.2.1"), oid(curve)), der(3, b"\0\4")))
    return der(0x30, tbs, alg, der(3, b"\0\0"))


PRIMES = ((1037, 1697), (1937, 2087))                       # two keys: each prime is 2^1023 + 2^1022 + this


def rsa_key(i):
    """(n, e, d) of a throwaway 2048-bit key. The primes are the first ones after a fixed number, so they are no secret."""
    p, q = (2 ** 1023 + 2 ** 1022 + x for x in PRIMES[i])
    return p * q, 65537, pow(65537, -1, (p - 1) * (q - 1))


def rsa_cert(key, signer, alg_oid, h, subject="ca"):
    def name(cn):
        return der(0x30, der(0x31, der(0x30, oid("2.5.4.3"), der(0x0C, cn.encode()))))

    def num(x):
        return der(2, x.to_bytes(x.bit_length() // 8 + 1, "big"))
    alg = der(0x30, oid(alg_oid), der(5))
    tbs = der(0x30, der(2, b"\x01"), alg, name("ca"), der(0x30, der(0x17, b"260101000000Z"), der(0x17, b"270601000000Z")), name(subject),
              der(0x30, der(0x30, oid("1.2.840.113549.1.1.1"), der(5)), der(3, b"\0" + der(0x30, num(key[0]), num(key[1])))))
    hash_oid = {"md5": "1.2.840.113549.2.5", "sha1": "1.3.14.3.2.26", "sha256": "2.16.840.1.101.3.4.2.1", "sha512": "2.16.840.1.101.3.4.2.3"}[h]
    info = der(0x30, der(0x30, oid(hash_oid), der(5)), der(4, hashlib.new(h, tbs).digest()))
    size = (signer[0].bit_length() + 7) // 8
    made = pow(int.from_bytes(b"\0\1" + b"\xff" * (size - 3 - len(info)) + b"\0" + info, "big"), signer[2], signer[0])
    return der(0x30, tbs, alg, der(3, b"\0" + made.to_bytes(size, "big")))


class Sha1(unittest.TestCase):
    PSS = "1.2.840.113549.1.1.10"

    @staticmethod
    def params(hash_oid):
        return der(0x30, der(0xA0, der(0x30, oid(hash_oid))))

    def test_the_hash_is_read_from_the_certificate(self):
        for sig, want in ((("1.2.840.113549.1.1.5",), "SHA-1"), (("1.2.840.10045.4.1",), "SHA-1"),
                          (("1.2.840.10040.4.3",), "SHA-1"), (("1.2.840.113549.1.1.4",), "MD5"),
                          (("1.2.840.113549.1.1.11",), None), (("1.2.840.10045.4.3.2",), None),
                          ((self.PSS,), "SHA-1"), ((self.PSS, der(0x30)), "SHA-1"),
                          ((self.PSS, self.params("1.3.14.3.2.26")), "SHA-1"),
                          ((self.PSS, self.params("2.16.840.1.101.3.4.2.1")), None)):
            self.assertEqual(agent.pqc_cert_summary(x509(sig=sig))["sig_hash"], want, sig)

    def test_one_finding_for_all_of_them(self):
        rows = [agent.pqc_cert_summary(x509(sig=("1.2.840.10045.4.1",), subject=s)) for s in ("a", "b")]
        key = rsa_key(0)
        root = agent.pqc_cert_summary(rsa_cert(key, key, "1.2.840.113549.1.1.5", "sha1"))
        fine = agent.pqc_cert_summary(x509())
        f = findings({"certificates": rows + [root, fine]})["cert-sha1"]
        self.assertEqual((f["severity"], len(f["evidence"]["items"])), ("low", 2))     # a root's own isn't checked
        self.assertIn("2 certificates are signed with SHA-1", f["title"])
        self.assertIn("without a quantum computer", f["detail"])
        self.assertEqual(findings({"certificates": [dict(rows[0], exposed=True)]})["cert-sha1"]["severity"], "medium")
        self.assertNotIn("cert-sha1", findings({"certificates": [root, fine]}))
        self.assertNotIn("cert-sha1", findings({"certificates": rows}, today="2027-06-02"))         # expired

    def test_the_same_name_is_not_yet_a_self_signature(self):
        """Three certificates of one CA name: its root, one that its old key made for its new key, and one that can't be told."""
        old, new = rsa_key(0), rsa_key(1)
        for alg_oid, h in (("1.2.840.113549.1.1.5", "sha1"), ("1.2.840.113549.1.1.4", "md5"), ("1.2.840.113549.1.1.11", "sha256"),
                           ("1.2.840.113549.1.1.13", "sha512")):
            root, rolled = (agent.pqc_cert_summary(rsa_cert(k, old, alg_oid, h)) for k in (old, new))
            self.assertEqual((root["self_issued"], root["self_signed"], rolled["self_issued"], rolled["self_signed"]), (True, True, True, False), h)
        root, rolled = (agent.pqc_cert_summary(rsa_cert(k, old, "1.2.840.113549.1.1.5", "sha1")) for k in (old, new))
        other = agent.pqc_cert_summary(rsa_cert(old, old, "1.2.840.113549.1.1.5", "sha1", subject="leaf"))
        self.assertEqual((other["self_issued"], other["self_signed"]), (False, False))
        unsure = agent.pqc_cert_summary(x509(sig=("1.2.840.10045.4.1",), subject="ca", issuer="ca"))
        self.assertEqual((unsure["self_issued"], unsure["self_signed"]), (True, None))

        def found(*certs):
            return findings({"certificates": [dict(c, exposed=True) for c in certs]}).get("cert-sha1")
        self.assertIsNone(found(root))
        self.assertEqual((found(rolled)["severity"], found(root, rolled)["severity"], len(found(root, rolled)["evidence"]["items"])), ("medium", "medium", 1))
        self.assertNotIn("couldn't check", found(rolled)["detail"])
        self.assertEqual(found(unsure)["severity"], "low")
        self.assertIn("maybe by itself", found(unsure)["detail"])
        self.assertIn("couldn't check whether", found(unsure)["detail"])
        bom = agent.pqc_cbom({"certificates": [root, rolled, unsure, other]}, None, None, host="h", now=1798675200)
        got = [{p["name"][8:]: p["value"].lower() for p in c["properties"] if "self-" in p["name"]} for c in bom["components"]
               if c["bom-ref"].startswith("crypto/certificate/") and not c["bom-ref"].endswith("key")]
        self.assertEqual(got, [{"self-issued": "true", "self-signed": "true"}, {"self-issued": "true"}, {"self-issued": "true", "self-signed": "unknown"}, {}])

    def test_a_damaged_or_odd_signature_is_not_taken_for_a_self_signature(self):
        key = rsa_key(0)
        good = rsa_cert(key, key, "1.2.840.113549.1.1.5", "sha1")
        self.assertFalse(agent.pqc_cert_summary(good[:-1] + bytes([good[-1] ^ 1]))["self_signed"])
        changed = good.replace(b"270601000000Z", b"370601000000Z")                 # our key's signature, but of something else
        self.assertIsNone(agent.pqc_cert_summary(changed)["self_signed"])
        n, e, d = key
        for args in ((b"x", b"\1" * 255, "sha1WithRSAEncryption", n, e), (b"x", b"\1" * 256, "RSASSA-PSS", n, e), (b"x", b"\1" * 256, "", n, e),
                     (b"x", b"\1" * 256, "sha1WithRSAEncryption", n, 1 << 70), (b"x", b"", "sha1WithRSAEncryption", 0, 0)):
            self.assertIsNone(agent._pqc_signed_by_rsa(*args))
        with mock.patch.object(agent.hashlib, "new", side_effect=ValueError("not in this build")):
            self.assertIsNone(agent.pqc_cert_summary(good)["self_signed"])

    def test_later_use_is_said_of_signatures_only(self):
        vpn = agent.pqc_ike_proposals_row("office", "/etc/x", ["aes256-modp2048s256-ecp192"])
        rows = [agent.pqc_cert_summary(x509(curve="1.2.840.10045.3.1.1", sig=("1.2.840.10045.4.1",)))]
        both = {"port": 443, "group": "EC P-192", "verdict": "classical"}            # one name for both uses
        for inv in ({"certificates": rows, "vpn": [vpn]}, {"vpn": [vpn], "certificates": rows}, {"listeners": [both], "vpn": [vpn], "certificates": rows},
                    {"listeners": [both], "vpn": [vpn]}):
            bom = agent.pqc_cbom(inv, None, None, host="h", now=1798675200)
            got = {c["name"]: {p["name"].split(":")[-1]: p["value"] for p in c.get("properties") or []} for c in bom["components"]}
            for name in ("modp2048s256", "ecp192"):
                self.assertEqual(got[name], {"nist-status": "disallowed"})
            if "certificates" in inv:
                self.assertEqual(got["ecdsa-with-SHA1"], {"nist-status": "disallowed", "nist-legacy-use": "verification"})
            want = {"nist-status": "disallowed"} if "listeners" in inv else {"nist-status": "disallowed", "nist-legacy-use": "verification"}
            self.assertEqual(got["EC P-192"], want)

    def test_the_cbom_has_it(self):
        bom = agent.pqc_cbom({"certificates": [agent.pqc_cert_summary(x509(sig=("1.2.840.113549.1.1.5",)))]}, None, None,
                             host="h", now=1798675200)
        got = {c["name"]: {p["name"].split(":")[-1]: p["value"] for p in c.get("properties") or []}
               for c in bom["components"]}
        self.assertEqual(got["leaf"]["signature-hash"], "SHA-1")
        self.assertEqual(got["sha1WithRSAEncryption"], {"nist-status": "disallowed", "nist-legacy-use": "verification"})


if __name__ == "__main__":
    unittest.main()
