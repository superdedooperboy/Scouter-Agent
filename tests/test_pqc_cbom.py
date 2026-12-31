#!/usr/bin/env python3
"""Quantum readiness (1.18), Phase 5: the crypto bill of materials (CycloneDX 1.6).

The BOM is checked against the CycloneDX 1.6 JSON schema's rules for every object it emits: required
fields, closed property sets (the schema sets additionalProperties false almost everywhere), enum values,
patterns and ranges, transcribed from bom-1.6.schema.json. When the `jsonschema` package and a copy of
the official schema (tests/fixtures/bom-1.6.schema.json) are both present, the BOM is also validated
against the schema itself; otherwise that one test is skipped. Pure stdlib otherwise; the same file runs
in both agents' test folders.

Run from the agent folder:  python3 -m unittest discover -s tests -v
"""
import json
import os
import re
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import agent  # noqa: E402

# --- CycloneDX 1.6 rules for the objects the CBOM uses (from bom-1.6.schema.json) ---
TOP_KEYS = {"$schema", "bomFormat", "specVersion", "serialNumber", "version", "metadata", "components",
            "services", "externalReferences", "dependencies", "compositions", "properties", "vulnerabilities",
            "annotations", "formulation", "declarations", "definitions", "signature"}
META_KEYS = {"timestamp", "lifecycles", "tools", "authors", "component", "manufacture", "manufacturer",
             "supplier", "licenses", "properties"}
COMPONENT_KEYS = {"type", "mime-type", "bom-ref", "supplier", "manufacturer", "authors", "author", "publisher",
                  "group", "name", "version", "description", "scope", "hashes", "licenses", "copyright", "cpe",
                  "purl", "omniborId", "swhid", "swid", "modified", "pedigree", "externalReferences",
                  "components", "evidence", "releaseNotes", "modelCard", "data", "cryptoProperties",
                  "properties", "tags", "signature"}
COMPONENT_TYPES = {"application", "framework", "library", "container", "platform", "operating-system", "device",
                   "device-driver", "firmware", "file", "machine-learning-model", "data", "cryptographic-asset"}
SERVICE_KEYS = {"bom-ref", "provider", "group", "name", "version", "description", "endpoints", "authenticated",
                "x-trust-boundary", "trustZone", "data", "licenses", "externalReferences", "services",
                "releaseNotes", "properties", "tags", "signature"}
HASH_ALGS = {"MD5", "SHA-1", "SHA-256", "SHA-384", "SHA-512", "SHA3-256", "SHA3-384", "SHA3-512",
             "BLAKE2b-256", "BLAKE2b-384", "BLAKE2b-512", "BLAKE3"}
HASH_RE = re.compile(r"^([a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64}|[a-fA-F0-9]{96}|[a-fA-F0-9]{128})$")
SERIAL_RE = re.compile(r"^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
DATETIME_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$")
CRYPTO_KEYS = {"assetType", "algorithmProperties", "certificateProperties", "relatedCryptoMaterialProperties",
               "protocolProperties", "oid"}
ASSET_TYPES = {"algorithm", "certificate", "protocol", "related-crypto-material"}
ALG_KEYS = {"primitive", "parameterSetIdentifier", "curve", "executionEnvironment", "implementationPlatform",
            "certificationLevel", "mode", "padding", "cryptoFunctions", "classicalSecurityLevel",
            "nistQuantumSecurityLevel"}
PRIMITIVES = {"drbg", "mac", "block-cipher", "stream-cipher", "signature", "hash", "pke", "xof", "kdf",
              "key-agree", "kem", "ae", "combiner", "other", "unknown"}
CRYPTO_FUNCTIONS = {"generate", "keygen", "encrypt", "decrypt", "digest", "tag", "keyderive", "sign", "verify",
                    "encapsulate", "decapsulate", "other", "unknown"}
CERT_KEYS = {"subjectName", "issuerName", "notValidBefore", "notValidAfter", "signatureAlgorithmRef",
             "subjectPublicKeyRef", "certificateFormat", "certificateExtension"}
RCM_KEYS = {"type", "id", "state", "algorithmRef", "creationDate", "activationDate", "updateDate",
            "expirationDate", "value", "size", "format", "securedBy"}
RCM_TYPES = {"private-key", "public-key", "secret-key", "key", "ciphertext", "signature", "digest",
             "initialization-vector", "nonce", "seed", "salt", "shared-secret", "tag", "additional-data",
             "password", "credential", "token", "other", "unknown"}
PROTO_KEYS = {"type", "version", "cipherSuites", "ikev2TransformTypes", "cryptoRefArray"}
PROTO_TYPES = {"tls", "ssh", "ipsec", "ike", "sstp", "wpa", "other", "unknown"}
DEP_KEYS = {"ref", "dependsOn", "provides"}

HOME = "/Users/demo"
CERT = {"subject": "demo.example", "issuer": "Demo CA", "self_signed": False, "key_alg": "RSA", "key_bits": 2048,
        "curve": None, "sig_alg": "sha256WithRSAEncryption", "not_before": "2026-01-01", "not_after": "2031-06-01",
        "quantum": "vulnerable", "past_deprecation": True, "weak": False, "dns_names": ["demo.example"],
        "sha256": "ab" * 32, "source": "keychain identity", "label": "demo"}
EC_CERT = dict(CERT, subject="api.local", key_alg="EC", key_bits=256, curve="P-256", sig_alg="ecdsa-with-SHA256",
               sha256="cd" * 32, source="served on port 8443", exposed=True, past_deprecation=False)
INV = {
    "collected_at": 1796536133,
    "libraries": [
        {"name": "System LibreSSL 3.3.6 (/usr/bin/openssl)", "stack": "libressl", "version": "3.3.6",
         "path": "/usr/bin/openssl", "source": "system", "status": "classical", "note": "n", "confidence": "expected"},
        {"name": "Homebrew OpenSSL 4.0.3", "stack": "openssl", "version": "4.0.3",
         "path": "/opt/homebrew/opt/openssl/bin/openssl", "source": "package-manager", "status": "pq-default",
         "note": "X25519MLKEM768 + X25519 in the default key shares", "confidence": "expected"}],
    "runtimes": [
        {"name": "Python 3.12.9", "stack": "openssl", "version": "3.0.15", "path": HOME + "/.pyenv/bin/python3",
         "source": "runtime", "status": "classical", "kind": "python", "runtime_version": "3.12.9",
         "lib": "OpenSSL 3.0.15 3 Sep 2024", "confidence": "expected"},
        {"name": "tool", "stack": "go", "version": "go1.24.3", "path": "/usr/local/bin/tool", "source": "go-buildinfo",
         "status": "pq-default", "kind": "go", "runtime_version": "go1.24.3", "lib": "crypto/tls"}],
    "ssh": {"version": {"openssh": "10.2p1", "lib_stack": "libressl", "lib_version": "3.3.6"}, "status": "pq-default",
            "supported_pq": ["mlkem768x25519-sha256", "sntrup761x25519-sha512"],
            "client": {"verdict": "classical-preferred", "group": "ecdh-sha2-nistp256", "confidence": "high",
                       "kex": ["ecdh-sha2-nistp256", "mlkem768x25519-sha256", "sntrup761x25519-sha512",
                               "curve25519-sha256", "diffie-hellman-group14-sha256", "ext-info-c",
                               "kex-strict-c-v00@openssh.com"],
                       "configured": "^ecdh-sha2-nistp256", "source": "/etc/ssh/crypto.conf:9"},
            "server": {"verdict": "pq", "kex": ["mlkem768x25519-sha256", "curve25519-sha256"], "confidence": "medium"},
            "keys": {"authorized_keys": {"ssh-ed25519": 2, "ssh-rsa": 1}, "known_hosts": {"ecdsa-sha2-nistp256": 5},
                     "user_keys": {}, "host_keys": {}}},
    "listeners": [{"port": 8443, "addresses": ["0.0.0.0"], "exposed": True, "processes": ["api"], "service": "tls",
                   "verdict": "classical", "group": "X25519", "confidence": "high", "note": "", "tls13": True,
                   "cert": EC_CERT},
                  {"port": 22, "addresses": ["0.0.0.0"], "exposed": True, "processes": ["sshd"], "service": "ssh",
                   "verdict": "pq", "group": "mlkem768x25519-sha256", "confidence": "high"}],
    "other_listeners": 3,
    "certificates": [CERT, EC_CERT],
    "vpn": [{"name": "wg0", "kind": "wireguard", "path": "/etc/wireguard/wg0.conf", "status": "classical",
             "note": "no PresharedKey", "peers": 2, "peers_with_psk": 0, "confidence": "high"},
            {"name": "office", "kind": "ipsec", "path": "/etc/swanctl/conf.d/office.conf", "status": "pq",
             "note": "n", "proposals": ["aes256gcm16-prfsha384-x25519-ke1_mlkem768"], "confidence": "medium"}],
    "safe": [{"name": "FileVault", "status": "safe", "detail": "AES-XTS full-volume encryption", "note": "n"}],
    "errors": [],
}
EXPOSURE = {"generated": 1796537389, "headline": "2 of 3 destinations are harvestable",
            "counts": {"harvestable": 2, "protected": 1}, "destinations": 3,
            "rows": [{"process": "curl", "dest": "github.com", "ip": "140.82.114.25", "port": 443, "proto": "TCP",
                      "kind": "tls", "internal": False, "volume": 4, "last_seen": 1796537389, "outcome": "harvestable",
                      "server": {"verdict": "classical", "group": None},
                      "client": {"name": "curl", "stack": "libressl", "status": "classical"}},
                     {"process": "VMware Fusion", "dest": "162.159.140.167", "ip": "162.159.140.167", "port": 443,
                      "proto": "TCP", "kind": "tls", "internal": False, "volume": 36, "outcome": "protected",
                      "server": {"verdict": "pq", "group": "X25519MLKEM768"},
                      "client": {"name": "VMware Fusion", "stack": "openssl", "status": "pq-default"}}]}


def build(**kw):
    args = dict(host="demo-host", os_name="macOS 26.1", agent_version="1.18.0", home=HOME, now=1796540000)
    args.update(kw)
    return agent.pqc_cbom(INV, EXPOSURE, agent.PQC_CATALOG, **args)


class SchemaRules:
    """Asserts one BOM obeys the CycloneDX 1.6 rules for every object it contains."""

    def check(self, bom):
        self.assertTrue(set(bom) <= TOP_KEYS, set(bom) - TOP_KEYS)
        self.assertEqual(bom["bomFormat"], "CycloneDX")
        self.assertEqual(bom["specVersion"], "1.6")
        self.assertRegex(bom["serialNumber"], SERIAL_RE)
        self.assertIsInstance(bom["version"], int)
        self.assertGreaterEqual(bom["version"], 1)
        meta = bom["metadata"]
        self.assertTrue(set(meta) <= META_KEYS, set(meta) - META_KEYS)
        self.assertRegex(meta["timestamp"], DATETIME_RE)
        self.assertEqual(set(meta["tools"]), {"components"})
        refs = []
        for c in meta["tools"]["components"] + [meta["component"]]:
            self.component(c)
            if c.get("bom-ref"):
                refs.append(c["bom-ref"])
        self.props(meta.get("properties"))
        for c in bom["components"]:
            self.component(c)
            refs.append(c["bom-ref"])
        for s in bom.get("services") or []:
            self.assertTrue(set(s) <= SERVICE_KEYS, set(s) - SERVICE_KEYS)
            self.assertIsInstance(s["name"], str)
            self.props(s.get("properties"))
            refs.append(s["bom-ref"])
        self.assertEqual(len(refs), len(set(refs)), "bom-refs must be unique")
        known = set(refs)
        for ref in self.crypto_refs(bom):
            self.assertIn(ref, known, "dangling crypto reference %s" % ref)
        seen = set()
        for d in bom["dependencies"]:
            self.assertTrue(set(d) <= DEP_KEYS, set(d) - DEP_KEYS)
            self.assertIn(d["ref"], known)
            self.assertNotIn(d["ref"], seen)
            seen.add(d["ref"])
            for k in ("dependsOn", "provides"):
                if k in d:
                    self.assertEqual(len(d[k]), len(set(d[k])), "%s items must be unique" % k)
                    for r in d[k]:
                        self.assertIn(r, known, "dangling %s %s" % (k, r))
        json.dumps(bom)                                   # serializable

    def component(self, c):
        self.assertTrue(set(c) <= COMPONENT_KEYS, set(c) - COMPONENT_KEYS)
        self.assertIn(c["type"], COMPONENT_TYPES)
        self.assertIsInstance(c["name"], str)
        self.assertTrue(c["name"])
        if "version" in c:
            self.assertIsInstance(c["version"], str)
            self.assertLessEqual(len(c["version"]), 1024)
        if "bom-ref" in c:
            self.assertIsInstance(c["bom-ref"], str)
            self.assertTrue(c["bom-ref"])
        for h in c.get("hashes") or []:
            self.assertEqual(set(h), {"alg", "content"})
            self.assertIn(h["alg"], HASH_ALGS)
            self.assertRegex(h["content"], HASH_RE)
        self.props(c.get("properties"))
        cp = c.get("cryptoProperties")
        self.assertEqual(cp is not None, c["type"] == "cryptographic-asset")
        if cp is None:
            return
        self.assertTrue(set(cp) <= CRYPTO_KEYS, set(cp) - CRYPTO_KEYS)
        self.assertIn(cp["assetType"], ASSET_TYPES)
        ap = cp.get("algorithmProperties")
        if ap is not None:
            self.assertTrue(set(ap) <= ALG_KEYS, set(ap) - ALG_KEYS)
            if "primitive" in ap:
                self.assertIn(ap["primitive"], PRIMITIVES)
            for f in ap.get("cryptoFunctions") or []:
                self.assertIn(f, CRYPTO_FUNCTIONS)
            if "nistQuantumSecurityLevel" in ap:
                self.assertIsInstance(ap["nistQuantumSecurityLevel"], int)
                self.assertTrue(0 <= ap["nistQuantumSecurityLevel"] <= 6)
            if "classicalSecurityLevel" in ap:
                self.assertIsInstance(ap["classicalSecurityLevel"], int)
                self.assertGreaterEqual(ap["classicalSecurityLevel"], 0)
            for k in ("parameterSetIdentifier", "curve"):
                if k in ap:
                    self.assertIsInstance(ap[k], str)
        cert = cp.get("certificateProperties")
        if cert is not None:
            self.assertTrue(set(cert) <= CERT_KEYS, set(cert) - CERT_KEYS)
            for k in ("notValidBefore", "notValidAfter"):
                if k in cert:
                    self.assertRegex(cert[k], DATETIME_RE)
        rcm = cp.get("relatedCryptoMaterialProperties")
        if rcm is not None:
            self.assertTrue(set(rcm) <= RCM_KEYS, set(rcm) - RCM_KEYS)
            self.assertIn(rcm["type"], RCM_TYPES)
            self.assertNotIn("value", rcm)                # never key material
            if "size" in rcm:
                self.assertIsInstance(rcm["size"], int)
        pp = cp.get("protocolProperties")
        if pp is not None:
            self.assertTrue(set(pp) <= PROTO_KEYS, set(pp) - PROTO_KEYS)
            self.assertIn(pp["type"], PROTO_TYPES)
            for r in pp.get("cryptoRefArray") or []:
                self.assertIsInstance(r, str)
                self.assertTrue(r)

    def props(self, props):
        for p in props or []:
            self.assertTrue(set(p) <= {"name", "value"}, p)
            self.assertIsInstance(p["name"], str)
            self.assertIsInstance(p.get("value", ""), str)

    @staticmethod
    def crypto_refs(bom):
        for c in bom["components"]:
            cp = c.get("cryptoProperties") or {}
            for r in (cp.get("protocolProperties") or {}).get("cryptoRefArray") or []:
                yield r
            cert = cp.get("certificateProperties") or {}
            for k in ("signatureAlgorithmRef", "subjectPublicKeyRef"):
                if k in cert:
                    yield cert[k]
            rcm = cp.get("relatedCryptoMaterialProperties") or {}
            if "algorithmRef" in rcm:
                yield rcm["algorithmRef"]


def by_name(bom):
    return {c["name"]: c for c in bom["components"]}


def prop(c, name):
    return {p["name"]: p.get("value") for p in c.get("properties") or []}.get(name)


class CbomShape(SchemaRules, unittest.TestCase):
    def test_full_inventory_obeys_the_schema(self):
        self.check(build())

    def test_with_destinations_obeys_the_schema(self):
        self.check(build(include_destinations=True))

    def test_empty_and_missing_inventory_still_make_a_valid_bom(self):
        for inv in (None, {}, {"collected_at": 1, "errors": [{"section": "ssh", "error": "x"}]}):
            bom = agent.pqc_cbom(inv, None, agent.PQC_CATALOG, host="h", now=1796540000)
            self.check(bom)
            self.assertEqual(bom["components"], [])

    def test_header(self):
        bom = build(serial="urn:uuid:12345678-1234-4234-8234-123456789abc")
        self.assertEqual(bom["serialNumber"], "urn:uuid:12345678-1234-4234-8234-123456789abc")
        self.assertEqual(bom["metadata"]["timestamp"], "2026-12-06T06:53:20Z")
        tool = bom["metadata"]["tools"]["components"][0]
        self.assertEqual((tool["name"], tool["version"]), ("Scouter", "1.18.0"))
        host = bom["metadata"]["component"]
        self.assertEqual((host["type"], host["name"], host["bom-ref"]), ("device", "demo-host", "host"))
        meta = {p["name"]: p["value"] for p in bom["metadata"]["properties"]}
        self.assertEqual(meta["scouter:pqc:catalog-version"], agent.PQC_CATALOG["version"])
        self.assertEqual(meta["scouter:pqc:destinations-included"], "false")
        self.assertIn("harvestable", meta["scouter:pqc:exposure-counts"])


class CbomContent(unittest.TestCase):
    def setUp(self):
        self.bom = build()
        self.names = by_name(self.bom)
        self.deps = {d["ref"]: d for d in self.bom["dependencies"]}

    def alg(self, name):
        return self.names[name]["cryptoProperties"]["algorithmProperties"]

    def test_algorithm_classification(self):
        self.assertEqual(self.alg("X25519MLKEM768")["primitive"], "kem")
        self.assertEqual(self.alg("X25519MLKEM768")["nistQuantumSecurityLevel"], 3)
        self.assertEqual(self.alg("mlkem768x25519-sha256")["nistQuantumSecurityLevel"], 3)
        self.assertEqual(self.alg("X25519")["primitive"], "key-agree")
        self.assertEqual(self.alg("X25519")["nistQuantumSecurityLevel"], 0)
        self.assertEqual(self.names["X25519"]["cryptoProperties"]["oid"], "1.3.101.110")
        self.assertEqual(self.alg("ecdh-sha2-nistp256")["curve"], "secp256r1")
        self.assertEqual(self.alg("ecdh-sha2-nistp256")["classicalSecurityLevel"], 128)
        self.assertEqual(self.alg("sntrup761x25519-sha512")["primitive"], "kem")
        self.assertNotIn("nistQuantumSecurityLevel", self.alg("sntrup761x25519-sha512"))   # not a NIST scheme
        self.assertEqual(self.alg("RSA-2048")["classicalSecurityLevel"], 112)
        self.assertEqual(self.alg("sha256WithRSAEncryption")["primitive"], "signature")
        self.assertNotIn("parameterSetIdentifier", self.alg("sha256WithRSAEncryption"))   # 256 is the hash
        self.assertEqual(self.alg("EC P-256")["curve"], "secp256r1")
        self.assertEqual(self.alg("ssh-ed25519")["primitive"], "signature")
        self.assertEqual(self.alg("ML-KEM-768")["parameterSetIdentifier"], "768")
        self.assertNotIn("ext-info-c", self.names)                                         # protocol flags
        self.assertNotIn("kex-strict-c-v00@openssh.com", self.names)
        for name, want in (("ML-DSA-65", 3), ("ML-KEM-1024", 5), ("SecP384r1MLKEM1024", 5)):
            self.assertEqual(agent.pqc_cbom_algorithm(name)["algorithmProperties"]["nistQuantumSecurityLevel"], want)
        self.assertEqual(agent.pqc_cbom_algorithm("made-up-thing")["algorithmProperties"], {"primitive": "other"})

    def test_libraries_provide_their_default_groups(self):
        brew = next(c for c in self.bom["components"] if c.get("description") == "Homebrew OpenSSL 4.0.3")
        self.assertEqual((brew["type"], brew["name"], brew["version"]), ("library", "OpenSSL", "4.0.3"))
        self.assertEqual(prop(brew, "scouter:pqc:status"), "pq-default")
        self.assertEqual(prop(brew, "scouter:pqc:confidence"), "expected")
        self.assertEqual(self.deps[brew["bom-ref"]]["provides"],
                         ["crypto/algorithm/X25519MLKEM768", "crypto/algorithm/X25519"])
        libre = next(c for c in self.bom["components"] if c.get("description", "").startswith("System LibreSSL"))
        self.assertEqual(self.deps[libre["bom-ref"]]["provides"], ["crypto/algorithm/X25519"])

    def test_runtimes_depend_on_their_tls_implementation(self):
        py = self.names["Python 3.12.9"]
        self.assertEqual((py["type"], py["version"]), ("application", "3.12.9"))
        lib = self.deps[py["bom-ref"]]["dependsOn"][0]
        libc = next(c for c in self.bom["components"] if c["bom-ref"] == lib)
        self.assertEqual((libc["name"], libc["version"]), ("OpenSSL", "3.0.15"))
        go = next(c for c in self.bom["components"] if c["name"] == "Go crypto/tls")
        self.assertIn("crypto/algorithm/X25519MLKEM768", self.deps[go["bom-ref"]]["provides"])

    def test_openssh_protocols_and_key_types(self):
        ssh = self.names["OpenSSH"]
        self.assertEqual(self.deps[ssh["bom-ref"]]["provides"],
                         ["crypto/protocol/ssh-client", "crypto/protocol/ssh-server"])
        cli = self.names["SSH client key exchange"]["cryptoProperties"]["protocolProperties"]
        self.assertEqual(cli["type"], "ssh")
        self.assertEqual(cli["cryptoRefArray"][0], "crypto/algorithm/ecdh-sha2-nistp256")   # preference order kept
        self.assertEqual(len(cli["cryptoRefArray"]), 5)
        keys = self.names["ssh-ed25519 public keys (authorized keys)"]
        rcm = keys["cryptoProperties"]["relatedCryptoMaterialProperties"]
        self.assertEqual((rcm["type"], rcm["algorithmRef"]), ("public-key", "crypto/algorithm/ssh-ed25519"))
        self.assertEqual(prop(keys, "scouter:count"), "2")

    def test_certificates(self):
        cert = self.names["demo.example"]
        cp = cert["cryptoProperties"]["certificateProperties"]
        self.assertEqual(cp["notValidAfter"], "2031-06-01T00:00:00Z")
        self.assertEqual(cp["signatureAlgorithmRef"], "crypto/algorithm/sha256WithRSAEncryption")
        self.assertEqual(cert["hashes"], [{"alg": "SHA-256", "content": "ab" * 32}])
        self.assertEqual(prop(cert, "scouter:pqc:valid-past"), "2028-12-31")
        key = next(c for c in self.bom["components"] if c["bom-ref"] == cp["subjectPublicKeyRef"])
        self.assertEqual(key["cryptoProperties"]["relatedCryptoMaterialProperties"]["size"], 2048)
        # the served certificate appears once, and the listener that serves it points at it
        self.assertEqual(sum(1 for c in self.bom["components"] if c["name"] == "api.local"), 1)
        tls = self.names["TLS server on port 8443"]
        self.assertEqual(tls["cryptoProperties"]["protocolProperties"]["version"], "1.3")
        self.assertEqual(self.deps[tls["bom-ref"]]["dependsOn"], ["crypto/certificate/" + "cd" * 8])

    def test_vpn_and_data_at_rest(self):
        wg = self.names["WireGuard wg0"]["cryptoProperties"]["protocolProperties"]
        self.assertEqual((wg["type"], wg["cryptoRefArray"]), ("other", ["crypto/algorithm/X25519"]))
        ike = self.names["IPsec/IKE office"]["cryptoProperties"]["protocolProperties"]
        self.assertEqual(ike["type"], "ike")
        self.assertIn("crypto/algorithm/ML-KEM-768", ike["cryptoRefArray"])
        fv = self.names["FileVault (AES-XTS full-volume encryption)"]
        self.assertEqual(fv["cryptoProperties"]["algorithmProperties"]["primitive"], "block-cipher")

    def test_host_depends_on_everything_it_runs(self):
        host = self.deps["host"]["dependsOn"]
        for name in ("Python 3.12.9", "OpenSSH", "demo.example", "TLS server on port 8443", "WireGuard wg0"):
            self.assertIn(self.names[name]["bom-ref"], host, name)

    def test_privacy(self):
        text = json.dumps(self.bom)
        self.assertNotIn(HOME, text)                                  # home folder shortened
        self.assertIn('"~/.pyenv/bin/python3"', text)
        self.assertNotIn("github.com", text)                          # destinations stay out by default
        self.assertNotIn("140.82.114.25", text)
        self.assertNotIn("services", self.bom)
        self.assertNotIn("PRIVATE KEY", text)

    def test_destinations_on_request(self):
        bom = build(include_destinations=True)
        svc = {s["name"]: s for s in bom["services"]}
        gh = svc["github.com:443"]
        self.assertEqual(prop(gh, "scouter:pqc:outcome"), "harvestable")
        self.assertEqual(prop(gh, "scouter:process"), "curl")
        meta = {p["name"]: p["value"] for p in bom["metadata"]["properties"]}
        self.assertEqual(meta["scouter:pqc:destinations-included"], "true")

    def test_deterministic_refs(self):
        a, b = build(), build()
        self.assertEqual([c["bom-ref"] for c in a["components"]], [c["bom-ref"] for c in b["components"]])


class CbomCollectorAndApi(unittest.TestCase):
    def test_collector(self):
        d = tempfile.mkdtemp()
        h = agent.HistoryDB(path=os.path.join(d, "h.db"))
        c = agent.PQCCollector(h, enabled=True)
        c.inventory, c.exposure = None, None
        self.assertIsNone(c.cbom())                                   # nothing until the first inventory
        c.inventory, c.exposure = INV, EXPOSURE
        bom = c.cbom()
        self.assertEqual(bom["metadata"]["tools"]["components"][0]["version"], agent.__version__)
        self.assertNotIn("services", bom)
        self.assertIn("services", c.cbom(include_destinations=True))
        self.assertIsNone(agent.PQCCollector(h, enabled=False).cbom())

    def test_mesh_may_read_it(self):
        with open(os.path.join(os.path.dirname(HERE), "agent.py"), encoding="utf-8") as f:
            src = f.read()
        wl = re.search(r"VIEW_WHITELIST = \{(.*?)\}", src, re.S).group(1)
        self.assertIn('"/api/cbom"', wl)
        self.assertIn('elif path == "/api/cbom":', src)


class CbomOfficialSchema(unittest.TestCase):
    """Full validation against the official schema, when it and `jsonschema` are available."""

    def test_validates(self):
        try:
            import jsonschema
        except ImportError:
            self.skipTest("jsonschema not installed")
        fx = os.path.join(HERE, "fixtures")
        path = os.path.join(fx, "bom-1.6.schema.json")
        if not os.path.exists(path):
            self.skipTest("tests/fixtures/bom-1.6.schema.json not present")
        with open(path, encoding="utf-8") as f:
            schema = json.load(f)
        store = {}
        for name in ("spdx.schema.json", "jsf-0.82.schema.json"):
            p = os.path.join(fx, name)
            if not os.path.exists(p):
                self.skipTest("tests/fixtures/%s not present" % name)
            with open(p, encoding="utf-8") as f:
                store["http://cyclonedx.org/schema/" + name] = json.load(f)
        try:                                       # jsonschema >= 4.18
            from referencing import Registry, Resource
            registry = Registry().with_resources(
                (uri, Resource.from_contents(doc)) for uri, doc in store.items())
            validator = jsonschema.Draft7Validator(schema, registry=registry,
                                                   format_checker=jsonschema.FormatChecker())
        except ImportError:                        # older jsonschema
            validator = jsonschema.Draft7Validator(
                schema, resolver=jsonschema.RefResolver.from_schema(schema, store=store),
                format_checker=jsonschema.FormatChecker())
        for bom in (build(), build(include_destinations=True)):
            errors = sorted(validator.iter_errors(bom), key=lambda e: list(e.absolute_path))
            self.assertEqual([], ["%s: %s" % ("/".join(map(str, e.absolute_path)), e.message)
                                  for e in errors[:10]])


if __name__ == "__main__":
    unittest.main()
