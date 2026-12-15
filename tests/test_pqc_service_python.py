#!/usr/bin/env python3
"""Quantum readiness (1.18), Phase 6: the agent's own TLS stack.

Two pieces: Sensor Health shows which TLS library the agent itself negotiates with (and whether it is
post-quantum ready), and --install-service prefers a root-owned Python whose OpenSSL is 3.5+ when the
one running the installer is classical. Candidates are vetted (root ownership) BEFORE they are run, since
the installer is root. Pure stdlib; the same file runs in both agents' test folders.

Run from the agent folder:  python3 -m unittest discover -s tests -v
"""
import os
import stat
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
import agent  # noqa: E402

LIBS = {"pq": "OpenSSL 3.5.7 9 Jun 2026", "pq36": "OpenSSL 3.6.4 25 Aug 2026",
        "capable": "LibreSSL 4.3.1", "classical": "OpenSSL 3.0.15 3 Sep 2024", "old": "LibreSSL 2.8.3"}


class FakeRun:
    """run_cmd stand-in: {path: (lib key, python version)}; records every interpreter it 'ran'."""
    def __init__(self, table):
        self.table, self.ran = table, []

    def __call__(self, cmd, timeout=None):
        exe = os.path.realpath(cmd[0])
        self.ran.append(exe)
        if exe not in self.table:
            return 1, "", "no such interpreter"
        lib, ver = self.table[exe][:2]
        trust = "" if len(self.table[exe]) < 3 else "%d\n" % self.table[exe][2]
        return 0, "%s\n%s\n/fake/prefix/%s\n%s" % (LIBS[lib], ver, ver, trust), ""


class FakeInst:
    def __init__(self, unsafe=()):
        self.unsafe = set(unsafe)

    def check_interpreter(self, python, **kw):
        return (["%s is owned by uid 501, not root" % python] if os.path.realpath(python) in self.unsafe
                else []), []


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pqc-py-")

    def exe(self, name):
        p = os.path.realpath(os.path.join(self.tmp, name))
        with open(p, "w") as f:
            f.write("#!/bin/sh\n")
        os.chmod(p, stat.S_IRWXU)
        return p


class SelfTLS(unittest.TestCase):
    def test_shape_matches_this_interpreter(self):
        t = agent.pqc_self_tls()
        self.assertEqual(t["library"], __import__("ssl").OPENSSL_VERSION)
        self.assertIn(t["status"], ("pq-default", "pq-capable", "pre-standard", "classical", "unknown"))
        self.assertEqual(t["pq"], t["status"] in ("pq-default", "pq-capable"))
        self.assertEqual(t["python"], __import__("platform").python_version())

    def test_classifies_through_the_catalog(self):
        orig = agent.ssl.OPENSSL_VERSION
        try:
            for lib, want in ((LIBS["pq"], "pq-default"), (LIBS["classical"], "classical"),
                              (LIBS["old"], "classical"), (LIBS["capable"], "pq-capable")):
                agent.ssl.OPENSSL_VERSION = lib
                self.assertEqual(agent.pqc_self_tls()["status"], want, lib)
        finally:
            agent.ssl.OPENSSL_VERSION = orig


class Picker(Base):
    def test_a_python_that_cannot_check_certificates_is_passed_over(self):
        cur, bare, good = self.exe("python3"), self.exe("python3.14"), self.exe("python3.13")
        rc = FakeRun({cur: ("classical", "3.12.9", 1), bare: ("pq", "3.14.6", 0), good: ("pq", "3.13.9", 1)})
        pick, considered = agent.pqc_pick_service_python(cur, [bare, good], run_cmd=rc)
        self.assertEqual(pick["path"], good)                                     # the newer one would fail HTTPS
        self.assertIn("certificates", next(c for c in considered if c["path"] == bare)["skip"])
        rc = FakeRun({cur: ("classical", "3.12.9", 1), bare: ("pq", "3.14.6", 0)})
        self.assertEqual(agent.pqc_pick_service_python(cur, [bare], run_cmd=rc)[0]["path"], cur)

    def test_the_installer_says_why_it_kept_the_old_python(self):
        cur, bare = self.exe("python3"), self.exe("python3.14")
        rc = FakeRun({cur: ("classical", "3.12.9", 1), bare: ("pq", "3.14.6", 0)})
        r = agent.svc_choose_python(cur, FakeInst(), candidates=[bare], run_cmd=rc)    # the Linux agent's has no prefix
        self.assertEqual(r[0], cur)
        self.assertIn(bare, r[-1])
        self.assertIn("certificates", r[-1])

    def test_a_ready_current_python_without_certificates_is_replaced(self):
        """The auditor's case: the installer itself runs on python.org's 3.14 before "Install Certificates"."""
        cur, good = self.exe("python3.14"), self.exe("python3.13")
        rc = FakeRun({cur: ("pq", "3.14.6", 0), good: ("pq", "3.13.9", 1)})
        pick, _ = agent.pqc_pick_service_python(cur, [good], run_cmd=rc)
        self.assertEqual((pick["path"], rc.ran), (good, [cur, good]))
        r = agent.svc_choose_python(cur, FakeInst(), candidates=[good], run_cmd=rc)
        self.assertEqual(r[0], good)
        self.assertIn("%s has no certificates" % cur, r[-1])
        self.assertIn("--keep-python", r[-1])

    def test_working_https_beats_post_quantum_tls(self):
        cur, classic = self.exe("python3.14"), self.exe("python3.12")
        rc = FakeRun({cur: ("pq", "3.14.6", 0), classic: ("classical", "3.12.9", 1)})
        r = agent.svc_choose_python(cur, FakeInst(), candidates=[classic], run_cmd=rc)
        self.assertEqual(r[0], classic)
        self.assertIn("no certificates", r[-1])
        rc = FakeRun({cur: ("classical", "3.12.9", 1), classic: ("classical", "3.11.9", 1)})
        self.assertEqual(agent.svc_choose_python(cur, FakeInst(), candidates=[classic], run_cmd=rc)[0], cur)

    def test_kept_without_certificates_the_installer_warns(self):
        cur, bare, unsafe = self.exe("python3.14"), self.exe("python3.13"), self.exe("python3.12")
        for table, cands, inst in (({cur: ("pq", "3.14.6", 0)}, [], FakeInst()),                          # none other
                                   ({cur: ("pq", "3.14.6", 0), bare: ("pq", "3.13.9", 0)}, [bare], FakeInst()),
                                   ({cur: ("classical", "3.12.9", 0), unsafe: ("pq", "3.13.9", 1)}, [unsafe],
                                    FakeInst(unsafe=[unsafe]))):
            r = agent.svc_choose_python(cur, inst, candidates=cands, run_cmd=FakeRun(table))
            self.assertEqual(r[0], cur)
            self.assertIn("⚠ %s has no certificates" % cur, r[-1])
            self.assertIn("then install again", r[-1])
        rc = FakeRun({cur: ("pq", "3.14.6", 0), bare: ("pq", "3.13.9", 1)})
        r = agent.svc_choose_python(cur, FakeInst(), keep=True, candidates=[bare], run_cmd=rc)     # asked to keep it
        self.assertEqual((r[0], rc.ran), (cur, [cur]))
        self.assertIn("no certificates", r[-1])
        rc = FakeRun({cur: ("pq", "3.14.6", 1)})
        self.assertIsNone(agent.svc_choose_python(cur, FakeInst(), keep=True, candidates=[], run_cmd=rc)[-1])

    def test_the_probe_reads_this_interpreters_certificates(self):
        p = agent.pqc_probe_python(sys.executable)
        ssl = __import__("ssl")
        want = bool(ssl.get_default_verify_paths().cafile or ssl.get_default_verify_paths().capath)
        self.assertEqual(p["trusts"], want)

    def test_ready_current_is_kept_without_running_candidates(self):
        cur, other = self.exe("python3.12"), self.exe("python3.14")
        rc = FakeRun({cur: ("pq", "3.12.9"), other: ("pq36", "3.14.6")})
        pick, considered = agent.pqc_pick_service_python(cur, [other], run_cmd=rc)
        self.assertEqual(pick["path"], cur)
        self.assertEqual(rc.ran, [cur])
        self.assertEqual(considered, [])

    def test_classical_current_moves_to_a_ready_python(self):
        cur, new = self.exe("python3.12"), self.exe("python3.14")
        rc = FakeRun({cur: ("classical", "3.12.9"), new: ("pq", "3.14.6")})
        pick, _ = agent.pqc_pick_service_python(cur, [new], run_cmd=rc)
        self.assertEqual(pick["path"], new)
        self.assertEqual(pick["status"], "pq-default")

    def test_pq_default_beats_pq_capable_then_newest_wins(self):
        cur, cap, a, b = (self.exe("python3"), self.exe("python3.15"), self.exe("python3.13"),
                          self.exe("python3.14"))
        rc = FakeRun({cur: ("old", "3.9.6"), cap: ("capable", "3.15.0"),
                      a: ("pq", "3.13.5"), b: ("pq", "3.14.6")})
        pick, _ = agent.pqc_pick_service_python(cur, [cap, a, b], run_cmd=rc)
        self.assertEqual(pick["path"], b)

    def test_unsafe_candidate_is_never_run(self):
        cur, bad, good = self.exe("python3"), self.exe("python3.14"), self.exe("python3.13")
        rc = FakeRun({cur: ("classical", "3.12.9"), bad: ("pq36", "3.14.6"), good: ("pq", "3.13.5")})
        inst = FakeInst(unsafe=[bad])
        pick, considered = agent.pqc_pick_service_python(
            cur, [bad, good], run_cmd=rc, vet=lambda p: inst.check_interpreter(p)[0])
        self.assertEqual(pick["path"], good)
        self.assertNotIn(bad, rc.ran)
        skipped = [c for c in considered if c["path"] == bad]
        self.assertTrue(skipped and "not root" in skipped[0]["skip"])

    def test_filters_names_old_pythons_and_classical_libraries(self):
        cur = self.exe("python3")
        cfg, intel, old, cls = (self.exe("python3.14-config"), self.exe("python3-intel64"),
                                self.exe("python3.8"), self.exe("python3.13"))
        rc = FakeRun({cur: ("classical", "3.12.9"), cfg: ("pq", "3.14.6"), intel: ("pq", "3.14.6"),
                      old: ("pq", "3.8.20"), cls: ("classical", "3.13.5")})
        pick, considered = agent.pqc_pick_service_python(cur, [cfg, intel, old, cls], run_cmd=rc)
        self.assertEqual(pick["path"], cur)               # nothing better: keep what is running
        self.assertNotIn(cfg, rc.ran)
        self.assertNotIn(intel, rc.ran)
        why = {c["path"]: c.get("skip", "") for c in considered}
        self.assertIn("older than 3.9", why[old])
        self.assertIn("classical", why[cls])

    def test_duplicates_and_missing_files_are_ignored(self):
        cur, new = self.exe("python3"), self.exe("python3.14")
        link = os.path.join(self.tmp, "python3.14b")
        os.symlink(new, link)
        rc = FakeRun({cur: ("classical", "3.12.9"), new: ("pq", "3.14.6")})
        agent.pqc_pick_service_python(cur, [new, link, os.path.join(self.tmp, "python3.99")], run_cmd=rc)
        self.assertEqual(rc.ran.count(new), 1)


class Installer(Base):
    def test_choose_reports_the_switch_and_keep_python_opts_out(self):
        cur, new = self.exe("python3"), self.exe("python3.14")
        rc = FakeRun({cur: ("classical", "3.12.9"), new: ("pq", "3.14.6")})
        r = agent.svc_choose_python(cur, FakeInst(), candidates=[new], run_cmd=rc)
        self.assertEqual(r[0], new)
        self.assertIn("--keep-python", r[-1])
        r = agent.svc_choose_python(cur, FakeInst(), keep=True, candidates=[new], run_cmd=rc)
        self.assertEqual((r[0], r[-1]), (cur, None))

    def test_choose_explains_when_nothing_better_exists(self):
        cur = self.exe("python3")
        rc = FakeRun({cur: ("classical", "3.12.9")})
        r = agent.svc_choose_python(cur, FakeInst(), candidates=[], run_cmd=rc)
        self.assertEqual(r[0], cur)
        self.assertIn("no post-quantum key exchange", r[-1])

    def test_keep_python_never_reaches_the_service_command_line(self):
        self.assertIn("--keep-python", agent.SERVICE_CONTROL_FLAGS)
        extra, _ = agent.service_extra_args(["--keep-python", "--interval", "5"])
        self.assertNotIn("--keep-python", extra)


class Console(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(ROOT, "index.html")) as f:
            self.html = f.read()
        with open(os.path.join(ROOT, "agent.py")) as f:
            self.src = f.read()

    def test_meta_carries_agent_tls(self):
        self.assertIn('"agent_tls": pqc_self_tls(),', self.src)

    def test_sensor_card_is_advisory(self):
        self.assertIn("push('Enrichment','Agent TLS library'", self.html)
        self.assertRegex(self.html, r"sensorTally\(sensorCards\(m\)\.filter\(c=>!c\.advisory\)\)")


if __name__ == "__main__":
    unittest.main()
