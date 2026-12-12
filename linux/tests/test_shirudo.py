#!/usr/bin/env python3
"""Shirudo collector: host-reported status from `shirudo status --json` (schema 1).

A fake runner stands in for Shirudo's runtime binary, so these tests pin the parts that matter without a
Shirudo kernel: the verdict comes from the JSON (status exits 0 even when tampered), counters alert only
on a rise after the boot's first reading, a reboot re-baselines, upatch changes are logged, stale data
reads as stale, nothing is ever called attested, and a host without Shirudo reports nothing.

Run from the agent folder:  python3 -m unittest discover -s tests -v
"""
import copy
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import agent  # noqa: E402


def report(status="ok", reason=None, tamper=None, integrity=None, upatches=(), **extra):
    tc = {n: 0 for n in agent.SHIRUDO_TAMPER_COUNTERS}
    tc.update(tamper or {})
    ic = {n: 0 for n in agent.SHIRUDO_INTEGRITY_COUNTERS}
    ic.update(integrity or {})
    doc = {
        "schema": 1, "version_id": "a" * 64, "host": "target", "is_target": True, "is_operator": False,
        "status": status, "reason": reason,
        "conditions": [{"type": t, "status": "OK", "detail": ""} for t in
                       ("LsmAttached", "KeyringSealed", "ChainIntact", "TpmMeasured", "UpatchesMeasured",
                        "ConfigActive", "XdpCovered")],
        "lsm_attached": status != "lsm-off", "keyring_mode": "bpf", "keyring_present": True,
        "keyring_serial": 11, "keyring_serial_pinned": 11, "keyring_serial_matches": True,
        "cert_present": True, "certs": [{"sha256": "c" * 64, "fingerprint": "f" * 64, "primary": True}],
        "certs_revoked": 0, "certs_unvouched": 0, "certs_enrolled": 1,
        "upatches_loaded": [{"name": n, "location": "fentry/do_nanosleep", "status": "success", "n_maps": 0,
                             "missed_runs": 0, "loaded_at": "2026-12-08T10:00:00Z", "age_sec": 5,
                             "payload_sha256": d} for n, d in upatches],
        "assets": {"root": "/var/lib/shirudo"},
        "tamper_attempts": {"total": sum(tc.values()), "counters": tc},
        "integrity_attempts": {"total": sum(ic.values()), "counters": ic},
        "config": {"root_hash": "r" * 64, "activation_pending": False, "error": None},
        "tpm": {"chain_matches_eventlog": True, "register_rebound": False, "bound_in": "initrd"},
        "upatch_tree": {"configured": False, "pending": False, "state": None, "eventlog_matches_state": None},
        "some_future_key": {"ignored": True},
    }
    doc.update(extra)
    return doc


class FakeShirudo:
    def __init__(self):
        self.doc = report()
        self.rc = 0
        self.calls = []

    def __call__(self, cmd, timeout=15, env=None):
        self.calls.append((cmd, env))
        if self.doc is None:
            return 124, "", "timeout"
        return self.rc, json.dumps(self.doc) + "\n", ""


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = self.tmp.name
        self.bin = os.path.join(d, "shirudo")
        open(self.bin, "w").close()
        self.fake = FakeShirudo()
        self.boot = ["boot-one"]
        self.now = [1_800_000_000.0]
        self.col = self.make()
        # The temp dir isn't root-owned; the root-control check has its own test below.
        self._ctl = agent.pqc_exec_controller
        agent.pqc_exec_controller = lambda p: None

    def make(self):
        d = self.tmp.name
        return agent.ShirudoCollector(runtime_bin=self.bin, state_file=os.path.join(d, "state.json"),
                                      mitigations_file=os.path.join(d, "mit.json"), run_cmd=self.fake,
                                      euid=0, boot_id=lambda: self.boot[0], clock=lambda: self.now[0])

    def tearDown(self):
        agent.pqc_exec_controller = self._ctl
        self.tmp.cleanup()

    def tick(self, secs=300):
        self.now[0] += secs
        self.col.collect_once()

    def ids(self):
        return sorted(n["id"].split(":", 1)[1] for n in self.col.snapshot())


class Verdicts(Base):
    def test_healthy_host_raises_nothing(self):
        self.tick()
        self.assertEqual(self.col.snapshot(), [])
        s = self.col.summary()
        self.assertEqual((s["verdict"], s["health_state"], s["attested"]), ("ok", "live", False))

    def test_tampered_is_read_from_json_even_with_exit_zero(self):
        self.fake.doc = report("tampered", "keyring serial swap detected")
        self.fake.rc = 0
        self.tick()
        n = {x["id"]: x for x in self.col.snapshot()}["shirudo:verdict"]
        self.assertEqual(n["severity"], "critical")
        self.assertIn("keyring serial swap detected", n["reasons"][0]["text"])
        self.assertIn("not independently attested", n["reasons"][0]["text"])

    def test_lsm_off_is_high_and_degraded_is_medium(self):
        self.fake.doc = report("lsm-off", "LSM not attached, enforcement off")
        self.tick()
        self.assertEqual(self.col.snapshot()[0]["severity"], "high")
        self.fake.doc = report("degraded", "no TPM answered")
        self.tick()
        self.assertEqual([n["severity"] for n in self.col.snapshot()], ["medium"])

    def test_failed_checks_without_bad_verdict(self):
        self.fake.doc = report(tpm={"chain_matches_eventlog": False, "register_rebound": False,
                                    "bound_in": "initrd"})
        self.tick()
        self.assertEqual(self.ids(), ["checks"])

    def test_runtime_binary_is_called_by_absolute_path_with_minimal_env(self):
        self.tick()
        cmd, env = self.fake.calls[-1]
        self.assertEqual(cmd, [os.path.realpath(self.bin), "status", "--json"])
        self.assertEqual(sorted(env), ["LANG", "LC_ALL", "PATH"])


class Counters(Base):
    def test_first_reading_is_the_baseline(self):
        self.fake.doc = report(tamper={"LoadNotLoader": 7})      # systemd's boot-time BPF probing
        self.tick()
        self.assertEqual(self.col.snapshot(), [])

    def test_rise_raises_one_finding_per_counter(self):
        self.tick()
        self.fake.doc = report(tamper={"KeyringWrite": 1}, integrity={"ModuleSignature": 2})
        self.tick()
        nodes = {n["detail"]["counter"]: n for n in self.col.snapshot()}
        self.assertEqual(nodes["KeyringWrite"]["severity"], "high")
        self.assertEqual(nodes["ModuleSignature"]["reasons"][0]["mitre"], "T1547.006")
        self.assertEqual(nodes["ModuleSignature"]["detail"]["rise"], 2)
        self.fake.doc = report(tamper={"KeyringWrite": 3}, integrity={"ModuleSignature": 2})
        self.tick()
        self.assertEqual(len(self.col.snapshot()), 2)               # updated in place, not duplicated
        n = {x["detail"]["counter"]: x for x in self.col.snapshot()}["KeyringWrite"]
        self.assertEqual(n["detail"]["rise"], 3)

    def test_probe_counters_raise_nothing_and_signal_is_low(self):
        # systemd's per-login BPF probes move these all day (seen live in a Shirudo test VM)
        self.tick()
        self.fake.doc = report(tamper={"LoadNotLoader": 9, "MapCreate": 1, "BpfCommand": 4, "SealSignal": 1,
                                       "ObjGet": 2, "ProgAttach": 1})
        self.tick()
        sev = {n["detail"]["counter"]: n["severity"] for n in self.col.snapshot()}
        self.assertEqual(sev, {"SealSignal": "low", "ObjGet": "low", "ProgAttach": "medium"})
        self.assertEqual(self.col.status()["report"]["tamper"]["counters"]["LoadNotLoader"], 9)

    def test_reboot_rebaselines_and_restart_does_not_realert(self):
        self.tick()
        self.fake.doc = report(tamper={"Kexec": 1})
        self.tick()
        self.assertEqual(len(self.col.snapshot()), 1)
        self.col = self.make()                                      # agent restart, same boot
        self.tick()
        self.assertEqual(len(self.col.snapshot()), 1)               # still standing, not doubled
        self.boot[0] = "boot-two"                                   # reboot: counters start over
        self.fake.doc = report(tamper={"LoadNotLoader": 4})
        self.tick()
        self.assertEqual(self.col.snapshot(), [])
        self.assertTrue(any(c["kind"] == "boot" for c in self.col.status()["changes"]))

    def test_unpinned_counters_on_a_target_fail_a_check(self):
        self.fake.doc = report(tamper_attempts=None, integrity_attempts=None)
        self.tick()
        self.assertEqual(self.ids(), ["checks"])


class Upatches(Base):
    def test_loaded_unloaded_replaced_are_logged(self):
        self.fake.doc = report(upatches=[("basic", "1" * 64)])
        self.tick()
        self.fake.doc = report(upatches=[("basic", "2" * 64), ("shield", "3" * 64)])
        self.tick()
        self.fake.doc = report(upatches=[("shield", "3" * 64)])
        self.tick()
        kinds = [c["kind"] for c in reversed(self.col.status()["changes"])]
        self.assertEqual(kinds, ["upatch-loaded", "upatch-replaced", "upatch-unloaded"])
        self.assertIn("unloaded:", self.ids()[0])

    def test_mitigation_marks_cve_but_keeps_it_open(self):
        with open(os.path.join(self.tmp.name, "mit.json"), "w") as fh:
            json.dump({"mitigations": [{"upatch": "shield", "payload_sha256": "3" * 64,
                                        "cves": ["cve-2026-1111"]}]}, fh)
        self.fake.doc = report(upatches=[("shield", "3" * 64)])
        self.tick()
        vs = {"findings": [{"cve": "CVE-2026-1111", "severity": "high"}, {"cve": "CVE-2026-2222"}]}
        out = self.col.annotate_vulns(vs)
        self.assertEqual(out["findings"][0]["shirudo"]["active"], True)
        self.assertEqual(out["findings"][0]["severity"], "high")
        self.assertNotIn("shirudo", out["findings"][1])
        self.fake.doc = report(upatches=[("shield", "9" * 64)])    # a different payload is not the shield
        self.tick()
        self.assertFalse(self.col.mitigations()["CVE-2026-1111"]["active"])


class Health(Base):
    def test_absent_host_reports_nothing(self):
        os.remove(self.bin)
        self.tick()
        self.assertIsNone(self.col.summary())
        self.assertEqual(self.fake.calls, [])

    def test_not_root_is_a_blind_spot(self):
        self.col._euid = 1000
        self.tick()
        s = self.col.summary()
        self.assertEqual(s["health_state"], "failed")
        self.assertIn("needs root", s["needs_root"])
        self.assertEqual(self.fake.calls, [])

    def test_binary_not_root_controlled_is_not_run(self):
        agent.pqc_exec_controller = lambda p: 1000
        self.tick()
        self.assertEqual(self.fake.calls, [])
        self.assertIn("not controlled by root", self.col.summary()["status"])

    def test_stale_data_reads_as_stale(self):
        self.tick()
        self.fake.doc = None                                        # status keeps timing out
        self.tick(self.col.interval * 4)
        s = self.col.summary()
        self.assertTrue(s["stale"])
        self.assertEqual(s["health_state"], "failed")

    def test_unknown_schema_fails_closed(self):
        doc = copy.deepcopy(report())
        doc["schema"] = 2
        self.fake.doc = doc
        self.tick()
        self.assertIn("unsupported status schema", self.col.summary()["status"])
        self.assertIsNone(self.col.status()["report"])

    def test_never_attested_and_sensor_health_lists_it(self):
        self.tick()
        st = self.col.status()
        self.assertFalse(st["attested"])
        self.assertEqual(st["attestation"]["state"], "not verified")
        rep = object.__new__(agent.MeshReporter) if hasattr(agent, "MeshReporter") else None
        if rep is not None:
            sh = rep._sensor_health({"shirudo": self.col.summary(), "epoch": self.now[0]})
            self.assertEqual([i["name"] for i in sh["items"]], ["Shirudo status"])

    def test_responder_never_targets_shirudo(self):
        self.assertTrue(callable(agent.shirudo_task))
        self.assertFalse(agent.shirudo_task(os.getpid()))



class ExecController(unittest.TestCase):
    """Shirudo's binary sits in a read-only dm-verity image whose files keep their build-time owner."""
    BIN = "/run/shirudo/runtime/usr/bin/shirudo"
    MI = ("1 0 253:1 / / rw,relatime - ext4 /dev/vda1 rw\n"
          "30 1 0:25 / /run rw,nosuid - tmpfs tmpfs rw\n"
          "60 30 0:40 / /run/shirudo rw,nosuid,noexec - tmpfs tmpfs rw,mode=700\n"
          "70 60 253:0 / /run/shirudo/runtime ro,nosuid,nodev - %s /dev/dm-0 %s\n")

    def setUp(self):
        self._ctl, self._rp = agent.pqc_exec_controller, agent.os.path.realpath
        agent.os.path.realpath = lambda p: p
        # the image's own files are owned by uid 501; everything from /run/shirudo up is root-only
        agent.pqc_exec_controller = lambda p: 501 if p.startswith("/run/shirudo/runtime") else None
        self._links, self.links_ok = agent._shirudo_links_in_image, True      # the image isn't mounted here
        agent._shirudo_links_in_image = lambda p, image: self.links_ok

    def tearDown(self):
        agent.pqc_exec_controller, agent.os.path.realpath = self._ctl, self._rp
        agent._shirudo_links_in_image = self._links

    def ctl(self, fstype="ext4", sb="ro,norecovery", extra=""):
        return agent.shirudo_exec_controller(self.BIN, (self.MI % (fstype, sb)) + extra)

    def test_read_only_image_is_judged_by_its_mount_directory(self):
        self.assertIsNone(self.ctl())
        self.assertIsNone(self.ctl("erofs", "ro"))

    def test_writable_superblock_does_not_count(self):
        self.assertEqual(self.ctl(sb="rw"), 501)

    def test_fuse_does_not_count(self):
        self.assertEqual(self.ctl("fuse.sshfs", "ro"), 501)

    def test_bind_of_a_subdirectory_does_not_count(self):
        mi = self.MI.replace("253:0 / /run/shirudo/runtime", "253:0 /home/u/img /run/shirudo/runtime") % ("ext4", "ro")
        self.assertEqual(agent.shirudo_exec_controller(self.BIN, mi), 501)

    def test_user_controlled_mount_directory_is_refused(self):
        agent.pqc_exec_controller = lambda p: 1000 if p.startswith("/run/shirudo") else None
        self.assertEqual(self.ctl(), 1000)

    def test_top_mount_wins(self):
        # something stacked on top of the image later (a writable tmpfs) is what's actually there
        self.assertEqual(self.ctl(extra="80 70 0:50 / /run/shirudo/runtime rw - tmpfs tmpfs rw\n"), 501)

    def test_mount_point_escapes(self):
        mi = "1 0 1:1 / / rw - ext4 /dev/vda1 rw\n2 1 253:0 / /opt/my\\040img ro - ext4 /dev/dm-0 ro\n"
        agent.pqc_exec_controller = lambda p: 501 if p.startswith("/opt/my img") else None
        self.assertIsNone(agent.shirudo_exec_controller("/opt/my img/shirudo", mi, image="/opt/my img"))
        self.assertEqual(agent.shirudo_exec_controller("/opt/my img/shirudo", mi), 501)     # only Shirudo's image counts

    def test_a_link_outside_the_image_is_not_excused(self):
        self.assertEqual(agent.shirudo_exec_target(self.BIN, self.MI % ("ext4", "ro")), (self.BIN, None))
        self.links_ok = False
        self.assertEqual(self.ctl(), 501)


class CheckedFileIsTheFileThatRuns(unittest.TestCase):
    """1.18 follow-up review, finding 2: the check saw the resolved file, the runner got the configured path."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = os.path.realpath(self.tmp.name)
        self.image = os.path.join(self.dir, "runtime")
        os.makedirs(os.path.join(self.image, "usr", "bin"))
        self.real = os.path.join(self.image, "usr", "bin", "shirudo-1")
        with open(self.real, "w") as f:
            f.write("#!/bin/sh\n")
        os.chmod(self.real, 0o755)
        self.link = os.path.join(self.dir, "shirudo")
        os.symlink(self.real, self.link)

    def tearDown(self):
        self.tmp.cleanup()

    def test_the_checker_gets_the_configured_path_and_the_runner_the_checked_file(self):
        seen, real = [], agent.pqc_exec_controller
        agent.pqc_exec_controller = lambda p: seen.append(p)
        try:
            self.assertEqual(agent.shirudo_exec_target(self.link), (self.real, None))
        finally:
            agent.pqc_exec_controller = real
        self.assertEqual(seen, [self.link])                    # the link chain is part of the question

    def test_the_collector_runs_what_was_checked(self):
        fake, real = FakeShirudo(), agent.shirudo_exec_target
        col = agent.ShirudoCollector(runtime_bin=self.link, state_file=os.path.join(self.dir, "state.json"),
                                     mitigations_file=os.path.join(self.dir, "mit.json"), run_cmd=fake, euid=0)
        asked = []
        try:
            agent.shirudo_exec_target = lambda p: asked.append(p) or (self.real, None)
            col.collect_once()
            self.assertEqual((asked, [c[0][0] for c in fake.calls]), ([self.link], [self.real]))
            agent.shirudo_exec_target = lambda p: (None, 501)
            col.collect_once()
            self.assertEqual(len(fake.calls), 1)               # refused: nothing more was run
        finally:
            agent.shirudo_exec_target = real

    def test_links_in_the_image(self):
        inside = os.path.join(self.image, "usr", "bin", "shirudo")
        os.symlink("shirudo-1", inside)
        self.assertTrue(agent._shirudo_links_in_image(inside, self.image))
        self.assertFalse(agent._shirudo_links_in_image(self.link, self.image))
        out = os.path.join(self.image, "usr", "bin", "away")
        os.symlink(self.link, out)                             # leaves the image, then comes back
        self.assertFalse(agent._shirudo_links_in_image(out, self.image))


if __name__ == "__main__":
    unittest.main()
