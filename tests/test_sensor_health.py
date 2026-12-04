"""Agent side of sensor coverage (code-review finding #5).

The agent normalizes its per-subsystem meta into a compact sensor roster — ok / off / blind — that
rides every mesh check-in, so the fleet sees coverage gaps independently of connectivity.
"""
import os
import tempfile
import unittest

import agent


class FakeSecrets:
    def __init__(self):
        self.d = {}

    def get(self, k):
        return self.d.get(k)

    def set(self, k, v):
        self.d[k] = v
        return "memory"


class SensorHealth(unittest.TestCase):
    def _reporter(self):
        return agent.MeshReporter(cache=object(), secrets=FakeSecrets(),
                                  settings_file=os.path.join(tempfile.mkdtemp(), "mesh.json"))

    def test_classifies_ok_off_blind(self):
        mr = self._reporter()
        meta = {"epoch": 1000, "privilege": "user",
                "persist": {"enabled": True, "needs_root": ["/Library/LaunchDaemons"]},  # blind
                "dns": {"enabled": True},                                                # ok
                "tcc": {"enabled": False}}                                               # off
        sh = mr._sensor_health(meta)
        self.assertEqual((sh["ok"], sh["off"], sh["blind"]), (1, 1, 1))
        self.assertTrue(sh["degraded"])
        self.assertEqual(sh["privilege"], "user")
        by = {i["name"]: i for i in sh["items"]}
        self.assertEqual(by["Persistence"]["state"], "blind")
        self.assertIn("LaunchDaemons", by["Persistence"]["detail"])
        self.assertEqual(by["Persistence"]["last"], 1000)
        self.assertEqual(by["DNS"]["state"], "ok")
        self.assertEqual(by["TCC"]["state"], "off")

    def test_not_degraded_when_all_collecting(self):
        mr = self._reporter()
        meta = {"epoch": 1, "privilege": "full",
                "persist": {"enabled": True}, "dns": {"enabled": True}}
        sh = mr._sensor_health(meta)
        self.assertFalse(sh["degraded"])
        self.assertEqual(sh["blind"], 0)

    def test_skips_absent_or_malformed_subsystems(self):
        mr = self._reporter()
        sh = mr._sensor_health({"epoch": 1, "persist": "not-a-dict"})
        self.assertEqual(sh["items"], [])

    # --- liveness, not a static flag (finding #5 re-review) --------------
    def test_stopped_stream_is_blind_despite_enabled(self):
        mr = self._reporter()
        # A stopped eslogger stream keeps enabled=True but its status says it ended.
        sh = mr._sensor_health({"epoch": 1, "esf": {"enabled": True,
                                                    "status": "stopped (eslogger stream ended)"}})
        by = {i["name"]: i for i in sh["items"]}
        self.assertEqual(by["ESF"]["state"], "blind")        # not "ok"
        self.assertEqual(sh["blind"], 1)

    def test_denied_access_is_blind(self):
        mr = self._reporter()
        sh = mr._sensor_health({"epoch": 1, "tcc": {"enabled": True, "status": "permission denied"}})
        self.assertEqual({i["name"]: i for i in sh["items"]}["TCC"]["state"], "blind")

    def test_live_stream_is_ok(self):
        mr = self._reporter()
        sh = mr._sensor_health({"epoch": 1, "esf": {"enabled": True, "status": "live"}})
        self.assertEqual({i["name"]: i for i in sh["items"]}["ESF"]["state"], "ok")

    def test_last_activity_prefers_collector_timestamp(self):
        mr = self._reporter()
        sh = mr._sensor_health({"epoch": 9999, "esf": {"enabled": True, "status": "live",
                                                       "last_event": 4242}})
        self.assertEqual({i["name"]: i for i in sh["items"]}["ESF"]["last"], 4242)  # real activity, not snapshot clock

    def test_restart_and_loss_counters_surface(self):
        mr = self._reporter()
        sh = mr._sensor_health({"epoch": 1, "esf": {"enabled": True, "status": "live",
                                                    "restarts": 3, "dropped": 17}})
        esf = {i["name"]: i for i in sh["items"]}["ESF"]
        self.assertEqual(esf["restarts"], 3)
        self.assertEqual(esf["lost"], 17)

    def test_failed_start_status_is_blind_not_off(self):
        # Finding #5 re-review: a FAILED eslogger start must read as BLIND (enabled, can't collect), not
        # as a deliberate OFF — the normalizer distinguishes the two by status, not a flipped flag.
        mr = self._reporter()
        sh = mr._sensor_health({"epoch": 1, "esf": {"enabled": True,
                                                    "status": "failed to start eslogger (no entitlement)"}})
        self.assertEqual({i["name"]: i for i in sh["items"]}["ESF"]["state"], "blind")


    # --- structured health beats keyword matching (finding #5, round 3) ---
    def test_exhausted_retries_read_as_blind(self):
        # The final status text ("stream keeps dying — gave up…") matched none of the old keywords, so an
        # exhausted sensor read as HEALTHY. The structured state decides now.
        mr = self._reporter()
        sh = mr._sensor_health({"epoch": 1, "esf": {"enabled": True, "health_state": "failed",
                                                    "status": "eslogger stream keeps dying — gave up after 8 restarts"}})
        self.assertEqual({i["name"]: i for i in sh["items"]}["ESF"]["state"], "blind")

    def test_structured_live_beats_status_keywords(self):
        mr = self._reporter()
        sh = mr._sensor_health({"epoch": 1, "esf": {"enabled": True, "health_state": "live",
                                                    "status": "live (recovered from an earlier error)"}})
        self.assertEqual({i["name"]: i for i in sh["items"]}["ESF"]["state"], "ok")

    def test_restarting_is_blind(self):
        mr = self._reporter()
        sh = mr._sensor_health({"epoch": 1, "esf": {"enabled": True, "health_state": "restarting",
                                                    "status": "stopped (eslogger stream ended)"}})
        self.assertEqual({i["name"]: i for i in sh["items"]}["ESF"]["state"], "blind")


class ESFCollectorInstrumentation(unittest.TestCase):
    """Finding #5 re-review: the collector itself must keep enabled=True on a failed start (so the roster
    shows BLIND, not off) and expose real restart/loss counters."""

    def test_failed_eslogger_start_stays_enabled_and_surfaces_counters(self):
        orig_euid, orig_which, orig_popen = os.geteuid, agent.shutil.which, agent.subprocess.Popen
        try:
            os.geteuid = lambda: 0
            agent.shutil.which = lambda n: "/usr/bin/eslogger" if n == "eslogger" else orig_which(n)
            c = agent.ESFCollector(history=None, enabled=True)
            agent.shutil.which = orig_which
            self.assertTrue(c.enabled)                       # constructed enabled (root + bin present)

            def boom(*a, **k):
                c._stopping = True                           # exit the supervise loop after this failure
                raise OSError("no ES entitlement")
            agent.subprocess.Popen = boom
            c._run()
            self.assertTrue(c.enabled)                       # NOT flipped off by a runtime start failure
            self.assertIn("fail", c.status.lower())
            s = c.summary()
            self.assertIn("restarts", s)
            self.assertIn("dropped", s)
        finally:
            os.geteuid, agent.shutil.which, agent.subprocess.Popen = orig_euid, orig_which, orig_popen

    def test_exhausted_restarts_end_in_failed_state(self):
        orig_euid, orig_which, orig_popen, orig_sleep = (os.geteuid, agent.shutil.which,
                                                         agent.subprocess.Popen, agent.time.sleep)
        try:
            os.geteuid = lambda: 0
            agent.shutil.which = lambda n: "/usr/bin/eslogger" if n == "eslogger" else orig_which(n)
            c = agent.ESFCollector(history=None, enabled=True)
            agent.shutil.which = orig_which
            c._RESTART_MAX = 2
            agent.time.sleep = lambda _s: None

            def boom(*a, **k):
                raise OSError("no ES entitlement")
            agent.subprocess.Popen = boom
            c._run()                                         # retries, then gives up
            self.assertEqual(c.health_state, "failed")
            self.assertEqual(c.restarts, 2)                  # real restart attempts were counted
            self.assertTrue(c.enabled)
            mr = agent.MeshReporter(cache=object(), secrets=FakeSecrets(),
                                    settings_file=os.path.join(tempfile.mkdtemp(), "mesh.json"))
            sh = mr._sensor_health({"epoch": 1, "esf": c.summary()})
            self.assertEqual({i["name"]: i for i in sh["items"]}["ESF"]["state"], "blind")
        finally:
            os.geteuid, agent.shutil.which, agent.subprocess.Popen, agent.time.sleep = (
                orig_euid, orig_which, orig_popen, orig_sleep)


if __name__ == "__main__":
    unittest.main()
