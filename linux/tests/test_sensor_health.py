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

    # --- the real-time collector is keyed 'realtime' on Linux, not 'esf' (finding #5b) ---
    def test_realtime_collector_is_surfaced(self):
        mr = self._reporter()
        # The Linux meta carries the real-time collector under 'realtime' — the roster must read it (the
        # old code looked for 'esf' and silently dropped the single most important Linux sensor).
        sh = mr._sensor_health({"epoch": 1, "realtime": {"enabled": True, "status": "live"}})
        names = {i["name"] for i in sh["items"]}
        self.assertIn("Real-time events", names)
        self.assertEqual({i["name"]: i for i in sh["items"]}["Real-time events"]["state"], "ok")

    def test_stopped_realtime_is_blind(self):
        mr = self._reporter()
        sh = mr._sensor_health({"epoch": 1, "realtime": {"enabled": True,
                                                         "status": "stopped (netlink closed)"}})
        self.assertEqual({i["name"]: i for i in sh["items"]}["Real-time events"]["state"], "blind")

    def test_last_activity_prefers_collector_timestamp(self):
        mr = self._reporter()
        sh = mr._sensor_health({"epoch": 9999, "realtime": {"enabled": True, "status": "live",
                                                            "last_event": 4242}})
        self.assertEqual({i["name"]: i for i in sh["items"]}["Real-time events"]["last"], 4242)

    def test_restart_and_loss_counters_surface(self):
        # Finding #5 re-review: the real-time collector's restart/loss counters reach the roster.
        mr = self._reporter()
        sh = mr._sensor_health({"epoch": 1, "realtime": {"enabled": True, "status": "live",
                                                         "restarts": 2, "dropped": 9}})
        rt = {i["name"]: i for i in sh["items"]}["Real-time events"]
        self.assertEqual(rt["restarts"], 2)
        self.assertEqual(rt["lost"], 9)

    def test_unavailable_exec_source_is_blind(self):
        # A failed exec stream (enabled, can't collect execs) is a real blind spot, not an off.
        mr = self._reporter()
        sh = mr._sensor_health({"epoch": 1, "realtime": {"enabled": True,
                                                         "status": "exec source unavailable (x); files-only"}})
        self.assertEqual({i["name"]: i for i in sh["items"]}["Real-time events"]["state"], "blind")

    def test_files_only_is_collecting_not_blind(self):
        # A non-root agent collecting FILE events only is intentionally files-only — collecting, not blind.
        mr = self._reporter()
        sh = mr._sensor_health({"epoch": 1, "realtime": {"enabled": True,
                                                         "status": "files-only (exec events need sudo)"}})
        self.assertEqual({i["name"]: i for i in sh["items"]}["Real-time events"]["state"], "ok")


class RealtimeSourcesSplit(unittest.TestCase):
    """Finding #5, round 3: process (netlink) and file (inotify) coverage are reported INDEPENDENTLY, and
    structured health decides blind/ok — a live file watcher must not mask a dead process stream."""

    def _reporter(self):
        return agent.MeshReporter(cache=object(), secrets=FakeSecrets(),
                                  settings_file=os.path.join(tempfile.mkdtemp(), "mesh.json"))

    def _items(self, sources):
        sh = self._reporter()._sensor_health({"epoch": 1, "realtime": {
            "enabled": True, "status": "live", "sources": sources}})
        return {i["name"]: i for i in sh["items"]}

    def test_dead_exec_stream_not_masked_by_live_file_watch(self):
        by = self._items({"exec": {"enabled": True, "health_state": "failed",
                                   "status": "exec stream keeps failing — gave up after 8 restarts; files-only"},
                          "file": {"enabled": True, "health_state": "live", "status": "live (12 dirs watched)"}})
        self.assertEqual(by["Real-time process events"]["state"], "blind")
        self.assertEqual(by["Real-time file events"]["state"], "ok")
        self.assertNotIn("Real-time events", by)              # combined item replaced by the split

    def test_dead_file_watch_not_masked_by_live_exec_stream(self):
        by = self._items({"exec": {"enabled": True, "health_state": "live", "status": "live"},
                          "file": {"enabled": True, "health_state": "failed",
                                   "status": "file watch keeps failing — gave up after 8 rebuilds"}})
        self.assertEqual(by["Real-time process events"]["state"], "ok")
        self.assertEqual(by["Real-time file events"]["state"], "blind")

    def test_non_root_process_coverage_is_blind_with_reason(self):
        by = self._items({"exec": {"enabled": True, "health_state": "needs_root",
                                   "needs_root": ["exec/exit events (netlink cn_proc) need root"]},
                          "file": {"enabled": True, "health_state": "live"}})
        self.assertEqual(by["Real-time process events"]["state"], "blind")
        self.assertIn("need root", by["Real-time process events"]["detail"])
        self.assertEqual(by["Real-time file events"]["state"], "ok")

    def test_file_watch_rebuilds_instead_of_exiting_on_init_failure(self):
        c = agent.RealtimeEvents(history=None, enabled=False)    # platform-neutral construction
        c.enabled, c.file_state, c._RESTART_MAX = True, "starting", 2
        c._stop.wait = lambda _t: False                          # no real backoff in the test
        orig = agent.ctypes.CDLL
        try:
            def no_libc(*a, **k):
                raise OSError("libc.so.6: cannot open shared object file")
            agent.ctypes.CDLL = no_libc
            c._file_source()                                     # retries, then gives up — never a silent exit
        finally:
            agent.ctypes.CDLL = orig
        self.assertEqual(c.file_restarts, 2)
        self.assertEqual(c.file_state, "failed")
        src = c.summary()["sources"]["file"]
        self.assertEqual((src["health_state"], src["restarts"]), ("failed", 2))


class InotifyCoverageTests(unittest.TestCase):
    """Finding #5, round 4: zero successful watch registrations must never read as live, and partial
    coverage is reported as a gap naming the unwatched directories."""

    class _Libc:
        def __init__(self, ok_dirs):
            self.ok_dirs, self.next_wd = set(ok_dirs), 1

        def inotify_init1(self, _flags):
            return os.open(os.devnull, os.O_RDONLY)          # a real fd the collector can poll and close

        def inotify_add_watch(self, _fd, path, _mask):
            if path.decode() not in self.ok_dirs:
                return -1
            self.next_wd += 1
            return self.next_wd                              # distinct per directory, like the kernel

    def _collector(self, ok_dirs):
        c = agent.RealtimeEvents(history=None, enabled=False)   # platform-neutral construction
        c.enabled, c.file_state, c._RESTART_MAX = True, "starting", 2
        c._stop.wait = lambda _t: False
        c._watch_targets = lambda: ({"/watch/a", "/watch/b"}, set())
        c._libc = self._Libc(ok_dirs)
        return c

    def test_zero_registrations_is_never_live_and_retries(self):
        c = self._collector(ok_dirs=())
        seen = []
        real = c._file_coverage
        c._file_coverage = lambda w, d: (seen.append(1), real(w, d))
        c._file_source()
        self.assertEqual(seen, [])                           # never reported coverage it didn't have
        self.assertEqual(c.file_state, "failed")             # retried, then gave up — BLIND
        self.assertEqual(c.file_restarts, 2)
        by = {i["name"]: i for i in agent.MeshReporter(
            cache=object(), secrets=FakeSecrets(),
            settings_file=os.path.join(tempfile.mkdtemp(), "mesh.json"))._sensor_health(
            {"epoch": 1, "realtime": c.summary()})["items"]}
        self.assertEqual(by["Real-time file events"]["state"], "blind")

    def test_partial_registration_is_reported_as_a_gap(self):
        c = self._collector(ok_dirs=("/watch/a",))
        real = c._file_coverage

        def once(w, d):
            real(w, d)
            c._stop.set()                                    # inspect right after coverage is computed
        c._file_coverage = once
        c._file_source()
        self.assertEqual(c.file_state, "partial")
        self.assertEqual(c.file_unwatched, ["/watch/b"])
        self.assertIn("1 of 2", c.file_status)
        src = c.summary()["sources"]["file"]
        self.assertEqual(src["coverage"], {"requested": 2, "unwatched": ["/watch/b"]})
        by = {i["name"]: i for i in agent.MeshReporter(
            cache=object(), secrets=FakeSecrets(),
            settings_file=os.path.join(tempfile.mkdtemp(), "mesh.json"))._sensor_health(
            {"epoch": 1, "realtime": c.summary()})["items"]}
        self.assertEqual(by["Real-time file events"]["state"], "blind")
        self.assertIn("/watch/b", by["Real-time file events"]["detail"])

    def test_shared_watch_descriptor_still_counts_both_paths(self):
        # Two paths to the same inode (e.g. a bind mount) get the SAME wd from the kernel. Coverage is
        # tracked by path, so that is still full coverage, not a false "partial".
        c = self._collector(ok_dirs=("/watch/a", "/watch/b"))
        c._libc.inotify_add_watch = lambda _fd, path, _m: 7
        real = c._file_coverage

        def once(w, d):
            real(w, d)
            c._stop.set()
        c._file_coverage = once
        c._file_source()
        self.assertEqual((c.file_state, c.file_unwatched), ("live", []))

    # --- round 5: the FULL missing set is retried; kernel-removed watches leave coverage ---
    def test_retry_covers_more_than_the_display_list(self):
        dirs = ["/watch/d%02d" % i for i in range(25)]
        c = self._collector(ok_dirs=(dirs[-1],))                 # only one watch succeeds at first
        c._watch_targets = lambda: (set(dirs), set())
        orig_retry = agent.RT_WATCH_RETRY_SECS
        calls = []
        real = c._file_coverage

        def cov(w, d):
            real(w, d)
            calls.append(c.file_state)
            if len(calls) == 1:
                self.assertEqual(len(c.file_unwatched), 20)      # display list is capped …
                self.assertEqual(len(c._file_missing), 24)       # … the retry set is not
                c._libc.ok_dirs = set(dirs)                      # now every directory can be watched
            else:
                c._stop.set()
        c._file_coverage = cov
        try:
            agent.RT_WATCH_RETRY_SECS = 0
            c._file_source()
        finally:
            agent.RT_WATCH_RETRY_SECS = orig_retry
        self.assertEqual(calls, ["partial", "live"])             # all 24 retried, not just the first 20
        self.assertEqual(c._file_missing, [])

    def test_kernel_removed_watch_leaves_coverage(self):
        import struct as _st
        c = self._collector(ok_dirs=("/watch/a", "/watch/b"))
        r, w = os.pipe()
        c._libc.inotify_init1 = lambda _f: r
        # wd 2 is /watch/a (first registration). The kernel removes it, and also reports a queue overflow.
        os.write(w, _st.pack("=iIII", 2, agent._IN_IGNORED, 0, 0)
                 + _st.pack("=iIII", -1, agent._IN_Q_OVERFLOW, 0, 0))
        calls = []
        real = c._file_coverage

        def cov(wanted, watched):
            real(wanted, watched)
            calls.append(c.file_state)
            if len(calls) == 2:
                c._stop.set()
        c._file_coverage = cov
        try:
            c._file_source()
        finally:
            os.close(w)
        self.assertEqual(calls, ["live", "partial"])            # a vanished watch is no longer counted
        self.assertEqual(c.file_unwatched, ["/watch/a"])
        self.assertIn("/watch/a", c._file_missing)              # and it is back in the retry set
        self.assertEqual(c.counts.get("dropped_file"), 1)       # kernel event loss is counted

    def test_removed_shared_descriptor_invalidates_every_alias(self):
        # Auditor's repro (round 6): two watched paths share ONE descriptor (same inode). When the kernel
        # removes that watch, BOTH paths must leave coverage and enter the retry set.
        import struct as _st
        c = self._collector(ok_dirs=("/watch/a", "/watch/b"))
        c._libc.inotify_add_watch = lambda _fd, path, _m: 7          # same wd for both paths
        r, w = os.pipe()
        c._libc.inotify_init1 = lambda _f: r
        os.write(w, _st.pack("=iIII", 7, agent._IN_IGNORED, 0, 0))
        calls = []
        real = c._file_coverage

        def cov(wanted, watched):
            real(wanted, watched)
            calls.append(c.file_state)
            if len(calls) == 2:
                c._stop.set()
        c._file_coverage = cov
        try:
            c._file_source()
        finally:
            os.close(w)
        self.assertEqual(calls[0], "live")
        self.assertEqual(sorted(c._file_missing), ["/watch/a", "/watch/b"])   # both aliases invalidated
        self.assertEqual(sorted(c.file_unwatched), ["/watch/a", "/watch/b"])

    def test_full_registration_is_live(self):
        c = self._collector(ok_dirs=("/watch/a", "/watch/b"))
        real = c._file_coverage

        def once(w, d):
            real(w, d)
            c._stop.set()
        c._file_coverage = once
        c._file_source()
        self.assertEqual((c.file_state, c.file_unwatched), ("live", []))


if __name__ == "__main__":
    unittest.main()
