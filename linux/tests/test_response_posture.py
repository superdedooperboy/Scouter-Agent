#!/usr/bin/env python3
"""The response posture: what the mode, automatic response, the AI stage, the breaker and the restart policy do
when they change at the same time, can't be saved, or cut short something already chosen (1.18 follow-up review,
round 4). The same file lives in both agents' test folders.

Nothing here touches the real home folder or settings. Pure stdlib.
    python3 -m unittest discover -s tests -v
"""
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import agent  # noqa: E402


class Held:
    """A lock that keeps one thread waiting at its door until told to go on."""
    def __init__(self, lock, name):
        self.lock, self.name = lock, name
        self.arrived, self.go = threading.Event(), threading.Event()

    def __enter__(self):
        if threading.current_thread().name == self.name and not self.go.is_set():
            self.arrived.set()
            self.go.wait(10)
        return self.lock.__enter__()

    def __exit__(self, *a):
        return self.lock.__exit__(*a)


class AfterGate:
    """The gate, which runs `then` on another thread once it's open again after `check` was called."""

    def __init__(self, lock, then):
        self.lock, self.then, self.depth, self.armed = lock, then, 0, False

    def after(self, check):
        def call():
            self.armed = True
            return check()
        return call

    def __enter__(self):
        got = self.lock.__enter__()
        self.depth += 1
        return got

    def __exit__(self, *a):
        self.depth -= 1
        run = self.then if self.armed and not self.depth else None
        if run:
            self.then = None
        self.lock.__exit__(*a)
        if run:
            t = threading.Thread(target=run)
            t.start()
            t.join(15)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir, self.notes = os.path.realpath(self.tmp.name), []
        for name in ("notify_all", "notify_desktop"):
            if hasattr(agent, name):
                p = mock.patch.object(agent, name, lambda *a, **kw: self.notes.append(" ".join(map(str, a))))
                p.start()
                self.addCleanup(p.stop)
        self.r = self.responder()
        self.r.mode = "defensive"

    def responder(self, **kw):
        """As after a restart: the settings come from this test's file."""
        p = mock.patch.object(agent.Responder, "_apply_settings", lambda r: None)
        with p:
            r = agent.Responder(**dict({"locked": False}, **kw))
        for name in ("state.json", "audit.log", "settings.json"):
            setattr(r, name.split(".")[0] + "_file", os.path.join(self.dir, name))
        r.quarantine_dir, r.ledger, r.SETTINGS_RETRY = os.path.join(self.dir, "q"), {}, 0.05
        r.ai = mock.Mock()
        r.ai.available.return_value = True
        r._apply_settings()
        return r

    def posture(self, r):
        return r.mode, r.auto_mode, r.ai_auto, r.launch_policy

    def retried(self):
        """Wait for the retry to find everything saved and stop."""
        end = time.time() + 10
        while self.r._retrying and time.time() < end:
            time.sleep(0.01)
        self.assertFalse(self.r._retrying)

    def audited(self, what):
        with open(self.r.audit_file, encoding="utf-8") as f:
            return [d["result"] for d in map(json.loads, f) if d["action"] == what]

    def no_space(self):
        real = os.replace

        def replace(a, b):
            if b == self.r.settings_file:
                raise OSError(28, "No space left on device")
            return real(a, b)
        return mock.patch.object(agent.os, "replace", replace)

    def alert(self, name, rank=5):
        path = os.path.join(self.dir, name)
        with open(path, "w", encoding="utf-8") as f:
            f.write("x")
        rec = {"action": "quarantine", "target": {"path": path}, "confidence": "certain", "confidence_rank": rank,
               "reversible": True, "rationale": ""}
        return {"id": "file:" + name, "type": "file", "label": name, "severity": "high", "detail": {"path": path},
                "rec": rec, "plan": {"source": "test", "actions": [rec]}}

    def there(self, node):
        return os.path.exists(node["detail"]["path"])


class Changes(Base):
    STAGES = (("auto_mode", "set_auto_mode"), ("ai_auto", "set_ai_auto"))

    def test_disarming_and_going_live_at_the_same_time(self):
        """Finding 1. Whichever comes first, a disarmed host is never live, and arming again doesn't make it live."""
        for field, setter in self.STAGES:
            for disarm_first in (True, False):
                self.r.set_mode("defensive")
                getattr(self.r, setter)("off")
                real, got = self.r._auto_gate, []
                self.r._auto_gate = gate = Held(real, "second")
                go_live = lambda: got.append(getattr(self.r, setter)("live"))              # noqa: E731
                disarm = lambda: self.assertTrue(self.r.set_mode("scouting")["ok"])        # noqa: E731
                first, second = (disarm, go_live) if disarm_first else (go_live, disarm)
                t = threading.Thread(target=second, name="second")
                t.start()
                self.assertTrue(gate.arrived.wait(10))          # past every check it makes before the gate
                first()
                gate.go.set()
                t.join(10)
                self.r._auto_gate = real
                self.assertEqual(got[0]["ok"], not disarm_first, (field, disarm_first))
                self.assertNotEqual(getattr(self.r, field), "live", (field, disarm_first))
                self.assertTrue(self.r.set_mode("defensive")["ok"])
                self.assertNotEqual(getattr(self.r, field), "live", (field, disarm_first))

    def test_a_choice_does_not_survive_switching_off_and_on_again(self):
        self.r.auto_mode = "live"
        real = self.r.act

        def late(*a, **kw):
            self.r.set_auto_mode("off")
            self.r.set_auto_mode("live")
            return real(*a, **kw)
        node = self.alert("a")
        with mock.patch.object(self.r, "act", late):
            self.r.auto_evaluate([node])
        self.assertEqual((self.there(node), self.r.ledger), (True, {}))
        self.r.auto_evaluate([node])                            # chosen again, under the setting in force now
        self.assertFalse(self.there(node))

    def test_a_choice_made_at_counter_offensives_certainty_ends_with_that_mode(self):
        self.r.mode, self.r.auto_mode = "counter", "live"
        real, node = self.r.act, self.alert("a", rank=agent.AUTO_CONFIDENCE_FLOOR["counter"])

        def late(*a, **kw):
            self.r.set_mode("defensive")
            return real(*a, **kw)
        with mock.patch.object(self.r, "act", late):
            self.r.auto_evaluate([node])
        self.r.auto_evaluate([node])                            # below Defensive's floor
        self.assertEqual((self.there(node), self.r.ledger, self.r.auto_mode), (True, {}, "live"))
        self.r.set_mode("counter")
        self.r.auto_evaluate([node])
        self.assertFalse(self.there(node))


class Saving(Base):
    def test_a_refused_restart_policy_never_reaches_the_disk(self):
        """Finding 2. Another setting is saved while the restart policy waits for its own save, which then fails."""
        self.r.set_auto_mode("live")
        real, got = self.r._settings_lock, []
        self.r._settings_lock = gate = Held(real, "policy")
        t = threading.Thread(target=lambda: got.append(self.r.set_launch_policy("restore")), name="policy")
        t.start()
        self.assertTrue(gate.arrived.wait(10))
        self.assertNotIn("warning", self.r.set_remote_enabled(True))
        with self.no_space():
            gate.go.set()
            t.join(10)
        self.r._settings_lock = real
        self.assertEqual((got[0]["ok"], got[0]["saved"]), (False, False))
        self.assertEqual(self.posture(self.r), ("defensive", "live", "off", "scouting"))
        again = self.responder()
        self.assertEqual((self.posture(again), again.remote_enabled), (("scouting", "off", "off", "scouting"), True))
        self.assertTrue(self.r.set_launch_policy("restore")["ok"])
        self.assertEqual(self.posture(self.responder()), ("defensive", "live", "off", "restore"))

    def test_a_restart_policy_given_for_one_launch_is_not_saved(self):
        self.r.set_auto_mode("live")
        once = self.responder(launch_policy="restore")
        self.assertEqual(self.posture(once), ("defensive", "live", "off", "restore"))
        self.assertTrue(once.set_mode("counter")["ok"])         # any other setting writes the whole file
        self.assertEqual(self.posture(self.responder()), ("scouting", "off", "off", "scouting"))

    def test_the_breakers_pause_survives_a_failed_save(self):
        """Finding 3."""
        self.r.set_launch_policy("restore")
        self.r.set_ai_auto("live")
        self.r.set_auto_mode("live")
        nodes = [self.alert(str(i)) for i in range(self.r.BREAKER_MAX + 1)]
        with self.no_space():
            self.r.auto_evaluate([dict(n, severity="info") for n in nodes])     # "info": none go to the AI worker
            self.assertEqual([self.there(n) for n in nodes], [False] * self.r.BREAKER_MAX + [True])
            self.assertEqual(self.posture(self.r), ("defensive", "dry-run", "dry-run", "restore"))
            self.assertEqual(self.posture(self.responder())[1:3], ("live", "live"))     # what the warning is about
            self.assertIn("not saved: No space left on device", self.audited("auto-breaker-trip")[0])
            self.assertIn("could not be saved (No space left on device)", self.notes[-1])
            self.assertEqual(self.r.status()["settings_unsaved"], "No space left on device")
            time.sleep(0.3)                                     # still no space: still pending, still one thread
            self.assertEqual(self.audited("settings-saved"), [])
            self.assertIsNotNone(self.r._unsaved)
            mine = [t for t in threading.enumerate() if getattr(getattr(t, "_target", None), "__self__", None) is self.r
                    and t.name == "settings-retry"]
            self.assertEqual(len(mine), 1)
        self.retried()                                          # storage is back; no console or mesh has to ask
        self.assertEqual(self.posture(self.responder()), ("defensive", "dry-run", "dry-run", "restore"))
        self.assertEqual((self.r.status()["settings_unsaved"], len(self.audited("settings-saved"))), (None, 1))
        with self.no_space():                                   # and a later failure starts over
            self.assertIn("warning", self.r.set_auto_mode("off"))
        self.retried()
        self.assertEqual(self.responder().auto_mode, "off")

    def over_the_limit(self, stage=None):
        """One more automatic choice when the breaker has no slot left."""
        self.r._auto_acts.extend([time.time()] * self.r.BREAKER_MAX)
        return self.r._auto_act(stage or self.r.auto_stage("auto_mode"), lambda: self.fail("it was carried out"))

    def test_a_later_save_covers_the_pending_one(self):
        self.r.SETTINGS_RETRY = 0.5
        self.r.set_launch_policy("restore")
        self.r.set_auto_mode("live")
        with self.no_space():
            self.assertIsNone(self.over_the_limit())
        self.assertNotIn("warning", self.r.set_auto_mode("live"))       # the operator's later choice saves it all
        self.retried()
        self.assertEqual((self.r.auto_mode, self.responder().auto_mode), ("live", "live"))
        self.assertEqual(self.audited("settings-saved"), [])

    def test_a_breaker_with_nothing_left_to_pause_says_nothing(self):
        self.r.auto_mode = "live"
        stage = self.r.auto_stage("auto_mode")
        self.r.set_auto_mode("off")
        self.assertTrue(self.over_the_limit(stage)["changed"])
        self.assertEqual((self.r.auto_mode, self.notes, self.audited("auto-breaker-trip")), ("off", [], []))


class Breaker(Base):
    """Fifth review: both automatic stages share one limit."""

    def go_live(self, used):
        self.r.set_launch_policy("restore")                     # so that responder() shows what was saved
        self.r.set_auto_mode("live")
        self.r.set_ai_auto("live")
        self.r._auto_acts.extend([time.time()] * used)

    def meet(self):
        """Hold each stage right after it has read the count, until the other has too, or can't."""
        real, door = self.r._breaker_tripped, threading.Barrier(2)

        def tripped():
            got = real()
            try:
                door.wait(0.5)
            except threading.BrokenBarrierError:
                pass
            return got
        return mock.patch.object(self.r, "_breaker_tripped", tripped)

    def both(self, *jobs):
        errors = []

        def run(job):
            try:
                job()
            except Exception as e:  # noqa: BLE001
                errors.append(e)
        threads = [threading.Thread(target=run, args=(j,)) for j in jobs]
        for t in threads:
            t.start()
        for t in threads:
            t.join(15)
        self.assertEqual(errors, [])

    def decide(self, decision):
        self.r.ai.decide_response = lambda payload: {"ok": True, "decision": decision, "assessment": "",
                                                     "confidence": "high"}

    def test_both_stages_at_the_last_slot(self):
        self.go_live(self.r.BREAKER_MAX - 1)
        self.decide("act")
        rule, ai = self.alert("rule"), self.alert("ai")
        with self.meet():
            self.both(lambda: self.r.auto_evaluate([dict(rule, severity="info")]), lambda: self.r._process_ai_job(ai))
        self.assertEqual(sorted([self.there(rule), self.there(ai)]), [False, True])
        self.assertEqual((len(self.r._auto_acts), len(self.r.ledger)), (self.r.BREAKER_MAX, 1))
        self.assertEqual((self.r.auto_mode, self.r.ai_auto), ("dry-run", "dry-run"))
        self.assertEqual(len(self.audited("auto-breaker-trip")), 1)

    def test_an_ai_undo_is_only_a_suggestion(self):
        contained = self.alert("contained")
        self.assertTrue(self.r.act("quarantine", contained["rec"]["target"], confirm=True)["ok"])
        token = next(iter(self.r.ledger))
        self.go_live(0)
        self.decide("undo")
        with mock.patch.object(self.r, "_active_token_for_node", lambda n: token):
            self.r._process_ai_job(contained)
        self.assertFalse(self.there(contained))                         # still contained
        self.assertEqual((list(self.r.ledger), len(self.r._auto_acts)), ([token], 0))
        last = self.r.auto_log[-1]
        self.assertEqual((last["decision"], last["action"], last["executed"], last["suggest_undo"]),
                         ("suggests undo", None, False, token))
        self.assertEqual(self.audited("ai-review"), ["suggests undo"])
        self.assertIn("your decision", " ".join(self.notes))
        self.assertTrue(self.r.undo(token)["ok"])                       # the operator's own undo
        self.assertTrue(self.there(contained))

    def trip_then_enable(self, ai):
        """What happens meanwhile: the AI stage meets the full window, then the operator switches rules on again."""
        def run():
            self.r._process_ai_job(ai)
            self.assertTrue(self.r.set_auto_mode("live")["ok"])
        return run

    def check_still_live(self, rule):
        """One pause for the old alerts, then the operator's choice stands until a new alert meets the limit."""
        self.assertEqual((self.r.auto_mode, self.responder().auto_mode, len(self.r._auto_acts)),
                         ("live", "live", self.r.BREAKER_MAX))
        self.assertEqual((len(self.audited("auto-breaker-trip")), len(self.r.ledger)), (1, 0))
        self.assertTrue(self.there(rule))
        fresh = self.alert("fresh")
        self.r.auto_evaluate([dict(fresh, severity="info")])
        self.assertEqual((self.r.auto_mode, self.there(fresh)), ("dry-run", True))
        self.assertEqual(len(self.audited("auto-breaker-trip")), 2)

    def test_an_old_check_does_not_pause_what_was_switched_on_again(self):
        """Sixth review: the evaluator has seen the full window, and the rest happens as soon as the gate opens."""
        self.go_live(self.r.BREAKER_MAX)
        self.decide("act")
        rule = self.alert("rule")
        self.r._auto_gate = gate = AfterGate(self.r._auto_gate, self.trip_then_enable(self.alert("ai")))
        with mock.patch.object(self.r, "_breaker_tripped", gate.after(self.r._breaker_tripped)):
            self.r.auto_evaluate([dict(rule, severity="info")])
        self.assertIsNone(gate.then)
        self.check_still_live(rule)

    def test_nor_does_a_choice_held_before_the_check(self):
        self.go_live(self.r.BREAKER_MAX)
        self.decide("act")
        rule, meanwhile, real = self.alert("rule"), [self.trip_then_enable(self.alert("ai"))], self.r._auto_act

        def late(*a):
            if meanwhile:
                meanwhile.pop()()
            return real(*a)
        with mock.patch.object(self.r, "_auto_act", late):
            self.r.auto_evaluate([dict(rule, severity="info")])
        self.check_still_live(rule)

    def test_switching_on_before_the_pause_is_saved(self):
        self.go_live(self.r.BREAKER_MAX)
        rule, real = self.alert("rule"), self.r._breaker_paused

        def slow():
            self.assertEqual((self.r.auto_mode, self.r.ai_auto), ("dry-run", "dry-run"))
            self.assertTrue(self.r.set_auto_mode("live")["ok"])
            real()
        with mock.patch.object(self.r, "_breaker_paused", slow):
            self.r.auto_evaluate([dict(rule, severity="info")])
        self.assertEqual(self.responder().ai_auto, "dry-run")
        self.check_still_live(rule)

    def test_a_failed_action_gives_its_slot_back(self):
        self.go_live(self.r.BREAKER_MAX - 1)
        gone, node = self.alert("gone"), self.alert("a")
        os.remove(gone["detail"]["path"])
        self.r.auto_evaluate([dict(n, severity="info") for n in (gone, node)])
        self.assertEqual((self.there(node), len(self.r._auto_acts)), (False, self.r.BREAKER_MAX))
        self.assertEqual(self.r.auto_mode, "live")              # full, not exceeded: the next one pauses it


class AIReviews(Base):
    """Finding 4, through the real queue and worker."""

    def setUp(self):
        super().setUp()
        self.calls, self.inside, self.answer = [], threading.Event(), threading.Event()
        self.reply = {"ok": True, "decision": "act", "assessment": "", "confidence": "high"}

        def decide(payload):
            self.calls.append(payload["alert"]["label"])
            self.inside.set()
            self.answer.wait(10)
            return dict(self.reply)
        self.r.ai.decide_response = decide
        self.addCleanup(self.answer.set)

    def settle(self, reviews):
        end = time.time() + 10
        while time.time() < end and (len(self.reviewed()) < reviews or self.r._ai_q):
            time.sleep(0.01)
        time.sleep(0.05)
        self.assertEqual(len(self.reviewed()), reviews)

    def reviewed(self):
        return [e for e in list(self.r.auto_log) if e.get("ai")]

    def test_a_review_cut_short_is_done_again(self):
        for switch, back in ((lambda: self.r.set_ai_auto("off"), lambda: self.r.set_ai_auto("live")),
                             (lambda: self.r.set_mode("scouting"),
                              lambda: (self.r.set_mode("defensive"), self.r.set_ai_auto("live")))):
            self.r.auto_log.clear()
            self.r._ai_seen.clear()
            self.calls.clear()
            self.inside.clear()
            self.answer.clear()
            self.assertTrue(self.r.set_ai_auto("live")["ok"])
            during, queued = self.alert("during"), self.alert("queued")
            self.r.auto_evaluate([during, queued])
            self.assertTrue(self.inside.wait(10))
            switch()                                            # one is with the model, the other not started yet
            off = self.r.ai_auto == "off"
            self.answer.set()
            self.settle(1 if off else 2)                        # dropped when off; reviewed in dry-run after a disarm
            self.assertEqual((self.there(during), self.there(queued), self.r.ledger), (True, True, {}))
            self.assertFalse(any(e["executed"] for e in self.reviewed()))
            back()
            n = len(self.calls)
            self.r.auto_evaluate([during, queued])
            self.settle(3)
            self.assertEqual(self.calls[n:], ["during", "queued"] if off else ["during"])
            self.assertFalse(self.there(during))
            self.r.auto_evaluate([during, queued])              # once
            time.sleep(0.1)
            self.assertEqual(len(self.calls), n + (2 if off else 1))
            for token in list(self.r.ledger):
                self.r.undo(token)

    def test_a_finished_dry_run_review_is_not_repeated(self):
        self.answer.set()
        self.r.set_ai_auto("dry-run")
        node = self.alert("a")
        self.r.auto_evaluate([node])
        self.settle(1)
        self.r.set_ai_auto("off")
        self.r.set_ai_auto("live")
        self.r.auto_evaluate([node])
        time.sleep(0.1)
        self.assertEqual((self.calls, self.there(node)), (["a"], True))

    def test_going_live_during_a_dry_run_review_asks_again(self):
        self.r.set_ai_auto("dry-run")
        node = self.alert("a")
        self.r.auto_evaluate([node])
        self.assertTrue(self.inside.wait(10))
        self.r.set_ai_auto("live")
        self.answer.set()
        self.settle(1)
        self.assertTrue(self.there(node))
        self.r.auto_evaluate([node])
        self.settle(2)
        self.assertFalse(self.there(node))

    def test_a_model_error_after_the_switch_counts_as_cut_short(self):
        self.reply = {"ok": False, "error": "connection reset"}
        self.r.set_ai_auto("live")
        self.r.auto_evaluate([self.alert("a")])
        self.assertTrue(self.inside.wait(10))
        self.r.set_ai_auto("off")
        self.answer.set()
        end = time.time() + 10
        while self.r._ai_seen and time.time() < end:
            time.sleep(0.01)
        self.assertEqual(self.r._ai_seen, set())


if __name__ == "__main__":
    unittest.main()
