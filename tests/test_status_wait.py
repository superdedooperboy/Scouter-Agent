#!/usr/bin/env python3
"""The status check waits long enough for a busy agent.

A root agent with full visibility can take three seconds or more to answer while it finishes a snapshot. The status
check used to allow three seconds in all, so an answer near that mark was dropped and `--service-status` said the
agent was "still starting" for good. Pure stdlib; runs for both agents.
"""
import inspect
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import agent  # noqa: E402


class Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now

    def nap(self, s):
        self.now += s


def probe(wait, takes):
    """_svc_probe against an agent whose every answer takes `takes` seconds, honoring the deadline like the real one."""
    clock = Clock()

    def local(port, path, body=None, key="", timeout=5, deadline=None, clock=clock, **k):
        if path == "/api/health":
            return 200, {}
        if deadline is not None and clock() + takes > deadline:
            clock.now = deadline
            return None, "timed out"
        clock.now += takes
        return 200, {"meta": {"privilege": "full", "counts": {}}}
    with mock.patch.object(agent, "console_local", local), mock.patch.object(agent, "console_keys", lambda p: ["k"]):
        return agent._svc_probe(8787, timeout=wait, retry_partial=True, clock=clock, nap=clock.nap)


class StatusWait(unittest.TestCase):
    def test_the_default_wait_covers_a_slow_answer(self):
        wait = inspect.signature(agent.service_status).parameters["wait"].default
        self.assertGreaterEqual(wait, 10)
        got = probe(wait, takes=4)
        self.assertFalse(got.get("partial") or got.get("busy"))

    def test_three_seconds_was_too_short(self):
        self.assertTrue(probe(3, takes=4).get("busy"))


if __name__ == "__main__":
    unittest.main()
