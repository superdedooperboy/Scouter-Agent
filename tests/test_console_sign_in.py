#!/usr/bin/env python3
"""Who may use the console: One-time codes, the view and control keys, and that every route asks for them. Real
servers and files; the same file runs in both agents' test folders.
"""
import http.client
import json
import os
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
AGENT_DIR = os.path.dirname(HERE)
ROOT = AGENT_DIR if os.path.isdir(os.path.join(AGENT_DIR, "linux")) else os.path.dirname(AGENT_DIR)
sys.path.insert(0, AGENT_DIR)
sys.path.insert(0, HERE)
import agent  # noqa: E402
import test_local_safety  # noqa: E402


def read(*parts):
    with open(os.path.join(*parts), encoding="utf-8") as f:
        return f.read()


def routes():
    """The (GET, POST) paths the agent's own source compares a request with."""
    src = read(AGENT_DIR, "agent.py")
    get = src[src.index("        def do_GET(self):"):src.index("        def do_POST(self):")]
    post = src[src.index("        def do_POST(self):"):src.index("\ndef ", src.index("        def do_POST(self):"))]
    found = []
    for part, var in ((get, r"\bpath"), (post, r"u\.path")):
        paths = set()
        for m in re.finditer(var + r"(?: == | in \()([^:]*)", part):
            paths.update(re.findall(r'"(/[^"]*)"', m.group(1)))
        found.append(paths)
    return found


class Clock:
    def __init__(self):
        self.now = 1_000_000.0

    def __call__(self):
        return self.now


class Keys(unittest.TestCase):
    def setUp(self):
        self.clock, self.log, self.alerts = Clock(), [], []
        self.a = agent.ConsoleAuth(audit=lambda *a: self.log.append(a), alert=self.alerts.append, clock=self.clock)

    def signed_in(self, view=""):
        return self.a.sign_in(self.a.new_code("ana"), view)

    def test_a_code_works_once_and_not_for_long(self):
        code = self.a.new_code("ana")
        self.assertRegex(code, r"^[2-9A-HJ-NP-TV-Z]{4}-[2-9A-HJ-NP-TV-Z]{4}$")
        self.assertIsNone(self.a.sign_in(""))
        self.assertIsNone(self.a.sign_in(None))
        self.assertIsNotNone(self.a.sign_in(" %s " % code.lower().replace("-", " ")))
        self.assertIsNone(self.a.sign_in(code))
        late = self.a.new_code()
        self.clock.now += agent.CONSOLE_CODE_SECS
        self.assertIsNone(self.a.sign_in(late))
        old = self.a.new_code()
        new = self.a.new_code()
        self.assertIsNone(self.a.sign_in(old))                           # only the latest one counts
        self.assertIsNotNone(self.a.sign_in(new))
        early = self.a.new_code()
        self.clock.now -= 3600                                           # the clock was set back
        self.assertIsNone(self.a.sign_in(early))
        long = self.a.new_code(seconds=10 ** 9)
        self.clock.now += agent.CONSOLE_CODE_MAX_SECS
        self.assertIsNone(self.a.sign_in(long))

    def test_wrong_codes_raise_one_alert_and_never_shut_the_operator_out(self):
        code = self.a.new_code("ana")
        for _ in range(40):
            self.assertIsNone(self.a.sign_in("AAAA-AAAA"))
        self.assertTrue(test_local_safety.until(lambda: self.alerts))
        self.assertEqual(len(self.alerts), 1)
        wrong = [x for x in self.log if x[0] == "console-signin"]
        self.assertEqual(len(wrong), agent.CONSOLE_WRONG_ALERT)          # and the log can't be flooded
        self.assertIsNotNone(self.a.sign_in(code))
        self.clock.now += agent.CONSOLE_WRONG_SECS + 1
        for _ in range(agent.CONSOLE_WRONG_ALERT):
            self.a.sign_in("x")
        self.assertTrue(test_local_safety.until(lambda: len(self.alerts) == 2))

    def test_how_long_the_keys_last(self):
        k = self.signed_in()
        for _ in range(3):
            self.clock.now += agent.CONSOLE_CONTROL_SECS - 1             # each change starts the 15 minutes again
            self.assertTrue(self.a.can_control(k["view"], k["control"]))
        self.clock.now += agent.CONSOLE_CONTROL_SECS
        self.assertFalse(self.a.can_control(k["view"], k["control"]))
        self.assertTrue(self.a.can_view(k["view"]))
        again = self.signed_in(k["view"])
        self.assertEqual(again["view"], k["view"])                       # other tabs stay signed in
        self.assertNotEqual(again["control"], k["control"])
        self.clock.now += agent.CONSOLE_VIEW_SECS
        self.assertFalse(self.a.can_view(k["view"]))

    def test_the_keys_belong_together(self):
        one, two = self.signed_in(), self.signed_in()
        self.assertFalse(self.a.can_control(one["view"], two["control"]))
        self.assertFalse(self.a.can_control("", one["control"]))
        self.assertFalse(self.a.can_control(one["view"], ""))
        self.assertFalse(self.a.can_view(one["control"]))
        self.assertFalse(self.a.can_view("\udce9"))
        self.assertNotEqual(self.signed_in("made-up")["view"], "made-up")
        self.a.sign_out(one["view"])
        self.assertFalse(self.a.can_view(one["view"]))
        self.assertFalse(self.a.can_control(one["view"], one["control"]))
        self.assertTrue(self.a.can_control(two["view"], two["control"]))
        self.assertIn(("console-signout", {"by": "ana"}, "ok"), self.log)

    def test_the_oldest_session_makes_room(self):
        first = self.signed_in()
        for _ in range(agent.CONSOLE_SESSIONS):
            self.clock.now += 1
            last = self.signed_in()
        self.assertEqual((self.a.can_view(first["view"]), self.a.can_view(last["view"])), (False, True))
        self.assertEqual(len(self.a._view), agent.CONSOLE_SESSIONS)

    def test_nothing_secret_is_logged(self):
        code = self.a.new_code("ana")
        k = self.a.sign_in(code)
        text = repr(self.log)
        for secret in (code, code.replace("-", ""), k["view"], k["control"], self.a.key):
            self.assertNotIn(secret, text)


class Routes(test_local_safety.Console):
    """Console's own tests run here again too, next to these."""

    def setUp(self):
        super().setUp()
        self.auth = self.cache.console_auth
        keys = self.auth.sign_in(self.auth.new_code())
        self.view = {"X-Scouter-View": keys["view"]}
        self.signed = dict(self.view, **{"X-Scouter-Control": keys["control"]})

    def head(self, path, headers=None, host=None, method="GET"):
        text = "%s %s HTTP/1.0\nHost: %s\n" % (method, path, host or "localhost:%d" % self.port)
        text += "".join("%s: %s\n" % h for h in (headers or {}).items()) + "\n"
        with socket.create_connection(("127.0.0.1", self.port), timeout=10) as s:
            s.sendall(text.replace("\n", "\r\n").encode("latin-1"))
            got = b""
            while True:
                more = s.recv(65536)
                if not more:
                    break
                got += more
        lines = got.split(b"\r\n\r\n")[0].decode("latin-1").split("\r\n")
        return int(lines[0].split()[1]), dict(x.split(": ", 1) for x in lines[1:]), got

    def test_every_route_needs_a_key(self):
        gets, posts = routes()
        self.assertGreater(len(gets), 50)
        self.assertGreater(len(posts), 35)
        h = agent.ConsoleSignIn
        open_get = h.OPEN_GET | h.OWN_KEY_GET | h.STATUS_GET | {"/cyberchef", "/cyberchef/"}
        for path in sorted(gets - open_get) + ["/api/new-one", "/api/ext/other", "/cyberchef2", "//api/mesh", "/api/mesh/"]:
            for headers in ({}, {"X-Scouter-View": "x"}, {"X-Scouter-Key": "x"}, {"X-Scouter-Token": "x"},
                            {"X-Scouter-View": self.signed["X-Scouter-Control"]}, {"X-Scouter-View": "\xe9"}):
                st, got, _ = self.head(path, headers)
                self.assertEqual((st, got.get("X-Scouter-Auth")), (401, "view"), (path, headers))
        reads = {"/api/notify"} | self.srv.RequestHandlerClass.LOCAL_READS
        self.assertEqual(reads, {"/api/notify", "/api/hunt-sql", "/api/ti-retrohunt", "/api/geo-lookup", "/api/rules-test",
                                 "/api/vt-scan", "/api/artifact-status"})
        for path in sorted(posts) + ["/api/new-one"]:
            self.assertEqual(self.head(path, method="POST")[:1], (401,), path)
            if path in reads:
                continue
            for headers in (self.view, dict(self.view, **{"X-Scouter-Control": "x"}),
                            dict(self.view, **{"X-Scouter-Key": self.auth.key})):
                st, got, _ = self.head(path, headers, method="POST")
                self.assertEqual((st, got.get("X-Scouter-Auth")), (401, "control"), (path, headers))

    def test_what_is_open_gives_nothing_away(self):
        for path in ("/api/health", "/api/sensors"):
            st, raw = self.ask("GET", path)
            self.assertEqual(st, 200)
            self.assertEqual(set(json.loads(raw)), {"ok", "version", "privilege", "signed_in", "meta"})
        self.assertEqual(json.loads(self.ask("GET", "/api/signin")[1]), {"ok": True, "signed_in": False, "enforced": True})
        self.assertTrue(json.loads(self.ask("GET", "/api/signin", headers=self.view)[1])["signed_in"])
        page = self.head("/")[2].decode("utf-8", "replace")
        for secret in (self.auth.key, self.cache.mesh_write_token, self.view["X-Scouter-View"], "ext-token"):
            self.assertNotIn(secret, page)
        self.assertIn('"keys": null', page)
        self.assertNotIn("__SCOUTER_TOKEN__", page)
        self.assertEqual(self.ask("GET", "/api/ext/config")[0], 403)

    def test_with_the_keys(self):
        self.assertEqual(self.ask("GET", "/api/snapshot", headers=self.view)[0], 200)
        self.assertEqual(self.ask("POST", "/api/vt-queue?action=cancel-all", headers=self.signed)[0], 200)
        self.assertEqual(self.ask("GET", "/api/snapshot", headers={"X-Scouter-Key": self.auth.key})[0], 200)
        relay = {"X-Scouter-Token": self.cache.mesh_write_token}
        self.assertEqual(self.ask("GET", "/api/snapshot", headers=relay)[0], 200)
        self.assertEqual(self.ask("POST", "/api/vt-queue?action=cancel-all", headers=relay)[0], 200)
        self.assertEqual(self.ask("POST", "/api/signout", headers=self.view)[0], 200)
        self.assertEqual(self.ask("GET", "/api/snapshot", headers=self.view)[0], 401)

    def test_signing_in_over_http(self):
        for headers in ({}, self.signed, {"X-Scouter-Token": self.cache.mesh_write_token}):
            self.assertEqual(self.ask("POST", "/api/signin/code", {}, headers)[0], 403, headers)
        self.assertEqual(self.ask("POST", "/api/signin", {"code": "AAAA-AAAA"})[0], 400)
        for odd in ([], "x", {"code": ["a"]}, {"code": {"a": 1}}, None):
            self.assertEqual(self.ask("POST", "/api/signin", odd)[0], 400, odd)
        st, raw = self.ask("POST", "/api/signin/code", {"by": "ana", "seconds": "x"}, {"X-Scouter-Key": self.auth.key})
        self.assertEqual(st, 200)
        st, raw = self.ask("POST", "/api/signin", {"code": json.loads(raw)["code"]})
        keys = json.loads(raw)
        self.assertEqual((st, sorted(keys)), (200, ["control", "ok", "view"]))
        self.assertEqual(self.auth.who(keys["view"]), "ana")
        for bad in ({"Origin": "https://evil.example"}, {"Origin": "null"}):
            self.assertEqual(self.ask("POST", "/api/signin", {"code": "x"}, bad)[0], 403)

    def test_a_large_change_gets_its_answer_before_the_connection_closes(self):
        st, raw = self.ask("POST", "/api/triage-bulk", {"x": "y" * 700_000})
        self.assertEqual((st, json.loads(raw)["signin"]), (401, "view"))

    def test_a_managed_machine_is_refused_before_it_is_asked_for_a_code(self):
        self.resp.remote_enabled = True
        with mock.patch.object(agent, "breakglass_grant", lambda: None):
            st, raw = self.ask("POST", "/api/respond", {"op": "x"}, self.view)
            self.assertEqual((st, json.loads(raw)["managed"]), (403, True))
            self.assertEqual(self.ask("POST", "/api/pair-token", headers=self.view)[0], 401)
            self.assertEqual(self.ask("POST", "/api/pair-token", headers=self.signed)[0], 200)   # pairing stays local

    def test_pairing(self):
        st, raw = self.ask("POST", "/api/pair-token", headers=self.signed, host="localhost:9999")
        self.assertEqual((st, json.loads(raw)), (200, {"ok": True, "url": "http://127.0.0.1:9999", "token": "ext-token"}))

    def test_one_address_for_the_page_and_another_for_cyberchef(self):
        def where(path, host):
            st, got, _ = self.head(path, host=host)
            return st, got.get("Location")
        self.assertEqual(where("/?alert=a", "127.0.0.1:8787"), (302, "http://localhost:8787/?alert=a"))
        self.assertEqual(where("//evil.example/..", "127.0.0.1:8787")[0], 401)
        self.assertEqual(where("/", "[::1]:8787"), (302, "http://localhost:8787/"))
        self.assertEqual(where("/", "127.0.0.1"), (302, "http://localhost:80/"))
        self.assertEqual(where("/", "localhost:8787"), (200, None))
        self.assertEqual(where("/cyberchef/a.js", "localhost:8787"), (302, "http://127.0.0.1:8787/cyberchef/a.js"))
        self.assertEqual(where("/api/ext/pair-info", "127.0.0.1:8787"), (302, "http://localhost:8787/#pair"))
        self.auth.v6_ok = False                                          # somebody else answers on ::1
        self.assertEqual(where("/", "127.0.0.1:8787"), (200, None))
        self.assertEqual(where("/api/ext/pair-info", "127.0.0.1:8787"), (302, "http://127.0.0.1:8787/#pair"))

    def test_no_site_can_embed_the_console(self):
        for path in ("/", "/api/snapshot", "/api/health"):
            got = self.head(path)[1]
            self.assertEqual((got["X-Frame-Options"], got["Content-Security-Policy"]), ("DENY", "frame-ancestors 'none'"))

    def test_without_sign_in(self):
        cache = types.SimpleNamespace(**dict(vars(self.cache), console_auth=agent.ConsoleAuth(enforce=False)))
        srv = agent.ConsoleServer(("127.0.0.1", 0), agent.make_handler(cache))
        threading.Thread(target=srv.serve_forever, args=(0.05,), daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        self.port = srv.server_address[1]
        keys = []
        for _ in range(2):
            page = self.head("/")[2].decode("utf-8", "replace")
            keys.append(json.loads(re.search(r"__SCOUTER_AUTH__=(\{.*?\});window", page).group(1))["keys"])
        self.assertEqual(keys[0], keys[1])
        h = {"X-Scouter-View": keys[0]["view"], "X-Scouter-Control": keys[0]["control"]}
        for _ in range(2):
            self.assertEqual(self.ask("POST", "/api/vt-queue?action=cancel-all", headers=h)[0], 200)
            cache.console_auth.clock = lambda: time.time() + 10 ** 7     # it doesn't run out either
        self.assertEqual(self.ask("GET", "/api/snapshot")[0], 401)       # another site's page still can't


class Flood(test_local_safety.Console):
    """A local program fills the console's port for as long as it likes. Console's own tests run here again too."""

    def setUp(self):
        super().setUp()
        self.auth = self.cache.console_auth
        self.cache.http_server, self.cache.invalidate = self.srv, lambda: None
        self.stop = threading.Event()
        self.addCleanup(self.stop.set)

    def flood(self, first, threads=40):
        """Open connections, send `first`, hold on to them, and open new ones as soon as they are closed."""
        def one():
            while not self.stop.is_set():
                try:
                    with socket.create_connection(("127.0.0.1", self.port), timeout=10) as s:
                        s.sendall(first)
                        s.settimeout(0.2)
                        while not self.stop.is_set():
                            try:
                                if not s.recv(65536):
                                    break
                            except socket.timeout:
                                pass
                except OSError:
                    time.sleep(0.01)
        with mock.patch.object(agent, "HTTP_MAX_ACTIVE", 24):
            self.srv = self.cache.http_server = agent.ConsoleServer(("127.0.0.1", 0), agent.make_handler(self.cache))
        self.auth = self.cache.console_auth
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, args=(0.05,), daemon=True).start()
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)
        ts = [threading.Thread(target=one, daemon=True) for _ in range(threads)]
        for t in ts:
            t.start()
        self.addCleanup(lambda: [t.join(10) for t in ts])
        self.addCleanup(self.stop.set)
        return ts

    def relay(self):
        m = agent.MeshReporter.__new__(agent.MeshReporter)
        m.cache, m.fleet, m.counts = self.cache, types.SimpleNamespace(
            local_path=lambda p: p, local=lambda b: b, relay=lambda base, v: v), {}
        self.resp.remote_enabled = True
        return m

    def test_the_mesh_still_acts_while_the_port_is_full(self):
        m, self.resp.mode = self.relay(), "scouting"
        self.assertIn("isn't ready", agent.MeshReporter._run_apiget(
            types.SimpleNamespace(cache=types.SimpleNamespace(), VIEW_WHITELIST={"/api/respond"}, fleet=m.fleet,
                                  VIEW_MAX_BYTES=1, _ask_console=lambda *a: agent.MeshReporter._ask_console(
                                      types.SimpleNamespace(cache=types.SimpleNamespace()), *a)),
            {"path": "/api/respond"})["error"])
        self.flood(b"GET / HTTP/1.1\r\n")
        self.assertTrue(test_local_safety.until(lambda: len(self.srv._open) == 24))
        for _ in range(5):
            out = m._run_apipost({"path": "/api/respond", "body": {"op": "set-mode", "mode": "defensive"}})
            self.assertTrue(out["ok"], out)
            self.assertEqual(self.resp.mode, "defensive")
            self.assertTrue(m._run_apiget({"path": "/api/respond"})["ok"])
            self.resp.mode = "scouting"
        self.assertTrue(agent._update_health_probe(self.srv, agent.__version__))

    def test_the_relay_reports_what_the_console_answered(self):
        m = self.relay()
        self.cache.mesh_write_token = "not it"
        for out in (m._run_apiget({"path": "/api/respond"}), m._run_apipost({"path": "/api/respond", "body": {}})):
            self.assertEqual((out["ok"], out["error"]), (False, "local endpoint /api/respond returned HTTP 401"))
        with mock.patch.object(agent.MeshReporter, "VIEW_MAX_BYTES", 10):
            self.cache.mesh_write_token = self.srv.RequestHandlerClass.mesh_token
            self.assertIn("too large", m._run_apiget({"path": "/api/respond"})["error"])

    def test_signing_in_works_while_the_port_is_full(self):
        for first in (b"GET / HTTP/1.1\r\n", b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n",
                      b"POST /api/signin HTTP/1.1\r\nHost: localhost\r\nContent-Length: 20\r\n\r\n{\"code\":\"AAAA-AAAA\"}",
                      b"POST /api/signin HTTP/1.1\r\nHost: localhost\r\nContent-Length: 900\r\n\r\n{"):
            with self.subTest(first[:60]):
                self.stop = threading.Event()
                ts = self.flood(first)
                time.sleep(0.3)
                done = 0
                for _ in range(10):
                    try:
                        st, raw = self.ask("POST", "/api/signin", {"code": self.auth.new_code()})
                        view = json.loads(raw)["view"]
                        done += self.ask("GET", "/api/respond", headers={"X-Scouter-View": view})[0] == 200
                    except (OSError, http.client.HTTPException, ValueError, KeyError):
                        pass                                             # had to make room: the operator tries again
                self.stop.set()
                for t in ts:
                    t.join(10)
                self.assertGreaterEqual(done, 5)

    def test_an_update_is_only_healthy_if_the_console_serves_it(self):
        probe = agent._update_health_probe
        self.assertTrue(test_local_safety.until(lambda: self.srv.alive()))
        self.assertTrue(probe(self.srv))
        self.assertTrue(probe(self.srv, agent.__version__))
        self.assertFalse(probe(self.srv, "9.9.9"))
        with mock.patch.object(self.srv.RequestHandlerClass, "do_GET", lambda h: 1 / 0), mock.patch("sys.stderr"):
            self.assertFalse(probe(self.srv))
        self.srv._beat -= 60
        with mock.patch.object(self.srv, "service_actions", lambda: None):
            self.assertFalse(probe(self.srv))                            # nothing accepts connections any more
        idle = agent.ConsoleServer(("127.0.0.1", 0), self.srv.RequestHandlerClass)
        self.assertFalse(probe(idle))                                    # nor here yet
        idle.server_close()
        self.assertFalse(probe(idle))


class Files(test_local_safety.Temp):
    def test_the_private_socket(self):
        folder = tempfile.mkdtemp(prefix="sc", dir="/tmp")               # a socket's path has to be short
        self.addCleanup(shutil.rmtree, folder, True)
        cache = types.SimpleNamespace(responder=None, ext_auth=None, get=lambda: {"meta": {}})
        handler = agent.make_handler(cache)
        path = agent.console_key_write(1, "k", folder)
        for _ in range(2):                                               # the second one finds the first one's file
            srv = agent.console_server_local(1, handler, folder)
            self.assertEqual(stat.S_IMODE(os.stat(agent.console_socket(1, folder)).st_mode), 0o600)
            threading.Thread(target=srv.serve_forever, args=(0.05,), daemon=True).start()
            st, d = agent.console_local(1, "/api/signin/code", {"by": "ana"}, cache.console_auth.key, folder=folder)
            self.assertEqual(st, 200)                                    # nothing listens on port 1
            self.assertIsNotNone(cache.console_auth.sign_in(d["code"]))
            self.assertEqual(agent.console_local(1, "/api/signin/code", {}, "wrong", folder=folder)[0], 403)
            srv.shutdown()
            srv.server_close()
        self.assertEqual(agent.console_local(1, "/api/health", folder=folder)[0], None)
        with open(path, "w") as f:
            json.dump({"key": "k", "pid": 2 ** 22 + 7}, f)               # no such process
        agent.console_key_clear(folder)
        self.assertFalse(os.path.exists(folder))
        self.assertIsNone(agent.console_server_local(1, handler, os.path.join(self.tmp, "x" * 120)))

    def test_the_key_that_asks_for_codes(self):
        folder = os.path.join(self.tmp, "a", "run")
        path = agent.console_key_write(8787, "k1", folder)
        agent.console_key_write(8787, "k2", folder)
        self.assertEqual(stat.S_IMODE(os.stat(folder).st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        self.assertEqual(os.listdir(folder), ["console-8787.json"])
        me = os.geteuid()
        self.assertEqual(agent.console_key_read(8787, folder, me), "k2")
        self.assertEqual(agent.console_key_read(8787, folder, me + 1), "")
        self.assertEqual(agent.console_key_read(8788, folder, me), "")
        os.chmod(path, 0o644)
        self.assertEqual(agent.console_key_read(8787, folder, me), "")
        os.chmod(path, 0o600)
        os.rename(path, path + ".real")
        os.symlink(path + ".real", path)
        self.assertEqual(agent.console_key_read(8787, folder, me), "")
        os.unlink(path)
        for junk in ("", "[]", "{", '{"key": null}', '"x"', "\xff"):
            with open(path, "w", encoding="latin-1") as f:
                f.write(junk)
            os.chmod(path, 0o600)
            self.assertEqual(agent.console_key_read(8787, folder, me), "", junk)
        elsewhere = os.path.join(self.tmp, "link")
        os.symlink(folder, elsewhere)
        with self.assertRaises(OSError):
            agent.console_key_write(8787, "k", elsewhere)

    def test_uninstalling_removes_the_keys_of_stopped_agents_only(self):
        folder = os.path.join(self.tmp, "run")
        gone = subprocess.Popen(["true"])
        gone.wait()
        agent.console_key_write(8788, "k", folder)
        with mock.patch.object(agent.os, "getpid", lambda: gone.pid):
            agent.console_key_write(8787, "k", folder)
        agent.console_key_clear(folder)
        self.assertEqual(os.listdir(folder), ["console-8788.json"])
        os.unlink(os.path.join(folder, "console-8788.json"))
        agent.console_key_clear(folder)
        self.assertFalse(os.path.exists(folder))
        agent.console_key_clear(folder)

    def test_asking_the_running_agent(self):
        cache = types.SimpleNamespace(responder=None, ext_auth=None, get=lambda: {"meta": {"privilege": "full", "n": 1}})
        srv = agent.ConsoleServer(("127.0.0.1", 0), agent.make_handler(cache))
        port = cache.console_auth.port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, args=(0.05,), daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        keys = []
        proxy = {"http_proxy": "http://127.0.0.1:9", "HTTP_PROXY": "http://127.0.0.1:9", "no_proxy": "", "NO_PROXY": ""}
        with mock.patch.object(agent, "console_keys", lambda p: keys), mock.patch.dict(os.environ, proxy):
            code, why = agent.console_new_code(port)
            self.assertEqual(code, "")
            if os.geteuid():
                self.assertIn("sudo python3 ", why)
                self.assertIn("--port %d" % port, why)
            keys.append(cache.console_auth.key)
            code, url = agent.console_new_code(port)
            self.assertEqual(url, "http://localhost:%d/" % port)
            self.assertIn(code, agent.console_code_text(code, url))
            self.assertIsNotNone(cache.console_auth.sign_in(code))
            self.assertEqual(agent._svc_probe(port, timeout=0), {"privilege": "full", "n": 1, "partial": False})
            keys.clear()
            probe = agent._svc_probe(port, timeout=0)                    # without root: only that it is running
            self.assertEqual((probe["partial"], "n" in probe, agent._svc_gaps(probe)), (True, False, []))
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.assertIn("isn't answering", agent.console_new_code(s.getsockname()[1])[1])

    def test_localhost_is_not_used_if_another_program_holds_it(self):
        if not socket.has_ipv6:
            self.skipTest("no IPv6")
        try:
            other = socket.create_server(("::1", 0), family=socket.AF_INET6)
        except OSError:
            self.skipTest("no ::1 here")
        port = other.getsockname()[1]
        handler = agent.make_handler(types.SimpleNamespace(responder=None))
        self.assertEqual(agent.console_server6(port, handler), (None, False))
        self.assertEqual(agent.console_url(port, False), "http://127.0.0.1:%d/" % port)
        other.close()
        srv, ok = agent.console_server6(port, handler)
        self.addCleanup(srv.server_close)
        self.assertEqual((ok, srv.server_address[0]), (True, "::1"))
        threading.Thread(target=srv.serve_forever, args=(0.05,), daemon=True).start()
        self.addCleanup(srv.shutdown)
        with socket.create_connection(("::1", port), timeout=10) as s:
            s.sendall(b"GET /api/snapshot HTTP/1.0\r\nHost: [::1]:1\r\n\r\n")
            self.assertIn(b" 401 ", s.recv(100))

    def test_the_extensions_old_key_is_replaced_once(self):
        path = os.path.join(self.tmp, "ext-token.json")
        with open(path, "w") as f:
            json.dump({"token": "old", "created": 1}, f)
        new = agent.ExtAuth(path)
        self.assertFalse(new.ok("old"))
        self.assertTrue(agent.ExtAuth(path).ok(new.token))
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        self.assertEqual(os.listdir(self.tmp), ["ext-token.json"])

    def test_the_scouter_command(self):
        path, me = os.path.join(self.tmp, "bin", "scouter"), os.geteuid()
        script = os.path.join(self.tmp, "it's here.py")
        with open(script, "w") as f:
            f.write("import sys; print(sys.argv[1:])")
        opener = os.path.join(self.tmp, "opener")
        with open(opener, "w") as f:
            f.write("#!/bin/sh\necho opened $1\n")
        os.chmod(opener, 0o755)

        def install():
            return agent.console_command_install(sys.executable, script, 8790, opener, path, me)
        self.assertEqual(install(), path)
        self.assertEqual(install(), path)
        run = lambda *a: subprocess.run([path, *a], capture_output=True, text=True).stdout  # noqa: E731
        self.assertEqual(run("--x", "a b"), "['--x', 'a b']\n")
        self.assertEqual(run(), "['--sign-in', '--port', '8790']\n" if me == 0 else
                         "Scouter: http://localhost:8790/\nFor a sign-in code:  sudo scouter\nopened http://localhost:8790/\n")
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o755)
        self.assertTrue(agent.console_command_remove(path))
        self.assertFalse(os.path.lexists(path))
        os.symlink("/x/Launch Mac Scouter.command", path)                # what install.command made before
        self.assertEqual(install(), path)
        self.assertFalse(os.path.islink(path))
        with open(path, "w") as f:
            f.write("someone else's")
        self.assertIn("another program", install())
        self.assertFalse(agent.console_command_remove(path))
        os.unlink(path)
        os.chmod(os.path.dirname(path), 0o777)
        self.assertIn("other users can change", install())
        os.chmod(os.path.dirname(path), 0o755)
        self.assertIn("other users can change", agent.console_command_install("p", "s", 1, "", path, me + 1))
        self.assertFalse(os.path.lexists(path))


class Page(unittest.TestCase):
    def test_both_pages_sign_in_the_same_way(self):
        texts = []
        for name in ("index.html", "linux/index.html"):
            if not os.path.exists(os.path.join(ROOT, name)):
                self.skipTest("only one agent here")
            s = read(ROOT, name)
            self.assertNotIn("X-Scouter-Token", s)
            i = s.index("<script>\n/* Signing in.")
            texts.append(s[i:s.index("</script>", i)])
        self.assertEqual(texts[0], texts[1])
        first = read(AGENT_DIR, "index.html")
        self.assertLess(first.index("/* Signing in."), first.index("fetch("))       # nothing asks before it


class Watch(unittest.TestCase):
    def test_snapshots_go_on_with_no_page_open(self):
        cache, stop, calls = agent.SnapshotCache.__new__(agent.SnapshotCache), threading.Event(), []
        cache.ts = time.time()

        def get():
            calls.append(time.time())
            if len(calls) == 1:
                raise RuntimeError("once")                               # one failure doesn't end it
            cache.ts = time.time()
        cache.get = get
        t = threading.Thread(target=cache.watch, args=(0.3, stop), daemon=True)
        with mock.patch("builtins.print"):
            t.start()
            self.assertTrue(test_local_safety.until(lambda: len(calls) >= 3))
            count = len(calls)
            end = time.time() + 1
            while time.time() < end:
                cache.ts = time.time()                                   # a page is asking: nothing to do
                time.sleep(0.05)
            self.assertLessEqual(len(calls) - count, 1)
            stop.set()
            t.join(5)
        self.assertFalse(t.is_alive())


if __name__ == "__main__":
    unittest.main()
