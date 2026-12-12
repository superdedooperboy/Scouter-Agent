#!/usr/bin/env python3
"""AI Assist against providers that disagree on the output-token parameter.

OpenAI's newer models (o-series, GPT-5 and later) answer `max_tokens` with a 400 and want
`max_completion_tokens`; most other OpenAI-compatible servers only know `max_tokens`. A fake provider on
loopback plays each side, so these tests pin: the retry with the other parameter, remembering what
worked, explaining a failed call in our own words (never the provider's text, which can quote the key), not retrying unrelated 400s,
and a reasoning model that spends its whole budget before answering.

Never touches the Keychain or the real audit log: secrets use a temporary file store, the key is stubbed,
and every file is temporary.
"""
import base64
import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import agent  # noqa: E402

FAKE_KEY = "sk-test/0123+456789=abcdef"          # characters that look different once encoded


def key_forms(key):
    """The dummy key as a provider might quote it: literal, encoded, and partly hidden."""
    b64 = base64.b64encode(("Bearer " + key).encode()).decode()
    return {"literal": key, "url": urllib.parse.quote(key, safe=""), "url twice": urllib.parse.quote(
        urllib.parse.quote(key, safe=""), safe=""), "json": key.replace("/", "\\/"), "base64": b64,
        "hex": key.encode().hex(), "html": key.replace("+", "&#43;"), "first part": key[:12] + "************",
        "last part": "****" + key[-8:], "spaced": " ".join(key)}


class FakeProvider(BaseHTTPRequestHandler):
    """`mode` picks the behavior: 'new' accepts only max_completion_tokens (OpenAI's newer models),
    'old' only max_tokens, 'badmodel' a 400 unrelated to tokens, 'echo-key' a 401 that echoes the key,
    'reasoning-empty' a 200 whose budget went entirely to reasoning."""
    mode = "new"
    seen = []

    def log_message(self, *a):
        pass

    def _send(self, code, obj):
        raw = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        FakeProvider.seen.append(body)
        ok = {"choices": [{"message": {"role": "assistant", "content": "OK"}, "finish_reason": "stop"}]}
        mode = FakeProvider.mode
        if mode == "new" and "max_tokens" in body:
            return self._send(400, {"error": {
                "message": "Unsupported parameter: 'max_tokens' is not supported with this model. "
                           "Use 'max_completion_tokens' instead.",
                "type": "invalid_request_error", "param": "max_tokens", "code": "unsupported_parameter"}})
        if mode == "old" and "max_completion_tokens" in body:
            return self._send(400, {"error": {"message": "Unrecognized request argument supplied: "
                                                         "max_completion_tokens"}})
        if mode == "badmodel":
            return self._send(400, {"error": {"message": "Invalid model 'ChatGPT Sol 6.2'.",
                                              "type": "invalid_request_error", "param": "model"}})
        if mode == "echo-key":
            return self._send(401, {"error": {"message": "Incorrect API key provided: " + FAKE_KEY}})
        if isinstance(mode, tuple):                         # (status, body)
            return self._send(*mode)
        if mode == "reasoning-empty":
            return self._send(200, {"choices": [{"message": {"role": "assistant", "content": ""},
                                                 "finish_reason": "length"}]})
        return self._send(200, ok)


class TokenParamBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), FakeProvider)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.base = "http://127.0.0.1:%d/v1" % cls.srv.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = lambda n: os.path.join(self.tmp.name, n)
        self.store = agent.SecretStore(file_path=self.path("sec.json"), keychain=False)
        FakeProvider.seen = []
        self.make()

    def tearDown(self):
        self.tmp.cleanup()

    def test_openai_host_starts_with_max_completion_tokens(self):
        self.assertEqual(agent.ai_token_param_default("https://api.openai.com/v1"), "max_completion_tokens")
        self.assertEqual(agent.ai_token_param_default("http://127.0.0.1:11434/v1"), "max_tokens")
        self.assertEqual(agent.ai_token_param_default("https://api.anthropic.com/v1"), "max_tokens")

    def test_retries_with_max_completion_tokens_and_remembers(self):
        FakeProvider.mode = "new"
        r = self.chat()
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["text"], "OK")
        self.assertEqual([("max_tokens" in b, "max_completion_tokens" in b) for b in FakeProvider.seen],
                         [(True, False), (False, True)])
        FakeProvider.seen = []
        self.assertTrue(self.chat()["ok"])
        self.assertEqual(len(FakeProvider.seen), 1, "the working parameter should be remembered")
        self.assertIn("max_completion_tokens", FakeProvider.seen[0])

    def test_falls_back_to_max_tokens_for_older_servers(self):
        FakeProvider.mode = "new"
        self.chat()                                          # learns max_completion_tokens
        FakeProvider.mode, FakeProvider.seen = "old", []
        r = self.chat()
        self.assertTrue(r["ok"], r)
        self.assertIn("max_tokens", FakeProvider.seen[-1])
        self.assertNotIn("max_completion_tokens", FakeProvider.seen[-1])

    def test_unrelated_400_is_not_retried_and_is_explained(self):
        FakeProvider.mode = "badmodel"
        r = self.chat()
        self.assertFalse(r["ok"])
        self.assertEqual(len(FakeProvider.seen), 1)
        self.assertEqual(r["error"], "model API error 400: the provider rejected the request (invalid_request_error: model)")
        with open(self.ai.audit_file) as fh:
            self.assertIn("invalid_request_error: model", fh.read())

    def test_nothing_the_provider_wrote_is_repeated(self):
        """1.18 follow-up review, finding 7: a key can come back encoded or partly hidden, so no free text is
        kept at all. Every place a provider can put text is tried with every form of the key."""
        tail = FAKE_KEY[-8:]
        for name, form in key_forms(FAKE_KEY).items():
            bodies = [(401, {"error": {"message": "Incorrect API key provided: " + form, "code": form, "type": form,
                                       "param": form}}),
                      (400, {"error": form}), (403, {"message": form}), (500, {"detail": [form]}), (418, [form]), (400, form),
                      (200, {"unexpected": form}), (200, {"choices": [{"text": form}]})]
            for mode in bodies:
                with self.subTest(form=name, status=mode[0]):
                    FakeProvider.mode = mode
                    r = self.chat()
                    self.assertFalse(r["ok"])
                    with open(self.ai.audit_file) as fh:
                        said = r["error"] + fh.read()
                    for bad in (FAKE_KEY, form, tail, FAKE_KEY[:12]):
                        self.assertNotIn(bad, said)

    def test_known_codes_are_named_and_others_are_not(self):
        f = agent.ai_provider_error
        self.assertEqual(f(401, '{"error": {"code": "invalid_api_key"}}'),
                         "the provider did not accept the API key (invalid_api_key)")
        self.assertEqual(f(400, '{"error": {"code": "unsupported_parameter", "param": "temperature"}}'),
                         "the provider rejected the request (unsupported_parameter: temperature)")
        self.assertEqual(f(429, '{"type": "error", "error": {"type": "rate_limit_error"}}'),
                         "rate limited, or out of quota (rate_limit_error)")
        self.assertEqual(f(599, "<html>oops</html>"), "the provider had an internal error")
        self.assertEqual(f(None, None), "the provider refused the request")
        self.assertEqual(f(400, "[" * 100000), "the provider rejected the request")
        self.assertEqual(f(400, '{"error": {"code": "new_code_we_do_not_know", "param": "secret_param"}}'),
                         "the provider rejected the request")

    def test_transport_errors_are_in_our_own_words(self):
        f = agent.ai_transport_error
        url = "https://user:%s@models.example/v1" % FAKE_KEY
        for e, want in ((TimeoutError(url), "timed out"), (ConnectionRefusedError(61, url), "the connection was refused"),
                        (OSError(url), "the connection failed"), (RuntimeError(url), "RuntimeError"),
                        (ValueError("unknown url type: " + url), "the answer was not valid JSON, or the address is not valid")):
            self.assertEqual(f(e), want)
            wrapped = urllib.error.URLError(e)
            self.assertEqual(f(wrapped), want)
            self.assertNotIn(FAKE_KEY, f(wrapped))

    def test_budget_spent_on_reasoning(self):
        FakeProvider.mode = "reasoning-empty"
        r = self.chat()
        self.assertFalse(r["ok"])
        self.assertIn("raise Max tokens", r["error"])

    def test_unreachable_endpoint(self):
        self.point_at("http://127.0.0.1:9/v1")              # discard port: nothing listens
        r = self.chat()
        self.assertFalse(r["ok"])
        self.assertIn("could not reach model endpoint", r["error"])


class MacAIClient(TokenParamBase):
    def make(self):
        self.ai = agent.AIClient(secrets=self.store, settings_file=self.path("ai.json"))
        self.ai.audit_file = self.path("audit.log")         # never the real audit log
        self.ai._key_for = lambda prof: (FAKE_KEY, "test")  # never the Keychain
        self.pid = self.ai.add_profile({"label": "Sol", "base_url": self.base, "model": "gpt-6.2-sol"})["id"]

    def point_at(self, url):
        self.ai._get(self.pid)["base_url"] = url

    def chat(self):
        return self.ai._chat(self.ai._get(self.pid), "sys", "hi")

    def test_connectivity_test_passes_when_reasoning_used_the_budget(self):
        FakeProvider.mode = "reasoning-empty"
        self.assertTrue(self.ai.test(self.pid)["ok"], "a 200 proves the connection works")



del TokenParamBase  # only the concrete class runs

if __name__ == "__main__":
    unittest.main()
