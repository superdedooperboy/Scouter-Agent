#!/usr/bin/env python3
"""Every sensor main() creates reaches the code that builds the snapshot (1.18).

The Linux agent created its decoy store and never handed it on, so nobody was told when a decoy was used, and the
decoys themselves were listed as suspicious files. The same file lives in both agents' test folders. Pure stdlib.
    python3 -m unittest discover -s tests -v
"""
import ast
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import agent  # noqa: E402


def node(path):
    return {"id": "rtfile:" + path, "type": "file", "label": os.path.basename(path), "score": 45,
            "severity": "medium", "reasons": [agent.reason("New file: " + path, "T1098.004", 45)],
            "detail": {"path": path}}


class Wiring(unittest.TestCase):
    def test_the_snapshot_gets_every_sensor(self):
        with open(agent.__file__, encoding="utf-8") as f:
            tree = ast.parse(f.read())
        top = {n.name: n for n in tree.body if isinstance(n, (ast.ClassDef, ast.FunctionDef))}
        init = next(f for f in top["SnapshotCache"].body if getattr(f, "name", "") == "__init__")
        call = next(n for n in ast.walk(top["main"]) if isinstance(n, ast.Call)
                    and getattr(n.func, "id", "") == "SnapshotCache")
        want = {a.arg for a in init.args.args} - {"self"}
        self.assertEqual(want - {k.arg for k in call.keywords}, set())


class PamRule(unittest.TestCase):
    def hits(self, path):
        n = node(path)
        agent.apply_node_rules(n, [r for r in agent.BUILTIN_RULES if r["id"] == "b-pam-module-drop"])
        return any("PAM module" in r["text"] for r in n["reasons"])

    @unittest.skipUnless(any(r["id"] == "b-pam-module-drop" for r in agent.BUILTIN_RULES), "a Linux rule")
    def test_only_pam_modules(self):
        for path in ("/home/u/Downloads/setup.deb", "/tmp/x", "/home/u/.ssh/authorized_keys", "/tmp/lib.so"):
            self.assertFalse(self.hits(path), path)
        for path in ("/tmp/pam_evil.so", "/home/u/a/b/pam_unix.so", "/lib/security/anything.so"):
            self.assertTrue(self.hits(path), path)


if __name__ == "__main__":
    unittest.main()
