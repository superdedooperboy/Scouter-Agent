#!/usr/bin/env python3
"""Who signed a program (macOS).

Until 1.18.4 any certificate whose chain ended at "Apple Root CA" was "Apple-signed", and every
Developer ID and App Store certificate ends there. Chrome, VMware and ChatGPT were labeled as
macOS's own programs and got the score cut meant for those. "apple" now means Apple's own code,
confirmed with `anchor apple`. The certificate names are only text, so each label is also checked
against what Apple really issued.

Pure stdlib, like the agent. Run from the repo root:

    python3 -m unittest discover -s tests -v
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import agent  # noqa: E402

APPLE = """Identifier=com.apple.ls
Authority=Software Signing
Authority=Apple Code Signing Certification Authority
Authority=Apple Root CA
TeamIdentifier=not set
"""
DEV_ID = """Identifier=com.google.Chrome
Authority=Developer ID Application: Google LLC (EQHXZ8M8AV)
Authority=Developer ID Certification Authority
Authority=Apple Root CA
TeamIdentifier=EQHXZ8M8AV
"""
APP_STORE = """Identifier=com.example.notes
Authority=Apple Mac OS Application Signing
Authority=Apple Worldwide Developer Relations Certification Authority
Authority=Apple Root CA
TeamIdentifier=FW4RAPJ9FF
"""
DEV_BUILD = """Identifier=com.example.mine
Authority=Apple Development: Someone (ABCDE12345)
Authority=Apple Worldwide Developer Relations Certification Authority
Authority=Apple Root CA
TeamIdentifier=ABCDE12345
"""
ADHOC = "Identifier=a.out\nSignature=adhoc\nTeamIdentifier=not set\n"


def verifier(passes):
    """A stand-in for `codesign --verify`: 0 for the requirements in `passes` (None = no requirement)."""
    seen = []

    def verify(req):
        seen.append(req)
        return 0 if req in passes else 1
    verify.seen = seen
    return verify


ALL = (None, "anchor apple generic", "anchor apple")
GENERIC = (None, "anchor apple generic")


class WhoSigned(unittest.TestCase):
    def test_macos_own_program_is_apple(self):
        v = verifier(ALL)
        r = agent.classify_codesign(APPLE, v)
        self.assertEqual((r["category"], r["detail"]), ("apple", "Apple-signed"))
        self.assertEqual(v.seen, ["anchor apple"])

    def test_macos_27_3_certificate_name_is_apple(self):
        # macOS 27.3 renamed Apple's own certificate "macOS Software Signing"
        v = verifier(ALL)
        r = agent.classify_codesign(APPLE.replace("Authority=Software Signing", "Authority=macOS Software Signing"), v)
        self.assertEqual((r["category"], r["detail"]), ("apple", "Apple-signed"))
        self.assertEqual(v.seen, ["anchor apple"])

    def test_developer_id_app_is_not_apple(self):
        r = agent.classify_codesign(DEV_ID, verifier(GENERIC))
        self.assertEqual(r["category"], "developer-id")
        self.assertEqual(r["detail"], "Developer ID signed (Team EQHXZ8M8AV)")

    def test_app_store_app_is_not_apple(self):
        r = agent.classify_codesign(APP_STORE, verifier(GENERIC))
        self.assertEqual(r["category"], "developer-id")
        self.assertEqual(r["detail"], "App Store app (Team FW4RAPJ9FF)")

    def test_personal_development_build_is_only_signed(self):
        v = verifier((None,))
        r = agent.classify_codesign(DEV_BUILD, v)
        self.assertEqual(r["category"], "signed")
        self.assertTrue(r["trusted"])
        self.assertEqual(v.seen, [None])

    def test_apple_name_on_a_developer_certificate_is_not_apple(self):
        # "Software Signing" as the certificate's name, but macOS says Apple didn't sign it itself.
        r = agent.classify_codesign(APPLE, verifier(GENERIC))
        self.assertEqual(r["category"], "developer-id")
        self.assertIn("not Apple's own", r["detail"])

    def test_self_made_certificate_with_apple_name(self):
        for text in (APPLE, DEV_ID, APP_STORE):
            r = agent.classify_codesign(text, verifier((None,)))
            self.assertEqual(r["category"], "signed", text)
            self.assertEqual(r["detail"], "signed, but not by Apple or an Apple-registered developer")

    def test_tampered_program_is_invalid(self):
        for text in (APPLE, DEV_ID, APP_STORE, DEV_BUILD, ADHOC):
            r = agent.classify_codesign(text, verifier(()))
            self.assertEqual((r["category"], r["trusted"]), ("invalid", False), text)

    def test_unsigned_and_adhoc(self):
        self.assertEqual(agent.classify_codesign("x: code object is not signed at all", verifier(ALL))["category"],
                         "unsigned")
        r = agent.classify_codesign(ADHOC, verifier((None,)))
        self.assertEqual((r["category"], r["trusted"]), ("adhoc", False))

    def test_developer_id_app_scores_higher_than_macos_program(self):
        p = {"exe": "/Users/alice/Downloads/Tool.app/Contents/MacOS/Tool", "cmdline": "Tool"}
        apple, _ = agent.score_process(p, {"category": "apple"}, ["/Users/alice"], [])
        dev, _ = agent.score_process(p, {"category": "developer-id"}, ["/Users/alice"], [])
        self.assertLess(apple, dev)


@unittest.skipUnless(sys.platform == "darwin" and os.path.exists("/usr/bin/codesign"), "macOS only")
class RealPrograms(unittest.TestCase):
    def test_bin_ls_is_apple(self):
        if agent.run(["codesign", "--verify", "/bin/ls"])[0] != 0:
            self.skipTest("macOS can't confirm any signature here (a sandbox without its trust service)")
        r = agent.SignatureChecker()._classify("/bin/ls")
        self.assertEqual(r["category"], "apple")


if __name__ == "__main__":
    unittest.main()
