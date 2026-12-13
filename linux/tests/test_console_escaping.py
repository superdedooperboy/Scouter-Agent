#!/usr/bin/env python3
"""The console escapes host data for every HTML context it lands in.

Host data (process names, command lines, file paths, alert ids, hostnames, certificate subjects) is
attacker-influenced: any local user can name a process or a file. Two contexts matter:
  * quoted attributes (title="…", data-x="…"): esc() must escape both quote characters;
  * values passed as arguments inside inline handlers (onclick="f('…')"): HTML escaping is not enough,
    because the browser decodes &#39; back to ' before the handler runs. They must go through jsq()
    (a JSON string literal, attribute-escaped), never a quoted '${…}' or \\''+…+'\\' interpolation.
Pure stdlib; the same file runs in both agents' test folders.
"""
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HANDLER = re.compile(r'\bon[a-z]+=(\\?)"')


def handler_values(html):
    """The source text of every inline handler attribute (up to its closing quote or line end)."""
    out = []
    for m in HANDLER.finditer(html):
        j, depth, buf = m.end(), 0, []
        while j < len(html):
            if html.startswith("${", j):
                depth += 1
                buf.append("${")
                j += 2
                continue
            c = html[j]
            if depth:
                depth += c == "{"
                depth -= c == "}"
            elif c == "\n" or (c == '"' and (not m.group(1) or html[j - 1] == "\\")):
                break
            buf.append(c)
            j += 1
        out.append((html.count("\n", 0, m.start()) + 1, "".join(buf)))
    return out


class ConsoleEscaping(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(ROOT, "index.html"), encoding="utf-8") as f:
            self.html = f.read()

    def test_esc_escapes_both_quotes(self):
        m = re.search(r"function esc\(s\)\{[^\n]*\}", self.html)
        self.assertIsNotNone(m)
        for ch in ("&quot;", "&#39;", "&amp;", "&lt;", "&gt;"):
            self.assertIn(ch, m.group(0))

    def test_jsq_exists_and_is_json_based(self):
        self.assertRegex(self.html, r"function jsq\(s\)\{ return esc\(JSON\.stringify\(String\(")

    def test_no_quoted_interpolation_inside_inline_handlers(self):
        bad = []
        for line, v in handler_values(self.html):
            # a quote immediately around an interpolation, in template or concatenation form
            if re.search(r"'\$\{|\$\{[^}]*\}'|\\''\s*\+|\+\s*'\\'", v):
                bad.append("line %d: %s" % (line, v[:140]))
            # a partial string built around data, e.g. getElementById('x-${id}')
            if re.search(r"'[^'\s(),;]*\$\{(?!jsq\()", v):
                bad.append("line %d: %s" % (line, v[:140]))
        self.assertEqual(bad, [], "use jsq(value) for data passed inside an inline handler")

    def test_handlers_use_jsq(self):
        self.assertGreater(sum("jsq(" in v for _, v in handler_values(self.html)), 50)



class SeverityColors(unittest.TestCase):
    def test_a_critical_ai_finding_has_the_critical_color(self):
        """It used to fall through to the gray of an info finding."""
        with open(os.path.join(ROOT, "index.html"), encoding="utf-8") as f:
            line = next(x for x in f if x.startswith("function aiSevColor("))
        for sev in ("critical", "high", "medium", "low"):
            self.assertIn("s==='%s'?'var(--sev-%s)'" % (sev, sev), line)

if __name__ == "__main__":
    unittest.main()
