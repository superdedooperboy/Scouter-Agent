#!/usr/bin/env python3
"""The console's phone layout (html.phone) stays wired up.

A phone gets its own layout rather than a squeezed desktop one: a bottom tab bar for the tab groups, the
detail and controls panels as full-screen sheets, a More sheet, and tables as cards. These checks pin the
pieces that silently break when the desktop markup changes. Pure stdlib; the same file runs in both
agents' test folders against that agent's own index.html.
"""
import os
import re
import unittest

HTML = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "index.html")


class PhoneLayout(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(HTML, encoding="utf-8") as f:
            cls.page = f.read()

    def test_zoom_is_allowed_and_safe_areas_apply(self):
        m = re.search(r'<meta name="viewport" content="([^"]+)"', self.page)
        self.assertIsNotNone(m)
        self.assertNotIn("user-scalable=no", m.group(1))     # pinch-zoom is an accessibility need
        self.assertNotIn("maximum-scale=1", m.group(1))
        self.assertIn("viewport-fit=cover", m.group(1))      # lets env(safe-area-inset-*) work
        self.assertIn("env(safe-area-inset-bottom)", self.page)

    def test_phone_class_is_set_before_first_paint(self):
        body = self.page.index("<body>")
        early = self.page[body:body + 400]
        self.assertIn('classList.add("phone")', early)
        q = re.search(r"const PHONE_Q='([^']+)'", self.page).group(1)
        self.assertIn(q, early)                               # same query as the live listener

    def test_bottom_bar_covers_every_tab_group(self):
        groups = re.search(r"const TAB_GROUPS=\{(.*?)\};", self.page, re.S).group(1)
        keys = re.findall(r"(\w+):\[", groups)
        nav = re.search(r'<nav class="mnav" id="mnav".*?</nav>', self.page, re.S).group(0)
        for k in keys:
            self.assertIn("showGroup('%s')" % k, nav, k)
            self.assertIn('id="mnBadge%s"' % k.upper(), nav, k)
        self.assertIn("moreOpen()", nav)

    def test_more_sheet_reaches_the_standalone_tabs_and_controls(self):
        sheet = re.search(r'<div class="msheet" id="moreSheet".*?<div id="moreStatus"></div>', self.page, re.S).group(0)
        self.assertIn("moreGo('sensors')", sheet)
        self.assertIn("moreGo('metrics')", sheet)
        self.assertIn("sheetOpen('left')", sheet)

    def test_both_panels_have_a_back_bar(self):
        for side in ("left", "right"):
            aside = self.page.index('<aside class="%s" id="aside%s">' % (side, side.capitalize()))
            self.assertIn("sheetClose('%s')" % side, self.page[aside:aside + 600])

    def test_alert_cards_have_their_hooks(self):
        self.assertTrue('<table class="atbl">' in self.page)
        self.assertTrue('data-sev="${esc(shownSev(i.sev,i.effSev)||\'\')}"' in self.page)      # the stripe is the severity shown

    def test_evidence_uses_the_whole_card(self):
        """The table's column width also reached the cards and left the evidence a strip one letter wide."""
        self.assertIn(".atbl td.awhy{width:36%}", self.page)
        self.assertIn("html.phone .atbl td.awhy{width:auto}", self.page)


    def test_long_lines_wrap_on_a_phone(self):
        """They ran off the right edge on PQC Coverage (with the Rescan button) and Adversary Overlap."""
        self.assertIn('<div class="pqcact" ', self.page)
        self.assertIn('class="hint pqcdl"', self.page)
        self.assertIn("html.phone .pqcact{flex-wrap:wrap}", self.page)
        self.assertRegex(self.page, r"html\.phone \.pqcdl,html\.phone \.titech\{white-space:normal")


if __name__ == "__main__":
    unittest.main()
