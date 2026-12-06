"""action.yml must stay listable in the GitHub Marketplace, which reads it from each release tag."""
import os
import re
import unittest

ACTION = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "action.yml")


class ActionMetadataTest(unittest.TestCase):
    def test_marketplace_accepts_the_metadata(self):
        with open(ACTION, encoding="utf-8") as fh:
            text = fh.read()
        top = dict(re.findall(r'^(name|description):\s*"?(.*?)"?\s*$', text, re.M))
        self.assertTrue(top.get("name"))
        self.assertLess(len(top.get("description", "")), 125)  # the Marketplace rejects longer ones
        self.assertRegex(text, r"(?m)^branding:\n  icon: \S+\n  color: \S+$")
