"""The setup skill links each preparation guide, and the guides keep their safety lines."""
from __future__ import annotations

import pathlib
import re
import unittest

SETUP = pathlib.Path(__file__).resolve().parents[1]
ROOT = SETUP.parent


class ReferenceGuideTests(unittest.TestCase):
    def read(self, relative: str) -> str:
        return " ".join((ROOT / relative).read_text(encoding="utf-8").split())

    def test_every_relative_link_resolves(self):
        for path in (SETUP / "SKILL.md", *(SETUP / "reference").glob("*.md")):
            for target in re.findall(r"\]\(([^)#]+\.md)(?:#[^)]*)?\)", path.read_text(encoding="utf-8")):
                if not target.startswith("http"):
                    self.assertTrue((path.parent / target).is_file(), f"{path.name}: {target}")

    def test_setup_routes_to_both_guides(self):
        text = self.read("keel-setup/SKILL.md")
        self.assertIn("(reference/managed-mcp.md)", text)
        self.assertIn("(reference/offline-enforcement.md)", text)
        self.assertIn("by invitation and off by default", text)

    def test_mcp_guide_keeps_the_key_with_the_human(self):
        text = self.read("keel-setup/reference/managed-mcp.md")
        self.assertIn("HUMAN_ENTERS_AGENT_BOUND_CLIENT_KEY", text)
        self.assertIn("It never enters this conversation", text)
        self.assertIn("Never retry with a new key", text)
        self.assertNotRegex(text, r"keel_[a-z]+_[A-Za-z0-9]{8,}")

    def test_offline_guidance_states_availability_and_the_refusal_default(self):
        guide = self.read("keel-setup/reference/offline-enforcement.md")
        self.assertIn("by invitation and off by default", guide)
        self.assertIn("It issues no lease and enrols nothing", guide)
        policy = self.read("keel-policy/SKILL.md")
        self.assertIn("**No matching rule means refused.**", policy)
        self.assertIn("**`classification` is the user's statement.**", policy)


if __name__ == "__main__":
    unittest.main()
