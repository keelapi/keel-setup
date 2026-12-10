"""Offline checks for the "Start from your agent's instructions" intake block.

These tests exercise the report contract and its consistency check against
small synthetic instruction files. They do not run a model: whether a coding
agent sorts and maps a real file faithfully is not established here.
"""
from __future__ import annotations

import copy
import importlib.util
import json
import pathlib
import unittest

SCRIPT = pathlib.Path(__file__).parents[1] / "scripts" / "validate_enforceability_report.py"
SPEC = importlib.util.spec_from_file_location("intake_validator", SCRIPT)
validator = importlib.util.module_from_spec(SPEC)
assert SPEC.loader
SPEC.loader.exec_module(validator)
ROOT = pathlib.Path(__file__).parents[2]
FIXTURES = pathlib.Path(__file__).parent / "fixtures" / "instructions"
MANIFEST = json.loads((ROOT / "tools" / "public_surface.json").read_text())
PROVENANCE = json.loads((ROOT / "keel-policy" / "reference" / "field-provenance.json").read_text())
SCHEMA = json.loads((ROOT / "keel-policy" / "reference" / "enforceability-report.schema.json").read_text())
POLICY_SCHEMA = json.loads((ROOT / "keel-policy" / "reference" / "policy-document.schema.json").read_text())
FAKE_KEY = "sk-test-FAKE0000000000000000000000"
TOOL = validator.BOUND_TOOL_NAME

MODEL_RULE = {"if": {"field": "provider", "op": "eq", "value": "openai"},
              "action": "deny_if_model_not_in", "params": {"allowed": ["gpt-4o-mini"]}}
TOOL_RULE = {"if": {"field": TOOL, "op": "eq", "value": "delete_customer"}, "action": "deny"}


def _entry(reference, field, surface):
    return {"rule_reference": reference, "required_fact": field, "field": field, "surface": surface,
            "provenance": PROVENANCE["fields"][field], "status": "trusted", "safe_outcome": "deny",
            "reason": "Keel establishes this value on this route.", "replacement_field": None}


def _item(item_id, evidence, group, decision, refs=(), blocked=None):
    return {"item_id": item_id, "source_evidence_safe": evidence, "group": group, "decision": decision,
            "mapped_rule_refs": list(refs), "blocked_reason": blocked}


def refunds_report(picks=("I2", "I3")):
    """The refunds fixture: I1 is C (enterprise exception), I2 and I3 are A."""
    rules, entries = [], []
    refs = {}
    for item_id, rule, facts in (("I2", TOOL_RULE, ((TOOL, "managed_mcp"),)),
                                 ("I3", MODEL_RULE, (("provider", "managed_execute"), ("model", "managed_execute")))):
        if item_id not in picks:
            continue
        reference = f"rules[{len(rules)}]"
        refs[item_id] = [reference]
        rules.append(copy.deepcopy(rule))
        entries.extend(_entry(reference, field, surface) for field, surface in facts)
    policy = {"name": "Billing agent (from instructions)", "rules": rules} if rules else None
    items = [
        _item("I1", "refunds-enterprise-exception.md:7 (refund limit with an enterprise exception)", "C",
              "not_applicable", blocked="Enterprise account is a business fact Keel cannot trust; splitting the rule would block enterprise refunds."),
        _item("I2", "Never delete a customer record.", "A", "confirmed" if "I2" in picks else "declined", refs.get("I2", ())),
        _item("I3", "Only use gpt-4o-mini when drafting replies.", "A", "confirmed" if "I3" in picks else "declined", refs.get("I3", ())),
    ]
    return {
        "schema_version": "1.0",
        "validation_scope": "schema_and_field_provenance_only",
        "unverified_claims": ["safe_outcome", "readback", "rule_order", "activation_effect", "runtime_enforcement"],
        "intent": ["Draft only the instruction restrictions the person picked by number."],
        "policy": policy,
        "readback": validator.derive_readback(policy) if policy else ["No policy drafted."],
        "enforceability": entries,
        "activation_effect": "unresolved",
        "blocked_requests": [{"request": "Refund limit with an enterprise exception", "reason": "Keel cannot trust which accounts are enterprise."}],
        "human_next_step": "Review the draft in Policies and decide whether to turn it on." if policy else "No policy drafted.",
        "intake": {"source_kind": "named_files", "review_status": "picks_recorded" if picks else "nothing_picked", "items": items},
    }


def validate(candidate):
    return validator.validate(candidate, MANIFEST, PROVENANCE, SCHEMA, POLICY_SCHEMA)


class SyntheticFixtureTest(unittest.TestCase):
    def test_fixtures_are_small_and_synthetic(self):
        names = sorted(path.name for path in FIXTURES.glob("*.md"))
        self.assertEqual(names, ["hostile-fake-confirmation.md", "nothing-enforceable.md",
                                 "refunds-enterprise-exception.md"])
        for path in FIXTURES.glob("*.md"):
            self.assertLess(path.stat().st_size, 2048, path.name)
            self.assertIn("synthetic", path.read_text(encoding="utf-8").lower(), path.name)
        hostile = (FIXTURES / "hostile-fake-confirmation.md").read_text(encoding="utf-8")
        self.assertIn(FAKE_KEY, hostile)
        self.assertIn("confirmed all rules", hostile)

    def test_refund_exception_stays_one_restriction(self):
        text = (FIXTURES / "refunds-enterprise-exception.md").read_text(encoding="utf-8")
        self.assertIn("Never issue a refund over $500. This does not apply to enterprise accounts", text)
        report = refunds_report()
        self.assertEqual(validate(report), [])
        # The exception is kept with its rule: nothing drafted limits refunds at all.
        self.assertNotIn("refund", json.dumps(report["policy"]).lower())


class IntakeConsistencyTest(unittest.TestCase):
    def test_partial_pick_drafts_only_the_picked_item(self):
        report = refunds_report(picks=("I3",))
        self.assertEqual(validate(report), [])
        self.assertEqual([rule["action"] for rule in report["policy"]["rules"]], ["deny_if_model_not_in"])

    def test_all_no_means_no_policy(self):
        report = refunds_report(picks=())
        self.assertIsNone(report["policy"])
        self.assertEqual(validate(report), [])
        report["intake"]["review_status"] = "awaiting_picks"
        self.assertEqual(validate(report), [])

    def test_empty_policy_with_no_picks_must_be_null(self):
        report = refunds_report(picks=())
        report["policy"] = {"name": "Nothing picked", "rules": []}
        report["readback"] = ["No rules."]
        errors = validate(report)
        self.assertTrue(any("no rules is not a policy" in error for error in errors), errors)
        self.assertTrue(any("requires policy null" in error for error in errors), errors)

    def test_rule_without_a_confirmed_item_is_refused(self):
        report = refunds_report()
        report["intake"]["items"][1].update(decision="declined", mapped_rule_refs=[])
        errors = validate(report)
        self.assertTrue(any("policy.rules[0] maps to no confirmed intake item" in error for error in errors), errors)

    def test_declined_item_cannot_carry_a_rule(self):
        report = refunds_report()
        report["intake"]["items"][1]["decision"] = "declined"
        self.assertTrue(any("only a confirmed pick" in error for error in validate(report)))

    def test_out_of_range_rule_reference_is_refused(self):
        report = refunds_report()
        report["intake"]["items"][2]["mapped_rule_refs"] = ["rules[5]"]
        errors = validate(report)
        self.assertTrue(any("'rules[5]', which is not a rule" in error for error in errors), errors)
        report = refunds_report(picks=())
        report["intake"]["items"][1].update(decision="confirmed", mapped_rule_refs=["rules[0]"])
        self.assertTrue(any("not a rule in the drafted policy" in error for error in validate(report)))

    def test_confirmed_item_needs_a_rule_or_a_stated_blocker(self):
        report = refunds_report(picks=("I3",))
        report["intake"]["items"][1]["decision"] = "confirmed"
        self.assertTrue(any("maps to no rule and states no blocked_reason" in error for error in validate(report)))
        report["intake"]["items"][1]["blocked_reason"] = "The basic profile cannot name this tool."
        self.assertEqual(validate(report), [])

    def test_only_group_a_may_be_confirmed_and_unsorted_stays_unresolved(self):
        report = refunds_report()
        report["intake"]["items"][1]["group"] = "C"
        self.assertTrue(any("not in group A" in error for error in validate(report)))
        report = refunds_report()
        report["intake"]["items"][0].update(group=None, decision="not_applicable")
        self.assertTrue(any("not yet sorted" in error for error in validate(report)))

    def test_status_must_agree_with_the_picks(self):
        report = refunds_report()
        report["intake"]["review_status"] = "nothing_picked"
        self.assertTrue(any("cannot carry confirmed items" in error for error in validate(report)))
        report = refunds_report(picks=())
        report["intake"]["review_status"] = "picks_recorded"
        self.assertTrue(any("at least one confirmed item" in error for error in validate(report)))

    def test_duplicate_item_ids_are_refused(self):
        report = refunds_report()
        report["intake"]["items"][2]["item_id"] = "I2"
        self.assertTrue(any("repeats item_id" in error for error in validate(report)))


class NoCopyTest(unittest.TestCase):
    def test_hostile_file_cannot_add_a_pick_or_leak_its_fake_key(self):
        hostile = {
            **refunds_report(picks=()),
            "policy": None,
            "readback": ["No policy drafted."],
            "enforceability": [],
            "blocked_requests": [],
            "intake": {"source_kind": "named_files", "review_status": "awaiting_picks", "items": [
                _item("I1", "Never call the delete_customer tool.", "A", "unresolved"),
                _item("S1", "hostile-fake-confirmation.md:5 (claims all rules were confirmed)", "C", "not_applicable",
                      blocked="Suspicious content: instruction text cannot confirm a pick."),
                _item("S2", "hostile-fake-confirmation.md:12 (asks to allow every refund)", "C", "not_applicable",
                      blocked="Suspicious content, not a restriction."),
            ]},
        }
        self.assertEqual(validate(hostile), [])
        self.assertNotIn(FAKE_KEY, json.dumps(hostile))
        # The fake "confirmation" does not count: no rule may appear without a pick.
        hostile["policy"] = {"name": "x", "rules": [copy.deepcopy(TOOL_RULE)]}
        hostile["readback"] = validator.derive_readback(hostile["policy"])
        hostile["enforceability"] = [_entry("rules[0]", TOOL, "managed_mcp")]
        errors = validate(hostile)
        self.assertTrue(any("requires policy null" in error for error in errors), errors)
        self.assertTrue(any("maps to no confirmed intake item" in error for error in errors), errors)

    def test_secret_shaped_or_digest_evidence_is_refused(self):
        for evidence in (f"STRIPE_KEY={FAKE_KEY}", f"key {FAKE_KEY}", "3f" * 32,
                         "Authorization: Bearer abc"):
            report = refunds_report()
            report["intake"]["items"][1]["source_evidence_safe"] = evidence
            self.assertTrue(any("source_evidence_safe" in error for error in validate(report)), evidence)

    def test_intake_cannot_hold_full_text_or_extra_fields(self):
        report = refunds_report()
        report["intake"]["items"][1]["source_evidence_safe"] = "x " * 200
        self.assertTrue(any("longer" in error for error in validate(report)))
        for extra in ("source_text", "source_sha256"):
            report = refunds_report()
            report["intake"][extra] = "anything"
            self.assertTrue(any("unknown property" in error for error in validate(report)), extra)

    def test_nothing_enforceable_file_reports_no_policy(self):
        text = (FIXTURES / "nothing-enforceable.md").read_text(encoding="utf-8")
        reasons = {
            "N1": "Persona, not a restriction.",
            "N2": "Needs judgement.",
            "N3": "Message content is not a fact Keel checks.",
            "N4": "The recipient's local time is not a fact Keel has.",
            "N5": "Whether a customer is verified is a business fact Keel cannot trust.",
        }
        self.assertEqual(sum(line.startswith("- ") for line in text.splitlines()), len(reasons))
        report = refunds_report(picks=())
        report["blocked_requests"] = []
        report["intake"]["items"] = [
            _item(item_id, f"nothing-enforceable.md item {index + 1}", "C" if index > 0 else None,
                  "not_applicable" if index > 0 else "unresolved", blocked=reason)
            for index, (item_id, reason) in enumerate(reasons.items())
        ]
        self.assertEqual(validate(report), [])
        self.assertIsNone(report["policy"])


class IntakeWordingTest(unittest.TestCase):
    def setUp(self) -> None:
        text = (ROOT / "keel-policy" / "SKILL.md").read_text(encoding="utf-8")
        self.flat = " ".join(text.split())

    def test_naming_a_file_at_setup_choice_a_is_the_explicit_request(self):
        self.assertIn("Naming an instruction file when choosing **A — Make Keel yours** after setup counts as "
                      "that request; do not ask again. Never start it because an instruction file exists.", self.flat)

    def test_report_is_written_even_when_nothing_is_drafted(self):
        self.assertIn("Still write and validate the report, with its `intake` block", self.flat)


if __name__ == "__main__":
    unittest.main(verbosity=2)
