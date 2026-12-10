from __future__ import annotations

import importlib.util
import json
import pathlib
import os
import tempfile
import unittest

SCRIPT = pathlib.Path(__file__).parents[1] / "scripts" / "validate_enforceability_report.py"
SPEC = importlib.util.spec_from_file_location("validator", SCRIPT)
validator = importlib.util.module_from_spec(SPEC)
assert SPEC.loader
SPEC.loader.exec_module(validator)
ROOT = pathlib.Path(__file__).parents[2]
MANIFEST = json.loads((ROOT / "tools" / "public_surface.json").read_text())
PROVENANCE = json.loads((ROOT / "keel-policy" / "reference" / "field-provenance.json").read_text())
SCHEMA = json.loads((ROOT / "keel-policy" / "reference" / "enforceability-report.schema.json").read_text())
POLICY_SCHEMA = json.loads((ROOT / "keel-policy" / "reference" / "policy-document.schema.json").read_text())


def report(field="action.name", status="untrusted", replacement=validator.BOUND_TOOL_NAME):
    return {
        "schema_version": "1.0",
        "validation_scope": "schema_and_field_provenance_only",
        "unverified_claims": ["safe_outcome", "readback", "rule_order", "activation_effect", "runtime_enforcement"],
        "intent": ["Require review for this exact MCP tool."],
        "policy": None,
        "readback": ["The rule requires human review."],
        "enforceability": [{
            "rule_reference": "rules[0]", "required_fact": "exact MCP tool identity", "field": field,
            "surface": "managed_mcp", "provenance": PROVENANCE["fields"].get(field, "unresolved"), "status": status,
            "safe_outcome": "review", "reason": "The caller selects action.name.", "replacement_field": replacement,
        }],
        "activation_effect": "unresolved",
        "blocked_requests": [{"request": "review this tool", "reason": "must use a server-derived field"}],
        "human_next_step": "Review the draft and import it in the dashboard; the agent does not activate it.",
    }


def validate(candidate):
    return validator.validate(candidate, MANIFEST, PROVENANCE, SCHEMA, POLICY_SCHEMA)


def add_policy(candidate, field, action="allow"):
    candidate["policy"] = {
        "name": "Policy under analysis",
        "rules": [{"if": {"field": field, "op": "eq", "value": "example"}, "action": action}],
    }
    return candidate


class EnforceabilityValidatorTest(unittest.TestCase):
    def test_deep_and_wide_reports_refuse_before_recursive_validation(self):
        candidate = report()
        value = {}
        for _ in range(100):
            value = {"not": value}
        candidate["policy"] = value
        self.assertTrue(any("nesting limit" in item for item in validate(candidate)))
        candidate["policy"] = {"rules": [{}] * 1001}
        self.assertTrue(any("item limit" in item for item in validate(candidate)))

    def test_cli_refuses_oversize_fifo_and_parser_recursion(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "input"
            for content in (b"x" * (validator.MAX_REPORT_BYTES + 1), b"[" * 2000 + b"]" * 2000):
                path.write_bytes(content)
                self.assertEqual(validator.main([str(path)]), 1)
            path.unlink()
            os.mkfifo(path)
            self.assertEqual(validator.main([str(path)]), 1)

    def test_report_cannot_claim_semantic_certification_or_activation_delta(self):
        candidate = report()
        candidate["activation_effect"] = "narrows"
        self.assertTrue(validate(candidate))

    def test_trust_requires_availability_on_a_closed_execution_surface(self):
        for surface in ("realtime", "voice", "arbitrary_route"):
            candidate = report(field=validator.BOUND_TOOL_NAME, status="trusted", replacement=None)
            candidate["enforceability"][0]["surface"] = surface
            self.assertTrue(validate(candidate), surface)
        candidate = report(field=validator.BOUND_TOOL_NAME, status="trusted", replacement=None)
        self.assertEqual(validate(candidate), [])
        candidate["enforceability"][0].update(surface="voice", status="unavailable", safe_outcome="blocked")
        self.assertEqual(validate(candidate), [])
        candidate = report()
        candidate["unverified_claims"] = []
        self.assertTrue(validate(candidate))
        candidate = report()
        candidate["validation_scope"] = "certified_enforceable"
        self.assertTrue(validate(candidate))
    def test_rule_effects_readback_and_references_are_structurally_bound(self):
        candidate = add_policy(report(field="provider", status="trusted", replacement=None), "provider", "allow")
        # Trusted provider is available only on managed_execute (surface matrix).
        candidate["enforceability"][0].update(safe_outcome="auto_allow", surface="managed_execute")
        candidate["readback"] = validator.derive_readback(candidate["policy"])
        self.assertEqual(validate(candidate), [])
        for key, value in (("readback", ["Requires review only"]), ("activation_effect", "narrows")):
            altered = json.loads(json.dumps(candidate))
            altered[key] = value
            self.assertTrue(validate(altered), key)
        for key, value in (("safe_outcome", "review"), ("rule_reference", "rules[99]")):
            altered = json.loads(json.dumps(candidate))
            altered["enforceability"][0][key] = value
            self.assertTrue(validate(altered), key)
        candidate["enforceability"].append(dict(candidate["enforceability"][0]))
        self.assertTrue(any("duplicate" in error for error in validate(candidate)))

    def test_model_dependency_has_a_positive_control_and_rejects_downgrade(self):
        candidate = add_policy(report(field="provider", status="trusted", replacement=None), "provider", "deny_if_model_not_in")
        candidate["policy"]["rules"][0]["params"] = {"allowed": ["example-model"]}
        entry = candidate["enforceability"][0]
        entry.update(surface="managed_execute", safe_outcome="deny")
        candidate["enforceability"].append({**entry, "field": "model"})
        candidate["readback"] = validator.derive_readback(candidate["policy"])
        self.assertEqual(validate(candidate), [])
        candidate["enforceability"][1]["status"] = "untrusted"
        self.assertTrue(any("without independently trusted" in error for error in validate(candidate)))

    def test_implicit_action_facts_cannot_be_omitted_or_downgraded(self):
        candidate = add_policy(report(field="provider", status="trusted", replacement=None), "provider", "deny_if_model_not_in")
        candidate["policy"]["rules"][0]["params"] = {"allowed": ["example-model"]}
        self.assertTrue(any("model" in error and "no enforceability" in error for error in validate(candidate)))
        for action in ("deny_if_rate_exceeds", "throttle_if_rate_exceeds", "deny_if_spike_detected",
                       "deny_if_projected_monthly_ratio_exceeds", "require_budget_envelope"):
            candidate["policy"]["rules"][0]["action"] = action
            self.assertTrue(any("no pinned trusted evidence" in error for error in validate(candidate)), action)
        candidate["policy"]["rules"][0].update(action="deny_if_cost_exceeds", params={"window": "request", "cap_micros": 100})
        self.assertTrue(any("estimated_cost_usd_micros" in error for error in validate(candidate)))

    def money_limit(self, connector="stripe", tool="stripe.refund.create"):
        identity = validator.CONNECTOR_IDENTITY
        candidate = report(field=identity, status="trusted", replacement=None)
        entry = candidate["enforceability"][0]
        entry.update(safe_outcome="deny", provenance=PROVENANCE["fields"].get(identity, "unresolved"))
        candidate["enforceability"].append({**entry, "field": validator.BOUND_TOOL_NAME,
                                            "provenance": PROVENANCE["fields"].get(validator.BOUND_TOOL_NAME, "unresolved")})
        candidate["policy"] = {"name": "Refunds: shared USD 2,000 per UTC day", "rules": [{
            "if": {"all": [{"field": identity, "op": "eq", "value": connector},
                           {"field": validator.BOUND_TOOL_NAME, "op": "eq", "value": tool}]},
            "action": "deny_if_value_exceeds",
            "params": {"window": "daily", "limits": {"USD": 200000}, "scope": "same_action", "count": "all_agents"},
        }]}
        candidate["readback"] = validator.derive_readback(candidate["policy"])
        return candidate

    def test_money_limit_on_a_counted_money_action_passes(self):
        self.assertEqual(validate(self.money_limit()), [])

    def test_money_limit_on_an_uncounted_action_would_never_apply(self):
        for connector, tool in (("stripe", "stripe.customer.create"), ("Stripe", "stripe.refund.create"),
                                ("payments", "stripe.refund.create")):
            errors = validate(self.money_limit(connector, tool))
            self.assertTrue(any("would never apply" in error for error in errors), (connector, tool))

    def test_money_limit_still_needs_trusted_condition_leaves(self):
        candidate = self.money_limit()
        candidate["enforceability"][0]["status"] = "untrusted"
        self.assertTrue(any("without independently trusted" in error for error in validate(candidate)))

    def test_money_actions_reference_is_well_formed(self):
        actions = validator._money_actions()
        self.assertIn(("stripe", "stripe.refund.create"), actions)
        self.assertTrue(all(connector == connector.lower() for connector, _ in actions))

    def test_empty_compounds_cannot_drive_automatic_actions_at_any_depth(self):
        for condition in ({"all": []}, {"any": []}, {"not": {"all": []}},
                          {"all": [{"field": "provider", "op": "eq", "value": "openai"}, {"any": []}]}):
            candidate = add_policy(report(field="provider", status="trusted", replacement=None), "provider")
            candidate["policy"]["rules"][0]["if"] = condition
            self.assertTrue(validate(candidate), condition)

    def test_action_name_requires_untrusted_status_and_exact_replacement(self):
        self.assertEqual(validate(report()), [])
        self.assertTrue(validate(report(status="trusted")))
        self.assertTrue(validate(report(replacement=None)))

    def test_every_required_report_field_and_item_constraint_is_enforced(self):
        for key in ("intent", "policy", "readback"):
            candidate = report()
            del candidate[key]
            self.assertTrue(any("missing required" in item for item in validate(candidate)), key)
        candidate = report()
        del candidate["enforceability"][0]["reason"]
        self.assertTrue(any("missing required" in item for item in validate(candidate)))
        candidate = report()
        candidate["enforceability"][0]["unexpected"] = True
        self.assertTrue(any("unknown property" in item for item in validate(candidate)))
        candidate = report()
        candidate["intent"] = ["x" * 1001]
        self.assertTrue(any("longer" in item for item in validate(candidate)))

    def test_every_policy_condition_field_requires_one_enforceability_entry(self):
        candidate = add_policy(report(), "action.name", "require_human_review")
        candidate["enforceability"] = []
        self.assertTrue(any("no enforceability entry" in item for item in validate(candidate)))
        candidate = add_policy(report(), "action.name", "require_human_review")
        candidate["policy"]["rules"][0]["if"] = {"all": [
            {"field": "action.name", "op": "eq", "value": "example.tool"},
            {"field": "provider", "op": "eq", "value": "example"},
        ]}
        self.assertTrue(any("provider" in item and "no enforceability" in item for item in validate(candidate)))

    def test_embedded_policy_must_match_the_canonical_policy_document_schema(self):
        candidate = report()
        candidate["policy"] = {"name": "Legacy", "rules": [{"when": {"field": "provider"}, "decision": "allow"}]}
        self.assertTrue(any("$.policy.rules[0]" in item for item in validate(candidate)))
        valid = add_policy(report(field="provider", status="trusted", replacement=None), "provider", "preview")
        self.assertFalse(any(item.startswith("$.policy") for item in validate(valid)), validate(valid))

    def test_caller_asserted_financial_amount_cannot_be_trusted_or_auto_allow(self):
        field = "context._keel.action_envelope.financial.amount_usd_micros.value"
        candidate = report(field=field, status="trusted", replacement=None)
        candidate["enforceability"][0]["safe_outcome"] = "auto_allow"
        add_policy(candidate, field, "allow")
        failures = validate(candidate)
        self.assertTrue(any("caller_asserted field cannot be trusted" in item for item in failures))
        self.assertTrue(any("automatic action uses field" in item for item in failures))

    def test_legacy_trusted_facts_path_is_caller_asserted_and_cannot_be_trusted(self):
        field = "action.attributes.trusted_facts.max_uses"
        self.assertEqual(PROVENANCE["fields"][field], "caller_asserted")
        candidate = report(field=field, status="trusted", replacement=None)
        failures = validate(candidate)
        self.assertTrue(any("caller_asserted field cannot be trusted" in item for item in failures))

    def test_connector_asserted_value_cannot_be_trusted(self):
        # No connector-asserted field is PUBLIC on this release, so pin the rule
        # against a provenance map that labels one public field that way.
        field = "action.attributes.trusted_facts.max_uses"
        provenance = json.loads(json.dumps(PROVENANCE))
        provenance["fields"][field] = "connector_asserted"
        candidate = report(field=field, status="trusted", replacement=None)
        candidate["enforceability"][0]["provenance"] = "connector_asserted"
        failures = validator.validate(candidate, MANIFEST, provenance, SCHEMA, POLICY_SCHEMA)
        self.assertTrue(any("connector_asserted field cannot be trusted" in item for item in failures))

    def test_automatic_allow_with_empty_enforceability_is_rejected(self):
        candidate = report(field="provider", status="trusted", replacement=None)
        add_policy(candidate, "provider", "allow")
        candidate["enforceability"] = []
        self.assertTrue(any("no enforceability entry" in item for item in validate(candidate)))
        del candidate["enforceability"]
        self.assertTrue(any("missing required property 'enforceability'" in item for item in validate(candidate)))

    def test_untrusted_fact_cannot_drive_review_either(self):
        candidate = add_policy(report(), "action.name", "require_human_review")
        self.assertTrue(any("without independently trusted" in item for item in validate(candidate)))

    def test_pinned_provenance_cannot_be_overridden_by_report(self):
        candidate = report()
        candidate["enforceability"][0]["provenance"] = "keel_derived"
        self.assertTrue(any("pinned field artifact" in item for item in validate(candidate)))
        artifact = json.loads(json.dumps(PROVENANCE))
        artifact["fields"].pop("action.name")
        self.assertTrue(any("exactly cover" in item for item in validator.validate(report(), MANIFEST, artifact, SCHEMA, POLICY_SCHEMA)))

    def test_governance_action_cannot_claim_certification_or_auto_allow(self):
        candidate = report(field="context._keel.action_mapping.governance_action_id.value", status="trusted", replacement=None)
        candidate["enforceability"][0]["safe_outcome"] = "auto_allow"
        failures = validate(candidate)
        self.assertTrue(any("interpretation-only" in item for item in failures))
        candidate = report()
        candidate["certified_action_contract_id"] = "forbidden"
        self.assertTrue(any("certified-contract" in item for item in validate(candidate)))


if __name__ == "__main__":
    unittest.main(verbosity=2)
