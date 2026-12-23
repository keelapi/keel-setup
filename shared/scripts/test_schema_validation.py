from __future__ import annotations

import json
import pathlib
import unittest

import schema_validation


class SchemaSubsetValidatorTest(unittest.TestCase):
    def test_recursive_schema_and_failure_output_are_bounded(self):
        schema = {"$ref": "#/$defs/cycle", "$defs": {"cycle": {"$ref": "#/$defs/cycle"}}}
        self.assertTrue(schema_validation.validate({}, schema))
        errors = schema_validation.validate(["wrong"] * 1000, {"type": "array", "items": {"type": "integer"}})
        self.assertEqual(len(errors), 50)
    def test_approval_selectors_are_closed_and_bound_to_their_type(self):
        root = pathlib.Path(__file__).resolve().parents[2]
        policy_schema = json.loads((root / "keel-policy/reference/policy-document.schema.json").read_text())
        schema = policy_schema["$defs"]["ApprovalRequirement"]
        identifier = "12345678-1234-4234-8234-123456789abc"
        choices = {"org_role": ("role", "admin"), "approver_group": ("group_id", identifier),
                   "team": ("team_slug", "reviewers"), "user": ("user_id", identifier),
                   "email": ("email", "review@example.invalid"), "service_principal": ("service_principal_id", identifier)}
        for kind, (selector, value) in choices.items():
            base = {"type": kind, "timeout_seconds": 60}
            self.assertTrue(schema_validation.validate(base, schema))
            valid = {**base, selector: value}
            self.assertEqual(schema_validation.validate(valid, schema), [], kind)
            other = "role" if selector != "role" else "email"
            self.assertTrue(schema_validation.validate({**valid, other: "admin"}, schema))
            self.assertTrue(schema_validation.validate({**valid, "external_workflow": {"unexpected": True}}, schema))
        self.assertTrue(schema_validation.validate({"type": "approver_group", "timeout_seconds": 60,
            "group_id": identifier, "group_slug": "reviewers"}, schema))

    def test_cost_windows_are_exactly_the_ones_keel_accepts(self):
        root = pathlib.Path(__file__).resolve().parents[2]
        policy_schema = json.loads((root / "keel-policy/reference/policy-document.schema.json").read_text())
        schema = policy_schema["$defs"]["DenyIfCostExceedsParams"]
        accepted = ["minute", "hourly", "daily", "weekly", "monthly", "quarterly", "request"]
        self.assertEqual(schema["properties"]["window"]["enum"], accepted)
        for window in accepted:
            self.assertEqual(schema_validation.validate({"window": window, "cap_micros": 100}, schema), [], window)
        for window in ("second", "per_second", "hour", "rolling_hour", "yearly"):
            self.assertTrue(schema_validation.validate({"window": window, "cap_micros": 100}, schema), window)

    def test_offline_block_matches_what_keel_accepts(self):
        root = pathlib.Path(__file__).resolve().parents[2]
        schema = json.loads((root / "keel-policy/reference/policy-document.schema.json").read_text())
        tool = {"tool": "ticket.create", "connector": "custom_mcp", "classification": "non_financial"}

        def errors(offline):
            return schema_validation.validate({"name": "Site", "rules": [], "offline": offline}, schema)

        self.assertEqual(schema_validation.validate({"name": "Site", "rules": []}, schema), [])
        for accepted in (None, {"tools": []}, {"tools": [tool]},
                         {"tools": [{"tool": "read status", "connector": "custom_mcp"}]}):
            self.assertEqual(errors(accepted), [], accepted)
        for refused in ({}, [], {"tools": [tool, tool]}, {"tools": [{"tool": "x"}]}, {"tools": [{**tool, "tool": " x"}]},
                        {"tools": [{**tool, "connector": ""}]}, {"tools": [{**tool, "limit": 1}]},
                        {"tools": [], "enabled": True}, {"tools": [{**tool, "tool": "x" * 256}]}):
            self.assertTrue(errors(refused), refused)

    def test_money_limit_params_match_what_keel_accepts(self):
        root = pathlib.Path(__file__).resolve().parents[2]
        policy_schema = json.loads((root / "keel-policy/reference/policy-document.schema.json").read_text())
        schema = policy_schema["$defs"]["DenyIfValueExceedsParams"]
        self.assertEqual(schema["properties"]["window"]["enum"], ["hourly", "daily", "weekly", "monthly"])

        def ok(params):
            return schema_validation.validate(params, schema, root_schema=policy_schema) == []

        base = {"window": "daily", "limits": {"USD": 50000}}
        accepted = [base, {**base, "limits": {"USD": 1, "EUR": 10**15}},
                    {**base, "scope": "all_money_actions", "count": "each_agent"},
                    {**base, "limits": {f"A{chr(65 + i // 26)}{chr(65 + i % 26)}": 1 for i in range(32)}}]
        for window in ("hourly", "weekly", "monthly"):
            accepted.append({**base, "window": window})
        for params in accepted:
            self.assertTrue(ok(params), params)
        refused = [{"limits": {"USD": 1}}, {"window": "daily"}, {**base, "window": "rolling_24h"},
                   {**base, "window": "minute"}, {**base, "window": "request"}, {**base, "limits": {}},
                   {**base, "limits": {"USD": 0}}, {**base, "limits": {"USD": 10**15 + 1}},
                   {**base, "limits": {"USD": 1.0}}, {**base, "limits": {"USD": True}},
                   {**base, "limits": {"USD": "100"}}, {**base, "limits": {"usd": 1}},
                   {**base, "limits": {"US": 1}}, {**base, "limits": {"USD\n": 1}},
                   {**base, "limits": {f"A{chr(65 + i // 26)}{chr(65 + i % 26)}": 1 for i in range(33)}},
                   {**base, "scope": "all"}, {**base, "count": "each"}, {**base, "cap_micros": 1}]
        for params in refused:
            self.assertFalse(ok(params), params)

        policy = {"name": "money limit", "rules": [{
            "if": {"field": "context._keel.action_envelope.connector.identity.value", "op": "eq", "value": "stripe"},
            "action": "deny_if_value_exceeds", "params": base}]}
        self.assertEqual(schema_validation.validate(policy, policy_schema), [])

    def test_open_object_keywords_validate_names_counts_and_values(self):
        schema = {"type": "object", "minProperties": 1, "maxProperties": 2,
                  "propertyNames": {"pattern": "^[a-z]+$"},
                  "additionalProperties": {"type": "integer", "minimum": 1}}
        self.assertEqual(schema_validation.validate({"a": 1, "b": 2}, schema), [])
        for candidate in ({}, {"a": 1, "b": 2, "c": 3}, {"A": 1}, {"a": 0}, {"a": "1"}):
            with self.subTest(candidate=candidate):
                self.assertTrue(schema_validation.validate(candidate, schema))

    def test_review_verification_matches_where_keel_accepts_it(self):
        root = pathlib.Path(__file__).resolve().parents[2]
        policy_schema = json.loads((root / "keel-policy/reference/policy-document.schema.json").read_text())
        defs = policy_schema["$defs"]
        identifier = "12345678-1234-4234-8234-123456789abc"
        level = {"identity_source_id": identifier, "identity_source_issuer": "https://example.okta.com",
                 "accepted_acr": ["phrh"]}
        idp = {"require": ["idp_level"], "idp_level": level}
        key = {"require": ["security_key"], "security_key": {}}
        both = {"require": ["security_key", "idp_level"], "idp_level": level, "security_key": {}}

        def ok(payload, name):
            return schema_validation.validate(payload, defs[name], root_schema=policy_schema) == []

        for verification in (idp, key, both, {**key, "version": 1, "idp_level": None},
                             {"require": ["security_key"], "security_key": {"authenticator_class": "hardware_attested"}},
                             {"require": ["idp_level"], "idp_level": {**level, "accepted_acr": ["phr", "urn:okta:loa:2fa:any"]}}):
            self.assertTrue(ok(verification, "ReviewVerification"), verification)
        for verification in ({"require": []}, {"require": ["idp_level"]}, {"require": ["security_key"]},
                             {"require": ["webauthn"]}, {**idp, "security_key": {}}, {**key, "version": 2},
                             {"require": ["idp_level", "idp_level"], "idp_level": level}, {**key, "unexpected": 1},
                             {"require": ["security_key"], "security_key": {"authenticator_class": "platform"}},
                             {"require": ["idp_level"], "idp_level": {**level, "accepted_acr": []}},
                             {"require": ["idp_level"], "idp_level": {**level, "accepted_acr": ["phr", "phr"]}},
                             {"require": ["idp_level"], "idp_level": {**level, "accepted_acr": ["ph rh"]}},
                             {"require": ["idp_level"], "idp_level": {**level, "identity_source_issuer": " https://example.okta.com"}},
                             {"require": ["idp_level"], "idp_level": {**level, "identity_source_id": "not-a-uuid"}}):
            self.assertFalse(ok(verification, "ReviewVerification"), verification)

        # Owner review: only attestor project_owner carries verification.
        for verification in (idp, key, both):
            self.assertTrue(ok({"attestor": "project_owner", "timeout_seconds": 60,
                                "verification": verification}, "AttestationRequirement"))
            self.assertFalse(ok({"attestor": "security_team", "timeout_seconds": 60,
                                 "verification": verification}, "AttestationRequirement"))
        self.assertTrue(ok({"attestor": "security_team", "timeout_seconds": 60}, "AttestationRequirement"))

        # Typed approvers: a level only on user; a key on any person type.
        selectors = {"org_role": ("role", "admin"), "approver_group": ("group_id", identifier),
                     "team": ("team_slug", "reviewers"), "user": ("user_id", identifier),
                     "email": ("email", "review@example.invalid"),
                     "service_principal": ("service_principal_id", identifier)}
        for kind, (selector, value) in selectors.items():
            base = {"type": kind, "timeout_seconds": 60, selector: value}
            self.assertTrue(ok(base, "ApprovalRequirement"), kind)
            self.assertEqual(ok({**base, "verification": idp}, "ApprovalRequirement"), kind == "user", kind)
            self.assertEqual(ok({**base, "verification": both}, "ApprovalRequirement"), kind == "user", kind)
            self.assertEqual(ok({**base, "verification": key}, "ApprovalRequirement"),
                             kind != "service_principal", kind)

        example = json.loads((root / "keel-policy/examples/stripe-refund-owner-okta-level.json").read_text())
        self.assertEqual(schema_validation.validate(example, policy_schema), [])

    def test_date_time_requires_an_unambiguous_rfc3339_instant(self):
        schema = {"type": "string", "format": "date-time"}
        for value in ("2026-11-06T12:00:00", "20261106T120000Z", "2026-11-06T12:00Z",
                      "2026-11-06 12:00:00Z", "2026-11-06T12:00:00+24:00", "2026-02-30T12:00:00Z"):
            self.assertTrue(schema_validation.validate(value, schema), value)
        for value in ("2026-11-06T12:00:00Z", "2026-11-06T12:00:00.123-08:00", "2026-11-06T12:00:00+05:30"):
            self.assertEqual(schema_validation.validate(value, schema), [], value)

    def test_nonfinite_numbers_are_rejected_even_in_open_objects(self):
        for raw in ("NaN", "Infinity", "-Infinity", "1e999"):
            value = json.loads(raw)
            for candidate, schema in ((value, {"type": "number", "exclusiveMinimum": 0}),
                                      ({"open": [value]}, {"type": "object"})):
                with self.subTest(raw=raw):
                    self.assertTrue(schema_validation.validate(candidate, schema))
                    self.assertTrue(schema_validation.validate(candidate, schema, root_schema=schema))
        self.assertEqual(schema_validation.validate(0.5, {"type": "number", "exclusiveMinimum": 0}), [])

    def test_required_types_limits_unknowns_and_uniqueness(self):
        schema = {
            "type": "object",
            "additionalProperties": False,
            "required": ["name", "items"],
            "properties": {
                "name": {"type": "string", "minLength": 1, "maxLength": 3},
                "items": {"type": "array", "minItems": 1, "maxItems": 2, "uniqueItems": True, "items": {"type": "integer", "minimum": 1, "maximum": 5}},
            },
        }
        self.assertEqual(schema_validation.validate({"name": "ok", "items": [1, 2]}, schema), [])
        cases = [
            {},
            {"name": "", "items": [1]},
            {"name": "long", "items": [1]},
            {"name": "ok", "items": []},
            {"name": "ok", "items": [1, 1]},
            {"name": "ok", "items": [0]},
            {"name": "ok", "items": [6]},
            {"name": "ok", "items": [1], "unknown": True},
        ]
        for index, candidate in enumerate(cases):
            with self.subTest(index=index):
                self.assertTrue(schema_validation.validate(candidate, schema))

    def test_unimplemented_schema_keyword_fails_closed(self):
        self.assertTrue(schema_validation.validate("value", {"type": "string", "contentEncoding": "base64"}))

    def test_committed_policy_schema_and_references_are_supported(self):
        root = pathlib.Path(__file__).resolve().parents[2]
        schema = json.loads((root / "keel-policy/reference/policy-document.schema.json").read_text())
        policy = json.loads((root / "keel-policy/examples/stripe-refund-approval.json").read_text())
        self.assertEqual(schema_validation.validate(policy, schema), [])
        self.assertTrue(schema_validation.validate({"name": "legacy", "rules": [{"when": {}, "decision": "allow"}]}, schema))


if __name__ == "__main__":
    unittest.main(verbosity=2)
