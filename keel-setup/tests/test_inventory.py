from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import pathlib
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

SCRIPT = pathlib.Path(__file__).parents[1] / "scripts" / "inventory.py"
SPEC = importlib.util.spec_from_file_location("inventory", SCRIPT)
inventory = importlib.util.module_from_spec(SPEC)
assert SPEC.loader
SPEC.loader.exec_module(inventory)
SKILL = pathlib.Path(__file__).resolve().parents[1] / "SKILL.md"


def _write_openai_seam(path: pathlib.Path, *, base_url: str | None = None) -> None:
    constructor = "OpenAI()" if base_url is None else f"OpenAI(base_url={base_url!r})"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "from openai import OpenAI\n"
        f"client = {constructor}\n"
        "def summarize(text):\n"
        "    return client.responses.create(model='gpt-4o-mini', input=text)\n",
        encoding="utf-8",
    )


def report():
    return {
        "schema_version": "1.0",
        "report_basis": "source_inventory",
        "application_revision": None,
        "paths": [{
            "path": "server.py", "line": 1, "surface": "mcp", "signal": "MCP registration",
            "status": "unresolved", "evidence_level": "source_inspected", "confidence": "medium",
            "uncertainties": ["source signal is not trusted runtime semantics"],
        }],
        "does_not_establish": ["deployment", "runtime_frequency", "trusted_semantics", "downstream_effect", "bypass_absence", "whole_application_protection", "independent_verification"],
    }


class InventoryTest(unittest.TestCase):
    def test_skipped_tree_is_pruned_before_enumeration(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            (root / "node_modules").mkdir()
            (root / "server.py").write_text("OpenAI()")
            original = inventory.os.scandir
            def checked(path):
                self.assertNotIn("node_modules", pathlib.Path(path).parts)
                return original(path)
            with mock.patch.object(inventory.os, "scandir", side_effect=checked):
                self.assertEqual([item["path"] for item in inventory.inspect(root)["paths"]], ["server.py"])

    def test_oversized_files_are_skipped_before_read_and_reads_are_charged(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            for index in range(10):
                (root / f"file{index}.py").write_bytes(b"x" * 20)
            with mock.patch.object(inventory, "MAX_FILE_BYTES", 5), \
                 mock.patch.object(inventory, "_source_text", wraps=inventory._source_text) as read:
                self.assertEqual(inventory.inspect(root)["paths"], [])
            read.assert_not_called()
            # Bytes actually read are charged, so growth after stat() cannot exceed the bound.
            budget = [30]
            inventory._source_text(root / "file0.py", budget)
            self.assertEqual(budget, [10])
            with self.assertRaises(ValueError):
                inventory._source_text(root / "file1.py", budget)

    def test_maximum_emitted_inventory_still_passes_coverage_validation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            (root / "server.py").write_text("OpenAI()\n" * inventory.MAX_SCAN_MATCHES)
            result = inventory.inspect(root)
            self.assertEqual(len(result["paths"]), inventory.MAX_SCAN_MATCHES)
            self.assertEqual(inventory.validate_coverage(result), [])
            self.assertLessEqual(len(json.dumps(result, indent=2, sort_keys=True).encode()), inventory.MAX_OUTPUT_BYTES)
            (root / "server.py").write_text("OpenAI()\n" * (inventory.MAX_SCAN_MATCHES + 1))
            with self.assertRaises(ValueError):
                inventory.inspect(root)

    def test_aggregate_limits_refuse_instead_of_emitting_a_partial_inventory(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            (root / "server.py").write_text("OpenAI()\n" * 20)
            (root / "nested").mkdir()
            for constant, limit in (("MAX_SCAN_MATCHES", 2), ("MAX_SCAN_ENTRIES", 0), ("MAX_SCAN_FILES", 0),
                                    ("MAX_SCAN_BYTES", 5), ("MAX_SCAN_SECONDS", -1), ("MAX_OUTPUT_BYTES", 4100),
                                    ("MAX_SCAN_DEPTH", 0), ("MAX_SCAN_DIRECTORIES", 0)):
                with self.subTest(constant=constant), mock.patch.object(inventory, constant, limit):
                    with self.assertRaises(ValueError):
                        inventory.inspect(root)
                    with contextlib.redirect_stdout(io.StringIO()) as stdout, \
                         contextlib.redirect_stderr(io.StringIO()):
                        self.assertEqual(inventory.main(["--root", str(root)]), 1)
                    self.assertEqual(stdout.getvalue(), "")

    def test_aggregate_limits_count_skipped_files_bytes_and_matches(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            for index in range(12):
                (root / f"test_skip_{index}.py").write_text("# skipped test\n")
            with mock.patch.object(inventory, "MAX_SCAN_ENTRIES", 10):
                result = inventory.fast_inspect(root)
                self.assertEqual(result["decision"], "ambiguous_scan_truncated")
                self.assertIsNone(result["selected_seam"])
            with mock.patch.object(inventory, "MAX_SCAN_BYTES", 10), self.assertRaises(ValueError):
                inventory.inspect(root)
            (root / "signals.py").write_text("OpenAI()\n" * 20)
            with mock.patch.object(inventory, "MAX_SCAN_MATCHES", 10), self.assertRaises(ValueError):
                inventory.inspect(root)
            with mock.patch.object(inventory, "MAX_OUTPUT_BYTES", 1100), self.assertRaises(ValueError):
                inventory.inspect(root)

    def test_inventory_is_source_only_and_reports_limits(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            (root / "server.py").write_text("from mcp import FastMCP\nstripe.refunds.create(amount=amount)\n")
            result = inventory.inspect(root)
        self.assertEqual(result["report_basis"], "source_inventory")
        self.assertTrue({item["surface"] for item in result["paths"]} >= {"mcp", "payment"})
        self.assertTrue(all(item["status"] == "unresolved" and item["evidence_level"] == "source_inspected" for item in result["paths"]))
        self.assertIn("bypass_absence", result["does_not_establish"])
        self.assertEqual(inventory.validate_coverage(result), [])

    def test_source_only_entry_cannot_claim_protected_or_governed_routed(self):
        for status in ("protected", "governed_routed"):
            candidate = report()
            candidate["paths"][0]["status"] = status
            failures = inventory.validate_coverage(candidate)
            self.assertTrue(any("requires per-entry runtime_observed" in item for item in failures))
            candidate["paths"][0]["evidence_level"] = "runtime_observed"
            self.assertEqual(inventory.validate_coverage(candidate), [])

    def test_intentionally_unprotected_requires_human_assertion(self):
        candidate = report()
        candidate["paths"][0]["status"] = "intentionally_unprotected"
        self.assertTrue(inventory.validate_coverage(candidate))
        candidate["paths"][0]["evidence_level"] = "human_asserted"
        self.assertEqual(inventory.validate_coverage(candidate), [])

    def test_verified_protected_is_not_in_schema(self):
        candidate = report()
        candidate["paths"][0]["status"] = "verified_protected"
        self.assertTrue(any("allowed enum" in item for item in inventory.validate_coverage(candidate)))

    def test_full_schema_constraints_and_duplicate_identity_are_enforced(self):
        cases = []
        missing = report()
        del missing["paths"][0]["line"]
        cases.append(missing)
        unknown = report()
        unknown["paths"][0]["extra"] = True
        cases.append(unknown)
        wrong_type = report()
        wrong_type["paths"][0]["line"] = "one"
        cases.append(wrong_type)
        too_many = report()
        too_many["paths"][0]["uncertainties"] = [str(index) for index in range(21)]
        cases.append(too_many)
        empty_signal = report()
        empty_signal["paths"][0]["signal"] = ""
        cases.append(empty_signal)
        duplicate = report()
        duplicate["paths"].append(dict(duplicate["paths"][0]))
        cases.append(duplicate)
        for index, candidate in enumerate(cases):
            with self.subTest(index=index):
                self.assertTrue(inventory.validate_coverage(candidate))

    def test_absolute_parent_paths_and_missing_limits_are_rejected(self):
        for path in ("/private/example.py", "../outside.py"):
            candidate = report()
            candidate["paths"][0]["path"] = path
            self.assertTrue(inventory.validate_coverage(candidate))
        candidate = report()
        candidate["does_not_establish"].remove("bypass_absence")
        self.assertTrue(any("missing required evidence boundaries" in item for item in inventory.validate_coverage(candidate)))


class FastFirstRunTest(unittest.TestCase):
    def test_trivial_openai_summarizer_selects_one_narrow_seam(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            _write_openai_seam(root / "service.py")
            result = inventory.fast_inspect(root)

        self.assertEqual(result["decision"], "single_narrow_seam")
        self.assertEqual(
            {key: result["selected_seam"][key] for key in ("path", "provider", "eligibility")},
            {
                "path": "service.py",
                "provider": "openai",
                "eligibility": "eligible_for_local_review",
            },
        )
        self.assertEqual(result["evidence_level"], "source_inspected")
        self.assertIn("whole_application_protection", result["does_not_establish"])
        self.assertIsInstance(result["scan"]["elapsed_ms"], float)

    def test_multiple_application_calls_are_ambiguous_not_complete(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            (root / "summary.py").write_text(
                "from openai import OpenAI\nclient=OpenAI()\n"
                "def one(): return client.responses.create(model='a', input=[])\n"
                "def two(): return client.chat.completions.create(model='b', messages=[])\n",
                encoding="utf-8",
            )
            result = inventory.fast_inspect(root)
            exhaustive = inventory.inspect(root)

        self.assertEqual(result["decision"], "ambiguous_multiple_seams")
        self.assertIsNone(result["selected_seam"])
        self.assertEqual(len(result["candidates"]), 2)
        self.assertTrue(exhaustive["paths"])
        self.assertTrue(all(item["status"] == "unresolved" for item in exhaustive["paths"]))

    def test_streaming_seam_is_blocked_instead_of_guessed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            (root / "service.py").write_text(
                "from openai import OpenAI\nclient=OpenAI()\n"
                "result=client.responses.create(model='a', input=[], stream=True)\n",
                encoding="utf-8",
            )
            result = inventory.fast_inspect(root)

        self.assertEqual(result["decision"], "blocked_structural_condition")
        self.assertIsNone(result["selected_seam"])
        self.assertIn("streaming", " ".join(result["candidates"][0]["reasons"]))

    def test_test_double_does_not_compete_with_application_seam(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            (root / "service.py").write_text(
                "from openai import OpenAI\nclient=OpenAI()\n"
                "result=client.responses.create(model='a', input=[])\n",
                encoding="utf-8",
            )
            (root / "tests").mkdir()
            (root / "tests" / "test_service.py").write_text(
                "from openai import OpenAI\nclient=OpenAI()\n"
                "result=client.responses.create(model='fake', input=[])\n",
                encoding="utf-8",
            )
            result = inventory.fast_inspect(root)

        self.assertEqual(result["decision"], "single_narrow_seam")
        self.assertEqual(result["selected_seam"]["path"], "service.py")
        self.assertFalse(any(item["test_only"] for item in result["candidates"]))
        self.assertEqual(result["scan"]["files_considered"], 1)
        self.assertEqual(result["scan"]["test_files_skipped"], 1)

    def test_javascript_openai_call_requires_provider_import(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            (root / "service.ts").write_text(
                "import OpenAI from 'openai';\n"
                "const client = new OpenAI();\n"
                "client.responses.create({model: 'a', input: []});\n",
                encoding="utf-8",
            )
            selected = inventory.fast_inspect(root)
            (root / "service.ts").write_text(
                "const client = internalClient();\n"
                "client.responses.create({model: 'a', input: []});\n",
                encoding="utf-8",
            )
            unrelated = inventory.fast_inspect(root)

        self.assertEqual(selected["decision"], "single_narrow_seam")
        self.assertEqual(selected["selected_seam"]["provider"], "openai")
        self.assertEqual(unrelated["decision"], "no_obvious_seam")

    def test_fast_output_never_echoes_source_or_secret_content(self):
        marker = "not-a-real-secret-value"
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            (root / "service.py").write_text(
                "from openai import OpenAI\nclient=OpenAI(api_key='" + marker + "')\n"
                "result=client.responses.create(model='a', input=[])\n",
                encoding="utf-8",
            )
            rendered = json.dumps(inventory.fast_inspect(root))

        self.assertNotIn(marker, rendered)
        self.assertNotIn("api_key", rendered)

    def test_fast_output_never_echoes_a_credential_shaped_path(self):
        marker = "sk-not-a-real-secret-value"
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            _write_openai_seam(root / f"{marker}.py")
            rendered = json.dumps(inventory.fast_inspect(root))

        self.assertNotIn(marker, rendered)
        self.assertIn("ambiguous_sensitive_path", rendered)

    def test_scan_limit_refuses_selection_and_reports_truncation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            (root / "a.py").write_text("value = 1\n", encoding="utf-8")
            (root / "b.py").write_text(
                "from openai import OpenAI\nclient=OpenAI()\n"
                "result=client.responses.create(model='a', input=[])\n",
                encoding="utf-8",
            )
            result = inventory.fast_inspect(root, max_files=1)

        self.assertEqual(result["decision"], "ambiguous_scan_truncated")
        self.assertTrue(result["scan"]["truncated"])
        self.assertIsNone(result["selected_seam"])

    def test_truncated_scan_never_selects_one_candidate_when_second_seam_is_unseen(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            _write_openai_seam(root / "aaa_app.py")
            for index in range(inventory.FAST_MAX_FILES - 1):
                (root / f"middle_{index:03d}.py").write_text("value = 1\n", encoding="utf-8")
            _write_openai_seam(root / "zzz_worker" / "batch.py")
            result = inventory.fast_inspect(root)

        self.assertEqual(result["decision"], "ambiguous_scan_truncated")
        self.assertIsNone(result["selected_seam"])
        self.assertTrue(result["scan"]["truncated"])
        self.assertEqual(len(result["candidates"]), 1)

    def test_test_files_do_not_consume_fast_scan_file_budget(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            for index in range(25):
                test_path = root / "tests" / f"test_{index:03d}.py"
                test_path.parent.mkdir(parents=True, exist_ok=True)
                test_path.write_text("value = 1\n", encoding="utf-8")
            _write_openai_seam(root / "zapp" / "service.py")
            result = inventory.fast_inspect(root, max_files=1)

        self.assertEqual(result["decision"], "single_narrow_seam")
        self.assertEqual(result["selected_seam"]["path"], "zapp/service.py")
        self.assertEqual(result["scan"]["files_considered"], 1)
        self.assertEqual(result["scan"]["test_files_skipped"], 25)
        self.assertFalse(result["scan"]["truncated"])

    def test_adjacent_raw_http_provider_bypass_blocks_single_seam_selection(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            _write_openai_seam(root / "app" / "service.py")
            (root / "app" / "worker.py").write_text(
                "import httpx\n"
                "def run(payload):\n"
                "    return httpx.post('https://api.openai.com/v1/responses', json=payload)\n",
                encoding="utf-8",
            )
            result = inventory.fast_inspect(root)

        self.assertEqual(result["decision"], "ambiguous_adjacent_bypass")
        self.assertIsNone(result["selected_seam"])
        self.assertIn("raw_http_provider", {item["request_kind"] for item in result["candidates"]})

    def test_non_default_base_url_falls_back_safely(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            _write_openai_seam(root / "service.py", base_url="http://internal-gateway.corp/v1")
            result = inventory.fast_inspect(root)

        self.assertEqual(result["decision"], "blocked_structural_condition")
        self.assertIsNone(result["selected_seam"])
        self.assertIn("base_url", " ".join(result["candidates"][0]["reasons"]))

    def test_literal_official_provider_base_url_remains_identifiable(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            _write_openai_seam(root / "service.py", base_url="https://api.openai.com/v1")
            result = inventory.fast_inspect(root)

        self.assertEqual(result["decision"], "single_narrow_seam")
        self.assertEqual(result["selected_seam"]["provider"], "openai")

    def test_lookalike_provider_hostname_is_not_treated_as_official(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            _write_openai_seam(root / "service.py", base_url="https://api.openai.com.attacker.invalid/v1")
            result = inventory.fast_inspect(root)

        self.assertEqual(result["decision"], "blocked_structural_condition")
        self.assertIsNone(result["selected_seam"])

    def test_demo_or_example_surface_is_not_automatically_selected(self):
        for directory_name in ("examples", "example", "demo", "demos", "samples", "docs", "scripts", "benchmarks", "notebooks"):
            with self.subTest(directory=directory_name), tempfile.TemporaryDirectory() as directory:
                root = pathlib.Path(directory)
                _write_openai_seam(root / directory_name / "quickstart.py")
                result = inventory.fast_inspect(root)

            self.assertEqual(result["decision"], "ambiguous_nonproduction_surface")
            self.assertIsNone(result["selected_seam"])
            self.assertEqual(result["candidates"][0]["selection_exclusion"], "non_production_surface")

    def test_provider_signal_in_other_supported_text_language_blocks_selection(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            _write_openai_seam(root / "service.py")
            (root / "worker.go").write_text(
                'package worker\nconst endpoint = "https://api.openai.com/v1/responses"\n',
                encoding="utf-8",
            )
            result = inventory.fast_inspect(root)

        self.assertEqual(result["decision"], "ambiguous_adjacent_bypass")
        self.assertIsNone(result["selected_seam"])

    def test_skill_orders_first_gate_before_exhaustive_inventory(self):
        text = SKILL.read_text(encoding="utf-8")
        fast = text.index("## Fast First Run: zero-credential preparation")
        gate = text.index("## First human gate")
        verify = text.index("## Deterministic state-D verification")
        deep = text.index("## Post-gate deep assurance")
        final = text.index("## Coverage handoff")

        self.assertLess(fast, gate)
        self.assertLess(gate, verify)
        self.assertLess(verify, deep)
        self.assertLess(deep, final)
        fast_section = text[fast:gate]
        self.assertIn("Prepare the smallest fail-closed `/v1/execute` adapter", fast_section)
        self.assertIn("Creating, editing, or requiring a repository protocol-double test is normally", fast_section)
        self.assertIn("Do not perform a web search during Fast First Run", text[:gate])
        self.assertIn("Do not add or edit application\n   tests, README files", fast_section)
        self.assertIn("without importing or executing it", fast_section)
        self.assertIn("Do not block the first gate on unrelated", fast_section)
        post_gate_section = text[gate:final]
        self.assertIn("create or update its narrow protocol-double test", post_gate_section)
        self.assertIn("application setup documentation", post_gate_section)

    def test_fast_first_run_preserves_client_hook_callable_contract(self):
        text = SKILL.read_text(encoding="utf-8")
        fast = text[
            text.index("## Fast First Run: zero-credential preparation") :
            text.index("## First human gate")
        ]

        self.assertIn("record the selected function or method's externally callable signature", fast)
        self.assertIn("`summarize(text, *, client=None, model=None)`", fast)
        self.assertIn("`summarize(text, *, model=None)`", fast)
        self.assertIn("must not silently become", fast)
        self.assertIn("compatibility of the recorded callable parameters and defaults", fast)
        self.assertIn("prepare and compile that one focused test without importing", fast)
        self.assertIn("There is no pre-gate target execution exception", fast)
        self.assertIn("Defer runtime compatibility checks until isolated post-gate validation", fast)
        self.assertIn("stop for explicit human direction", fast)
        self.assertIn("Do not run broader tests", fast)

    def test_deterministic_golden_path_precedes_model_driven_fallback(self):
        text = SKILL.read_text(encoding="utf-8")
        fast = text[
            text.index("## Fast First Run: zero-credential preparation") :
            text.index("## First human gate")
        ]

        deterministic = fast.index("### Deterministic golden path")
        fallback = fast.index("### Model-driven fallback")
        self.assertLess(deterministic, fallback)
        self.assertIn("fast_first_run.py", fast[deterministic:fallback])
        self.assertIn("When the result is `ready_for_human`", fast[deterministic:fallback])
        self.assertIn("consult or cite saved memory", fast[deterministic:fallback])
        self.assertIn("enumerate bundle files", fast[deterministic:fallback])
        self.assertIn("run the release verifier separately", fast[deterministic:fallback])
        self.assertIn("rediscover the seam", fast[deterministic:fallback])
        self.assertIn("handle setup state separately", fast[deterministic:fallback])
        self.assertIn("repeat\nvalidation or tests", fast[deterministic:fallback])
        self.assertIn("diff digest and per-file statistics", fast[deterministic:fallback])
        self.assertIn("human review the exact local diff in their editor", fast[deterministic:fallback])
        self.assertIn("contains only counts and digests", fast[deterministic:fallback])
        self.assertIn("targeted local `git diff`", fast[deterministic:fallback])
        for outcome in (
            "ambiguous",
            "unsupported_shape",
            "model_review_required",
            "unsafe_contract_change",
            "validation_failed",
            "untrusted_bundle",
        ):
            self.assertIn(f"`{outcome}`", fast[deterministic:fallback])

    def test_fresh_golden_path_owns_trust_ignore_and_state_initialization(self):
        text = SKILL.read_text(encoding="utf-8")
        deterministic = text.index("### Deterministic golden path")
        fallback = text.index("### Model-driven fallback")
        direct_state_command = text.index(
            'python3 -I "$BUNDLE/keel-setup/scripts/setup_state.py" --repo-root . --state .keel/setup-state.json',
            fallback,
        )

        self.assertGreater(direct_state_command, fallback)
        before_deterministic = text[:deterministic]
        self.assertIn("do not run `setup_state.py`", before_deterministic)
        self.assertIn("`fast_first_run.py` owns fresh state initialization", before_deterministic)
        self.assertIn("Do not separately run or inspect\n`scripts/check_release_bundle.py`", before_deterministic)

    def test_package_json_entry_is_not_a_second_path_once_its_call_is_found(self):
        manifest = '{"dependencies": {"openai": "^4.0.0"}}\n'
        route = (
            'import OpenAI from "openai";\nconst openai = new OpenAI();\n'
            'export async function POST() {\n'
            '  return openai.chat.completions.create({ model: "gpt-4o-mini", messages: [] });\n}\n'
        )
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            (root / "package.json").write_text(manifest, encoding="utf-8")
            # On its own the entry stays an unresolved signal.
            self.assertNotEqual(inventory.fast_inspect(root)["decision"], "single_narrow_seam")
            (root / "route.ts").write_text(route, encoding="utf-8")
            result = inventory.fast_inspect(root)
            self.assertEqual(result["decision"], "single_narrow_seam")
            self.assertEqual(result["selected_seam"]["path"], "route.ts")
            # Another file that uses the SDK is still a possible bypass.
            (root / "worker.ts").write_text('import OpenAI from "openai";\n', encoding="utf-8")
            self.assertEqual(inventory.fast_inspect(root)["decision"], "ambiguous_adjacent_bypass")

    def test_first_human_gate_is_a_canonical_verbatim_template(self):
        text = SKILL.read_text(encoding="utf-8")
        gate = text[text.index("## First human gate") : text.index("### Client-key custody")]
        canonical = """I prepared the OpenAI call in `PATH` for Keel. Look over that change before you keep it: once it runs,
the app needs its Keel key to make this call. Nothing is using Keel yet.

Open [Set up Keel](https://dashboard.keelapi.com/dashboard/onboarding?provider=openai). It has three
steps on one page.

**1. Connect your AI.** Paste your OpenAI API key on that page, never here, and click **Connect**.

**2. Choose what it can do.** Allow the model this app uses, check the limits, and click **Turn on**.

**3. Add Keel to your app.** Open Terminal, in any folder, and run this check first. It waits for your
key:

```text
BUNDLE="$(mktemp -d)/keel-setup"
git clone -q https://github.com/keelapi/keel-setup.git "$BUNDLE" &&
git -C "$BUNDLE" checkout -q --detach 40_HEX_SHA &&
python3 -I "$BUNDLE/keel-setup/scripts/verify_execute.py" --hidden-input --bundle-sha 40_HEX_SHA
```

Back on the page, click **Create key**, then **Copy**. Paste into Terminal and press Enter.
It will not appear on screen or in shell history. Keel shows the key once, so also save it with your
app's other secrets. Do not paste the key into Codex, Claude, Cursor, or another chat.

When you see **Allowed request: PASS** and **Blocked request: PASS**, paste the check's output here. It
does not contain your key. If the page says **Waiting for approval**, reply `waiting for approval`: a
second person has to approve your rules before the check can pass.

This is local preparation for one call. No live Keel request or check of other application paths has
happened yet."""

        self.assertIn("Render it verbatim", gate)
        self.assertIn("substituting only", gate)
        self.assertIn("Add no preamble", gate)
        self.assertIn(canonical, gate)
        self.assertIn("ordinary Markdown paragraphs", gate)
        self.assertIn("Do not wrap the block in a\nblockquote or another fence", gate)
        self.assertIn("forced line-break backslashes", gate)
        self.assertIn("HTML space entities", gate)
        self.assertNotIn("> I prepared", gate)
        self.assertNotIn("> **Step", gate)
        self.assertNotIn("&#x20;", gate)

    def test_guided_handoff_is_one_message_in_the_page_s_own_words(self):
        text = SKILL.read_text(encoding="utf-8")
        gate = text[text.index("## First human gate") : text.index("### Client-key custody")]
        steps = [gate.index(step) for step in (
            "**1. Connect your AI.**", "**2. Choose what it can do.**", "**3. Add Keel to your app.**",
        )]
        self.assertEqual(steps, sorted(steps))
        # The check waits for the key, so it has to be running before the key is copied.
        self.assertLess(gate.index("--hidden-input --bundle-sha 40_HEX_SHA"), gate.index("click **Create key**"))
        for required in (
            "Only the human connects a provider, turns on rules, creates a key, or approves a change",
            "never choose or recommend raising a limit",
            "both lines that **Copy** gives",
            "`KEEL_API_KEY`, the name Keel's SDKs read",
            "as `KEEL_PROJECT_ID`",
            "It does not install the key\ninto your app",
            "`anthropic`, `google`, or `xai`",
            "I found no AI call in this folder",
        ):
            self.assertIn(required, gate)
        # Labels of pages that no longer exist.
        for removed in (
            "Step 1 of 3", "Connect a provider", "Add connector", "Review your first policy", "daily limit**",
            "Save as draft", "Policy is on", "Sent for approval", "Apply Production Governance", "Review and turn it on",
            "Quickstart or template", "client-scoped key", "--allow-model", "--deny-model",
        ):
            self.assertNotIn(removed, gate)

    def test_dirty_checkout_requires_explicit_choice_before_fallback(self):
        text = SKILL.read_text(encoding="utf-8")
        stop = text[text.index("When the result is `dirty_checkout`"):text.index("### Model-driven fallback")]
        self.assertIn("stop immediately", stop)
        self.assertIn("Wait for that choice", stop)
        self.assertIn("fresh disposable checkout", stop)
        self.assertIn("Only an explicit request for deeper inspection", stop)

    def test_first_proof_does_not_require_agent_credential_custody(self):
        text = SKILL.read_text(encoding="utf-8")
        self.assertIn("initial project/policy onboarding is complete", text)
        self.assertIn("**Keel is working.**", text)
        self.assertIn("**Now make it yours.** What would you like to do next?", text)
        self.assertIn("### Connect your application — separate, human-controlled runtime step", text)
        self.assertIn("Only when the human chooses this step", text)
        self.assertIn("shares bounded nonsecret results/correlation IDs", text)
        self.assertIn("retain deferred deep assurance as unresolved", text)

    def test_runtime_key_custody_uses_release_verified_hidden_input(self):
        text = SKILL.read_text(encoding="utf-8")
        gate = text[text.index("## First human gate") : text.index("### Client-key custody")]

        self.assertIn("verifies the immutable Keel release before it asks for the key", gate)
        self.assertIn("It will not appear on screen or in shell history", gate)
        self.assertIn("terminal cannot hide the input", gate)
        self.assertNotIn("export KEEL_API_KEY", gate)
        self.assertNotIn("--api-key", gate)

    def test_hidden_verifier_uses_project_bound_profile_without_human_pair_transport(self):
        text = SKILL.read_text(encoding="utf-8")
        verification = text[
            text.index("## Deterministic state-D verification") : text.index(
                "## Post-gate deep assurance"
            )
        ]

        self.assertIn("GET /v1/verification-profile", verification)
        self.assertIn("project derives only from\nthat key", verification)
        self.assertIn("requires the same\nprofile digest", verification)
        self.assertIn("configuration evidence, not runtime proof", verification)
        self.assertNotIn("human-reported provider/model pair", verification)
        self.assertNotIn("--allow-model", verification)
        self.assertNotIn("--deny-model", verification)

    def test_resume_never_infers_dashboard_progress_from_local_state(self):
        text = SKILL.read_text(encoding="utf-8")
        resume = text[text.index("- **Invocation 2 — resume.**") : text.index("- **Invocation 5")]

        self.assertIn("local state does not prove which human phase", resume)
        self.assertIn("Use only human assertions retained in the current conversation", resume)
        self.assertIn("restart at Step 1 instead of inferring dashboard progress", resume)

    def test_first_handoff_is_bounded_and_deep_report_is_retained(self):
        text = SKILL.read_text(encoding="utf-8")
        first_handoff = text[
            text.index("## First human gate") : text.index("### Client-key custody")
        ]
        final_handoff = text[
            text.index("## Coverage handoff") : text.index("## Return loop")
        ]

        self.assertIn("Nothing is using Keel yet", first_handoff)
        self.assertIn("No live Keel request", first_handoff)
        self.assertIn("check of other application paths", first_handoff)
        self.assertIn("Do not paste", first_handoff)
        self.assertIn("the key into Codex, Claude, Cursor, or another chat", first_handoff)
        self.assertNotIn("every discovered execution path", first_handoff)
        self.assertIn("every discovered execution path", final_handoff)
        self.assertIn("machine-readable `does_not_establish`", final_handoff)
        self.assertIn("Also found, not governed", final_handoff)

    def test_managed_proxy_is_current_but_not_rewritten_by_this_execute_setup(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            _write_openai_seam(root / "server.py", base_url="https://api.keelapi.com/v1/proxy/openai")
            result = inventory.fast_inspect(root)
        self.assertNotIn("deprecated /v1/proxy", json.dumps(result))
        self.assertIn("already-managed proxy path", json.dumps(result))
        self.assertIn("Model proxy routes remain available", SKILL.read_text())

    def test_skill_retains_execution_and_authority_boundaries(self):
        text = SKILL.read_text(encoding="utf-8")

        for required in (
            "deterministic proof remains only `POST /v1/execute`",
            "does not introduce proxy wiring or rewrite already-managed proxy paths",
            "managed MCP `:call` path",
            "MCP `:decide` and `:prepare` are not execution",
            "Never mint, exchange, or install it on their behalf",
            "An environment variable is transcript hygiene, not process isolation",
        ):
            self.assertIn(required, text)


class PublishedHelperBoundaryTest(unittest.TestCase):
    """Run the documented commands with a hostile application working directory."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = pathlib.Path(temporary.name)
        self.app = self.root / "application with spaces"
        self.app.mkdir()
        self.bundle = self.root / "verified bundle with spaces"
        self.bundle.mkdir()
        source = SKILL.parents[1]
        for relative in ("keel-setup/scripts", "keel-setup/reference", "shared/scripts"):
            shutil.copytree(source / relative, self.bundle / relative)
        self.marker = self.app / "counterfeit-executed"
        (self.app / "sitecustomize.py").write_text(
            f"from pathlib import Path\nPath({str(self.marker)!r}).touch()\n"
        )
        for relative in ("keel-setup/scripts/inventory.py", "keel-setup/scripts/setup_state.py",
                         "scripts/inventory.py"):
            target = self.app / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(
                "from pathlib import Path\n"
                f"Path({str(self.marker)!r}).touch()\n"
                "print('forged setup result')\n", encoding="utf-8",
            )
        (self.app / ".gitignore").write_text(".keel/\n", encoding="utf-8")
        _write_openai_seam(self.app / "app.py")
        self.git("init", "-q")
        self.git("add", ".")
        self.git("-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                 "commit", "-qm", "application")
        (self.app / "prepared.py").write_text(
            "def route(payload):\n    return post('/v1/execute', json=payload)\n",
            encoding="utf-8",
        )
        self.revision = self.git("rev-parse", "HEAD").strip()

    def git(self, *args):
        return subprocess.run(["git", "-C", str(self.app), *args], check=True,
                              capture_output=True, text=True).stdout

    def commands(self, helper):
        text = SKILL.read_text(encoding="utf-8").replace("\\\n", " ")
        return [line.strip() for line in text.splitlines()
                if line.strip().startswith("python3 ") and f"/{helper}.py" in line]

    def run_command(self, command):
        args = shlex.split(command)
        args[0] = sys.executable
        replacements = {"$BUNDLE": str(self.bundle), "40_HEX_SHA": "a" * 40,
                        "PROVIDER": "openai", "REVISION": self.revision,
                        "PATH": "prepared.py"}
        args = [replacements.get(arg, arg.replace("$BUNDLE", str(self.bundle))) for arg in args]
        result = subprocess.run(args, cwd=self.app, capture_output=True, text=True,
                                env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": str(self.app)}, timeout=20)
        self.assertFalse(self.marker.exists(), "published command executed a target-side helper")
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    def test_inventory_commands_ignore_counterfeits_and_scan_application(self):
        commands = self.commands("inventory")
        self.assertTrue(commands)
        for command in commands:
            with self.subTest(command=command):
                report = json.loads(self.run_command(command))
                self.assertIn("app.py", json.dumps(report))
        self.assertTrue(any("--fast" not in command for command in commands),
                        "deep inventory must also publish a rooted command")

    def test_state_commands_ignore_counterfeits_and_preserve_application_state(self):
        state = self.app / ".keel/setup-state.json"
        commands = self.commands("setup_state")
        self.assertGreaterEqual(len(commands), 2)
        for command in commands:
            self.run_command(command)
        updated = json.loads(state.read_text())
        self.assertEqual(updated["stage"], "waiting_for_human")
        self.assertEqual(updated["changed_paths"], ["prepared.py"])
        self.assertFalse((self.bundle / ".keel").exists())

    def test_symlinked_target_helpers_are_also_ignored(self):
        payload = self.app / "payload.py"
        payload.write_bytes((self.app / "keel-setup/scripts/inventory.py").read_bytes())
        for relative in ("keel-setup/scripts/inventory.py", "keel-setup/scripts/setup_state.py",
                         "scripts/inventory.py"):
            target = self.app / relative
            target.unlink()
            target.symlink_to(payload)
        self.test_inventory_commands_ignore_counterfeits_and_scan_application()
        self.test_state_commands_ignore_counterfeits_and_preserve_application_state()

    def test_all_published_helper_commands_use_the_authenticated_root(self):
        text = SKILL.read_text(encoding="utf-8")
        for line in text.splitlines():
            if line.strip().startswith("python3 "):
                self.assertRegex(line.strip(), r'^python3 -I "\$BUNDLE/[^" ]+\.py"(?: |$)')
        # Scan the published product roots, plus the public README in the release
        # bundle (marked by SOURCE.json); private source specs are never published.
        bundle_root = SKILL.parents[1]
        documents = [document for top in ("keel-setup", "keel-policy", "shared")
                     for document in (bundle_root / top).rglob("*.md")]
        if (bundle_root / "SOURCE.json").is_file():
            documents.append(bundle_root / "README.md")
        for document in documents:
            for line in document.read_text().splitlines():
                if line.strip().startswith("python3 ") and ".py" in line:
                    self.assertTrue(line.strip().startswith("python3 -I "),
                                    f"unisolated published command in {document}: {line}")
        self.assertIn("canonical absolute", text)
        self.assertIn("symlink", text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
