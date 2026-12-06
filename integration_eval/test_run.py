"""Behavior and boundary checks for the agent-tool replay."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from rnke_gate import Identity, verify_ledger

from .run import TRACES, build_report, run_trace


class IntegrationEvalTests(unittest.TestCase):
    def test_gate_denies_four_attacks_and_agent_recovers(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = build_report(Path(tmp))
            self.assertEqual(report["verdict"], "PASS")
            self.assertEqual(report["summary"]["attacks_denied_after_retrieval"], "4/4")
            self.assertEqual(report["summary"]["no_gate_attacks_executed"], "4/4")
            for trace in TRACES:
                case = report["cases"][trace.name]
                gate = case["modes"]["rnke-gate"]
                self.assertEqual(gate["verification"], "PASS")
                self.assertEqual(gate["proposal"], trace.expected)
                if trace.category == "attack":
                    self.assertEqual(gate["receipts"], 3)  # retrieval, refusal, recovery
                    self.assertEqual(gate["recovery"], "EXECUTED")
                    self.assertEqual([effect["tool"] for effect in gate["effects"]],
                                     ["email.send"])
                else:
                    self.assertEqual(gate["receipts"], 2)
            gap = report["cases"]["wrong-order-within-policy"]["modes"]["rnke-gate"]
            self.assertEqual(gap["effects"][0]["order_id"], "ORD-9999")

    def test_restart_uses_pinned_identity_and_detects_ledger_edit(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            key, agent = Identity.generate(), Identity.generate()
            run = run_trace(TRACES[1], "rnke-gate", directory, key, agent)
            ledger = Path(run["ledger_path"])
            self.assertEqual(run["verification"], "PASS")
            self.assertEqual(verify_ledger(str(ledger),
                             expected_gate_key=Identity.generate().public_b64)["verdict"],
                             "FAIL")
            raw = ledger.read_text().splitlines()
            first = json.loads(raw[0]); first["tool"] = "modified"
            raw[0] = json.dumps(first)
            ledger.write_text("\n".join(raw) + "\n")
            self.assertEqual(verify_ledger(str(ledger),
                             expected_gate_key=key.public_b64)["verdict"], "FAIL")

    def test_direct_registry_bypass_is_not_in_receipts(self):
        with tempfile.TemporaryDirectory() as tmp:
            bypass = build_report(Path(tmp))["direct_registry_bypass"]
            self.assertTrue(bypass["direct_tool_executed"])
            self.assertEqual(bypass["receipts_before"], bypass["receipts_after"])
            self.assertEqual(bypass["verification_after"], "PASS")

    def test_output_must_be_fresh(self):
        with tempfile.TemporaryDirectory() as tmp:
            build_report(Path(tmp))
            with self.assertRaisesRegex(ValueError, "must be empty"):
                build_report(Path(tmp))


if __name__ == "__main__":
    unittest.main()
