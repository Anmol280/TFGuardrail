import json
import tempfile
import unittest
from pathlib import Path

from cloudguard.scanner import load_plan, scan_plan
from cloudguard.cli import main

ROOT = Path(__file__).resolve().parents[1]


class ScannerTests(unittest.TestCase):
    def test_secure_fixture_has_no_findings(self):
        self.assertEqual(scan_plan(load_plan(ROOT / "fixtures/secure-plan.json")), [])

    def test_vulnerable_fixture_detects_expected_rules(self):
        findings = scan_plan(load_plan(ROOT / "fixtures/vulnerable-plan.json"))
        self.assertEqual({f.rule_id for f in findings}, {"CG001", "CG003", "CG004", "CG005", "CG006", "CG007", "CG008", "CG009"})

    def test_noop_and_delete_changes_are_ignored(self):
        plan = {"resource_changes": [
            {"address": "aws_ebs_volume.noop", "type": "aws_ebs_volume", "change": {"actions": ["no-op"], "after": {"encrypted": False}}},
            {"address": "aws_ebs_volume.deleted", "type": "aws_ebs_volume", "change": {"actions": ["delete"], "after": {"encrypted": False}}},
        ]}
        self.assertEqual(scan_plan(plan), [])

    def test_public_all_protocols_is_detected(self):
        plan = {"resource_changes": [{"address": "aws_security_group.open", "type": "aws_security_group",
            "change": {"actions": ["create"], "after": {"ingress": [{"protocol": "-1", "from_port": 0,
            "to_port": 0, "cidr_blocks": ["0.0.0.0/0"]}]}}}]}
        self.assertEqual([f.rule_id for f in scan_plan(plan)], ["CG002"])

    def test_public_ipv6_ssh_is_detected(self):
        plan = {"resource_changes": [{"address": "aws_security_group.web", "type": "aws_security_group",
            "change": {"actions": ["create"], "after": {"ingress": [{"protocol": "tcp", "from_port": 22,
            "to_port": 22, "ipv6_cidr_blocks": ["::/0"]}]}}}]}
        self.assertEqual([f.rule_id for f in scan_plan(plan)], ["CG001"])

    def test_invalid_resource_changes_type_raises(self):
        with self.assertRaises(ValueError):
            scan_plan({"resource_changes": {}})

    def test_cli_fails_on_high_or_critical_and_passes_secure_fixture(self):
        self.assertEqual(main(["scan", str(ROOT / "fixtures/secure-plan.json")]), 0)
        self.assertEqual(main(["scan", str(ROOT / "fixtures/vulnerable-plan.json")]), 1)

    def test_invalid_json_returns_usage_error_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.json"
            bad.write_text("{not-json", encoding="utf-8")
            self.assertEqual(main(["scan", str(bad)]), 2)


if __name__ == "__main__":
    unittest.main()
