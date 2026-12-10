import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from bountyscan import scan_text, scan_path

EXAMPLES = os.path.join(os.path.dirname(__file__), "..", "examples")


class RuleTests(unittest.TestCase):
    def rules_for(self, code):
        return {f["rule"] for f in scan_text(code)}

    def test_tx_origin(self):
        self.assertIn("BS001", self.rules_for("require(tx.origin == owner);"))

    def test_delegatecall(self):
        self.assertIn("BS002", self.rules_for("target.delegatecall(data);"))

    def test_selfdestruct(self):
        self.assertIn("BS003", self.rules_for("selfdestruct(payable(owner));"))

    def test_unchecked_call(self):
        self.assertIn("BS004", self.rules_for("payable(user).call{value: 1 ether}(\"\");"))

    def test_checked_call_not_flagged_as_unchecked(self):
        code = "(bool ok, ) = msg.sender.call{value: amount}(\"\");"
        self.assertNotIn("BS004", self.rules_for(code))

    def test_value_call_hint(self):
        self.assertIn("BS005", self.rules_for("(bool ok, ) = a.call{value: 1}(\"\");"))

    def test_hardcoded_key(self):
        code = 'private_key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"'
        self.assertIn("BS006", self.rules_for(code))

    def test_block_timestamp(self):
        self.assertIn("BS007", self.rules_for("uint t = block.timestamp;"))

    def test_eval(self):
        self.assertIn("BS008", self.rules_for("eval(userInput);"))

    def test_comment_lines_ignored(self):
        self.assertEqual(self.rules_for("// never use tx.origin here"), set())

    def test_clean_code_no_findings(self):
        code = "require(msg.sender == owner);\nbalances[msg.sender] = 0;"
        self.assertEqual(scan_text(code), [])


class ExampleTests(unittest.TestCase):
    def test_vulnerable_example_flagged(self):
        findings = scan_path(os.path.join(EXAMPLES, "VulnerableVault.sol"))
        rules = {f["rule"] for f in findings}
        self.assertTrue({"BS001", "BS002", "BS003", "BS007"} <= rules)

    def test_safe_example_no_high_or_critical(self):
        findings = scan_path(os.path.join(EXAMPLES, "SafeVault.sol"))
        bad = [f for f in findings if f["severity"] in ("critical", "high")]
        self.assertEqual(bad, [])


if __name__ == "__main__":
    unittest.main()
