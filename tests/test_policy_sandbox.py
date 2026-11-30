import json
import tempfile
import unittest
from pathlib import Path

from policy_sandbox import Policy


class PolicySandboxTests(unittest.TestCase):
    def make_policy(self, grants):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        path = Path(temporary.name) / "policy.json"
        path.write_text(json.dumps({"grants": grants}), encoding="utf-8")
        return Policy.from_file(path)

    def test_exact_grant_is_allowed(self):
        policy = self.make_policy([
            {"subject": "worker", "action": "read", "resource": "report:daily"}
        ])
        self.assertTrue(policy.authorize("worker", "read", "report:daily").allowed)

    def test_missing_grant_is_denied_by_default(self):
        policy = self.make_policy([])
        decision = policy.authorize("worker", "read", "report:daily")
        self.assertFalse(decision.allowed)
        self.assertIn("denied by default", decision.reason)

    def test_permission_does_not_transfer_between_subjects(self):
        policy = self.make_policy([
            {"subject": "worker-a", "action": "read", "resource": "report:daily"}
        ])
        self.assertFalse(policy.authorize("worker-b", "read", "report:daily").allowed)

    def test_read_does_not_imply_write(self):
        policy = self.make_policy([
            {"subject": "worker", "action": "read", "resource": "report:daily"}
        ])
        self.assertFalse(policy.authorize("worker", "write", "report:daily").allowed)

    def test_wildcards_are_rejected(self):
        with self.assertRaises(ValueError):
            self.make_policy([
                {"subject": "worker", "action": "*", "resource": "report:daily"}
            ])

    def test_malformed_policy_is_rejected(self):
        with self.assertRaises(ValueError):
            self.make_policy([{"subject": "worker", "action": "read"}])


if __name__ == "__main__":
    unittest.main()