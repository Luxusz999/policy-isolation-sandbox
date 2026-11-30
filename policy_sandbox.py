"""Exact-match allowlist policy example. Not an operating-system sandbox."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Grant:
    subject: str
    action: str
    resource: str


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str


@dataclass(frozen=True)
class Policy:
    grants: tuple[Grant, ...]

    @classmethod
    def from_file(cls, path: Path) -> "Policy":
        raw = json.loads(path.read_text(encoding="utf-8"))
        entries = raw.get("grants")
        if not isinstance(entries, list):
            raise ValueError("policy grants must be a list")
        grants: list[Grant] = []
        for entry in entries:
            if not isinstance(entry, dict):
                raise ValueError("each grant must be an object")
            fields = (entry.get("subject"), entry.get("action"), entry.get("resource"))
            if not all(isinstance(value, str) and value.strip() for value in fields):
                raise ValueError("grant fields must be non-empty strings")
            if any(value == "*" for value in fields):
                raise ValueError("wildcard grants are not supported")
            grants.append(Grant(*fields))
        return cls(tuple(grants))

    def authorize(self, subject: str, action: str, resource: str) -> Decision:
        requested = Grant(subject, action, resource)
        if requested in self.grants:
            return Decision(True, "exact grant matched")
        return Decision(False, "no matching grant; denied by default")


def demonstration(policy_path: Path) -> list[dict[str, str | bool]]:
    policy = Policy.from_file(policy_path)
    scenarios = (
        ("reporting-worker", "read", "metrics:daily"),
        ("reporting-worker", "publish", "artifact:staging"),
        ("release-bot", "publish", "artifact:staging"),
        ("unknown-worker", "read", "metrics:daily"),
    )
    results = []
    for subject, action, resource in scenarios:
        decision = policy.authorize(subject, action, resource)
        results.append(
            {
                "subject": subject,
                "action": action,
                "resource": resource,
                "allowed": decision.allowed,
                "reason": decision.reason,
            }
        )
    return results


if __name__ == "__main__":
    print(json.dumps(demonstration(Path("policy.json")), indent=2, sort_keys=True))