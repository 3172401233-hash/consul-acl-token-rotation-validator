"""Deterministic hashing and canonical JSON helpers."""

from __future__ import annotations

import hashlib
import json
from typing import Any


def canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)


def sha256_digest(value: Any) -> str:
    if not isinstance(value, str):
        value = canonical_json(value)
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]


def policy_digest(rules: list[dict[str, str]] | tuple[Any, ...]) -> str:
    normalized = [
        rule.to_dict() if hasattr(rule, "to_dict") else dict(rule)
        for rule in rules
    ]
    return sha256_digest(normalized)
