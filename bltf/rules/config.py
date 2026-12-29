"""Configuration for the Business Rules Engine.

The whole point of the engine is that business policy lives in *data*, not code.
An assessor edits ``rules_config.json`` (or supplies another path) to switch
rules on/off and to tune their parameters — e.g. the maximum single transfer
amount — and the engine adapts without any code change. This mirrors how a real
bank's limits are configuration, reviewed independently of the application.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


# Sensible defaults. Every value here can be overridden by the JSON file.
_DEFAULTS: Dict[str, Any] = {
    "currency": "FCFA",            # reporting unit (XAF); vuln-bank stores bare numbers
    "rules": {
        "BR-001": {"enabled": True},
        "BR-002": {"enabled": True, "funded_balance": 1000},
        "BR-003": {"enabled": True, "transfer_limit": 500000, "fund_via_loan": True},
        "BR-004": {"enabled": True, "dedup_window_s": 60},
        "BR-005": {"enabled": True},
        "BR-006": {"enabled": True},
        "BR-007": {"enabled": True},
        "BR-008": {"enabled": True},
    },
    # Concurrency used by race-condition scenarios (BR-002).
    "race_threads": 12,
}


@dataclass
class RulesConfig:
    currency: str = "FCFA"
    rules: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    race_threads: int = 12
    source_path: Optional[str] = None

    @classmethod
    def load(cls, path: Optional[str] = None) -> "RulesConfig":
        data = dict(_DEFAULTS)
        if path:
            with open(path, "r", encoding="utf-8") as fh:
                user = json.load(fh)
            # shallow-merge top level, deep-merge the per-rule dicts
            for k, v in user.items():
                if k == "rules" and isinstance(v, dict):
                    merged = {rid: dict(rp) for rid, rp in data["rules"].items()}
                    for rid, rp in v.items():
                        merged.setdefault(rid, {})
                        merged[rid].update(rp or {})
                    data["rules"] = merged
                else:
                    data[k] = v
        return cls(
            currency=data.get("currency", "FCFA"),
            rules=data.get("rules", {}),
            race_threads=int(data.get("race_threads", 12)),
            source_path=path,
        )

    def rule(self, rule_id: str) -> Dict[str, Any]:
        return self.rules.get(rule_id, {})

    def enabled(self, rule_id: str) -> bool:
        return bool(self.rule(rule_id).get("enabled", True))

    def param(self, rule_id: str, key: str, default: Any = None) -> Any:
        return self.rule(rule_id).get(key, default)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "currency": self.currency,
            "race_threads": self.race_threads,
            "rules": self.rules,
            "source_path": self.source_path,
        }
