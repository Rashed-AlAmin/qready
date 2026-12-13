"""Load detection rules from qready/rules/*.yaml. Rules are data, not code (DESIGN.md 5.1)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from . import algorithms

RULES_DIR = Path(__file__).parent / "rules"
CODE_LANGUAGES = {"python", "go", "java", "kotlin", "javascript", "typescript", "c", "cpp", "rust", "csharp"}
CONFIG_LANGUAGES = {"yaml", "toml", "json", "conf", "ini"}


@dataclass
class Rule:
    id: str
    languages: set
    description: str = ""
    pattern: re.Pattern | None = None
    calls: list = field(default_factory=list)
    algorithm: str | None = None
    algorithm_group: int | None = None
    algorithm_map: dict = field(default_factory=dict)
    algorithm_prefix_map: dict = field(default_factory=dict)
    algorithm_from_call: dict = field(default_factory=dict)
    status: str | None = None
    agility: str | None = None
    interop: bool = False
    call_only: bool = False
    value_check: bool = False  # drop matches whose string/config value reads like prose  # Python: match only when the name is called, not a type hint or reference

    def applies_to(self, language: str) -> bool:
        if language in self.languages:
            return True
        if "all" in self.languages and (language in CODE_LANGUAGES or language in CONFIG_LANGUAGES):
            return True
        return "config" in self.languages and language in CONFIG_LANGUAGES

    def algorithm_for(self, m: re.Match | None = None, call_name: str = "") -> str:
        if self.algorithm_from_call and call_name:
            for part in reversed(call_name.split(".")):
                if part in self.algorithm_from_call:
                    return self.algorithm_from_call[part]
        if m is not None and self.algorithm_group is not None:
            val = " ".join((m.group(self.algorithm_group) or "").split())
            if self.algorithm_map:
                low = {k.lower(): v for k, v in self.algorithm_map.items()}
                if val.lower() in low:
                    return low[val.lower()]
            if self.algorithm_prefix_map:
                for prefix in sorted(self.algorithm_prefix_map, key=len, reverse=True):
                    if val.startswith(prefix):
                        return self.algorithm_prefix_map[prefix]
        if self.algorithm:
            return self.algorithm
        raise ValueError(f"rule {self.id}: cannot map match {m.group(0) if m else call_name!r} to an algorithm")


def _all_algorithms(raw: dict) -> list:
    out = [raw.get("algorithm")]
    for key in ("algorithm_map", "algorithm_prefix_map", "algorithm_from_call"):
        out += list((raw.get(key) or {}).values())
    return [a for a in out if a]


def load_rules(rules_dir: Path = RULES_DIR, exclude: set | None = None) -> list[Rule]:
    rules, seen = [], set()
    for path in sorted(rules_dir.glob("*.yaml")):
        for raw in yaml.safe_load(path.read_text()) or []:
            rid = raw["id"]
            if rid in seen:
                raise ValueError(f"duplicate rule id {rid}")
            seen.add(rid)
            if exclude and rid in exclude:
                continue
            for alg in _all_algorithms(raw):
                algorithms.lookup(alg)  # fail fast on typos
            if not raw.get("pattern") and not raw.get("calls"):
                raise ValueError(f"rule {rid}: needs pattern or calls")
            rules.append(Rule(
                id=rid,
                languages=set(raw["languages"]),
                description=raw.get("description", ""),
                pattern=re.compile(raw["pattern"]) if raw.get("pattern") else None,
                calls=list(raw.get("calls") or []),
                algorithm=raw.get("algorithm"),
                algorithm_group=raw.get("algorithm_group"),
                algorithm_map={str(k): v for k, v in (raw.get("algorithm_map") or {}).items()},
                algorithm_prefix_map={str(k): v for k, v in (raw.get("algorithm_prefix_map") or {}).items()},
                algorithm_from_call=raw.get("algorithm_from_call") or {},
                status=raw.get("status"),
                agility=raw.get("agility"),
                interop=bool(raw.get("interop", False)),
                call_only=bool(raw.get("call_only", False)),
                value_check=bool(raw.get("value_check", False)),
            ))
    return rules
