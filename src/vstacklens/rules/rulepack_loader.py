from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml


class RulePackLoader:
    def load_raw(self, rulepack: Path | str) -> list[dict[str, Any]]:
        rulepack = Path(rulepack)
        rules_dir = rulepack / "rules"
        raw_rules: list[dict[str, Any]] = []
        for path in sorted(rules_dir.glob("*.yaml")):
            # Both loaders use SafeConstructor/Resolver. LibYAML avoids a long
            # pure-Python first parse while retaining the safe YAML semantics.
            loader = getattr(yaml, 'CSafeLoader', yaml.SafeLoader)
            data = yaml.load(path.read_text(encoding="utf-8"), Loader=loader) or {}
            if isinstance(data, dict) and "rules" in data:
                raw_rules.extend(data["rules"])
            elif isinstance(data, list):
                raw_rules.extend(data)
            elif isinstance(data, dict) and "rule_id" in data:
                raw_rules.append(data)
        lifecycle_rules = [rule for rule in raw_rules if (rule.get("condition") or {}).get("plugin_name") == "vsphere_lifecycle"]
        if lifecycle_rules:
            path = rulepack / "lifecycle.yaml"
            table = yaml.safe_load(path.read_text(encoding="utf-8")) if path.is_file() else None
            products = (table.get("products") or {}) if isinstance(table, dict) else {}
            for rule in lifecycle_rules:
                product = "ESXi" if rule["object_type"] == "HostSystem" else "vCenter"
                rule.setdefault("parameters", {})["lifecycle_releases"] = {"default": products.get(product) or {}}
        return raw_rules
