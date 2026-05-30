# analyzer/rule_loader.py
import os
import yaml
import logging
from analyzer.rules import SequenceRule, FrequencyRule, RULE_REGISTRY

logger = logging.getLogger(__name__)


def load_rules_from_directory(rules_dir: str = "rules") -> list:
    """Load all .yaml rule files and return rule objects."""
    loaded = []
    if not os.path.exists(rules_dir):
        logger.warning("Rules directory not found: %s", rules_dir)
        return loaded

    for fname in os.listdir(rules_dir):
        if not fname.endswith(".yaml"):
            continue
        path = os.path.join(rules_dir, fname)
        try:
            with open(path) as f:
                data = yaml.safe_load(f)

            rule_type = data.get("type", "sequence")

            if rule_type == "sequence":
                rule = SequenceRule(
                    name        = data["name"],
                    description = data.get("description", ""),
                    severity    = data.get("severity", "MEDIUM"),
                    score       = data.get("score", 30),
                    sequence    = data["sequence"],
                    max_gap     = data.get("max_gap", 20),
                )
            elif rule_type == "frequency":
                rule = FrequencyRule(
                    name        = data["name"],
                    description = data.get("description", ""),
                    severity    = data.get("severity", "MEDIUM"),
                    score       = data.get("score", 30),
                    syscalls    = data["syscalls"],
                    threshold   = data.get("threshold", 10),
                    window_size = data.get("window_size", 50),
                )
            else:
                logger.warning("Unknown rule type: %s in %s", rule_type, fname)
                continue

            loaded.append(rule)
            logger.info("Loaded rule: %s from %s", rule.name, fname)

        except Exception as e:
            logger.error("Failed to load rule %s: %s", fname, e)

    return loaded


def reload_all_rules(rules_dir: str = "rules"):
    """Hot-reload — clears custom rules and reloads from disk."""
    # Remove previously loaded custom rules (keep built-ins)
    builtin_names = {r.name for r in RULE_REGISTRY[:7]}
    RULE_REGISTRY[:] = [r for r in RULE_REGISTRY if r.name in builtin_names]

    new_rules = load_rules_from_directory(rules_dir)
    RULE_REGISTRY.extend(new_rules)
    logger.info("Rules reloaded — total: %d", len(RULE_REGISTRY))
    return len(new_rules)
