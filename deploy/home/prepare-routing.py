"""Prepare Home's routing changes from its existing JSON-formatted Mihomo config."""

import argparse
import json
import os
from pathlib import Path

DIRECT_RULES = (
    "DOMAIN-SUFFIX,ru,DIRECT",
    "DOMAIN-SUFFIX,xn--p1ai,DIRECT",
    "DOMAIN-SUFFIX,su,DIRECT",
    "RULE-SET,category-ru,DIRECT",
)


def update_config(config):
    rules = config["rules"]
    personal_domains = "RULE-SET,custom-2,DIRECT"
    if (config["mode"] != "rule" or rules[-1] != "MATCH,DIRECT"
            or rules.count(personal_domains) != 1):
        raise ValueError("Expected Home's rule mode, personal DIRECT provider and DIRECT fallback")

    personal_sources = [rule for rule in rules
                        if rule.startswith("SRC-IP-CIDR,") and rule.endswith(",DIRECT")]
    moved = {personal_domains, *personal_sources, *DIRECT_RULES}
    remaining = [rule for rule in rules if rule not in moved]
    first_vpn = next(i for i, rule in enumerate(remaining)
                     if rule.startswith("RULE-SET,") and rule.endswith(",XEOVO"))
    remaining[first_vpn:first_vpn] = [*personal_sources, personal_domains, *DIRECT_RULES]
    config["rules"] = remaining
    config["rule-providers"]["category-ru"] = {
        "type": "file",
        "behavior": "domain",
        "format": "text",
        "path": "./rules/category-ru.list",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("current", type=Path)
    parser.add_argument("candidate", type=Path)
    args = parser.parse_args()
    config = json.loads(args.current.read_text(encoding="utf-8"))
    update_config(config)
    os.umask(0o077)
    with args.candidate.open("x", encoding="utf-8") as output:
        json.dump(config, output, ensure_ascii=False)
        output.write("\n")


if __name__ == "__main__":
    main()
