"""Build a staged Home config and personal DIRECT list from a private snapshot."""

import argparse
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
from shutil import copyfile

PERSONAL = "custom-2"
USER_VPN = "optimizer-domains"
REGIONAL = "category-ru"
GEOIP_RU = "geoip-ru"
GEOIP_RU_FILE = "geoip-ru.yaml"
GEOIP_RU_RULE = f"RULE-SET,{GEOIP_RU},DIRECT,no-resolve"
ZONES = tuple(f"DOMAIN-SUFFIX,{zone},DIRECT" for zone in ("ru", "xn--p1ai", "su"))
ADDITIONAL_DIRECT = ("habr.com", "habrastorage.org", "4pda.to")
REPLACED = {
    "youtube", "telegram", "openai", "rkn", "unavailable-in-russia",
    "instagram", "discord-full", "custom-1", "custom-3", "custom-4",
    "custom-6", "whatsapp",
}
SERVICE_RULES = (
    ("youtube", "VPN"),
    ("google-gemini", "VPN"),
    ("google", "DIRECT"),
    ("apple", "DIRECT"),
    ("microsoft", "DIRECT"),
    ("steam", "DIRECT"),
)


def update_config(config, youtube_vpn_client=None):
    rules = config["rules"]
    providers = config["rule-providers"]
    vpn_rules = [
        rule.split(",") for rule in rules if rule.startswith(f"RULE-SET,{USER_VPN},")
    ]
    if len(vpn_rules) != 1 or len(vpn_rules[0]) != 3:
        raise ValueError("Expected one active Optimizer domain provider")
    vpn = vpn_rules[0][2]
    if (config["mode"] != "rule" or not rules or rules[-1] not in ("MATCH,DIRECT", f"MATCH,{vpn}")
            or vpn in ("DIRECT", "REJECT")
            or not any(group["name"] == vpn for group in config["proxy-groups"])
            or f"RULE-SET,{PERSONAL},DIRECT" not in rules):
        raise ValueError("Expected Home's rule mode, personal DIRECT list and working VPN group")

    kept = {PERSONAL, USER_VPN, REGIONAL}
    if not kept.issubset(providers):
        raise ValueError("A required Home rule provider is missing")
    personal = providers[PERSONAL]
    if (personal.get("type"), personal.get("behavior"), personal.get("format"),
            personal.get("path")) != ("file", "classical", "text", "./rules/custom-2.list"):
        raise ValueError("Expected Home's local classical personal DIRECT list")

    service_providers = {f"home-{name}" for name, _ in SERVICE_RULES}
    local, source_direct, source_vpn = [], [], []
    youtube_overrides = {
        f"AND,((SRC-IP-CIDR,{rule.split(',')[1]}),(RULE-SET,home-youtube)),{vpn}"
        for rule in rules
        if rule.startswith("SRC-IP-CIDR,") and rule.endswith("/32,DIRECT")
    }
    youtube_first = [rule for rule in rules if rule in youtube_overrides]
    if youtube_vpn_client is not None:
        override = f"AND,((SRC-IP-CIDR,{youtube_vpn_client}/32),(RULE-SET,home-youtube)),{vpn}"
        if override not in youtube_overrides:
            raise ValueError("The YouTube client must already have a host-specific DIRECT rule")
        if override not in youtube_first:
            youtube_first.append(override)
    for rule in rules[:-1]:
        kind, value, *options = rule.split(",")
        if rule in youtube_overrides:
            continue
        if kind == "SRC-IP-CIDR" and options == ["DIRECT"]:
            source_direct.append(rule)
        elif kind == "SRC-IP-CIDR" and options == [vpn]:
            source_vpn.append(rule)
        elif kind in ("IP-CIDR", "IP-CIDR6") and options and options[0] in ("DIRECT", "REJECT"):
            local.append(rule)
        elif rule in ("DOMAIN-SUFFIX,local,DIRECT", "DOMAIN-SUFFIX,lan,DIRECT"):
            local.append(rule)
        elif rule in ZONES or rule == GEOIP_RU_RULE or (
            kind == "RULE-SET" and value in kept | REPLACED | service_providers
        ):
            continue
        else:
            raise ValueError("An existing rule needs review before migration")

    new_services = {
        f"home-{name}": {
            "type": "file", "behavior": "domain", "format": "text",
            "path": f"./rules/home-{name}.list",
        }
        for name, _ in SERVICE_RULES
    }
    config["rule-providers"] = {tag: provider for tag, provider in providers.items() if tag in kept}
    config["rule-providers"].update(new_services)
    config["rule-providers"][GEOIP_RU] = {
        "type": "file", "behavior": "ipcidr", "format": "yaml",
        "path": f"./rules/{GEOIP_RU_FILE}",
    }
    config["rules"] = [
        *local, *youtube_first, *source_direct, f"RULE-SET,{PERSONAL},DIRECT", *ZONES,
        f"RULE-SET,{REGIONAL},DIRECT", *source_vpn,
        *(f"RULE-SET,home-{name},{vpn if action == 'VPN' else action}"
          for name, action in SERVICE_RULES),
        f"RULE-SET,{USER_VPN},{vpn}", GEOIP_RU_RULE, f"MATCH,{vpn}",
    ]


def update_personal_domains(contents):
    entries = {line.strip().lower() for line in contents.splitlines()}
    additions = [f"DOMAIN-SUFFIX,{domain}" for domain in ADDITIONAL_DIRECT
                 if f"domain-suffix,{domain}" not in entries]
    if not additions:
        return contents
    separator = "" if not contents or contents.endswith("\n") else "\n"
    return contents + separator + "\n".join(additions) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("current", type=Path)
    parser.add_argument("stage", type=Path, help="new private staging directory")
    parser.add_argument("--youtube-vpn-client", type=IPv4Address,
                        help="existing DIRECT client whose YouTube traffic should use VPN")
    args = parser.parse_args()

    config = json.loads(args.current.read_text(encoding="utf-8"))
    update_config(config, args.youtube_vpn_client)
    personal = args.current.parent / "rules" / "custom-2.list"
    domains = update_personal_domains(personal.read_text(encoding="utf-8"))
    os.umask(0o077)
    args.stage.mkdir()
    rules_dir = args.stage / "rules"
    rules_dir.mkdir()
    bundled_rules = Path(__file__).parent / "opt/etc/mihomo/rules"
    copyfile(bundled_rules / GEOIP_RU_FILE, rules_dir / GEOIP_RU_FILE)
    (rules_dir / personal.name).write_text(domains, encoding="utf-8")
    (args.stage / args.current.name).write_text(
        json.dumps(config, ensure_ascii=False) + "\n", encoding="utf-8"
    )


if __name__ == "__main__":
    main()
