"""Small shared checks for the shell scripts, Telegram bot and preflight."""
import os
import re
import stat
import sys
from urllib.parse import urlsplit

CONFIG_FILE = "/opt/etc/vpn-optimizer.conf"
REQUIRED = ("PROVIDER", "SELECTOR", "TEST_SELECTOR", "RULESET_TAG", "RULESET_PATH",
            "MIHOMO_URL", "MIHOMO_SECRET", "PROXY_URL", "TEST_PROXY_URL")
OPTIONAL = ("NIGHT_HOUR", "NIGHT_TZ", "TG_BOT_TOKEN", "TG_ALLOWED_IDS",
            "CATALOG_ENABLED", "CATALOG_ACCESS_TOKEN", "MULTI_PROVIDER",
            "HISTORICAL_STATS", "DIAGNOSTIC_LOGGING", "ALLOW_ECH_FALLBACK",
            "SPEED_PROVIDER_PRIORITY", "SPEED_TEST_LIMIT", "ACTIVE_PROVIDER_PRIORITY")
SHELL_KEYS = ("PROXY_URL", "TEST_PROXY_URL", "NIGHT_HOUR", "NIGHT_TZ")


def valid_tag(value):
    # Tags are embedded in shell-parsed tables, URL components and JSON.
    return isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_-]*", value) is not None


def load_config(path=CONFIG_FILE):
    """Read data only, and never include a value in an error message."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "r", encoding="utf-8") as source:
            info = os.fstat(source.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != 0:
                raise ValueError("Config must be a regular file owned by root")
            if stat.S_IMODE(info.st_mode) != 0o600:
                raise ValueError("Config must have chmod 600")
            entries = {}
            for number, raw in enumerate(source, 1):
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                key, separator, value = line.partition("=")
                if (not separator or key not in REQUIRED + OPTIONAL
                        or key in entries
                        or (key not in ("SPEED_PROVIDER_PRIORITY", "SPEED_TEST_LIMIT", "ACTIVE_PROVIDER_PRIORITY")
                            and (not value or value != value.strip() or value.startswith("REPLACE_")))):
                    raise ValueError(f"Invalid config entry at line {number}")
                entries[key] = value
    except (OSError, UnicodeError):
        raise ValueError("Cannot safely read config (file, owner, permissions or encoding)") from None
    for key in REQUIRED:
        if key not in entries:
            raise ValueError(f"Missing config key: {key}")
    for key in ("PROVIDER", "SELECTOR", "TEST_SELECTOR", "RULESET_TAG"):
        if not valid_tag(entries[key]):
            raise ValueError(f"Unsupported format: {key} (letters, digits, underscore, hyphen)")
    for key in ("MIHOMO_URL", "PROXY_URL", "TEST_PROXY_URL"):
        try:
            value = entries[key]
            url = urlsplit(value)
            if (url.scheme != "http" or not url.hostname or url.username is not None
                    or url.password is not None or url.path not in ("", "/")
                    or url.query or url.fragment or not url.port
                    or url.hostname not in ("127.0.0.1", "::1")
                    or not re.fullmatch(r"http://[A-Za-z0-9.\[\]:-]+/?", value)):
                raise ValueError()
        except ValueError:
            raise ValueError(f"Invalid {key}: use a loopback HTTP URL without credentials or path") from None
        entries[key] = value.rstrip("/")
    if len({entries["MIHOMO_URL"], entries["PROXY_URL"], entries["TEST_PROXY_URL"]}) != 3:
        raise ValueError("Mihomo API and both proxies require distinct URLs")
    if entries["SELECTOR"] == entries["TEST_SELECTOR"]:
        raise ValueError("SELECTOR and TEST_SELECTOR must differ")
    for key in ("MULTI_PROVIDER", "HISTORICAL_STATS", "DIAGNOSTIC_LOGGING", "ALLOW_ECH_FALLBACK"):
        if key in entries and entries[key] not in ("0", "1"):
            raise ValueError(f"{key} must be 0 or 1")
    if not re.fullmatch(r"[^\x00-\x20\x7f]+", entries["MIHOMO_SECRET"]) or not entries["MIHOMO_SECRET"].isascii():
        raise ValueError("Invalid MIHOMO_SECRET format")
    if not re.fullmatch(r"/opt/etc/mihomo/rules/[A-Za-z0-9_-]+\.(yaml|yml|list|txt)", entries["RULESET_PATH"]):
        raise ValueError("RULESET_PATH must identify a local rule file in /opt/etc/mihomo/rules")
    if ("TG_BOT_TOKEN" in entries) != ("TG_ALLOWED_IDS" in entries):
        raise ValueError("Set both Telegram credentials or omit both")
    if "TG_BOT_TOKEN" in entries and not re.fullmatch(r"[0-9]+:[A-Za-z0-9_-]+", entries["TG_BOT_TOKEN"]):
        raise ValueError("Invalid TG_BOT_TOKEN format")
    if "TG_ALLOWED_IDS" in entries and not re.fullmatch(r"[1-9][0-9]*(,[1-9][0-9]*)*", entries["TG_ALLOWED_IDS"]):
        raise ValueError("Invalid TG_ALLOWED_IDS format")
    legacy = "NIGHT_HOUR" not in entries and "NIGHT_TZ" not in entries
    entries.setdefault("NIGHT_HOUR", "03")
    entries.setdefault("NIGHT_TZ", "MSK-3" if legacy else "LOCAL")
    if not re.fullmatch(r"(?:[01][0-9]|2[0-3])", entries["NIGHT_HOUR"]):
        raise ValueError("NIGHT_HOUR must be 00..23")
    # Fixed POSIX offsets only. The sign is opposite to the usual UTC notation.
    if not re.fullmatch(r"LOCAL|MSK-3|UTC0|UTC[+-](?:[0-9]|1[0-4])(?::[0-5][0-9])?", entries["NIGHT_TZ"]):
        raise ValueError("NIGHT_TZ: use LOCAL, MSK-3, UTC0 or a fixed POSIX offset such as UTC-3")
    return entries


if __name__ == "__main__":
    try:
        config = load_config(sys.argv[2] if len(sys.argv) == 3 else CONFIG_FILE)
        if len(sys.argv) >= 2 and sys.argv[1] == "--shell":
            for key in SHELL_KEYS:
                print(key + "=" + config[key])
        else:
            print("OK: config is valid; values not displayed")
    except ValueError as error:
        print("VPN Optimizer: " + str(error), file=sys.stderr)
        sys.exit(1)
