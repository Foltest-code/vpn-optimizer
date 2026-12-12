#!/opt/bin/python3
"""Read-only checks for this installation layout; no switching or refresh."""
import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True
here = Path(__file__).resolve().parent
sys.path.insert(0, str(here if (here / "mihomo.py").is_file() else here.parent / "lib/vpn-optimizer"))
from common import CONFIG_FILE, load_config
from mihomo import Mihomo, read_domains
from subscription import provider_config, validate_url


def check_selectors(api):
    nodes = api.provider()
    work = api.selector()
    test = api.selector(test=True)
    for group in (work, test):
        if not group["all"] or group["now"] not in group["all"] or set(group["all"]) != set(nodes):
            raise ValueError("Selector membership differs from the configured proxy provider")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", default=CONFIG_FILE)
    args = parser.parse_args(argv)
    errors = 0

    def check(label, action):
        nonlocal errors
        try:
            action()
        except Exception as error:
            # External exceptions can include URLs, IDs or entire API responses.
            print(f"ERROR: {label} ({type(error).__name__}); проверь соответствующий пункт INSTALL_RU.md")
            errors += 1
        else:
            print("OK: " + label)

    try:
        config = load_config(args.config)
    except ValueError as error:
        print("ERROR: " + str(error))
        return 1
    print("OK: конфигурация, владелец и права; значения скрыты")

    def components():
        if os.geteuid() != 0 or not Path("/opt/bin/python3").is_file():
            raise ValueError("Run with Entware Python as root")
        for directory in ("/opt/bin", "/opt/etc/init.d", "/opt/lib", "/opt/var/run", "/opt/var/log", "/opt/var/lib"):
            info = Path(directory).stat()
            if not Path(directory).is_dir() or info.st_uid != 0 or info.st_mode & 0o022:
                raise ValueError("Missing or writable system directory")
        for command in ("curl", "awk", "sed", "grep", "sort", "tr", "cut", "head", "wc", "date",
                        "mkdir", "rmdir", "mktemp", "touch", "cat", "mv", "rm", "sleep", "nohup", "pidof"):
            if not shutil.which(command):
                raise ValueError("Missing command: " + command)
        if not Path("/opt/sbin/mihomo").is_file():
            raise ValueError("Mihomo is missing")
    check("Entware, Python, Mihomo, системные утилиты и каталоги", components)

    def clock():
        env = os.environ.copy()
        if config["NIGHT_TZ"] != "LOCAL":
            env["TZ"] = config["NIGHT_TZ"]
        result = subprocess.run(["date", "+%Y-%m-%d %H %z"], env=env, check=True,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5, text=True)
        offset = result.stdout.strip().split()[-1]
        zone = config["NIGHT_TZ"]
        expected = {"MSK-3": "+0300", "UTC0": "+0000"}.get(zone)
        if zone.startswith(("UTC+", "UTC-")):
            hour, _, minute = zone[4:].partition(":")
            expected = ("-" if zone[3] == "+" else "+") + hour.zfill(2) + (minute or "00")
            if int(hour) == 0 and int(minute or 0) == 0:
                expected = "+0000"
        if not re.fullmatch(r"[+-][0-9]{4}", offset) or (expected is not None and offset != expected):
            raise ValueError("System date does not support this timezone")
    check("команда date с выбранным часовым поясом", clock)

    api = Mihomo(config)
    multi = config.get("MULTI_PROVIDER") == "1"
    if multi:
        from multi import test_slots, trace
        from providers import provider_tag, sources

        def multi_selectors():
            tags = [provider_tag(spec) for spec in sources()]
            expected = set(api.provider()).union(*(set(api.provider(tag)) for tag in tags))
            # A retired subscription may still have a local provider in the selectors.
            work = api.selector()
            available = set(work["all"])
            if not expected <= available or work["now"] not in available:
                raise ValueError("Unexpected group membership")
            for name, _ in test_slots(config):
                group = api.selector(selector=name)
                if set(group["all"]) != available or group["now"] not in available:
                    raise ValueError("Unexpected group membership")

        check("локальные источники подписок и состав рабочих и тестовых групп", multi_selectors)
    else:
        check("обе группы Mihomo используют заданную подписку", lambda: check_selectors(api))

    def subscription():
        _, url, cache = provider_config(config)
        validate_url(url)
        if not cache.is_file():
            raise ValueError("Local provider cache is missing")
    if not multi:
        check("локальный провайдер и HTTPS-ссылка Clash", subscription)

    def rules():
        api.check_rule_provider()
        read_domains(Path(config["RULESET_PATH"]))
    check("выделенный локальный набор правил DOMAIN-SUFFIX", rules)

    def proxy(key):
        result = subprocess.run(["curl", "--noproxy", "", "-x", config[key], "--connect-timeout", "5",
                                 "--max-time", "10", "-fsS", "https://discord.com/api/v10/gateway"],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15)
        if result.returncode or b"gateway.discord.gg" not in result.stdout:
            raise ValueError("Proxy HTTPS check failed")
    if multi:
        def active_trace():
            identifier = api.current()
            if not trace(config["PROXY_URL"])[0] or api.current() != identifier:
                raise ValueError("ChatGPT Trace through the active profile failed")
        check("ChatGPT Trace через активный профиль", active_trace)
    else:
        check("HTTPS через рабочий прокси (короткий запрос Discord)", lambda: proxy("PROXY_URL"))
    if "TG_BOT_TOKEN" not in config:
        print("WARNING: Telegram не настроен")
    print("INFO: тестовый прокси проверяется через TEST во время проверки кандидатов")

    cron = Path("/opt/var/spool/cron/crontabs/root")
    lines = cron.read_text().splitlines() if cron.is_file() else []
    jobs = [line for line in lines if line.strip() and not line.lstrip().startswith("#")
            and "/opt/bin/vpn-optimize.sh" in line]
    if len(jobs) > 1:
        print("ERROR: несколько заданий optimizer; удали дубли вручную")
        errors += 1
    elif jobs:
        print("OK: найдено одно задание optimizer; crontab не изменён")
    else:
        print("WARNING: задание optimizer ещё не добавлено; crontab не изменён")
    if not shutil.which("pidof") or not any(Path(p).is_file() for p in ("/opt/sbin/crond", "/opt/sbin/cron")):
        print("ERROR: cron отсутствует или недоступна проверка его процесса")
        errors += 1
    elif all(subprocess.run(["pidof", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode for name in ("crond", "cron")):
        print("WARNING: cron/crond не запущен; настрой штатный cron по инструкции")
    else:
        print("OK: процесс cron/crond запущен; его crontab-каталог нужно проверить вручную")
    return 1 if errors else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as error:
        print(f"ERROR: preflight could not finish ({type(error).__name__}); details omitted")
        sys.exit(1)
