#!/opt/bin/python3
"""Migrate a router to the multi-provider configuration or restore its previous version."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib/vpn-optimizer"))
from common import CONFIG_FILE, load_config
from mihomo import Mihomo, atomic_write, server_name
from multi import (LOCKS, MEMBERS, HISTORY, STATS, Busy, Optimizer, fetch_feed, lock,
                   rendered_names, stop, test_slots, trace)
from providers import (IO_ERRORS, MANIFEST, SOURCE_DIR, STATE, cache_path, provider_override, provider_tag,
                       render, runtime_path, save_json, sources, unique)
from subscription import CONFIG, MIHOMO, YQ, run

OPT = Path("/opt")
BOT_INIT = OPT / "etc/init.d/S99telegram-vpn-bot"
UNITS = ("S99telegram-vpn-bot", "S99vpn-watchdog")


def apps():
    paths = [OPT / "bin" / name for name in
             ("vpn-optimize.sh", "vpn-watchdog.sh", "vpn-delay-scan.sh", "vpn-watchdog-loop.sh")]
    paths.extend(OPT / "etc/init.d" / unit for unit in UNITS)
    paths.append(OPT / "etc/telegram-vpn-bot/bot.py")
    paths.extend(OPT / "lib/vpn-optimizer" / path.name for path in (ROOT / "lib/vpn-optimizer").glob("*.py"))
    paths.append(OPT / "lib/vpn-optimizer/preflight.py")
    return paths


def versioned_paths(specs):
    paths = [Path(CONFIG_FILE), CONFIG, MANIFEST, MEMBERS, HISTORY, STATS, *apps()]
    paths.extend(STATE / name for name in ("catalog.json", "nightly-last-date", "speed-cache.tsv",
                                          "speed-cache.meta", "speed-failures.tsv"))
    for spec in specs:
        paths.extend([cache_path(spec), runtime_path(spec), SOURCE_DIR / (spec["id"] + ".retained.json")])
    return paths


def snapshot(specs, active, test, *, vpn_working=True):
    backup = Path(tempfile.mkdtemp(prefix="rollback-3.1-", dir=STATE))
    records = []
    for path in versioned_paths(specs):
        exists = path.exists()
        if exists:
            copy = backup / path.relative_to(OPT)
            copy.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, copy)
            info = path.stat()
            records.append([str(path), stat.S_IMODE(info.st_mode), info.st_uid, info.st_gid])
        else:
            records.append([str(path), None, None, None])
    save_json(backup / "backup.json", {"paths": records, "active": active, "test": test,
                                     "vpn_working": vpn_working})
    return backup


def bot_restart(config):
    if "TG_BOT_TOKEN" in config:
        for action in ("stop", "start", "check"):
            subprocess.run([str(BOT_INIT), action], check=True, stdout=subprocess.DEVNULL, timeout=20)


def reload_config(api):
    api.request("/configs", method="PUT", data={"path": str(CONFIG)}, timeout=90)


def restore(backup):
    data = json.loads((backup / "backup.json").read_bytes())
    for filename, mode, uid, gid in data["paths"]:
        path = Path(filename)
        if mode is None:
            path.unlink(missing_ok=True)
            continue
        atomic_write(path, (backup / path.relative_to(OPT)).read_bytes())
        os.chown(path, uid, gid)
        os.chmod(path, mode)
    config = load_config()
    api = Mihomo(config)
    reload_config(api)
    api.select(data["active"])
    api.select(data["test"], test=True)
    if api.current() != data["active"] or api.current(test=True) != data["test"]:
        raise RuntimeError("Could not restore the original selectors")
    if data.get("vpn_working", True) and not trace(config["PROXY_URL"])[0]:
        raise RuntimeError("Original selector did not pass ChatGPT Trace")
    bot_restart(config)


def add_providers(conf, config, specs, *, replace_legacy=False):
    all_providers = conf["proxy-providers"]
    groups = {group["name"]: group for group in conf["proxy-groups"]}
    legacy = config["PROVIDER"]
    tags = [provider_tag(spec) for spec in specs]
    for spec, tag in zip(specs, tags):
        if tag in all_providers:
            raise ValueError("Optimizer provider already configured")
        all_providers[tag] = {"type": "file", "path": "./providers/" + runtime_path(spec).name,
                              "override": provider_override(spec)}
    use = tags if replace_legacy else [legacy, *tags]
    for key in ("SELECTOR", "TEST_SELECTOR"):
        group = groups[config[key]]
        if group.get("type") != "select" or group.get("use") != [legacy] or group.get("proxies"):
            raise ValueError("Migration requires the original file-provider selectors")
        group["use"] = use.copy()
    if replace_legacy:
        if any(legacy in group.get("use", []) for group in groups.values()):
            raise ValueError("Another Mihomo group still uses the legacy provider")
        del all_providers[legacy]
    listeners = conf["listeners"]
    for key, proxy in (("SELECTOR", "PROXY_URL"), ("TEST_SELECTOR", "TEST_PROXY_URL")):
        address = urlsplit(config[proxy])
        if len([rule for rule in listeners if rule.get("proxy") == config[key]
                and rule.get("listen") == address.hostname and rule.get("port") == address.port
                and rule.get("type") in ("mixed", "http")]) != 1:
            raise ValueError("Existing loopback proxy listener must be bound to its selector")
    for group, proxy in test_slots(config)[1:]:
        address = urlsplit(proxy)
        if group in groups or any(item.get("name") == group or item.get("port") == address.port for item in listeners):
            raise ValueError("Additional test group or loopback port already in use")
        conf["proxy-groups"].append({"name": group, "type": "select", "use": use.copy()})
        listeners.append({"name": group, "type": "mixed", "listen": address.hostname,
                          "port": address.port, "proxy": group})
    return conf


def migrate(manifest, *, replace_legacy=False):
    config = load_config()
    if config.get("MULTI_PROVIDER") == "1":
        raise ValueError("Multi-provider migration is already enabled")
    specs = sources(manifest)
    if replace_legacy and len(specs) != 1:
        raise ValueError("Replacing the legacy provider requires a single source")
    api = Mihomo(config)
    vpn_working = trace(config["PROXY_URL"])[0]
    if not vpn_working and not replace_legacy:
        raise RuntimeError("Current VPN did not pass ChatGPT Trace")
    with ThreadPoolExecutor(max_workers=min(3, len(specs))) as executor:
        prepared = list(executor.map(fetch_feed, specs))
    print("Validated independent subscription snapshots", flush=True)
    with ExitStack() as stack:
        for path in LOCKS:
            stack.enter_context(lock(path, 60))
        active, test = api.current(), api.current(test=True)
        backup = snapshot(specs, active, test, vpn_working=vpn_working)
        print(f"Rollback directory {backup}", flush=True)
        try:
            conf = json.loads(run([YQ, "-o=json", ".", str(CONFIG)]))
            add_providers(conf, config, specs, replace_legacy=replace_legacy)
            encoded = json.dumps(conf, ensure_ascii=False).encode() + b"\n"
            SOURCE_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
            for spec, cache in zip(specs, prepared):
                atomic_write(runtime_path(spec), render(spec, unique(cache["records"])))
                save_json(cache_path(spec), cache)
            with tempfile.NamedTemporaryFile(dir=CONFIG.parent, prefix=".optimizer-", suffix=".yaml") as trial:
                trial.write(encoded)
                trial.flush()
                run([MIHOMO, "-t", "-d", str(CONFIG.parent), "-f", trial.name], timeout=45)
            atomic_write(CONFIG, encoded)
            reload_config(api)
            if not replace_legacy:
                if api.current() != active:
                    api.select(active)
                api.select(test, test=True)
            for spec in specs:
                data = runtime_path(spec).read_bytes()
                if set(api.provider(provider_tag(spec))) != set(rendered_names(spec, data)):
                    raise RuntimeError("Mihomo did not import all expected source profiles")
            original = Path(CONFIG_FILE).read_text().splitlines()
            if replace_legacy:
                config["PROVIDER"] = provider_tag(specs[0])
                config["CATALOG_ENABLED"] = "0"
                original = [line for line in original
                            if line.strip().partition("=")[0] not in ("PROVIDER", "CATALOG_ENABLED")]
                original += [f'PROVIDER={config["PROVIDER"]}', "CATALOG_ENABLED=0"]
            optimizer = Optimizer(config, specs)
            if not replace_legacy:
                for slot in optimizer.slots:
                    if not optimizer.via_test(server_name(active), slot, trace)[0]:
                        raise RuntimeError("A TEST listener did not pass ChatGPT Trace")
                api.select(test, test=True)
                if api.current() != active or not trace(config["PROXY_URL"])[0]:
                    raise RuntimeError("Original active profile did not pass ChatGPT Trace")
            subprocess.run(["/bin/sh", str(ROOT / "tools/install.sh")], check=True, timeout=30)
            save_json(MANIFEST, specs)
            optimizer.load_pool()
            optimizer.state["last_refresh"] = int(time.time())
            optimizer.save()
            original = [line for line in original if line.strip().partition("=")[0] != "MULTI_PROVIDER"]
            atomic_write(Path(CONFIG_FILE), ("\n".join([*original, "MULTI_PROVIDER=1"]) + "\n").encode())
            bot_restart(config)
        except (Exception, KeyboardInterrupt):
            print("Migration failed, restoring previous configuration", flush=True)
            restore(backup)
            raise
        print("Migration completed", flush=True)


if __name__ == "__main__":
    import signal

    os.umask(0o077)
    signal.signal(signal.SIGTERM, stop)
    try:
        if len(sys.argv) == 3 and sys.argv[1] == "--rollback":
            with ExitStack() as stack:
                for path in LOCKS:
                    stack.enter_context(lock(path, 60))
                restore(Path(sys.argv[2]).resolve())
        elif len(sys.argv) == 3 and sys.argv[1] == "--replace-legacy":
            migrate(Path(sys.argv[2]).resolve(), replace_legacy=True)
        elif len(sys.argv) == 2:
            migrate(Path(sys.argv[1]).resolve())
        else:
            sys.exit(2)
    except (Busy, KeyboardInterrupt) + IO_ERRORS as error:
        print(f"Optimizer migration error ({type(error).__name__}); see result above", file=sys.stderr)
        sys.exit(1)
