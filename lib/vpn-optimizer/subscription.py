"""Fetch and validate a Clash subscription before reloading the local provider."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit

from common import load_config
from mihomo import Mihomo, atomic_write

CONFIG = Path("/opt/etc/mihomo/config.yaml")
YQ = "/opt/sbin/yq"
MIHOMO = "/opt/sbin/mihomo"
MAX_SIZE = 4 * 1024 * 1024


class SubscriptionError(Exception):
    pass


class GroupError(Exception):
    pass


class ApplyError(Exception):
    pass


class RollbackError(Exception):
    pass


def run(command, data=None, timeout=15):
    return subprocess.run(command, input=data, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, check=True, timeout=timeout).stdout


def provider_config(config):
    expression = f'.["proxy-providers"]["{config["PROVIDER"]}"]'
    definition = json.loads(run([YQ, "-o=json", expression, str(CONFIG)]))
    relative = f'providers/{config["PROVIDER"]}.yaml'
    if (not isinstance(definition, dict) or definition.get("type") != "file"
            or definition.get("path") not in (relative, "./" + relative, str(CONFIG.parent / relative))):
        raise ApplyError("Mihomo requires the local subscription provider")
    return expression, definition.get("url"), CONFIG.parent / relative


def validate_url(url):
    if (not isinstance(url, str) or not url or len(url) > 4096
            or any(not 33 <= ord(c) <= 126 or c in '\\"' for c in url)):
        raise ValueError("Invalid subscription URL")
    parsed = urlsplit(url)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
            or parsed.fragment or parsed.port == 0):
        raise ValueError("Invalid subscription URL")


def read_nodes(raw):
    proxies = json.loads(run([YQ, "-o=json", ".proxies", "-"], raw))
    if not isinstance(proxies, list) or not proxies:
        raise ValueError("Expected a nonempty Clash proxy list")
    names = set()
    for node in proxies:
        name = node.get("name") if isinstance(node, dict) else None
        if not isinstance(name, str) or not name.strip() or name in names:
            raise ValueError("Invalid or duplicate proxy name")
        names.add(name)
    return proxies, names


def enable_xeovo_reality(proxies):
    changed = False
    for node in proxies:
        reality = node.get("reality-opts")
        if node.get("type") != "vless" or not isinstance(reality, dict) or not reality:
            continue
        if "support-x25519mlkem768" not in reality:
            reality["support-x25519mlkem768"] = True
            changed = True
    return changed


def validated_payload(proxies, path, source_url):
    data = json.dumps({"proxies": proxies}, ensure_ascii=False, allow_nan=False).encode() + b"\n"
    # The config test parses static proxies without initializing file providers.
    if source_url and source_url.encode() in data:
        raise ValueError("Subscription URL occurs in proxy data")
    path.write_bytes(data)
    run([MIHOMO, "-t", "-d", str(path.parent), "-f", str(path)])
    return data


def download(url, proxy, *, xeovo):
    validate_url(url)
    route = ["--proxy", proxy, "--noproxy", ""] if proxy else ["--noproxy", "*"]
    apps_script = urlsplit(url).hostname == "script.google.com"
    redirects = ["--location", "--max-redirs", "3", "--proto-redir", "=https"] if apps_script else []
    with tempfile.TemporaryDirectory(prefix="vpn-subscription.") as directory:
        root = Path(directory)
        response = root / "provider.yaml"
        status = run(
            ["/opt/bin/curl", "-q", "-K", "-", "--proto", "=https", "--connect-timeout", "8",
             "--max-time", "30", "--fail", "--silent", "--max-filesize", str(MAX_SIZE),
             "--output", str(response), "--write-out", "%{http_code}", *route, *redirects],
            ("url = " + json.dumps(url) + "\n").encode(), timeout=35,
        )
        if status != b"200" or response.stat().st_size > MAX_SIZE:
            raise ValueError("Invalid subscription response")
        proxies, names = read_nodes(response.read_bytes())
        if xeovo and not apps_script:
            enable_xeovo_reality(proxies)
        return validated_payload(proxies, response, url), names


def check_groups(api, names):
    try:
        if set(api.provider()) != names:
            raise GroupError("Mihomo provider differs from the saved list")
        for test in (False, True):
            group = api.selector(test)
            if set(group["all"]) != names or group["now"] not in names:
                raise GroupError("Mihomo selector membership is invalid")
    except RuntimeError:
        raise GroupError("Mihomo selector verification failed") from None


def refresh(config, api, new_url=None):
    if new_url is not None:
        try:
            validate_url(new_url)
        except ValueError:
            raise SubscriptionError("new subscription URL is invalid") from None

    expression, old_url, cache = provider_config(config)
    active_url = old_url if new_url is None else new_url
    apps_script = urlsplit(active_url or "").hostname == "script.google.com"
    xeovo = config["PROVIDER"].lower() == "xeovo" and not apps_script
    for route, proxy in (("vpn", config["PROXY_URL"]), ("direct", None)):
        try:
            payload, names = download(active_url, proxy, xeovo=xeovo)
        except (OSError, ValueError, subprocess.SubprocessError):
            continue
        break
    else:
        if new_url is not None:
            raise SubscriptionError("new subscription could not be downloaded or validated")
        try:
            proxies, names = read_nodes(cache.read_bytes())
        except (OSError, ValueError, subprocess.SubprocessError):
            raise SubscriptionError("both downloads failed and no valid saved subscription is available") from None
        route = "cached"
        if not xeovo or not enable_xeovo_reality(proxies):
            check_groups(api, names)
            return route
        with tempfile.TemporaryDirectory(prefix="vpn-subscription.") as directory:
            payload = validated_payload(proxies, Path(directory) / "provider.yaml", old_url)

    updated = None
    if new_url is not None and new_url != old_url:
        with tempfile.NamedTemporaryFile(prefix="vpn-subscription-url.") as staged_url:
            staged_url.write(new_url.encode())
            staged_url.flush()
            update = f'{expression}.url = load_str("{staged_url.name}")'
            updated = run([YQ, update, str(CONFIG)])
    original = cache.read_bytes() if cache.exists() else None
    try:
        selected = [api.current(test=test) for test in (False, True)]
    except RuntimeError:
        raise GroupError("Mihomo selector verification failed") from None
    atomic_write(cache, payload)
    try:
        api.reload_provider()
        check_groups(api, names)
        if updated is not None:
            atomic_write(CONFIG, updated)
    except (OSError, RuntimeError, GroupError):
        try:
            if original is None:
                cache.unlink()
            else:
                atomic_write(cache, original)
                api.reload_provider()
                for test, identifier in enumerate(selected):
                    api.select(identifier, test=bool(test))
        except (OSError, RuntimeError):
            raise RollbackError("could not restore the previous provider") from None
        raise
    return route


def main():
    try:
        config = load_config()
        new_url = sys.stdin.readline(4098).removesuffix("\n") if sys.argv[1:] == ["--replace"] else None
        print(refresh(config, Mihomo(config), new_url))
    except SubscriptionError as error:
        print(f"SUBSCRIPTION: {error}", file=sys.stderr)
        return 3
    except GroupError:
        return 4
    except RollbackError:
        return 6
    except (ApplyError, OSError, RuntimeError, ValueError, subprocess.SubprocessError):
        return 5
    return 0


if __name__ == "__main__":
    sys.exit(main())
