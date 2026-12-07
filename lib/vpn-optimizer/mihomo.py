"""Local Mihomo API and server identifiers shared by the optimizer and the bot."""
import json
import os
import re
import stat
import sys
import tempfile
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote, unquote, urlencode
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from common import load_config

EXCLUDED = Path("/opt/var/lib/vpn-optimizer/excluded.json")
DELAY_URL = "https://www.gstatic.com/generate_204"


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        return None


def server_id(name):
    return "n" + quote(name, safe="")


def server_name(identifier):
    if not identifier.startswith("n") or len(identifier) == 1:
        raise ValueError("Invalid server identifier")
    name = unquote(identifier[1:], errors="strict")
    if server_id(name) != identifier:
        raise ValueError("Invalid server identifier")
    return name


def atomic_write(path, data):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except (FileNotFoundError, PermissionError):
        pass
    except OSError:
        if not path.is_symlink():
            raise
    else:
        with os.fdopen(fd, "rb") as current:
            info = os.fstat(current.fileno())
            if (stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                    and stat.S_IMODE(info.st_mode) == 0o600 and info.st_size == len(data)
                    and current.read(len(data) + 1) == data):
                return
    with tempfile.NamedTemporaryFile(mode="wb", dir=path.parent, delete=False) as target:
        staged = Path(target.name)
        try:
            target.write(data)
            target.close()
            os.replace(staged, path)
        finally:
            staged.unlink(missing_ok=True)


def excluded_names(path=None):
    path = EXCLUDED if path is None else path
    try:
        names = json.loads(path.read_bytes())
    except FileNotFoundError:
        return []
    if not isinstance(names, list) or any(not isinstance(name, str) or not name for name in names):
        raise ValueError("Invalid excluded.json")
    return names


def update_excluded(action, identifiers):
    names = excluded_names()
    requested = {server_name(identifier) for identifier in identifiers}
    if action == "exclude":
        names.extend(sorted(requested.difference(names)))
    else:
        names = [name for name in names if name not in requested]
    EXCLUDED.parent.mkdir(parents=True, exist_ok=True)
    atomic_write(EXCLUDED, (json.dumps(names, ensure_ascii=False) + "\n").encode())


DOMAIN = re.compile(
    r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
)
RULE_PREFIX = "DOMAIN-SUFFIX,"


def domain_rules(path, raw):
    lines = [line.strip() for line in raw.decode().splitlines()
             if line.strip() and not line.lstrip().startswith("#")]
    if path.suffix in (".yaml", ".yml"):
        if lines == ["payload: []"]:
            rules = []
        elif lines and lines[0] == "payload:" and all(line.startswith("- ") for line in lines[1:]):
            rules = [line[2:] for line in lines[1:]]
        else:
            raise ValueError("Expected a dedicated local domain rule provider")
    else:
        rules = lines

    if not isinstance(rules, list) or any(
        not isinstance(rule, str) or not rule.startswith(RULE_PREFIX)
        or DOMAIN.fullmatch(rule[len(RULE_PREFIX):].lower()) is None for rule in rules
    ):
        raise ValueError("Rule provider contains entries other than DOMAIN-SUFFIX")
    return sorted({rule[len(RULE_PREFIX):].lower() for rule in rules})


def read_rule_file(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
            raise ValueError("Rule provider path is not a regular file")
        return source.read()


def read_domains(path):
    return domain_rules(path, read_rule_file(path))


def write_domains(path, api, domains, expected=None):
    api.check_rule_provider()
    original = read_rule_file(path)
    current = domain_rules(path, original)
    if expected is not None and current != expected:
        raise ValueError("VPN-список изменился; повтори команду")
    rules = [RULE_PREFIX + domain for domain in sorted(set(domain.lower() for domain in domains))]
    if path.suffix in (".yaml", ".yml"):
        updated = ("payload:\n" + "".join(f"  - {rule}\n" for rule in rules)
                   if rules else "payload: []\n")
    else:
        updated = "".join(rule + "\n" for rule in rules)
    data = updated.encode()
    domain_rules(path, data)
    atomic_write(path, data)
    try:
        api.reload_rules()
    except RuntimeError:
        atomic_write(path, original)
        raise


class Mihomo:
    def __init__(self, config):
        self.config = config
        self.opener = build_opener(ProxyHandler({}), NoRedirect())
        self.provider_path = "/providers/proxies/" + quote(config["PROVIDER"], safe="")

    def request(self, path, *, method="GET", data=None, timeout=10):
        headers = {"Authorization": "Bearer " + self.config["MIHOMO_SECRET"]}
        if data is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(data).encode()
        request = Request(self.config["MIHOMO_URL"] + path, data=data, headers=headers, method=method)
        try:
            with self.opener.open(request, timeout=timeout) as response:
                raw = response.read()
            return json.loads(raw) if raw else None
        except HTTPError as error:
            raise RuntimeError(f"Mihomo {method} returned HTTP {error.code}") from None
        except (URLError, OSError, ValueError):
            raise RuntimeError(f"Mihomo {method} failed") from None

    def group_path(self, test=False, selector=None):
        key = "TEST_SELECTOR" if test else "SELECTOR"
        return "/proxies/" + quote(selector or self.config[key], safe="")

    def selector(self, test=False, selector=None):
        group = self.request(self.group_path(test, selector))
        if (not isinstance(group, dict) or group.get("type") != "Selector"
                or not isinstance(group.get("now"), str) or not group["now"]
                or not isinstance(group.get("all"), list)
                or not all(isinstance(name, str) and name for name in group["all"])):
            raise RuntimeError("Invalid Mihomo selector response")
        return group

    def current(self, test=False, selector=None):
        return server_id(self.selector(test, selector)["now"])

    def provider(self, tag=None):
        path = self.provider_path if tag is None else "/providers/proxies/" + quote(tag, safe="")
        response = self.request(path)
        if not isinstance(response, dict) or not isinstance(response.get("proxies"), list):
            raise RuntimeError("Invalid Mihomo provider response")
        nodes = {}
        for node in response["proxies"]:
            if not isinstance(node, dict):
                raise RuntimeError("Invalid Mihomo provider node")
            name, protocol = node.get("name"), node.get("type")
            if not isinstance(name, str) or not name or not isinstance(protocol, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", protocol):
                raise RuntimeError("Invalid Mihomo provider node")
            nodes[name] = protocol
        return nodes

    def members(self):
        nodes = self.provider()
        excluded = set(excluded_names())
        return [(server_id(name), nodes[name]) for name in self.selector()["all"]
                if name in nodes and name not in excluded]

    def delay(self, identifier):
        path = self.provider_path + "/" + quote(server_name(identifier), safe="") + "/healthcheck"
        query = urlencode({"url": DELAY_URL, "timeout": 14000, "expected": "204"})
        try:
            result = self.request(path + "?" + query, timeout=15)
        except RuntimeError:
            return 0
        delay = result.get("delay") if isinstance(result, dict) else None
        return delay if type(delay) is int and delay > 0 else 0

    def select(self, identifier, test=False, selector=None):
        try:
            self.request(self.group_path(test, selector), method="PUT",
                         data={"name": server_name(identifier)}, timeout=30)
        except RuntimeError:
            if self.current(test, selector) != identifier:
                raise

    def reload_provider(self, tag=None):
        path = self.provider_path if tag is None else "/providers/proxies/" + quote(tag, safe="")
        self.request(path, method="PUT", timeout=30)

    def check_rule_provider(self):
        result = self.request("/providers/rules")
        providers = result.get("providers") if isinstance(result, dict) else None
        provider = providers.get(self.config["RULESET_TAG"]) if isinstance(providers, dict) else None
        if (not isinstance(provider, dict) or provider.get("behavior") != "Classical"
                or provider.get("vehicleType") != "File"):
            raise RuntimeError("Expected a dedicated local classical rule provider")

    def reload_rules(self):
        self.request("/providers/rules/" + quote(self.config["RULESET_TAG"], safe=""), method="PUT")


def main(arguments):
    api = Mihomo(load_config())
    command, *args = arguments
    if command == "members":
        for identifier, protocol in api.members():
            print(identifier, protocol)
    elif command == "current":
        print(api.current(test=args == ["test"]))
    elif command == "delay":
        print(api.delay(args[0]))
    elif command == "select":
        api.select(args[1], test=args[0] == "test")
    else:
        raise ValueError("Unknown Mihomo command")


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except (IndexError, ValueError, RuntimeError, OSError) as error:
        # Transport error messages above omit URLs, credentials, and response bodies.
        print("VPN Optimizer: " + (str(error) if isinstance(error, RuntimeError)
                                   else "invalid command, configuration, or local data"), file=sys.stderr)
        sys.exit(1)
