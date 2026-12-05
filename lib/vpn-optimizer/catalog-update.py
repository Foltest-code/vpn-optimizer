"""Build and optionally serve the daily client subscription."""
import argparse
import base64
from collections import Counter
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, HTTPServer
import ipaddress
import json
import math
from pathlib import Path
import re
import secrets
import subprocess
import sys
from urllib.parse import parse_qs, quote, urlencode, urlsplit
from uuid import UUID

from common import load_config
from mihomo import atomic_write, server_name

STATE = Path("/opt/var/lib/vpn-optimizer")
PROVIDERS = Path("/opt/etc/mihomo/providers")
LOCKS = (Path("/tmp/vpn-optimize.lock"), Path("/tmp/vpn-watchdog.lock"))
CATALOG = STATE / "catalog.json"
CLASSES = ("GOOD", "RESERVE", "SLOW")
COMMON_FIELDS = {"name", "type", "server", "port", "udp"}
TLS_WS_FIELDS = {"uuid", "tls", "servername", "network", "ws-opts"}
REALITY_FIELDS = {"uuid", "tls", "servername", "network", "client-fingerprint",
                  "flow", "encryption", "reality-opts"}


class CatalogError(Exception):
    pass


def text_field(node, key):
    value = node[key]
    if not isinstance(value, str) or not value:
        raise CatalogError("invalid node field")
    return value


def share_uri(node):
    """Encode the node shapes used by the Home Clash feed, rejecting other parameters."""
    protocol = node["type"]
    reality = protocol == "vless" and "reality-opts" in node
    extra = {
        "hysteria2": {"password", "sni", "servername"},
        "ss": {"cipher", "password"},
        "vless": REALITY_FIELDS if reality else TLS_WS_FIELDS | {"client-fingerprint"},
        "vmess": TLS_WS_FIELDS | {"alterId", "cipher"},
        "trojan": {"password", "sni", "tls", "network", "ws-opts"},
    }.get(protocol)
    if extra is None or node.keys() - COMMON_FIELDS - extra or node.get("udp", True) is not True:
        raise CatalogError("node has parameters outside the supported URI format")

    name = text_field(node, "name")
    server = text_field(node, "server")
    if ":" in server:
        ipaddress.IPv6Address(server)
        host = f"[{server}]"
    elif re.fullmatch(r"[A-Za-z0-9.-]+", server, re.ASCII):
        host = server
    else:
        raise CatalogError("invalid node address")
    port = node["port"]
    if type(port) is not int or not 1 <= port <= 65535:
        raise CatalogError("invalid node port")
    address = f"{host}:{port}"
    label = quote(name, safe="")

    if protocol == "ss":
        credentials = f'{text_field(node, "cipher")}:{text_field(node, "password")}'
        encoded = base64.urlsafe_b64encode(credentials.encode()).decode().rstrip("=")
        return f"ss://{encoded}@{address}#{label}"
    if protocol == "hysteria2":
        sni = text_field(node, "sni")
        if node.get("servername", sni) != sni:
            raise CatalogError("conflicting Hysteria2 TLS names")
        secret = quote(text_field(node, "password"), safe="")
        return f"hysteria2://{secret}@{address}/?{urlencode({'sni': sni}, quote_via=quote)}#{label}"
    if protocol == "trojan":
        return trojan_uri(node, address, label)

    if reality:
        return reality_uri(node, address, label)

    ws = node["ws-opts"]
    valid_ws_fields = {"path"}
    host = server
    if protocol == "vless" and "headers" in ws:
        valid_ws_fields.add("headers")
        headers = ws["headers"]
        if headers.keys() != {"Host"}:
            raise CatalogError("unsupported WebSocket headers")
        host = text_field(headers, "Host")
    if node["tls"] is not True or node["network"] != "ws" or ws.keys() != valid_ws_fields:
        raise CatalogError("only the original TLS WebSocket settings can be encoded")
    path = text_field(ws, "path")
    sni = text_field(node, "servername")
    user = str(UUID(text_field(node, "uuid")))
    if protocol == "vless":
        params = {
            "encryption": "none", "security": "tls", "type": "ws",
            "sni": sni, "host": host, "path": path,
        }
        if "client-fingerprint" in node:
            params["fp"] = text_field(node, "client-fingerprint")
        query = urlencode(params, quote_via=quote)
        return f"vless://{user}@{address}?{query}#{label}"
    if type(node["alterId"]) is not int or node["alterId"] != 0:
        raise CatalogError("only VMess with alterId 0 can be encoded")
    payload = json.dumps({
        "v": "2", "ps": name, "add": server, "port": str(port),
        "id": user, "aid": "0", "scy": text_field(node, "cipher"), "net": "ws",
        "type": "none", "host": server, "path": path, "tls": "tls", "sni": sni,
    }, ensure_ascii=False, separators=(",", ":"))
    return "vmess://" + base64.b64encode(payload.encode()).decode()


def trojan_uri(node, address, label):
    network = node.get("network", "tcp")
    if node.get("tls", True) is not True or network not in ("tcp", "ws"):
        raise CatalogError("unsupported Trojan transport")
    params = {"security": "tls", "type": network, "sni": text_field(node, "sni")}
    if network == "ws":
        ws = node["ws-opts"]
        headers = ws.get("headers", {})
        if ws.keys() - {"path", "headers"} or headers.keys() - {"Host"}:
            raise CatalogError("unsupported Trojan WebSocket settings")
        params["path"] = text_field(ws, "path")
        if headers:
            params["host"] = text_field(headers, "Host")
    elif "ws-opts" in node:
        raise CatalogError("unexpected Trojan WebSocket settings")
    secret = quote(text_field(node, "password"), safe="")
    return f"trojan://{secret}@{address}?{urlencode(params, quote_via=quote)}#{label}"


def write_multi(payload):
    previous = json.loads(CATALOG.read_bytes()) if CATALOG.exists() else None
    if previous and (previous["date"] > payload["date"]
                     or (previous["date"] == payload["date"] and previous.get("version") == "3.1")):
        return
    published = []
    for item in payload["nodes"]:
        try:
            uri = item["export_uri"]
            if uri:
                parsed = urlsplit(uri)
                if parsed.scheme != "vless" or not parsed.hostname or not parsed.username or any(
                    key.lower().startswith("ech") for key in parse_qs(parsed.query, keep_blank_values=True)
                ):
                    continue
            else:
                uri = share_uri(item["node"])
        except (CatalogError, KeyError, ValueError, TypeError, AttributeError):
            continue
        published.append({"uri": uri, "category": item["class"], "provider": item["provider"],
                          "sources": item["sources"]})
    if not published:
        raise CatalogError("no selected profile could be exported")
    atomic_write(CATALOG, json.dumps({**payload, "version": "3.1", "nodes": published},
                                     ensure_ascii=False).encode() + b"\n")


def reality_uri(node, address, label):
    if (node["tls"] is not True or node.get("network", "tcp") != "tcp"
            or node.get("encryption", "none") not in ("", "none")):
        raise CatalogError("only TCP with standard VLESS encryption can be exported for REALITY")
    options = node["reality-opts"]
    if not isinstance(options, dict) or options.keys() - {"public-key", "short-id", "support-x25519mlkem768"}:
        raise CatalogError("unsupported REALITY options")
    public_key = text_field(options, "public-key")
    if not re.fullmatch(r"[A-Za-z0-9_-]{43}", public_key):
        raise CatalogError("invalid REALITY public key")
    if type(options.get("support-x25519mlkem768", False)) is not bool:
        raise CatalogError("invalid REALITY hybrid key exchange option")
    short_id = options.get("short-id")
    if short_id not in (None, "") and (not isinstance(short_id, str)
                                      or not re.fullmatch(r"(?:[a-fA-F0-9]{2}){1,8}", short_id)):
        raise CatalogError("invalid REALITY short ID")
    flow = node.get("flow", "")
    if flow not in ("", "xtls-rprx-vision"):
        raise CatalogError("unsupported VLESS REALITY flow")
    user = str(UUID(text_field(node, "uuid")))
    query = {
        "encryption": "none", "security": "reality", "type": "tcp",
        "sni": text_field(node, "servername"), "fp": text_field(node, "client-fingerprint"),
        "pbk": public_key,
    }
    if short_id:
        query["sid"] = short_id
    if flow:
        query["flow"] = flow
    # Xray negotiates the hybrid key exchange itself.
    return f"vless://{user}@{address}?{urlencode(query, quote_via=quote)}#{label}"


def build_catalog(config, seed, *, publish_latest=False):
    if seed and CATALOG.exists():
        raise CatalogError("initial catalog already exists")
    meta = dict(line.split("=", 1) for line in (STATE / "speed-cache.meta").read_text().splitlines())
    run_kinds = ("nightly", "force") if seed or publish_latest else ("nightly",)
    legacy = seed and meta["version"] == "3.0" and meta["refresh"] == "ok"
    current = meta["version"] in ("3.0.1", "3.0.2", "3.0.3") and meta["refresh"] in ("vpn", "direct", "cached")
    if not (legacy or current) or meta["run_kind"] not in run_kinds:
        raise CatalogError("a completed full optimization is required")
    epoch = int(meta["epoch"])
    started = 1 if legacy else int(meta["started_epoch"])
    previous = None
    if CATALOG.exists():
        previous = json.loads(CATALOG.read_bytes())
        if (previous["epoch"] > epoch or previous["date"] > meta["date"]
                or (not publish_latest and previous["date"] == meta["date"])):
            return

    results = {}
    for line in (STATE / "speed-cache.tsv").read_text().splitlines():
        identifier, delay, speed, category, checked_at, _selected = line.split("\t")
        if category not in CLASSES:
            continue
        name = server_name(identifier)
        delay_ms, speed_mbit_s, measured = int(delay), float(speed), int(checked_at)
        if (name in results or not math.isfinite(speed_mbit_s) or speed_mbit_s < 0
                or (speed_mbit_s == 0 and category != "SLOW") or delay_ms < 0
                or not 0 < started <= measured <= epoch):
            raise CatalogError("invalid or duplicate benchmark result")
        results[name] = {
            "category": category, "speed_mbit_s": speed_mbit_s, "delay_ms": delay_ms,
            "checked_at": measured,
        }
    counts = Counter(item["category"] for item in results.values())
    if not results or any(counts[k] != int(meta.get(k.lower(), "0")) for k in CLASSES):
        raise CatalogError("benchmark cache no longer matches the completed run")

    source = PROVIDERS / (config["PROVIDER"] + ".yaml")
    if publish_latest and int(source.stat().st_mtime) > min(row["checked_at"] for row in results.values()):
        raise CatalogError("provider cache was updated after the benchmark")
    raw = subprocess.run(
        ["/opt/sbin/yq", "-o=json", ".proxies", str(source)],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True, timeout=15,
    )
    proxies = json.loads(raw.stdout)
    matched = {}
    for node in proxies:
        name = node["name"]
        if name in results:
            if name in matched:
                raise CatalogError("selected node name occurs twice in provider cache")
            matched[name] = node
    if results.keys() != matched.keys():
        raise CatalogError("selected nodes are missing from provider cache")

    entries = []
    for name, data in results.items():
        node = matched[name]
        try:
            uri = share_uri(node)
        except (CatalogError, KeyError, ValueError, TypeError, AttributeError):
            raise CatalogError("selected node cannot be encoded without loss") from None
        entries.append({**data, "config": node, "uri": uri})
    catalog = {
        "date": meta["date"], "epoch": epoch, "run_kind": meta["run_kind"],
        "nodes": entries,
    }
    if catalog == previous:
        return
    atomic_write(CATALOG, json.dumps(catalog, ensure_ascii=False, allow_nan=False).encode() + b"\n")
    print(f"CATALOG: published data for {len(entries)} nodes")


def subscription_body():
    catalog = json.loads(CATALOG.read_bytes())
    # Throne decodes HTTP bodies in strict Base64 mode without trimming.
    return base64.b64encode("\n".join(node["uri"] for node in catalog["nodes"]).encode())


def serve(token):
    if not re.fullmatch(r"[0-9a-f]{64}", token):
        raise CatalogError("configure a 32-byte hexadecimal access token")
    expected = ("/feed/" + token).encode()

    class Handler(BaseHTTPRequestHandler):
        timeout = 5

        def log_message(self, *_):
            pass

        def do_GET(self):
            if not secrets.compare_digest(self.path.encode(), expected):
                self.send_error(404)
                return
            try:
                body = subscription_body()
            except (OSError, ValueError, KeyError, TypeError):
                self.send_error(503)
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Cache-Control", "private, no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    with HTTPServer(("127.0.0.1", 18744), Handler) as listener:
        listener.serve_forever()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("update", "seed", "publish-latest", "export", "serve", "write-multi"))
    command = parser.parse_args().command
    try:
        if command == "export":
            if sys.stdout.isatty():
                raise CatalogError("redirect subscription output to a protected destination")
            sys.stdout.buffer.write(subscription_body())
            return 0

        config = load_config()
        if command == "serve":
            serve(config.get("CATALOG_ACCESS_TOKEN", ""))
            return 0

        enabled = config.get("CATALOG_ENABLED", "0")
        if enabled == "0":
            return 0
        if enabled != "1":
            raise CatalogError("CATALOG_ENABLED must be 0 or 1")
        if command == "write-multi":
            write_multi(json.load(sys.stdin))
            return 0
        with ExitStack() as stack:
            if command in ("seed", "publish-latest"):
                for lock in LOCKS:
                    lock.mkdir()
                    stack.callback(lock.rmdir)
            build_catalog(config, seed=command == "seed", publish_latest=command == "publish-latest")
    except CatalogError as error:
        print(f"CATALOG: {error}", file=sys.stderr)
        return 1
    except (OSError, subprocess.SubprocessError, ValueError, TypeError, KeyError, AttributeError):
        print("CATALOG: cannot read, validate or write subscription data", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
