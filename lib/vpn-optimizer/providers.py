"""Independent Relay feeds and identities for native Mihomo file providers."""
import base64
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile
from urllib.parse import parse_qs, unquote, urlsplit, urlunsplit
from uuid import UUID

from common import valid_tag
from mihomo import atomic_write
from subscription import MAX_SIZE, YQ, run, validate_url, validated_payload, enable_xeovo_reality

STATE = Path("/opt/var/lib/vpn-optimizer")
MANIFEST = Path("/opt/etc/vpn-optimizer-sources.json")
RUNTIME = Path("/opt/etc/mihomo/providers")
SOURCE_DIR = STATE / "sources"
IO_ERRORS = (OSError, ValueError, TypeError, KeyError, RuntimeError, subprocess.SubprocessError)
TOKEN = re.compile(r"^[a-z][a-z0-9-]{0,39}$")
PROTOCOLS = {"ss", "ssr", "vmess", "vless", "trojan", "hysteria", "hysteria2",
             "tuic", "anytls", "socks5", "http", "snell", "mieru", "ssh", "wireguard"}


def load_json(path, default):
    try:
        return json.loads(path.read_bytes())
    except FileNotFoundError:
        return default


def save_json(path, data):
    atomic_write(path, (json.dumps(data, ensure_ascii=False, allow_nan=False) + "\n").encode())


def relay_url(url):
    validate_url(url)
    parsed = urlsplit(url)
    if (parsed.netloc != "script.google.com"
            or not re.fullmatch(r"/macros/s/[A-Za-z0-9_-]+/exec", parsed.path)):
        raise ValueError("Expected a Google Apps Script Relay deployment URL")
    return url


def sources(path=None):
    path = MANIFEST if path is None else path
    info = path.lstat()
    if path.is_symlink() or not path.is_file() or info.st_uid != 0 or info.st_mode & 0o077:
        raise ValueError("Source manifest must be a private root-owned file")
    entries = load_json(path, [])
    if not isinstance(entries, list) or not entries:
        raise ValueError("No provider sources")
    ids, prefixes = set(), set()
    for spec in entries:
        key, provider, prefix = spec["id"], spec["provider"], spec["prefix"]
        if (not TOKEN.fullmatch(key) or not valid_tag(provider) or not valid_tag(prefix)
                or key in ids or prefix in prefixes
                or spec["format"] not in ("yaml", "vless-uri")
                or type(spec.get("xeovo_reality", False)) is not bool):
            raise ValueError("Invalid provider source")
        relay_url(spec["url"])
        ids.add(key)
        prefixes.add(prefix)
    return entries


def provider_tag(spec):
    return "optimizer-" + spec["id"]


def cache_path(spec):
    return SOURCE_DIR / (spec["id"] + ".json")


def runtime_path(spec):
    return RUNTIME / (provider_tag(spec) + ".yaml")


def content_hash(data):
    serialized = json.dumps(data, ensure_ascii=False, sort_keys=True,
                            separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(serialized.encode()).hexdigest()


def node_identity(node):
    fields = {k: v for k, v in node.items() if k not in ("name",)}
    fields["server"] = fields["server"].rstrip(".").lower()
    fields["port"] = int(fields["port"])
    if type(node["port"]) is bool or not 1 <= fields["port"] <= 65535 or not fields["server"]:
        raise ValueError("Invalid endpoint")
    for key in ("servername", "sni"):
        if key in fields:
            fields[key] = fields[key].lower()
    if fields.get("type") == "hysteria2" and fields.get("servername") == fields.get("sni"):
        fields.pop("servername", None)
    if fields.get("network") in ("", "tcp", None):
        fields.pop("network", None)
    if fields.get("network") == "ws":
        ws = dict(fields["ws-opts"])
        headers = {key.lower(): value for key, value in ws.get("headers", {}).items()}
        if headers:
            ws["headers"] = headers
        else:
            ws.pop("headers", None)
        fields["ws-opts"] = ws
    reality = fields.get("reality-opts")
    if isinstance(reality, dict):
        reality = dict(reality)
        reality["short-id"] = str(reality.get("short-id", "") or "").lower()
        if reality.get("support-x25519mlkem768") is False:
            del reality["support-x25519mlkem768"]
        fields["reality-opts"] = reality
    if fields.get("type") == "vless":
        fields["uuid"] = str(UUID(fields["uuid"]))
        if fields.get("encryption") in (None, "", "none"):
            fields.pop("encryption", None)
        if fields.get("flow") == "":
            fields.pop("flow")
    if fields.get("skip-cert-verify") is False:
        fields.pop("skip-cert-verify")
    anchor = [fields[k] for k in ("type", "server", "port")]
    anchor += [fields.get("uuid"), fields.get("password")]
    return content_hash(fields), content_hash(anchor)


def vless_identity(uri):
    """Read connection identity only. The unmodified URI parameters go to Mihomo."""
    parsed = urlsplit(uri)
    query = parse_qs(parsed.query, keep_blank_values=True, strict_parsing=True)
    if (parsed.scheme != "vless" or parsed.password is not None or not parsed.hostname
            or not parsed.port or not parsed.username or any(len(v) != 1 for v in query.values())):
        raise ValueError("Invalid VLESS URI")
    settings = {k: values[0] for k, values in query.items()}
    network = settings.get("type", "tcp").lower()
    security = settings.get("security", "none").lower()
    if (network not in ("tcp", "ws", "xhttp") or security not in ("tls", "reality", "none")
            or settings.get("headerType", "none") not in ("none", "")
            or any(k.lower().startswith("ech") for k in settings)
            or settings.get("packetEncoding", "") not in ("", "xudp", "none", "packet")):
        raise ValueError("Unsupported VLESS URI")
    allowed = {"type", "security", "encryption", "flow", "fp", "sni", "alpn", "pcs",
               "headerType", "packetEncoding", "pbk", "sid", "support-x25519mlkem768"}
    allowed |= {"ws": {"path", "host", "ed", "eh"}, "xhttp": {"path", "host", "mode", "extra"},
                "tcp": set()}[network]
    if settings.keys() - allowed:
        raise ValueError("Unsupported VLESS parameters")
    fields = {"type": "vless", "server": parsed.hostname, "port": parsed.port,
              "uuid": unquote(parsed.username), "network": network, "udp": True}
    if security != "none":
        fields["tls"] = True
        fields["client-fingerprint"] = settings.get("fp") or "chrome"
    if settings.get("alpn"):
        fields["alpn"] = settings["alpn"].split(",")
    for src, dest in (("sni", "servername"), ("pcs", "fingerprint"),
                      ("flow", "flow"), ("encryption", "encryption")):
        if settings.get(src):
            fields[dest] = settings[src].lower() if src == "flow" else settings[src]
    if settings.get("packetEncoding") == "none":
        fields["packet-encoding"] = "none"
    elif settings.get("packetEncoding") == "packet":
        fields["packet-addr"] = True
    if security == "reality" or settings.get("pbk"):
        pk = settings.get("pbk", "")
        if not re.fullmatch(r"[A-Za-z0-9_-]{43}", pk):
            raise ValueError("Invalid REALITY key")
        fields["reality-opts"] = {"public-key": pk, "short-id": settings.get("sid", "")}
        if settings.get("support-x25519mlkem768", "").lower() in ("true", "1", "t"):
            fields["reality-opts"]["support-x25519mlkem768"] = True
    if network == "ws":
        ws = {"path": settings.get("path", "")}
        if settings.get("host"):
            ws["headers"] = {"Host": settings["host"]}
        if settings.get("ed"):
            ws["max-early-data"] = int(settings["ed"])
            ws["early-data-header-name"] = "Sec-WebSocket-Protocol"
        if settings.get("eh"):
            ws["early-data-header-name"] = settings["eh"]
        fields["ws-opts"] = ws
    if network == "xhttp":
        options = {k: settings[k] for k in ("host", "path", "mode") if settings.get(k)}
        if settings.get("extra"):
            options["extra"] = json.loads(settings["extra"])
            if not isinstance(options["extra"], dict):
                raise ValueError("Invalid XHTTP extra data")
        fields["xhttp-opts"] = options
    return node_identity(fields)


def download(spec):
    url = relay_url(spec["url"])
    with tempfile.TemporaryDirectory(prefix="vpn-relay.") as directory:
        response = Path(directory) / "response"
        for _ in range(4):
            status = run(["/opt/bin/curl", "-q", "-K", "-", "--noproxy", "*", "--proto", "=https",
                          "--connect-timeout", "8", "--max-time", "15", "--fail", "--silent",
                          "--max-filesize", str(MAX_SIZE), "--output", str(response), "--write-out",
                          "%{http_code}\n%{redirect_url}"], ("url = " + json.dumps(url) + "\n").encode(),
                         timeout=18)
            code, _, redirected = status.decode().partition("\n")
            if code == "200" and response.stat().st_size <= MAX_SIZE:
                return response.read_bytes()
            validate_url(redirected)
            if urlsplit(redirected).netloc not in ("script.google.com", "script.googleusercontent.com"):
                break
            url = redirected
    raise ValueError("Invalid Relay response")


def parse_feed(spec, raw):
    records = []
    if spec["format"] == "yaml":
        entries = json.loads(run([YQ, "-o=json", ".proxies", "-"], raw))
        if not isinstance(entries, list) or not entries:
            raise ValueError("Expected a nonempty proxy list")
        if any(not isinstance(node, dict) or not isinstance(node.get("name"), str)
               or not node["name"].strip() for node in entries):
            raise ValueError("Invalid proxy list")
        if spec.get("xeovo_reality"):
            enable_xeovo_reality(entries)
        for node in entries:
            if node.get("type") not in PROTOCOLS or node.get("dialer-proxy") or node.get("ech-opts"):
                continue
            identity, anchor = node_identity(node)
            records.append({"id": identity, "anchor": anchor, "label": node["name"],
                            "protocol": node["type"], "node": node})
        if records:
            with tempfile.TemporaryDirectory(prefix="vpn-yaml.") as directory:
                static = [{**row["node"], "name": row["id"]} for row in unique(records)]
                validated_payload(static, Path(directory) / "validate.yaml", spec["url"])
    else:
        encoded = b"".join(raw.split())
        entries = base64.b64decode(encoded + b"=" * (-len(encoded) % 4),
                                   altchars=b"-_", validate=True).decode().splitlines()
        entries = [line.strip() for line in entries if line.strip()]
        for line in entries:
            try:
                identity, anchor = vless_identity(line)
            except (ValueError, TypeError, KeyError):
                continue
            records.append({"id": identity, "anchor": anchor, "protocol": "vless",
                            "label": unquote(urlsplit(line).fragment), "uri": line})
    if not records or spec["url"].encode() in raw:
        raise ValueError("Relay response contains no compatible profiles")
    return {"records": records, "total": len(entries), "incompatible": len(entries) - len(records),
            "raw": base64.b64encode(raw).decode()}


def unique(records):
    by_id = {}
    for row in records:
        by_id.setdefault(row["id"], row)
    return list(by_id.values())


def local_name(spec, identity):
    return "[" + spec["prefix"] + "] " + identity


def render(spec, records):
    if spec["format"] == "yaml":
        return (json.dumps({"proxies": [{**row["node"], "name": row["id"]} for row in records]},
                           ensure_ascii=False, allow_nan=False) + "\n").encode()
    lines = [urlunsplit(urlsplit(row["uri"])._replace(fragment=row["id"])) for row in records]
    return ("\n".join(lines) + "\n").encode() if lines else b"proxies: []\n"


def inventory(specs, caches):
    profiles = defaultdict(list)
    for spec in specs:
        cache = caches.get(spec["id"], {})
        for row in unique(cache.get("records", [])):
            profiles[row["id"]].append({**row, "source": spec["id"], "provider": spec["provider"],
                                        "name": local_name(spec, row["id"])})
    return dict(profiles)
