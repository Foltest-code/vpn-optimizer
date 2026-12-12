"""Independent HTTPS feeds and identities for native Mihomo file providers."""
import base64
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile
from urllib.parse import parse_qs, parse_qsl, unquote, urlencode, urlsplit, urlunsplit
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
RELAY_HOSTS = ("script.google.com", "script.googleusercontent.com")
URI_ALIASES = {"hy2": "hysteria2", "hy2+realm": "hysteria2", "hysteria2+realm": "hysteria2",
               "socks": "socks5", "socks5h": "socks5", "https": "http"}
URI_SCHEMES = {"vless", "vmess", "trojan", "ss", "ssr", "hysteria", "hysteria2", "tuic",
               "anytls", "socks5", "http", *URI_ALIASES}
MLKEM_SUFFIX = "-mlkem"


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


def source_url(url):
    validate_url(url)
    if urlsplit(url).hostname in RELAY_HOSTS:
        return relay_url(url)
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
                or spec["format"] not in ("yaml", "vless-uri", "base64-uri")
                or type(spec.get("xeovo_reality", False)) is not bool):
            raise ValueError("Invalid provider source")
        source_url(spec["url"])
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


def decode_base64(encoded):
    return base64.b64decode(encoded + b"=" * (-len(encoded) % 4),
                            altchars=b"-_", validate=True)


def uri_frame(line):
    """Read the name and return a renderer that only replaces that name."""
    scheme, separator, body = line.partition("://")
    if not separator or not body or scheme not in URI_SCHEMES:
        raise ValueError("Unsupported proxy URI")
    if scheme == "vmess" and "@" not in body:
        fields = json.loads(decode_base64(body.encode()))
        if not isinstance(fields, dict) or not all(key in fields for key in ("add", "port", "id")):
            raise ValueError("Invalid VMess payload")
        label = fields.pop("ps", "")
        if not isinstance(label, str):
            raise ValueError("Invalid VMess name")
        def rename(name):
            data = json.dumps({**fields, "ps": name}, ensure_ascii=False, separators=(",", ":"))
            return "vmess://" + base64.b64encode(data.encode()).decode()
        anchor = [scheme, fields["add"], str(fields["port"]), fields["id"]]
        return label, rename, fields, anchor
    if scheme == "ssr":
        endpoint, separator, query = decode_base64(body.encode()).decode().partition("/?")
        if not separator or len(endpoint.split(":")) != 6:
            raise ValueError("Invalid ShadowsocksR payload")
        options = dict(parse_qsl(query, keep_blank_values=True))
        label = decode_base64(options.pop("remarks", "").encode()).decode()
        def rename(name):
            remarks = base64.urlsafe_b64encode(name.encode()).decode().rstrip("=")
            value = endpoint + "/?" + urlencode({**options, "remarks": remarks})
            return "ssr://" + base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")
        return label, rename, [endpoint, options], [scheme, endpoint]
    link = urlsplit(line)
    if not link.hostname or (scheme not in ("ss", "hy2", "hy2+realm", "hysteria2",
                                            "hysteria2+realm") and not link.port):
        raise ValueError("Proxy URI has no endpoint")
    params = parse_qsl(link.query, keep_blank_values=True)
    if any(key.lower().startswith("ech") for key, _ in params):
        raise ValueError("Unsupported ECH options")
    def rename(name):
        return urlunsplit(link._replace(fragment=name))
    anchor = [scheme, link.netloc]
    return unquote(link.fragment), rename, [*anchor, link.path, sorted(params)], anchor


def uri_record(spec, line):
    label, _, settings, endpoint = uri_frame(line)
    scheme = line.partition("://")[0]
    mlkem = False
    if scheme == "vless":
        identity, anchor = vless_identity(line)
        query = parse_qs(urlsplit(line).query, keep_blank_values=True)
        if query.get("security", [""])[0].lower() == "reality":
            option = query.get("support-x25519mlkem768", [""])[0].lower()
            mlkem = option in ("true", "1", "t") or (not option and spec.get("xeovo_reality", False))
            if mlkem and not option:
                # Use the same identity as an explicitly enabled REALITY link.
                link = urlsplit(line)
                enabled = urlunsplit(link._replace(query=link.query + "&support-x25519mlkem768=true"))
                identity, anchor = vless_identity(enabled)
    else:
        identity, anchor = content_hash([scheme, settings]), content_hash(endpoint)
    return {"id": identity, "anchor": anchor, "label": label, "uri": line,
            "protocol": URI_ALIASES.get(scheme, scheme), "mlkem": mlkem}


def provider_override(spec):
    override = {"additional-prefix": "[" + spec["prefix"] + "] "}
    if spec["format"] == "base64-uri":
        # Mihomo's URI importer preserves REALITY but does not read the ML-KEM option.
        override["override-expr"] = [
            '(select(.type == "vless" and (.name | test("-mlkem$"))) | ."reality-opts"."support-x25519mlkem768") = true',
            '.name |= sub("-mlkem$", "")',
        ]
    return override


class RefreshError(ValueError):
    """Only fixed messages and numeric diagnostics may leave the refresh path."""

    def __init__(self, stage, reason, *, curl=None, http=None, code=None, profiles=None):
        self.profiles = profiles
        codes = [item for item in (f"curl {curl}" if curl is not None else None,
                                   f"HTTP {http}" if http else None, code) if item]
        super().__init__(f"{stage}: {reason}" + (" (" + ", ".join(codes) + ")" if codes else ""))


CURL_ERRORS = {
    5: "ошибка DNS прокси", 6: "ошибка DNS", 7: "не удалось установить соединение",
    18: "неполный ответ", 22: "HTTP-ошибка", 23: "не удалось записать ответ",
    28: "истекло время ожидания", 35: "ошибка TLS", 47: "превышен лимит редиректов",
    51: "ошибка проверки сертификата", 52: "пустой ответ сервера",
    55: "ошибка отправки данных", 56: "ошибка получения данных",
    58: "ошибка клиентского сертификата", 59: "ошибка настройки шифров TLS",
    60: "ошибка проверки сертификата", 63: "ответ превышает лимит размера",
    77: "ошибка чтения корневых сертификатов", 80: "ошибка завершения TLS",
    83: "ошибка проверки издателя сертификата", 90: "несовпадение ключа сертификата",
    91: "ошибка проверки статуса сертификата",
}


def download(spec):
    url = source_url(spec["url"])
    relay = urlsplit(url).hostname == RELAY_HOSTS[0]
    with tempfile.TemporaryDirectory(prefix="vpn-source.") as directory:
        response = Path(directory) / "response"
        for hop in range(4):
            try:
                result = subprocess.run(
                    ["/opt/bin/curl", "-q", "-K", "-", "--globoff", "--noproxy", "*",
                     "--proto", "=https", "--connect-timeout", "8", "--max-time", "15",
                     "--fail", "--silent", "--max-filesize", str(MAX_SIZE), "--output",
                     str(response), "--write-out", "%{http_code}\n%{redirect_url}"],
                    input=("url = " + json.dumps(url) + "\n").encode(),
                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=18)
            except subprocess.TimeoutExpired:
                raise RefreshError("загрузка", "превышен лимит времени процесса", code="TimeoutExpired") from None
            except OSError as error:
                raise RefreshError("загрузка", "не удалось запустить curl", code=type(error).__name__) from None
            status, _, redirect = result.stdout.partition(b"\n")
            http = int(status) if re.fullmatch(rb"[1-5][0-9][0-9]", status) else None
            if result.returncode:
                raise RefreshError("загрузка", CURL_ERRORS.get(result.returncode, "ошибка передачи"),
                                   curl=result.returncode, http=http)
            if http == 200:
                try:
                    if response.stat().st_size <= MAX_SIZE:
                        return response.read_bytes()
                except OSError as error:
                    raise RefreshError("загрузка", "не удалось прочитать ответ",
                                       curl=0, http=http, code=type(error).__name__) from None
                raise RefreshError("загрузка", "ответ превышает лимит размера", curl=0, http=http)
            if http not in (301, 302, 303, 307, 308):
                raise RefreshError("загрузка", "ожидался HTTP 200", curl=0, http=http)
            if hop == 3:
                raise RefreshError("редирект", "превышен лимит переходов", curl=0, http=http)
            try:
                redirected = redirect.decode("ascii")
                validate_url(redirected)
            except ValueError:
                raise RefreshError("редирект", "некорректный адрес перенаправления", curl=0, http=http) from None
            if relay and urlsplit(redirected).netloc not in RELAY_HOSTS:
                raise RefreshError("редирект", "сторонний домен в ответе Google Relay", curl=0, http=http)
            url = redirected


def disable_cdn_ech(line):
    """Keep the original URI encoding except for the verified CDN's ECH parameter."""
    parsed = urlsplit(line)
    query = parse_qs(parsed.query, keep_blank_values=True, strict_parsing=True)
    ech = [key for key in query if key.lower().startswith("ech")]
    if not ech:
        return line
    if (parsed.scheme != "vless" or ech != ["ech"] or len(query["ech"]) != 1
            or query.get("security") != ["tls"] or query.get("type") != ["ws"]
            or not query.get("host", [""])[0] or query.get("host") != query.get("sni")
            or query["sni"][0].lower() == parsed.hostname
            or not query.get("path", [""])[0].startswith("/")
            or query.keys() & {"pbk", "sid", "flow", "support-x25519mlkem768"}):
        raise ValueError("Unsupported ECH options")
    fields = [field for field in parsed.query.split("&") if unquote(field.partition("=")[0]) != "ech"]
    return urlunsplit(parsed._replace(query="&".join(fields)))


def parse_feed(spec, raw, *, allow_ech_fallback=False):
    records = []
    if spec["format"] == "yaml":
        try:
            entries = json.loads(run([YQ, "-o=json", ".proxies", "-"], raw))
        except subprocess.CalledProcessError as error:
            raise RefreshError("разбор", "некорректный YAML", curl=0, http=200,
                               code=f"yq {error.returncode}") from None
        if not isinstance(entries, list) or not entries:
            raise RefreshError("проверка содержимого", "нет списка профилей", curl=0, http=200, profiles=0)
        if any(not isinstance(node, dict) or not isinstance(node.get("name"), str)
               or not node["name"].strip() for node in entries):
            raise RefreshError("проверка содержимого", "некорректный список профилей", curl=0, http=200,
                               profiles=len(entries))
        if spec.get("xeovo_reality"):
            enable_xeovo_reality(entries)
        for node in entries:
            if node.get("type") not in PROTOCOLS or node.get("dialer-proxy") or node.get("ech-opts"):
                continue
            try:
                identity, anchor = node_identity(node)
            except IO_ERRORS as error:
                raise RefreshError("проверка содержимого", "некорректные параметры профиля",
                                   curl=0, http=200, code=type(error).__name__, profiles=len(entries)) from None
            records.append({"id": identity, "anchor": anchor, "label": node["name"],
                            "protocol": node["type"], "node": node})
        if records:
            with tempfile.TemporaryDirectory(prefix="vpn-yaml.") as directory:
                static = [{**row["node"], "name": row["id"]} for row in unique(records)]
                try:
                    validated_payload(static, Path(directory) / "validate.yaml", spec["url"])
                except subprocess.CalledProcessError as error:
                    raise RefreshError("проверка содержимого", "Mihomo отклонил профили",
                                       curl=0, http=200, code=f"mihomo {error.returncode}", profiles=len(entries)) from None
                except IO_ERRORS as error:
                    raise RefreshError("проверка содержимого", "не удалось проверить профили",
                                       curl=0, http=200, code=type(error).__name__, profiles=len(entries)) from None
    else:
        encoded = b"".join(raw.split())
        decoded = decode_base64(encoded)
        if spec["url"].encode() in decoded:
            raise ValueError("Subscription URL occurs in proxy data")
        entries = decoded.decode().splitlines()
        entries = [line.strip() for line in entries if line.strip()]
        for line in entries:
            try:
                if spec["format"] == "base64-uri":
                    records.append(uri_record(spec, line))
                    continue
                if allow_ech_fallback:
                    line = disable_cdn_ech(line)
                identity, anchor = vless_identity(line)
            except (ValueError, TypeError, KeyError):
                continue
            records.append({"id": identity, "anchor": anchor, "protocol": "vless",
                            "label": unquote(urlsplit(line).fragment), "uri": line})
    if not records or spec["url"].encode() in raw:
        raise RefreshError("проверка содержимого", "нет допустимых профилей", curl=0, http=200, profiles=len(entries))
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
    if spec["format"] == "base64-uri":
        lines = [uri_frame(row["uri"])[1](row["id"] + (MLKEM_SUFFIX if row["mlkem"] else ""))
                 for row in records]
    else:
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
