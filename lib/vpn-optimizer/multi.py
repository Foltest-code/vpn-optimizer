"""VPN Optimizer multi-provider scheduling, benchmarking and recovery."""
from collections import Counter
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from contextlib import ExitStack, contextmanager
import csv
from datetime import datetime, timedelta, timezone
import fcntl
import io
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
from tempfile import NamedTemporaryFile
from threading import Event
import time
from urllib.parse import parse_qs, unquote, urlsplit

from common import load_config
from mihomo import Mihomo, atomic_write, excluded_names, server_id, server_name
from providers import (STATE, SOURCE_DIR, IO_ERRORS, MLKEM_SUFFIX, RefreshError, cache_path, content_hash,
                       download, inventory,
                       load_json, local_name, parse_feed, provider_tag, render, runtime_path,
                       save_json, sources, unique, uri_frame)
from versions import VERSION, check_versions

TRACE = "https://chatgpt.com/cdn-cgi/trace"
SPEED = "https://speed.cloudflare.com/__down?bytes=5242880"
DEEP = "https://speed.cloudflare.com/__down?bytes=65536"
HISTORY = STATE / "multi-state.json"
MEMBERS = STATE / "multi-members.json"
STATS = STATE / "provider-stats.csv"
LOG = Path("/opt/var/log/vpn-watchdog.log")
BOT = Path("/opt/etc/telegram-vpn-bot/bot.py")
LOCKS = Path("/tmp/vpn-optimize.lock"), Path("/tmp/vpn-watchdog.lock")
HOUR = 3600
RESERVES = 3
SPEED_LIMIT = 12
SPEED_BYTES = 5242880
MSK = timezone(timedelta(hours=3))
DAY_SEARCH_LIMIT = 32
WORKERS = 4
CLASSES = ("GOOD", "RESERVE", "SLOW", "UNMEASURED")
STATS_HEADER = ("timestamp", "provider", "source", "refresh_result", "subscription",
                "received", "duplicates", "incompatible", "unique_compatible", "checked",
                "working", "failed", "unchecked", *CLASSES)
EXPERIMENT_FIELDS = (
    "record_type", "cycle_id", "profile_name", "profile_id", "endpoint_id", "country",
    "protocol", "transport", "security", "cdn_iran", "mlkem768", "profile_status",
    "probe", "trace_result", "trace_ms", "resource", "http_status", "curl_exit",
    "bytes_received", "bytes_expected", "connect_s", "tls_s", "ttfb_s", "total_s",
    "mbps", "transfer", "speed_category", "error", "event", "duration_s", "payload_bytes",
    "mihomo_rx_bytes", "mihomo_tx_bytes", "wan_rx_bytes", "wan_tx_bytes", "peak_rss_kib",
    "min_available_kib", "cpu_seconds", "cpu_avg_pct",
)
NIGHT_FIELDS = (
    "speed_limit", "speed_selected", "speed_attempted", "speed_measured", "speed_queue",
    "speed_error", "rank", "role", "previous_provider", "previous_profile_name",
    "previous_profile_id", "switch_initiator", "switch_reason", "switch_result",
)
HISTORY_HEADER = STATS_HEADER + EXPERIMENT_FIELDS + NIGHT_FIELDS


class Busy(Exception):
    pass


@contextmanager
def lock(path, wait=0):
    until = time.monotonic() + wait
    while True:
        try:
            path.mkdir()
            break
        except FileExistsError:
            if time.monotonic() >= until:
                raise Busy() from None
            time.sleep(1)
    try:
        yield
    finally:
        path.rmdir()


def log(message):
    with LOG.open("a") as stream:
        print(f"{datetime.now().astimezone().isoformat(timespec='seconds')} MULTI: {message}", file=stream)


def notify(*arguments, retained=False, details="", report=None):
    if not os.access(BOT, os.X_OK):
        return
    try:
        result = subprocess.run([str(BOT), *arguments],
                                env={**os.environ, "VPN_OPTIMIZER_CATALOG_RETAINED": str(int(retained)),
                                     "VPN_OPTIMIZER_NIGHT_DETAILS": details,
                                     "VPN_OPTIMIZER_NIGHT_REPORT": json.dumps(report or {}, ensure_ascii=False)},
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=95)
        if result.returncode:
            log("Telegram notification failed")
    except (OSError, subprocess.TimeoutExpired):
        log("Telegram notification failed")


def cache_status(last_success, attempt, cached):
    if last_success:
        last_time = datetime.fromtimestamp(last_success).astimezone().isoformat(sep=" ", timespec="seconds")
    else:
        last_time = "неизвестно"
    if not cached:
        age = "отсутствует"
    elif not last_success or last_success > attempt:
        age = "неизвестен"
    else:
        minutes = (attempt - last_success) // 60
        days, minutes = divmod(minutes, 24 * 60)
        hours, minutes = divmod(minutes, 60)
        age = f"{days} д {hours} ч {minutes} мин" if days else f"{hours} ч {minutes} мин"
    return f"Последнее успешное обновление: {last_time}. Возраст кеша: {age}."


def test_slots(config):
    url = urlsplit(config["TEST_PROXY_URL"])
    host = "[::1]" if url.hostname == "::1" else url.hostname
    if url.port + 100 + WORKERS - 1 > 65535:
        raise ValueError("TEST proxy port leaves no space for worker listeners")
    return [(config["TEST_SELECTOR"], config["TEST_PROXY_URL"])] + [
        (f'{config["TEST_SELECTOR"]}-OPT-{index}', f"http://{host}:{url.port + 100 + index}")
        for index in range(1, WORKERS)
    ]


def parse_trace(body):
    if len(body) > 4096:
        return False
    try:
        fields = {}
        for line in body.decode("ascii").splitlines():
            key, value = line.split("=", 1)
            if not re.fullmatch(r"[a-z][a-z0-9_-]*", key) or key in fields or not value:
                return False
            fields[key] = value
        address = fields["ip"]
        if "%" in address:
            return False
        ipaddress.ip_address(address)
        return fields.get("h") == "chatgpt.com" and re.fullmatch(r"[A-Z]{2}", fields["loc"]) is not None
    except (ValueError, KeyError):
        return False


def curl(proxy, url, output, fmt, limit, *, max_size=None):
    cmd = ["/opt/bin/curl", "-q", "--proxy", proxy, "--noproxy", "", "--proto", "=https",
           "--connect-timeout", "4", "--max-time", str(limit), "--silent",
           "--output", output, "--write-out", fmt]
    if max_size:
        cmd.extend(["--max-filesize", str(max_size)])
    return subprocess.run([*cmd, url], capture_output=True, timeout=limit + 3)


def trace(proxy, diagnostics=None):
    result = curl(proxy, TRACE, "-", "\n%{http_code} %{time_starttransfer}", 7, max_size=4096)
    body, _, metadata = result.stdout.rpartition(b"\n")
    if result.returncode or not metadata.startswith(b"200 ") or not parse_trace(body):
        if diagnostics is not None:
            code = metadata.split()[:1]
            if result.returncode:
                diagnostics["trace_error"] = f"trace_curl_{result.returncode}"
            elif code and re.fullmatch(rb"[1-5][0-9]{2}", code[0]) and code[0] != b"200":
                diagnostics["trace_error"] = "trace_http_" + code[0].decode()
            else:
                diagnostics["trace_error"] = "trace_invalid_response"
        return False, 0
    return True, max(1, round(float(metadata.split()[1]) * 1000))


def download_speed(proxy):
    return speed_sample(proxy)["mbps"]


def speed_sample(proxy):
    fields = ("http_status", "bytes_received", "speed_download", "total_s",
              "connect_s", "tls_s", "ttfb_s")
    fmt = " ".join("%{" + field + "}" for field in (
        "http_code", "size_download", "speed_download", "time_total",
        "time_connect", "time_appconnect", "time_starttransfer"))
    sample = {"bytes_expected": SPEED_BYTES, "mbps": None, "transfer": "failed", "resource": "CLOUDFLARE"}
    try:
        result = curl(proxy, SPEED, os.devnull, fmt, 10)
    except subprocess.TimeoutExpired:
        return {**sample, "speed_error": "process_timeout"}
    except OSError:
        return {**sample, "speed_error": "curl_unavailable"}
    rc = sample["curl_exit"] = result.returncode
    try:
        code, size, speed, *times = result.stdout.decode("ascii").split()
        if len(times) != 4 or not re.fullmatch(r"\d{3}", code):
            raise ValueError
        size, speed = int(size), float(speed) * 8 / 1_000_000
        if size < 0 or any(not re.fullmatch(r"\d+(?:\.\d+)?", value) for value in times):
            raise ValueError
    except (ValueError, UnicodeError):
        return {**sample, "speed_error": "invalid_curl_metadata"}
    sample.update(zip(fields, (code, size, speed, *times)))
    sample.pop("speed_download")
    if rc in (0, 28) and code == "200" and size > 0 and math.isfinite(speed) and speed > 0:
        sample["mbps"] = speed
    if code == "200" and size == SPEED_BYTES and rc == 0:
        sample["transfer"] = "full"
    elif code == "200" and 0 < size < SPEED_BYTES:
        sample["transfer"] = "partial"
    if rc == 28:
        sample["speed_error"] = "partial_timeout" if sample["transfer"] == "partial" else "timeout"
    elif code not in ("000", "200"):
        sample["speed_error"] = "http_error"
    elif rc:
        sample["speed_error"] = f"curl_{rc}"
    elif sample["mbps"] is None:
        sample["speed_error"] = "no_speed"
    elif sample["transfer"] != "full":
        sample["speed_error"] = "unexpected_size"
    return sample


def deep_check(proxy):
    result = curl(proxy, DEEP, os.devnull, "%{http_code} %{size_download}", 10)
    return result.returncode == 0 and result.stdout.split() == [b"200", b"65536"]


def category(speed):
    if speed is None:
        return "UNMEASURED"
    if speed >= 20:
        return "GOOD"
    return "RESERVE" if speed >= 8 else "SLOW"


def excluded_identities(names):
    return {name.rpartition(" ")[2] for name in names
            if re.fullmatch(r"[a-f0-9]{64}", name.rpartition(" ")[2])}


def manually_excluded(row, names, identities):
    return row["id"] in identities or row["name"] in names or row["label"] in names


def safe_profile_name(label, private=()):
    if (not isinstance(label, str) or len(label) > 100
            or re.search(r"://|[@?=]|[\w+/]{24,}|[a-f0-9]{8}-[a-f0-9]{4}-", label, re.I)
            or any(isinstance(value, str) and value and (value == label.strip()
                   or (len(value) > 3 and value in label)) for value in private)):
        return ""
    label = "".join(char for char in label if char.isprintable()).strip()
    return "'" + label if label.startswith(("-", "+")) else label


def profile_fields(row):
    node = row.get("node", {})
    protocol = row["protocol"]
    network = node.get("network") or {"hysteria2": "quic", "tuic": "quic", "wireguard": "udp"}.get(protocol, "tcp")
    reality = node.get("reality-opts") or {}
    security = "reality" if reality else "tls" if node.get("tls") or protocol in ("hysteria2", "tuic", "trojan") else "none"
    mlkem = reality.get("support-x25519mlkem768", False)
    host, port = node.get("server"), node.get("port")
    private = [value for key, value in (*node.items(), *reality.items())
               if re.search(r"key|password|uuid|token|auth|short-id", key)]
    if "uri" in row:
        uri = urlsplit(row["uri"])
        query = {key.lower(): values[0] for key, values in parse_qs(uri.query).items()}
        host, port = uri.hostname, uri.port
        network, security = query.get("type", network), query.get("security", security)
        mlkem = row.get("mlkem", query.get("support-x25519mlkem768", "").lower() in ("true", "1", "t"))
        private.extend((unquote(uri.username or ""), unquote(uri.password or ""), query.get("pbk"), query.get("sid")))
        if protocol == "vmess" and "@" not in row["uri"]:
            _, _, settings, _ = uri_frame(row["uri"])
            host, port = settings["add"], settings["port"]
            network, security = settings.get("net") or network, settings.get("tls") or security
            private.append(settings["id"])
        if protocol == "ssr":
            _, _, _, (_, address) = uri_frame(row["uri"])
            host, port, *_ = address.split(":")
    label = safe_profile_name(row["label"], private)
    flag = re.search(r"[\U0001f1e6-\U0001f1ff]{2}", label)
    country = "".join(chr(ord(char) - 0x1F1E6 + ord("A")) for char in flag[0]) if flag else ""
    for name, code in (("Denmark", "DK"), ("Turkey", "TR")):
        if re.search(rf"\b{name}\b", label, re.I):
            country = code
            break
    cdn = protocol == "vless" and network == "ws" and security == "tls" and re.search(r"\bCDN\s+Iran\b", label, re.I)
    endpoint = content_hash([host.lower().rstrip("."), int(port)]) if host and port else row["anchor"]
    return {"profile_name": label, "profile_id": row["id"], "endpoint_id": endpoint, "country": country,
            "protocol": protocol, "transport": network if network in (
                "tcp", "ws", "xhttp", "grpc", "http", "h2", "quic", "udp", "httpupgrade", "kcp") else "",
            "security": security if security in ("none", "tls", "reality") else "",
            "cdn_iran": int(bool(cdn)), "mlkem768": int(bool(mlkem))}


def public_profile(row):
    try:
        return profile_fields(row)
    except (ValueError, TypeError, KeyError):
        return {"profile_id": row.get("id", ""), "endpoint_id": row.get("anchor", ""), "protocol": row.get("protocol", "")}


def quality(outcome):
    return (-(outcome.get("speed") or 0), outcome.get("delay") or float("inf"))


def reserve_pool(ranked, active, provenance):
    chosen, seen = [], set(provenance.get(active, ()))
    alternatives = [item for item in ranked if item != active]
    for item in alternatives:
        owners = set(provenance.get(item, ()))
        if owners - seen:
            chosen.append(item)
            seen.update(owners)
            if len(chosen) == RESERVES:
                return chosen
    return (chosen + [item for item in alternatives if item not in chosen])[:RESERVES]


def speed_test_limit(raw):
    if raw is None:
        return SPEED_LIMIT
    try:
        if re.fullmatch(r"[0-9]+", raw):
            return int(raw)
    except ValueError:
        pass
    log("SPEED_TEST_LIMIT: ожидается неотрицательное целое число. Используется лимит 12.")
    return SPEED_LIMIT


def active_provider_priority(raw, specs):
    raw = (raw or "").strip()
    if len(raw) >= 2 and raw[0] == raw[-1] == '"':
        raw = raw[1:-1].strip()
    if not raw:
        return ()
    names = {spec["provider"].lower(): spec["provider"] for spec in specs}
    if "premiervpn" in names:
        names.setdefault("premier", names["premiervpn"])
    order = tuple(names.get(key.strip().lower()) for key in raw.split(","))
    if None in order or len(order) != len(set(order)):
        log("ACTIVE_PROVIDER_PRIORITY: invalid provider list; using default selection")
        return ()
    return order


def speed_provider_priority(raw, specs, limit=SPEED_LIMIT):
    if raw is None:
        return {}
    if raw.startswith('"') and raw.endswith('"'):
        raw = raw[1:-1]
    providers = {name.lower(): name for name in ("PremierVPN", "Xeovo")}
    providers.update((spec["provider"].lower(), spec["provider"]) for spec in specs)
    providers.setdefault("premier", providers["premiervpn"])
    priority = {}
    for entry in raw.split(","):
        match = re.fullmatch(r"([A-Za-z0-9_-]+):([1-9][0-9]*)", entry.strip())
        if match is None:
            raise ValueError("ожидается список провайдер:квота")
        provider = providers.get(match[1].lower())
        if provider is None or provider in priority:
            raise ValueError("неизвестный или повторяющийся провайдер")
        try:
            priority[provider] = int(match[2])
        except ValueError:
            raise ValueError("некорректное число в квоте") from None
    if limit and sum(priority.values()) > limit:
        raise ValueError(f"сумма квот превышает лимит {limit}")
    return priority


def speed_candidates(best_latency, pool, priority, limit=SPEED_LIMIT):
    if priority:
        selected = {}
        for provider, quota in priority.items():
            for identity in best_latency:
                if pool[identity]["provider"] == provider and identity not in selected:
                    selected[identity] = None
                    quota -= 1
                    if quota == 0:
                        break
    else:
        first_by_provider = {}
        for identity in best_latency:
            for provider in pool[identity]["providers"]:
                first_by_provider.setdefault(provider, identity)
        selected = dict.fromkeys(first_by_provider.values())
    queue = list(dict.fromkeys([*selected, *best_latency]))
    return queue[:limit] if limit else queue


def stats_rows(stamp, specs, caches, refresh, results):
    def row(provider, source, keys):
        chosen = set().union(*[entry[0] for entry in keys])
        states = {entry[1] for entry in keys}
        origins = {entry[2] for entry in keys}
        received = sum(entry[3] for entry in keys)
        incompatible = sum(entry[4] for entry in keys)
        usable = [results.get(identity) for identity in chosen]
        work = [item for item in usable if item and item["ok"]]
        failed = sum(item is not None and not item["ok"] for item in usable)
        counts = Counter(category(item.get("speed")) for item in work)
        return (stamp, provider, source, "+".join(sorted(states)), "+".join(sorted(origins)),
                received, received - incompatible - len(chosen), incompatible, len(chosen),
                len(work) + failed, len(work), failed, len(chosen) - len(work) - failed,
                *[counts[key] for key in CLASSES])

    by_provider = {}
    for spec in specs:
        key, provider = spec["id"], spec["provider"]
        cache = caches.get(key, {})
        status, origin = refresh.get(key, ("error", "missing"))
        entry = ({item["id"] for item in cache.get("records", [])}, status, origin,
                 cache.get("total", 0), cache.get("incompatible", 0))
        by_provider.setdefault(provider, []).append(entry)
        yield row(provider, key, [entry])
    for provider, entries in by_provider.items():
        yield row(provider, "TOTAL", entries)


@contextmanager
def stats_lock():
    """Serialize append and schema migration using an inode independent of the CSV."""
    fd = os.open(STATS.with_suffix(".csv.lock"), os.O_CREAT | os.O_RDWR, 0o600)
    with os.fdopen(fd, "rb") as stream:
        fcntl.flock(stream, fcntl.LOCK_EX)
        yield


def stats_header():
    try:
        with STATS.open(encoding="utf-8", newline="") as stream:
            header = tuple(next(csv.reader(stream), ()))
    except FileNotFoundError:
        header = ()
    if header and (header[:len(STATS_HEADER)] != STATS_HEADER
                   or len(header) != len(set(header))
                   or (header != STATS_HEADER and header[len(STATS_HEADER)] != "record_type")):
        raise ValueError("Unexpected provider statistics header")
    return header


def write_stats(stamp, specs, caches, refresh, results):
    rows = list(stats_rows(stamp, specs, caches, refresh, results))
    with stats_lock():
        header = stats_header()
        # Keep installation-wide extensions empty in the nightly aggregates.
        if header and header != STATS_HEADER:
            rows = [(*row, "NIGHTLY", *("" for _ in header[len(STATS_HEADER) + 1:]))
                    for row in rows]
        append_stats(header, rows)


def append_stats(header, rows):
    """Append a uniform batch. The caller must hold stats_lock."""
    with io.StringIO(newline="") as buffer:
        writer = csv.writer(buffer)
        if not header:
            writer.writerow(STATS_HEADER)
        for row in rows:
            if len(row) != len(header or STATS_HEADER):
                raise ValueError("Provider statistics row has the wrong width")
            writer.writerow(row)
        data = buffer.getvalue().encode("utf-8")
    with STATS.open("a+b", buffering=0) as stream:
        start = stream.tell()
        if start and os.pread(stream.fileno(), 1, start - 1) != b"\n":
            raise ValueError("Provider statistics end in an incomplete record")
        try:
            if stream.write(data) != len(data):
                raise OSError("Incomplete provider statistics write")
            os.fsync(stream.fileno())
        except BaseException:
            stream.truncate(start)
            os.fsync(stream.fileno())
            raise


def ensure_stats_schema():
    """Return the complete schema, preserving an existing installation's column order."""
    current = stats_header()
    base = current or STATS_HEADER
    header = base + tuple(field for field in HISTORY_HEADER if field not in base)
    if current == header:
        return header
    with NamedTemporaryFile(mode="w", encoding="utf-8", newline="", dir=STATS.parent,
                            delete=False) as output:
        staged = Path(output.name)
        try:
            writer = csv.writer(output)
            writer.writerow(header)
            if current:
                with STATS.open(encoding="utf-8", newline="") as stream:
                    reader = csv.reader(stream, strict=True)
                    next(reader)
                    for row in reader:
                        if len(row) != len(current):
                            raise ValueError("Existing provider statistics have a mismatched row")
                        padding = [""] * (len(header) - len(current))
                        if current == STATS_HEADER:
                            padding[0] = "NIGHTLY"
                        writer.writerow([*row, *padding])
            output.flush()
            os.fsync(output.fileno())
            output.close()
            os.replace(staged, STATS)
        finally:
            staged.unlink(missing_ok=True)
    return header


def persist_records(records):
    try:
        with stats_lock():
            header = ensure_stats_schema()
            append_stats(header, ([row.get(key, "") for key in header] for row in records))
    except (OSError, ValueError, csv.Error) as error:
        stats_error(error)


def stats_error(error):
    try:
        log(f"provider statistics write failed ({type(error).__name__})")
    except OSError:
        pass


def stamp_msk(epoch):
    return datetime.fromtimestamp(epoch, MSK).isoformat(timespec="seconds")


def last_nightly_speeds():
    """Read the latest successful nightly batch, independent of daytime checks."""
    cycle, speeds = None, {}
    if not STATS.is_file():
        return speeds
    with stats_lock(), STATS.open(encoding="utf-8", newline="") as stream:
        for row in csv.DictReader(stream):
            if row.get("record_type") != "NIGHTLY_DETAIL" or row.get("event") != "SUCCESS":
                continue
            if row["cycle_id"] != cycle:
                cycle, speeds = row["cycle_id"], {}
            if row.get("trace_result") == "pass" and row.get("speed_category") in ("GOOD", "RESERVE"):
                speed = float(row["mbps"])
                if math.isfinite(speed) and category(speed) in ("GOOD", "RESERVE"):
                    speeds[row["profile_id"]] = {"speed": speed, "delay": int(row["trace_ms"] or 0)}
    return speeds


class Optimizer:
    active_priority = ()

    def __init__(self, config, specs):
        self.config = config
        self.historical_stats = config.get("HISTORICAL_STATS", "1") == "1"
        self.diagnostic_logging = config.get("DIAGNOSTIC_LOGGING", "1") == "1"
        self.api = Mihomo(config)
        self.specs = specs
        self.active_priority = active_provider_priority(config.get("ACTIVE_PROVIDER_PRIORITY"), specs)
        self.slots = test_slots(config)
        self.caches = {spec["id"]: load_json(cache_path(spec), {}) for spec in specs}
        self.state = load_json(HISTORY, {})
        self.history = self.state.setdefault("history", {})
        self.reserves = self.state.setdefault("reserves", [])
        self.members = load_json(MEMBERS, {})
        self.pool = {}
        self.refresh_report = {}
        self.refresh_details = {}
        self.speed_summary = {}
        self.night_report = {}
        self.cycle_id = ""
        self.excluded_profiles = set()

    def save(self):
        save_json(HISTORY, self.state)

    def apply_feed(self, spec, fresh, active, retained):
        key = spec["id"]
        records = {row["id"]: row for row in unique(fresh["records"])}
        pinned_path = SOURCE_DIR / (key + ".retained.json")
        pinned = load_json(pinned_path, {})
        previous = {row["id"]: row for row in self.caches[key].get("records", [])}
        pinned = {identity: row for identity, row in {**pinned, **previous}.items()
                  if identity not in records and local_name(spec, identity) in retained}
        data = render(spec, [*records.values(), *pinned.values()])
        # Persist the selected definitions before reloading the provider.
        if pinned or (self.historical_stats and pinned_path.exists()):
            save_json(pinned_path, pinned)
        path = runtime_path(spec)
        previous_data = path.read_bytes() if path.exists() else None
        changed = data != previous_data
        tag = provider_tag(spec)
        written = False
        try:
            if changed:
                atomic_write(path, data)
                written = True
                self.api.reload_provider(tag)
                if set(self.api.provider(tag)) != set(rendered_names(spec, data)) or self.api.current() != active:
                    raise RuntimeError("Unexpected provider membership or active selector")
            if fresh != self.caches[key]:
                save_json(cache_path(spec), fresh)
        except IO_ERRORS:
            if written:
                if previous_data is None:
                    path.unlink(missing_ok=True)
                else:
                    atomic_write(path, previous_data)
                    self.api.reload_provider(tag)
                previous = self.api.current()
                if previous != active:
                    error = "restore_failed"
                    try:
                        self.api.select(active)
                        error = ""
                    finally:
                        self.record_switch(server_name(previous), server_name(active), "REFRESH",
                                           "restore_after_provider_reload", error)
            raise
        if not self.historical_stats and not pinned:
            try:
                pinned_path.unlink(missing_ok=True)
            except OSError:
                log(f"{key}: не удалось удалить устаревшие сохранённые определения")

    def refresh(self, *, manual=False):
        known = inventory(self.specs, self.caches)
        labels = {(row["source"], row["label"]) for rows in known.values() for row in rows}
        anchors = {row["anchor"] for rows in known.values() for row in rows}
        try:
            active = self.api.current()
            retained = {server_name(active), *self.reserves}
            active_error = None
        except IO_ERRORS as error:
            active_error = type(error).__name__
        SOURCE_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
        started = int(time.time())
        previous_times = self.state.get("source_refresh", {})
        times = self.state["source_refresh"] = dict(previous_times) if self.historical_stats else {}
        allow_ech_fallback = self.config.get("ALLOW_ECH_FALLBACK") == "1"
        # Downloads are independent; only the main thread touches the live providers.
        with ThreadPoolExecutor(max_workers=min(3, len(self.specs))) as executor:
            tasks = {spec["id"]: executor.submit(fetch_feed, spec, allow_ech_fallback=allow_ech_fallback)
                     for spec in self.specs}
            for spec in self.specs:
                key = spec["id"]
                entry = times[key] = {"last_attempt": started}
                last_success = previous_times.get(key, {}).get("last_success")
                if last_success is not None:
                    entry["last_success"] = last_success
                count = None
                stage = "загрузка"
                try:
                    fresh = tasks[key].result()
                    count = fresh["total"]
                    stage = "применение"
                    if active_error:
                        raise RefreshError(stage, "не удалось определить активный сервер",
                                           curl=0, http=200, code=active_error)
                    if not self.historical_stats:
                        fresh.pop("raw", None)
                    self.apply_feed(spec, fresh, active, retained)
                except IO_ERRORS as error:
                    cached = bool(self.caches[key])
                    origin = "cached" if cached else "missing"
                    self.refresh_report[key] = ("error", origin)
                    if not isinstance(error, RefreshError):
                        reason = ("не удалось сохранить или применить профили Mihomo"
                                  if stage == "применение" else "не удалось получить ответ")
                        api_code = re.fullmatch(r"Mihomo (?:GET|PUT) returned HTTP ([1-5][0-9][0-9])", str(error))
                        code = f"Mihomo HTTP {api_code[1]}" if api_code else type(error).__name__
                        error = RefreshError(stage, reason, curl=0 if count is not None else None,
                                             http=200 if count is not None else None, code=code)
                    if count is None:
                        count = error.profiles
                    profiles = count if count is not None else "—"
                    self.refresh_details[key] = (f"{key} — ошибка, получено профилей: {profiles}\n"
                                                 f"{error}. {cache_status(last_success, started, cached)}")
                    log(f"{key}: {error}; {origin}; {cache_status(last_success, started, cached)}")
                else:
                    self.caches[key] = fresh
                    entry["last_success"] = int(time.time())
                    self.refresh_report[key] = ("ok", "fresh")
                    self.refresh_details[key] = f"{key} — обновлён, получено профилей: {count}"
        profiles = inventory(self.specs, self.caches)
        if not manual:
            self.state["last_refresh"] = int(time.time())
            try:
                self.load_pool()
            except IO_ERRORS:
                self.save()
                raise
        pending = self.state.setdefault("pending", {})
        for identity, records in profiles.items():
            if identity not in known:
                changed = any((row["source"], row["label"]) in labels or row["anchor"] in anchors
                              for row in records)
                pending[identity] = 1 if changed else 0
        for identity in pending.keys() - (profiles if manual else self.pool).keys():
            pending.pop(identity)
        self.save()

    def load_pool(self):
        profiles = inventory(self.specs, self.caches)
        eligible = {}
        excluded = set(excluded_names())
        excluded_ids = excluded_identities(excluded)
        # Read each live provider separately. This avoids using direct or alternate
        # nodes even if a source was unavailable at startup.
        live = {spec["id"]: self.api.provider(provider_tag(spec)) for spec in self.specs}
        members = dict(self.members)
        current = server_name(self.api.current())
        for identity, records in profiles.items():
            for row in records:
                if row["name"] in live[row["source"]]:
                    members[row["name"]] = {k: row[k] for k in ("label", "provider", "protocol", "id")}
            usable = [row for row in records if row["name"] in live[row["source"]]
                      and not manually_excluded(row, excluded, excluded_ids)]
            if usable:
                preferred = next((row for row in usable if row["name"] == current), usable[0])
                eligible[identity] = {**preferred,
                                      "providers": sorted({row["provider"] for row in records}),
                                      "sources": sorted({row["source"] for row in records}),
                                      "export_uri": next((row["uri"] for row in records if "uri" in row), None)}
        legacy = self.api.provider()
        live_names = set(legacy).union(*(set(nodes) for nodes in live.values()))
        # A retired source's file provider can still hold the current server or a reserve.
        pinned = ({current, *self.reserves} & members.keys()) - live_names
        if pinned:
            live_names.update(pinned.intersection(self.api.selector()["all"]))
        members = {name: row for name, row in members.items() if name in live_names}
        if current not in members and current in legacy:
            match = next((row for rows in profiles.values() for row in rows if row["label"] == current), None)
            if match:
                members[current] = {k: match[k] for k in ("label", "provider", "protocol", "id")}
        if members != self.members:
            save_json(MEMBERS, members)
            self.members = members
        self.pool = eligible
        live_profiles = {identity: [row for row in rows if row["name"] in live[row["source"]]]
                         for identity, rows in profiles.items()}
        self.excluded_profiles = {identity for identity, rows in profiles.items()
                                  if all(manually_excluded(row, excluded, excluded_ids)
                                         for row in (live_profiles[identity] or rows))}
        if not self.historical_stats:
            retained = profiles.keys() | {members[name]["id"] for name in (current, *self.reserves)
                                           if name in members}
            for identity in self.history.keys() - retained:
                del self.history[identity]
            for record in self.history.values():
                record.pop("anchor", None)
                record.pop("label", None)

    @contextmanager
    def restore_test(self):
        previous = {group: self.api.current(selector=group) for group, _ in self.slots}
        try:
            yield
        finally:
            for group, identifier in previous.items():
                try:
                    self.api.select(identifier, selector=group)
                except RuntimeError:
                    # The preceding refresh may have removed an unpinned test node.
                    log("could not restore previous TEST selection")

    def via_test(self, name, slot, action):
        group, proxy = slot
        identifier = server_id(name)
        self.api.select(identifier, selector=group)
        if self.api.current(selector=group) != identifier:
            raise RuntimeError("TEST selector failed to select requested profile")
        result = action(proxy)
        if self.api.current(selector=group) != identifier:
            raise RuntimeError("TEST selector changed during request")
        return result

    def check(self, name, slot, capture=False):
        diagnostics = {}
        try:
            action = (lambda proxy: trace(proxy, diagnostics)) if capture else trace
            ok, delay = self.via_test(name, slot, action)
            return {"ok": ok, "delay": delay, "at": int(time.time()), "speed": None, **diagnostics}
        except IO_ERRORS:
            return None

    def remember(self, identity, outcome):
        if outcome is not None:
            last_working = (outcome["at"] if outcome["ok"]
                            else self.history.get(identity, {}).get("last_working"))
            record = {**outcome, "last_working": last_working}
            record.pop("trace_error", None)
            if self.historical_stats:
                row = self.pool[identity]
                record.update(anchor=row["anchor"], label=row["label"])
            self.history[identity] = record

    def check_all(self, results, checkpoint=None):
        identities = list(self.pool)
        halt = Event()

        def check_lane(slot, work):
            for count, identity in enumerate(work, 1):
                if halt.is_set():
                    return
                results[identity] = self.check(self.pool[identity]["name"], slot, self.historical_stats)
                if self.diagnostic_logging and count % 50 == 0:
                    log(f"{slot[0]}: checked {count}/{len(work)}")

        with ThreadPoolExecutor(max_workers=len(self.slots)) as executor:
            pending = {executor.submit(check_lane, slot, identities[index::len(self.slots)])
                       for index, slot in enumerate(self.slots)}
            try:
                while pending:
                    done, pending = wait(pending, timeout=10, return_when=FIRST_COMPLETED)
                    for task in done:
                        task.result()
                    if checkpoint and pending:
                        checkpoint()
            finally:
                halt.set()

    def switch_profile(self, name):
        member = self.members.get(name, {})
        identity = member.get("id") or name.rpartition(" ")[2]
        if not re.fullmatch(r"[a-f0-9]{64}", identity):
            identity = content_hash(["work-selector", name])
        row = self.pool.get(identity)
        label = safe_profile_name(member.get("label", name))
        if row:
            label = public_profile(row).get("profile_name", "")
        return member.get("provider", "") or (row["provider"] if row else ""), label, identity

    def record_switch(self, current, candidate, initiator, reason, error):
        if candidate == current:
            return
        if not self.historical_stats:
            return
        try:
            previous_provider, previous_label, previous_id = self.switch_profile(current)
            provider, label, identity = self.switch_profile(candidate)
            if previous_id == identity:
                return
            persist_records([{"timestamp": stamp_msk(time.time()), "provider": provider, "source": "WORK",
                              "record_type": "SWITCH", "cycle_id": self.cycle_id,
                              "profile_name": label, "profile_id": identity,
                              "previous_provider": previous_provider, "previous_profile_name": previous_label,
                              "previous_profile_id": previous_id, "switch_initiator": initiator,
                              "switch_reason": reason, "switch_result": "FAILED" if error else "SUCCESS",
                              "error": error}])
        except (ValueError, TypeError, KeyError):
            pass

    def switch(self, candidate, current, initiator, reason, *, verify_data=False):
        if candidate == current:
            return True
        error = "selector_error"
        try:
            try:
                self.api.select(server_id(candidate))
                if self.api.current() == server_id(candidate):
                    error = "trace_failed"
                    if trace(self.config["PROXY_URL"])[0]:
                        error = "data_probe_failed" if verify_data else ""
                        if not verify_data or (deep_check(self.config["PROXY_URL"])
                                               and self.api.current() == server_id(candidate)):
                            error = ""
                            return True
            except IO_ERRORS:
                pass
            return False
        finally:
            try:
                if error:
                    for _ in range(2 if verify_data else 1):
                        try:
                            self.api.select(server_id(current))
                            if self.api.current() == server_id(current):
                                break
                        except IO_ERRORS:
                            pass
                    else:
                        error = "restore_failed"
                        raise RuntimeError("Could not restore the work selector")
            finally:
                self.record_switch(current, candidate, initiator, reason, error)

    def measure_speed(self, plan, results, samples, checkpoint=None):
        for identity in plan:
            if checkpoint:
                checkpoint()
            sample = {}

            def measure(proxy):
                sample.update(speed_sample(proxy))
                return sample["mbps"]

            try:
                results[identity]["speed"] = self.via_test(self.pool[identity]["name"], self.slots[0], measure)
            except IO_ERRORS:
                sample["speed_error"] = "test_selector_error"
            samples[identity] = sample

    def work_checkpoint(self):
        # Only the work listener is probed. Keep the existing locks until all TEST
        # workers finish, then let the regular watchdog handle a confirmed outage.
        next_check = time.monotonic() + 60

        def check():
            nonlocal next_check
            if time.monotonic() < next_check:
                return
            proxy = self.config["PROXY_URL"]
            if not trace(proxy)[0]:
                time.sleep(2)
                if not trace(proxy)[0]:
                    log("nightly: work probe failed twice; yielding to watchdog")
                    raise RuntimeError("work VPN failed during benchmarking")
            next_check = time.monotonic() + 60

        return check

    def priority_candidates(self, ids, outcomes):
        # Selection only. Keep the measurement queue, reported ranks and catalog intact.
        priority = {provider: index for index, provider in enumerate(self.active_priority)}

        def key(identity):
            outcome = outcomes[identity]
            fast = category(outcome.get("speed")) in ("GOOD", "RESERVE")
            provider = self.pool[identity]["provider"]
            return (not fast, priority.get(provider, len(priority)) if fast else 0,
                    *quality(outcome), identity)
        return sorted(ids, key=key)

    def preferred_now(self, current):
        # Explicit one-shot activation. Never replace a live fallback by an unmeasured node.
        if not self.active_priority:
            return 2
        preferred = self.active_priority[0]
        if self.preferred_working(current):
            with self.restore_test():
                self.verify_activation_reserves(current)
            self.save()
            print("PRIORITY_ALREADY_ACTIVE")
            return 0
        speeds = last_nightly_speeds()
        ids = [i for i in self.order(current) if self.pool[i]["provider"] == preferred and i in speeds]
        rejected = set()
        with self.restore_test():
            for identity in self.priority_candidates(ids, speeds):
                name = self.pool[identity]["name"]
                result = self.check(name, self.slots[0])
                if not result or not result["ok"]:
                    rejected.add(name)
                    continue
                if self.api.current() != server_id(current):
                    raise RuntimeError("Work selector changed")
                if not self.switch(name, current, "OPTIMIZER", "activate_priority", verify_data=True):
                    rejected.add(name)
                    continue
                self.verify_activation_reserves(name, previous=current, rejected=rejected)
                self.state.pop("priority_failed", None)
                self.save()
                print("PRIORITY_ACTIVATED")
                return 0
        print("PRIORITY_NO_ELIGIBLE_PROFILE")
        return 3

    def preferred_working(self, current):
        if not self.active_priority:
            return 0
        member = self.members.get(current, {})
        if member.get("provider") != self.active_priority[0]:
            return 0
        excluded = set(excluded_names())
        if current in excluded or member.get("label") in excluded or member.get("id") in excluded_identities(excluded):
            return 0
        identifier = server_id(current)
        if self.api.current() != identifier:
            return 0
        ok, delay = trace(self.config["PROXY_URL"])
        return delay if ok and self.api.current() == identifier else 0

    def verify_activation_reserves(self, active, previous=None, rejected=()):
        eligible = {row["name"]: identity for identity, row in self.pool.items()}
        remaining = self.order(active)
        known = [identity for identity in remaining if self.history.get(identity, {}).get("ok")]
        ranked = sorted(known, key=lambda identity: quality(self.history[identity]))
        names = [*self.reserves, previous, *(self.pool[i]["name"] for i in ranked + remaining)]
        verified, identities = [], {self.members.get(active, {}).get("id"), eligible.get(active)}
        for name in dict.fromkeys(names):
            if name not in eligible or eligible[name] in identities or name == active or name in rejected:
                continue
            result = self.check(name, self.slots[0])
            if result and result["ok"]:
                verified.append(name)
                identities.add(eligible[name])
                if len(verified) == RESERVES:
                    break
        self.reserves[:] = verified
        self.state["last_search"] = int(time.time()) if len(verified) == RESERVES else 0
        self.state["last_reserve_check"] = int(time.time())

    def optimize(self, mode, started, date):
        full = mode != "--recheck"
        beginning = time.monotonic()
        results, samples = {}, {}
        speed_plan, ranked, priority = [], [], {}
        limit = speed_test_limit(self.config.get("SPEED_TEST_LIMIT")) if full else SPEED_LIMIT
        invalid_priority = False
        selected = None
        completed = False
        keep_preferred = False
        run_kind = {"--force": "force", "--recheck": "recheck"}.get(mode, "nightly")
        self.cycle_id = f"{run_kind}-{int(started)}-{time.time_ns() % 1_000_000_000:09d}" if full else ""
        checkpoint = self.work_checkpoint() if full else None
        try:
            origin = server_name(self.api.current())
            if full:
                self.refresh()
            else:
                self.load_pool()
            if self.diagnostic_logging:
                log(f"{run_kind}: {len(self.pool)} unique candidates")
            with self.restore_test():
                if full:
                    self.check_all(results, checkpoint)
                    # Check the actual work listener before preserving the session.
                    keep_preferred = self.preferred_working(origin)
                    if keep_preferred:
                        active_id = next((i for i, row in self.pool.items() if row["name"] == origin
                                          and row["provider"] == self.active_priority[0]), None)
                        if active_id is not None and not (results.get(active_id) or {}).get("ok"):
                            results[active_id] = {"ok": True, "delay": keep_preferred,
                                                  "speed": None, "at": int(time.time())}
                else:
                    ordered = sorted((identity for identity in self.pool if identity in self.history
                                      and self.history[identity]["ok"]),
                                     key=lambda identity: quality(self.history[identity]))
                    for identity in ordered[:SPEED_LIMIT]:
                        results[identity] = self.check(self.pool[identity]["name"], self.slots[0])
                working = [identity for identity, result in results.items() if result and result["ok"]]
                best_latency = sorted(working, key=lambda identity: results[identity]["delay"])
                if full:
                    try:
                        priority = speed_provider_priority(self.config.get("SPEED_PROVIDER_PRIORITY"), self.specs, limit)
                    except ValueError as error:
                        invalid_priority = True
                        log(f"SPEED_PROVIDER_PRIORITY: {error}. Используется прежний отбор.")
                speed_plan = speed_candidates(best_latency, self.pool, priority, limit)
                self.measure_speed(speed_plan, results, samples, checkpoint)
                if full:
                    self.speed_summary = self.summarize_speed(speed_plan, results, priority, invalid_priority)
            for identity, result in results.items():
                self.remember(identity, result)
                if result is not None:
                    self.state.setdefault("pending", {}).pop(identity, None)
            ranked = sorted(working, key=lambda identity: (*quality(results[identity]), identity))
            if any(result is None for result in results.values()) and full:
                log("some candidates were unverified due to TEST/API errors")
            initiator = "NIGHTLY" if mode == "normal" else "TELEGRAM" if mode == "--recheck" else "OPTIMIZER"
            selection = ranked
            if full and self.active_priority:
                selection = self.priority_candidates(ranked, results)
                preferred_origin = self.members.get(origin, {}).get("provider") == self.active_priority[0]
                sticky = next((i for i in selection if self.pool[i]["name"] == origin), None)
                if keep_preferred and sticky is not None:
                    selection.remove(sticky)
                    selection.insert(0, sticky)
                elif keep_preferred:
                    self.save()
                    raise RuntimeError("Retained healthy preferred work profile outside the candidate set")
                elif preferred_origin and sticky is not None:
                    selection.remove(sticky)
            selected = next((identity for identity in selection if self.switch(
                self.pool[identity]["name"], origin, initiator, run_kind)), None)
            if selected is None:
                self.save()
                return False, False
            provenance = {identity: self.pool[identity]["providers"] for identity in ranked}
            backups = reserve_pool(ranked, selected, provenance)
            if full:
                self.reserves[:] = [self.pool[identity]["name"] for identity in backups]
                self.state.pop("priority_failed", None)
                self.state["last_reserve_check"] = int(time.time())
                self.state["last_search"] = int(time.time())
                self.state.pop("refill_tried", None)
            else:
                self.reserves[:] = [name for name in self.reserves if name != self.pool[selected]["name"]]
            self.save()
            self.write_report(ranked, results, selected, run_kind, date, started, len(speed_plan))
            retained = False
            if full and self.config.get("CATALOG_ENABLED") == "1":
                retained = not self.publish(date, ranked, results, selected, run_kind)
            completed = True
            log(f"{run_kind}: {len(working)}/{len(self.pool)} working, {len(self.reserves)} reserves, "
                f"{len(speed_plan)} speed samples, elapsed {int(time.time()) - started}s")
            return True, retained
        finally:
            duration = round(time.monotonic() - beginning, 2)
            if full and self.historical_stats:
                try:
                    self.write_night_stats(started, results, samples, speed_plan, limit, ranked,
                                           selected if completed else None, duration)
                except (OSError, ValueError, TypeError, KeyError) as error:
                    stats_error(error)
            if full and completed:
                self.night_report = self.night_metrics(results, samples, speed_plan, limit, priority,
                                                       invalid_priority, selected, duration)

    def write_night_stats(self, started, results, samples, plan, limit, ranked, selected, duration):
        stamp = stamp_msk(started)
        event = "SUCCESS" if selected is not None else "FAILED"
        metrics = {}
        queued = {identity: number for number, identity in enumerate(plan, 1)}
        for identity in plan:
            row = self.pool[identity]
            sample = samples.get(identity, {})
            for source in (row["source"], "TOTAL"):
                counts = metrics.setdefault((row["provider"], source), Counter())
                counts["speed_selected"] += 1
                counts["speed_measured"] += int(results[identity].get("speed") is not None)
                counts["speed_attempted"] += int("resource" in sample)
                counts["payload_bytes"] += sample.get("bytes_received", 0)
        records = []
        for values in stats_rows(stamp, self.specs, self.caches, self.refresh_report, results):
            record = dict(zip(STATS_HEADER, values))
            counters = metrics.get((record["provider"], record["source"]), {})
            record.update({key: counters.get(key, 0) for key in (
                "speed_selected", "speed_measured", "speed_attempted", "payload_bytes")})
            record.update(record_type="NIGHTLY", cycle_id=self.cycle_id, speed_limit=limit,
                          duration_s=duration, event=event)
            records.append(record)

        ranks = {identity: number for number, identity in enumerate(ranked, 1)}
        roles = {name: f"RESERVE_{index}" for index, name in enumerate(self.reserves, 1)} if selected else {}
        excluded = set(excluded_names())
        excluded_ids = excluded_identities(excluded)
        for identity, aliases in inventory(self.specs, self.caches).items():
            row = self.pool.get(identity, aliases[0])
            record = dict(timestamp=stamp, provider=row["provider"],
                          source="+".join(sorted({item["source"] for item in aliases})),
                          record_type="NIGHTLY_DETAIL", cycle_id=self.cycle_id, probe="PROFILE",
                          event=event, **public_profile(row))
            result, sample = results.get(identity), samples.get(identity, {})
            if result is not None:
                record.update(profile_status="checked", trace_result="pass" if result["ok"] else "fail",
                              trace_ms=result["delay"] if result["ok"] else "",
                              error="" if result["ok"] else result.get("trace_error", "trace_failed"))
            elif identity in self.excluded_profiles or all(manually_excluded(alias, excluded, excluded_ids)
                                                          for alias in aliases):
                record.update(profile_status="excluded", trace_result="not_run", error="manual_exclusion")
            else:
                reason = ("test_error" if identity in results else "not_checked" if identity in self.pool
                          or not self.pool else "not_loaded_in_mihomo")
                record.update(profile_status="unchecked", trace_result="not_run", error=reason)
            speed = result.get("speed") if result else None
            record.update(sample)
            record.update(mbps=speed, speed_category=category(speed), speed_selected=int(identity in queued),
                          speed_attempted=int("resource" in sample), speed_measured=int(speed is not None),
                          speed_queue=queued.get(identity), transfer=sample.get("transfer", "not_run"),
                          speed_error=sample.get("speed_error") or ("cycle_interrupted" if identity in queued
                                      and identity not in samples else "not_selected" if result and result["ok"]
                                      and identity not in queued else ""),
                          rank=ranks.get(identity), role=("ACTIVE" if identity == selected else
                              roles.get(row["name"], "OTHER") if selected else ""))
            records.append(record)
        persist_records(records)

    def night_metrics(self, results, samples, plan, limit, priority, invalid, selected, duration):
        providers = {spec["provider"]: {
            "received": 0, "fresh": 0, "cached": 0, "missing": 0, "checked": 0, "working": 0,
            "speed": dict.fromkeys(CLASSES, 0),
        } for spec in self.specs}
        for spec in self.specs:
            key = spec["id"]
            metrics = providers[spec["provider"]]
            _, origin = self.refresh_report.get(key, ("error", "missing"))
            metrics[origin] += 1
            metrics["received"] += self.caches.get(key, {}).get("total", 0)
        for identity, result in results.items():
            if result is None:
                continue
            metrics = providers[self.pool[identity]["provider"]]
            metrics["checked"] += 1
            if result["ok"]:
                metrics["working"] += 1
                metrics["speed"][category(result["speed"])] += 1
        active = self.pool[selected]
        reserve_providers = {row["name"]: row["provider"] for row in self.pool.values()
                             if row["name"] in self.reserves}
        reserves = Counter(reserve_providers.get(name, "—") for name in self.reserves)
        return {
            "finished": datetime.now(MSK).strftime("%d.%m.%Y %H:%M МСК"),
            "providers": providers, "limit": limit, "priority": priority, "invalid_priority": invalid,
            "planned": len(plan), "attempted": sum("resource" in sample for sample in samples.values()),
            "measured": sum(results[identity].get("speed") is not None for identity in plan),
            "bytes": sum(sample.get("bytes_received", 0) for sample in samples.values()),
            "duration": round(duration), "reserves": dict(reserves),
            "active": {"provider": active["provider"], "name": public_profile(active).get("profile_name", ""),
                       "speed": results[selected]["speed"], "delay": results[selected]["delay"]},
        }

    def summarize_speed(self, plan, results, priority, invalid):
        policy = ", ".join(f"{provider}:{quota}" for provider, quota in priority.items()) or "прежний отбор"
        if invalid:
            policy += " (ошибка SPEED_PROVIDER_PRIORITY)"
        outcomes = {provider: Counter() for provider in
                    dict.fromkeys([*priority, *(spec["provider"] for spec in self.specs)])}
        for identity in plan:
            provider = self.pool[identity]["provider"]
            outcomes[provider][category(results[identity]["speed"])] += 1
        return {
            "speed_policy": policy,
            "speed_by_provider": ", ".join(f"{provider}: {sum(counts.values())}"
                                           for provider, counts in outcomes.items()),
            "speed_results_by_provider": " | ".join(
                f"{provider}: " + ", ".join(f"{key} {counts[key]}" for key in CLASSES)
                for provider, counts in outcomes.items()),
        }

    def write_report(self, ranked, results, selected, kind, date, started, samples):
        rows = []
        counts = Counter()
        for identity in ranked:
            item = results[identity]
            cls = category(item["speed"])
            counts[cls] += 1
            rows.append(f"{server_id(self.pool[identity]['name'])}\t{item['delay']}\t"
                        f"{item['speed'] or 0:.3f}\t{cls}\t{item['at']}\t{int(identity == selected)}\n")
        atomic_write(STATE / "speed-cache.tsv", "".join(rows).encode())
        values = {"version": VERSION, "run_kind": kind, "date": date, "epoch": int(time.time()),
                  "started_epoch": started, "finished_local": datetime.now().astimezone().isoformat(timespec="seconds"),
                  "refresh": ", ".join(f"{key}: {status}/{origin}"
                                       for key, (status, origin) in self.refresh_report.items()) or "skipped",
                  "delay_ok": len(ranked), "delay_total": sum(item is not None for item in results.values()),
                  "subscription_total": len(self.pool), "speed_tested": samples,
                  "selected": server_id(self.pool[selected]["name"]), "routing": "unchanged",
                  "reserves": len(self.reserves), "working": len(ranked)}
        if kind != "recheck":
            values.update(self.speed_summary)
        values.update({key.lower(): counts[key] for key in CLASSES})
        atomic_write(STATE / "speed-cache.meta", "".join(f"{k}={v}\n" for k, v in values.items()).encode())

    def publish(self, date, ranked, results, selected, kind):
        ordered = [selected, *[identity for identity in ranked if identity != selected]]
        entries = [{"class": category(results[identity]["speed"]), **{k: self.pool[identity].get(k)
                   for k in ("node", "export_uri", "provider", "label", "sources")}} for identity in ordered]
        payload = {"date": date, "epoch": int(time.time()), "run_kind": kind, "nodes": entries}
        result = subprocess.run([sys.executable, str(Path(__file__).with_name("catalog-update.py")), "write-multi"],
                                input=json.dumps(payload).encode(), stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, timeout=30)
        return result.returncode == 0

    def order(self, active):
        pending = self.state.setdefault("pending", {})
        active_id = self.members.get(active, {}).get("id")
        def priority(identity):
            outcome = self.history.get(identity)
            if outcome is None:
                return 3
            return 2 if outcome["ok"] or outcome.get("last_working") else 4

        return sorted((identity for identity, row in self.pool.items()
                       if row["name"] != active and identity != active_id),
                      key=lambda identity: (pending.get(identity, priority(identity)),
                                            quality(self.history.get(identity, {})), identity))

    def reserve_outcome(self, name):
        result = self.check(name, self.slots[0])
        identity = self.members.get(name, {}).get("id")
        if result and identity in self.pool:
            if result["ok"]:
                result["speed"] = self.history.get(identity, {}).get("speed")
            self.remember(identity, result)
        return result

    def refill(self, active, working, *, emergency=False, cached_only=False,
               initiator="WATCHDOG", switch_reason="active_trace_failed"):
        now = int(time.time())
        pending = self.state.setdefault("pending", {})
        due = now - self.state.get("last_search", 0) >= HOUR
        if emergency:
            due = now - self.state.get("emergency_search", 0) >= HOUR
        plan = self.order(active)
        reserve_ids = {self.members.get(name, {}).get("id") for name in self.reserves}
        tested = set()
        priority_failure = bool(self.active_priority and emergency and not cached_only and initiator == "WATCHDOG")
        failed = set(self.state.get("priority_failed", [])) if priority_failure else set()

        def remember_failure(name):
            identity = self.members.get(name, {}).get("id")
            if identity:
                failed.add(identity)
                self.state["priority_failed"] = sorted(failed.intersection(self.pool))

        if priority_failure:
            remember_failure(active)

        def accept(name):
            nonlocal active, working
            if not working:
                reason = "manual_cached_switch" if cached_only else switch_reason
                if not self.switch(name, active, initiator, reason):
                    if priority_failure:
                        remember_failure(name)
                    return False
                notify("--notify-switch", server_id(active), server_id(name), "ChatGPT Trace")
                active, working = name, True
                self.reserves[:] = [item for item in self.reserves if item != name]
                self.state["last_search"] = 0
            elif name != active and name not in self.reserves and len(self.reserves) < RESERVES:
                self.reserves.append(name)
            return True

        if not working:
            # A candidate must pass a trace through TEST before the work selector is changed.
            alternatives = list(self.reserves)
            if priority_failure:
                known = [i for i in plan if self.history.get(i, {}).get("ok")
                         and i not in failed]
                ordered = self.priority_candidates(known, self.history)
                names = [self.pool[i]["name"] for i in ordered]
                alternatives = list(dict.fromkeys([*names, *alternatives]))
            if cached_only:
                alternatives = [self.pool[item]["name"] for item in plan if self.history.get(item, {}).get("ok")]
                alternatives = list(dict.fromkeys([*alternatives, *self.reserves]))
                alternatives.sort(key=lambda name:
                                  quality(self.history.get(self.members.get(name, {}).get("id"), {})))
            for name in alternatives:
                if self.members.get(name, {}).get("id") in failed:
                    continue
                tested.add(name)
                result = self.reserve_outcome(name)
                if result and result["ok"] and accept(name):
                    break
                if name in self.reserves and result and not result["ok"]:
                    self.reserves.remove(name)
        if cached_only:
            return working
        if due and (not working or len(self.reserves) < RESERVES):
            self.state["last_search"] = now
            if emergency and not working:
                self.state["emergency_search"] = now
        attempted = set(self.state.get("refill_tried", []))
        if not set(plan).difference(attempted, reserve_ids):
            attempted.clear()
        budget = DAY_SEARCH_LIMIT
        for identity in plan:
            name = self.pool[identity]["name"]
            mandatory = identity in pending
            needed = due and (not working or (len(self.reserves) < RESERVES
                                                and budget > 0 and identity not in attempted))
            if (not (mandatory or needed) or name in tested or identity in failed
                    or (identity in reserve_ids and not mandatory)):
                continue
            if working and needed and not mandatory:
                budget -= 1
            attempted.add(identity)
            outcome = self.reserve_outcome(name)
            pending.pop(identity, None)
            if outcome is None:
                continue
            if outcome["ok"]:
                accept(name)
            elif name in self.reserves:
                self.reserves.remove(name)
        if len(self.reserves) < RESERVES:
            self.state["refill_tried"] = sorted(attempted.intersection(self.pool))
        else:
            self.state.pop("refill_tried", None)
        return working

    def watchdog(self, mode):
        self.load_pool()
        identifier = self.api.current()
        active = server_name(identifier)
        if mode == "--activate-priority":
            return self.preferred_now(active)
        if mode == "--speed-current":
            speeds = [download_speed(self.config["PROXY_URL"]) for _ in range(3)]
            values = sorted(value for value in speeds if value is not None)
            median = values[len(values) // 2] if values else None
            identity = self.members.get(active, {}).get("id")
            delay = self.history.get(identity, {}).get("delay", 0)
            if self.api.current() != identifier:
                raise RuntimeError("Work selector changed")
            print(f"SPEED_CURRENT|{identifier}|{delay}|"
                  + "|".join(f"{value or 0:.1f}" for value in [*speeds, median]) + "|" + category(median))
            return 0
        if mode == "--deep-check":
            return int(not deep_check(self.config["PROXY_URL"]))
        excluded = set(excluded_names())
        excluded_ids = excluded_identities(excluded)

        def allowed(name):
            member = self.members.get(name, {})
            return name not in excluded and member.get("label") not in excluded and member.get("id") not in excluded_ids

        original_reserves = len(self.reserves)
        self.reserves[:] = [name for name in self.reserves
                            if name != active and name in self.members and allowed(name)]
        now = int(time.time())
        active_allowed = allowed(active)
        switch_reason = "active_trace_failed" if active_allowed else "manual_exclusion"
        active_ok = active_allowed and trace(self.config["PROXY_URL"])[0] and self.api.current() == identifier
        if not active_ok and mode == "normal":
            time.sleep(2)
            active_ok = allowed(active) and trace(self.config["PROXY_URL"])[0] and self.api.current() == identifier
        if mode == "--switch-cached":
            with self.restore_test():
                switched = self.refill(active, False, cached_only=True, initiator="TELEGRAM")
            self.save()
            if switched:
                new = self.api.current()
                record = self.history.get(self.members.get(server_name(new), {}).get("id"), {})
                speed = record.get("speed")
                print(f"SWITCH_CACHED_OK|{identifier}|{new}|{speed or 0:.1f}|{category(speed)}")
                return 0
            print("SWITCH_CACHED_ERROR|no-working-alternative")
            return 3

        if active_ok:
            self.state.pop("emergency_search", None)
        emergency = not active_ok
        refresh_due = now - self.state.get("last_refresh", 0) >= HOUR
        reserve_check_due = now - self.state.get("last_reserve_check", 0) >= HOUR
        search_due = now - self.state.get("last_search", 0) >= HOUR
        if mode == "--reselect" or len(self.reserves) < original_reserves:
            self.state["last_search"] = 0
            search_due = True
        if (active_ok and not (refresh_due or reserve_check_due or self.state.get("pending")
                              or (search_due and len(self.reserves) < RESERVES))):
            return 0

        if emergency:
            with self.restore_test():
                active_ok = self.refill(active, False, emergency=True,
                                        initiator="TELEGRAM" if mode == "--reselect" else "WATCHDOG",
                                        switch_reason=switch_reason)
            active = server_name(self.api.current())
        if refresh_due:
            self.refresh()
            self.save()
        with self.restore_test():
            if reserve_check_due:
                for name in list(self.reserves):
                    result = self.reserve_outcome(name)
                    if result and not result["ok"]:
                        self.reserves.remove(name)
                        self.state["last_search"] = 0
                self.state["last_reserve_check"] = now
            if active_ok or self.state.get("pending"):
                active_ok = self.refill(active, active_ok, emergency=not active_ok,
                                        initiator="TELEGRAM" if mode == "--reselect" else "WATCHDOG",
                                        switch_reason=switch_reason)
        self.save()
        return 0 if active_ok else 1


def fetch_feed(spec, *, allow_ech_fallback=False):
    raw = download(spec)
    if raw.strip() == b"Access denied":
        raise RefreshError("проверка содержимого", "Relay отказал в доступе", curl=0, http=200, profiles=0)
    if raw.strip() == b"Subscription unavailable":
        raise RefreshError("проверка содержимого", "Relay сообщил о недоступности подписки",
                           curl=0, http=200, profiles=0)
    try:
        return parse_feed(spec, raw, allow_ech_fallback=allow_ech_fallback)
    except RefreshError:
        raise
    except IO_ERRORS as error:
        raise RefreshError("разбор", "не удалось прочитать профили", curl=0, http=200,
                           code=type(error).__name__) from None


def rendered_names(spec, data):
    if spec["format"] == "yaml":
        identities = (row["name"] for row in json.loads(data)["proxies"])
    elif spec["format"] == "base64-uri":
        identities = (uri_frame(line)[0].removesuffix(MLKEM_SUFFIX)
                      for line in data.decode().splitlines() if "://" in line)
    else:
        identities = (urlsplit(line).fragment for line in data.decode().splitlines() if "://" in line)
    return [local_name(spec, identity) for identity in identities]


def date_context(config):
    zone = config["NIGHT_TZ"]
    env = os.environ.copy()
    if zone != "LOCAL":
        env["TZ"] = zone
    date, hour = subprocess.check_output(["date", "+%Y-%m-%d %H"], env=env, text=True).split()
    return date, hour, zone


def due_nightly(config, now, date, hour, zone):
    if hour != config["NIGHT_HOUR"]:
        return False
    marker = STATE / "nightly-last-date"
    fields = marker.read_text().split() if marker.exists() else []
    if fields and fields[0] >= date:
        return False
    if len(fields) == 3 and fields[1].isdigit() and fields[2] != zone and now - int(fields[1]) < 86400:
        return False
    return True


def main(arguments):
    command, *args = arguments
    mode = args[0] if args else "normal"
    if (command not in ("optimize", "watchdog") or len(args) > 1 or mode not in {
        "optimize": ("normal", "--force", "--recheck", "--refresh"),
        "watchdog": ("normal", "--reselect", "--speed-current", "--switch-cached", "--deep-check", "--activate-priority"),
    }[command]):
        return 2
    config = load_config()
    now = int(time.time())
    date, hour, zone = date_context(config)
    if command == "optimize" and mode == "normal" and not due_nightly(config, now, date, hour, zone):
        return 0
    check_updates = False
    failure = None
    with ExitStack() as stack:
        wait = 0 if mode in ("normal", "--refresh") else 60
        if command == "optimize" or mode == "--activate-priority":
            stack.enter_context(lock(LOCKS[0]))
        stack.enter_context(lock(LOCKS[1], wait))
        optimizer = Optimizer(config, sources())
        if command == "watchdog":
            return optimizer.watchdog(mode)
        if mode == "--refresh":
            optimizer.refresh(manual=True)
            print("\n".join(optimizer.refresh_details.values()))
            return int(any(status == "error" for status, _ in optimizer.refresh_report.values()))
        if mode == "normal":
            if not due_nightly(config, now, date, hour, zone):
                return 0
            if now - optimizer.state.get("nightly_attempt", 0) < 600:
                return 0
            optimizer.state["nightly_attempt"] = now
            check_updates = optimizer.state.get("version_check_date") != date
            if check_updates:
                optimizer.state["version_check_date"] = date
            optimizer.save()
        try:
            ok, retained = optimizer.optimize(mode, now, date)
            if ok and mode in ("normal", "--force"):
                atomic_write(STATE / "nightly-last-date", f"{date} {int(time.time())} {zone}\n".encode())
        except IO_ERRORS as error:
            log(f"optimization failed ({type(error).__name__})")
            ok = False
            failure = "Ошибка цикла оптимизации. Подробности в локальном журнале."

    if mode != "--recheck":
        details = []
        errors = [optimizer.refresh_details[key] for key, (status, _) in optimizer.refresh_report.items()
                  if status == "error"]
        if errors:
            used_cache = any(origin == "cached" for _, origin in optimizer.refresh_report.values())
            heading = ("Ошибки обновления источников. Использован кеш."
                       if ok and used_cache else "Ошибки обновления источников.")
            details.append(heading + "\n" + "\n".join(errors))
        if not ok and optimizer.speed_summary:
            details.append(f"Квоты Speed: {optimizer.speed_summary['speed_policy']} · "
                           f"кандидаты: {optimizer.speed_summary['speed_by_provider']}")
        if check_updates:
            versions = check_versions()
            if versions:
                details.append("Стабильные версии компонентов\n" + versions)
        if ok:
            notify("--notify-nightly", retained=retained, details="\n\n".join(details), report=optimizer.night_report)
        else:
            notify("--notify-nightly-error",
                   failure or "Нет рабочих серверов. Рабочая конфигурация и подписка Home сохранены.",
                   details="\n\n".join(details))
    return 0 if ok else 1


def stop(*_):
    raise KeyboardInterrupt


if __name__ == "__main__":
    os.umask(0o077)
    signal.signal(signal.SIGTERM, stop)
    try:
        sys.exit(main(sys.argv[1:]))
    except Busy:
        sys.exit(0 if len(sys.argv) == 2 else 2)
    except KeyboardInterrupt:
        sys.exit(130)
    except IO_ERRORS as error:
        log(f"operation failed ({type(error).__name__})")
        if sys.argv[1:] in (["optimize"], ["optimize", "--force"]):
            notify("--notify-nightly-error", "Ошибка цикла оптимизации. Подробности в локальном журнале.")
        sys.exit(1)
