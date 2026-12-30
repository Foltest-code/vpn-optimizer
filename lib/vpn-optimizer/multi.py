"""VPN Optimizer multi-provider scheduling, benchmarking and recovery."""
from collections import Counter, deque
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import ExitStack, contextmanager
import csv
from datetime import datetime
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
import time
from urllib.parse import urlsplit

from common import load_config
from mihomo import Mihomo, atomic_write, excluded_names, server_id, server_name
from providers import (STATE, SOURCE_DIR, IO_ERRORS, MLKEM_SUFFIX, RefreshError, cache_path,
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
DAY_SEARCH_LIMIT = 32
WORKERS = 4
CLASSES = ("GOOD", "RESERVE", "SLOW", "UNMEASURED")
STATS_HEADER = ("timestamp", "provider", "source", "refresh_result", "subscription",
                "received", "duplicates", "incompatible", "unique_compatible", "checked",
                "working", "failed", "unchecked", *CLASSES)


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


def notify(*arguments, retained=False, details=''):
    if not os.access(BOT, os.X_OK):
        return
    try:
        result = subprocess.run([str(BOT), *arguments],
                                env={**os.environ, "VPN_OPTIMIZER_CATALOG_RETAINED": str(int(retained)),
                                     "VPN_OPTIMIZER_NIGHT_DETAILS": details},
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


def trace(proxy):
    result = curl(proxy, TRACE, "-", "\n%{http_code} %{time_starttransfer}", 7, max_size=4096)
    body, _, metadata = result.stdout.rpartition(b"\n")
    if result.returncode or not metadata.startswith(b"200 ") or not parse_trace(body):
        return False, 0
    return True, max(1, round(float(metadata.split()[1]) * 1000))


def download_speed(proxy):
    result = curl(proxy, SPEED, os.devnull, "%{http_code} %{size_download} %{speed_download}", 10)
    try:
        code, size, speed = result.stdout.split()
        if result.returncode in (0, 28) and code == b"200" and float(size) > 0:
            value = float(speed) * 8 / 1_000_000
            if math.isfinite(value) and value > 0:
                return value
    except ValueError:
        pass
    return None


def category(speed):
    if speed is None:
        return "UNMEASURED"
    if speed >= 20:
        return "GOOD"
    return "RESERVE" if speed >= 8 else "SLOW"


def excluded_identities(names):
    return {name.rpartition(" ")[2] for name in names
            if re.fullmatch(r"[a-f0-9]{64}", name.rpartition(" ")[2])}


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


def speed_provider_priority(raw, specs):
    if raw is None:
        return {}
    if raw.startswith('"') and raw.endswith('"'):
        raw = raw[1:-1]
    providers = {name.lower(): name for name in ("PremierVPN", "Xeovo")}
    providers.update((spec["provider"].lower(), spec["provider"]) for spec in specs)
    providers.setdefault("premier", providers["premiervpn"])
    priority = {}
    for entry in raw.split(","):
        match = re.fullmatch(r"([A-Za-z0-9_-]+):([1-9][0-9]?)", entry.strip())
        if match is None:
            raise ValueError("ожидается список провайдер:квота")
        provider = providers.get(match[1].lower())
        if provider is None or provider in priority:
            raise ValueError("неизвестный или повторяющийся провайдер")
        priority[provider] = int(match[2])
    if sum(priority.values()) > SPEED_LIMIT:
        raise ValueError(f"сумма квот превышает {SPEED_LIMIT}")
    return priority


def speed_candidates(best_latency, pool, priority):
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
    return list(dict.fromkeys([*selected, *best_latency]))[:SPEED_LIMIT]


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
    with STATS.open("ab", buffering=0) as stream:
        start = stream.tell()
        try:
            if stream.write(data) != len(data):
                raise OSError("Incomplete provider statistics write")
            os.fsync(stream.fileno())
        except OSError:
            stream.truncate(start)
            raise


class Optimizer:
    def __init__(self, config, specs):
        self.config = config
        self.historical_stats = config.get("HISTORICAL_STATS", "1") == "1"
        self.diagnostic_logging = config.get("DIAGNOSTIC_LOGGING", "1") == "1"
        self.api = Mihomo(config)
        self.specs = specs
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
                if self.api.current() != active:
                    self.api.select(active)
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
                      and identity not in excluded_ids and row["label"] not in excluded
                      and row["name"] not in excluded]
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

    def check(self, name, slot):
        try:
            ok, delay = self.via_test(name, slot, trace)
            return {"ok": ok, "delay": delay, "at": int(time.time()), "speed": None}
        except IO_ERRORS:
            return None

    def remember(self, identity, outcome):
        if outcome is not None:
            last_working = (outcome["at"] if outcome["ok"]
                            else self.history.get(identity, {}).get("last_working"))
            record = {**outcome, "last_working": last_working}
            if self.historical_stats:
                row = self.pool[identity]
                record.update(anchor=row["anchor"], label=row["label"])
            self.history[identity] = record

    def check_all(self, results):
        identities = list(self.pool)
        def check_lane(slot, work):
            for count, identity in enumerate(work, 1):
                results[identity] = self.check(self.pool[identity]["name"], slot)
                if self.diagnostic_logging and count % 50 == 0:
                    log(f"{slot[0]}: checked {count}/{len(work)}")
        with ThreadPoolExecutor(max_workers=len(self.slots)) as executor:
            for task in as_completed([executor.submit(check_lane, slot, identities[index::len(self.slots)])
                                      for index, slot in enumerate(self.slots)]):
                task.result()

    def switch(self, candidate, current):
        if candidate == current:
            return True
        try:
            self.api.select(server_id(candidate))
            if self.api.current() == server_id(candidate) and trace(self.config["PROXY_URL"])[0]:
                return True
        except IO_ERRORS:
            pass
        self.api.select(server_id(current))
        if self.api.current() != server_id(current):
            raise RuntimeError("Could not restore the work selector")
        return False

    def measure_speed(self, plan, results, *, parallel):
        def measure(identity, slot):
            try:
                results[identity]["speed"] = self.via_test(self.pool[identity]["name"], slot, download_speed)
            except IO_ERRORS:
                pass

        if not parallel:
            for identity in plan:
                measure(identity, self.slots[0])
            return

        queue = deque(plan)

        def measure_lane(slot):
            while True:
                try:
                    identity = queue.popleft()
                except IndexError:
                    return
                measure(identity, slot)

        with ThreadPoolExecutor(max_workers=len(self.slots)) as executor:
            for task in as_completed([executor.submit(measure_lane, slot) for slot in self.slots]):
                task.result()

    def optimize(self, mode, started, date):
        full = mode != "--recheck"
        results = {}
        run_kind = {"--force": "force", "--recheck": "recheck"}.get(mode, "nightly")
        origin = server_name(self.api.current())
        try:
            if full:
                self.refresh()
            else:
                self.load_pool()
            if self.diagnostic_logging:
                log(f"{run_kind}: {len(self.pool)} unique candidates")
            with self.restore_test():
                if full:
                    self.check_all(results)
                else:
                    ordered = sorted((identity for identity in self.pool if identity in self.history
                                      and self.history[identity]["ok"]),
                                     key=lambda identity: quality(self.history[identity]))
                    for identity in ordered[:SPEED_LIMIT]:
                        results[identity] = self.check(self.pool[identity]["name"], self.slots[0])
                working = [identity for identity, result in results.items() if result and result["ok"]]
                best_latency = sorted(working, key=lambda identity: results[identity]["delay"])
                priority = {}
                invalid_priority = False
                if full:
                    try:
                        priority = speed_provider_priority(self.config.get("SPEED_PROVIDER_PRIORITY"), self.specs)
                    except ValueError as error:
                        invalid_priority = True
                        log(f"SPEED_PROVIDER_PRIORITY: {error}. Используется прежний отбор.")
                speed_plan = speed_candidates(best_latency, self.pool, priority)
                self.measure_speed(speed_plan, results, parallel=bool(priority))
                if full:
                    self.speed_summary = self.summarize_speed(speed_plan, results, priority, invalid_priority)
            for identity, result in results.items():
                self.remember(identity, result)
                if result is not None:
                    self.state.setdefault("pending", {}).pop(identity, None)
            ranked = sorted(working, key=lambda identity: (*quality(results[identity]), identity))
            if any(result is None for result in results.values()) and full:
                log("some candidates were unverified due to TEST/API errors")
            selected = next((identity for identity in ranked if self.switch(self.pool[identity]["name"], origin)), None)
            if selected is None:
                self.save()
                return False, False
            provenance = {identity: self.pool[identity]["providers"] for identity in ranked}
            backups = reserve_pool(ranked, selected, provenance)
            if full:
                self.reserves[:] = [self.pool[identity]["name"] for identity in backups]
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
            log(f"{run_kind}: {len(working)}/{len(self.pool)} working, {len(self.reserves)} reserves, "
                f"{len(speed_plan)} speed samples, elapsed {int(time.time()) - started}s")
            return True, retained
        finally:
            if full and self.historical_stats:
                write_stats(datetime.fromtimestamp(started).astimezone().isoformat(timespec="seconds"),
                            self.specs, self.caches, self.refresh_report, results)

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

    def refill(self, active, working, *, emergency=False, cached_only=False):
        now = int(time.time())
        pending = self.state.setdefault("pending", {})
        due = now - self.state.get("last_search", 0) >= HOUR
        if emergency:
            due = now - self.state.get("emergency_search", 0) >= HOUR
        plan = self.order(active)
        reserve_ids = {self.members.get(name, {}).get("id") for name in self.reserves}
        tested = set()

        def accept(name):
            nonlocal active, working
            if not working:
                if not self.switch(name, active):
                    return False
                notify("--notify-switch", server_id(active), server_id(name), "ChatGPT Trace")
                active, working = name, True
                self.reserves[:] = [item for item in self.reserves if item != name]
                self.state["last_search"] = 0
            elif name != active and name not in self.reserves and len(self.reserves) < RESERVES:
                self.reserves.append(name)
            return True

        if not working:
            # A reserve must pass a trace through TEST before the work selector is changed.
            alternatives = list(self.reserves)
            if cached_only:
                alternatives = [self.pool[item]["name"] for item in plan if self.history.get(item, {}).get("ok")]
                alternatives = list(dict.fromkeys([*alternatives, *self.reserves]))
                alternatives.sort(key=lambda name:
                                  quality(self.history.get(self.members.get(name, {}).get("id"), {})))
            for name in alternatives:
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
            if not (mandatory or needed) or name in tested or (identity in reserve_ids and not mandatory):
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
            result = curl(self.config["PROXY_URL"], DEEP, os.devnull, "%{http_code} %{size_download}", 10)
            return int(result.returncode != 0 or result.stdout.split() != [b"200", b"65536"])
        excluded = set(excluded_names())
        excluded_ids = excluded_identities(excluded)

        def allowed(name):
            member = self.members.get(name, {})
            return name not in excluded and member.get("label") not in excluded and member.get("id") not in excluded_ids

        original_reserves = len(self.reserves)
        self.reserves[:] = [name for name in self.reserves
                            if name != active and name in self.members and allowed(name)]
        now = int(time.time())
        active_ok = allowed(active) and trace(self.config["PROXY_URL"])[0] and self.api.current() == identifier
        if not active_ok and mode == "normal":
            time.sleep(2)
            active_ok = allowed(active) and trace(self.config["PROXY_URL"])[0] and self.api.current() == identifier
        if mode == "--switch-cached":
            with self.restore_test():
                switched = self.refill(active, False, cached_only=True)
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
                active_ok = self.refill(active, False, emergency=True)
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
                active_ok = self.refill(active, active_ok, emergency=not active_ok)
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
        "watchdog": ("normal", "--reselect", "--speed-current", "--switch-cached", "--deep-check"),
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
        if command == "optimize":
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
            notify("--notify-nightly", retained=retained, details="\n\n".join(details))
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
