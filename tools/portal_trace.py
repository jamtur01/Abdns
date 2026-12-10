"""Record a bounded macOS captive-portal test. Run as the Mac login user."""

import argparse
from contextlib import ExitStack
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from html import unescape
from html.parser import HTMLParser
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import urljoin, urlsplit

PROBE = "http://captive.apple.com/hotspot-detect.html"
HOST = "captive.apple.com"
GRINCH = "/Applications/Grinch.app/Contents/MacOS/Grinch"
JS_LOCATION = re.compile(
    r"""\blocation(?:\.href)?\s*=\s*['"]([^'"]+)['"]"""
    r"""|\blocation\.(?:replace|assign)\(\s*['"]([^'"]+)['"]""",
    re.I,
)
APPLE = {b"success", b"<html><head><title>success</title></head><body>success</body></html>"}


def now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def run(*cmd, timeout=5):
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=timeout, check=False)
        return p.returncode, p.stdout
    except subprocess.TimeoutExpired:
        return 124, b""
    except OSError:
        return 127, b""


def origin(value):
    """Return a navigable origin without user information, path, query, or fragment."""
    try:
        url = urlsplit(urljoin(PROBE, unescape(value.strip())))
        if url.scheme not in {"http", "https"} or not url.hostname or url.username is not None:
            return None
        host = url.hostname.encode("idna").decode("ascii")
        if not re.fullmatch(r"[a-zA-Z0-9.:_-]+", host):
            return None
        name = f"[{host}]" if ":" in host else host
        return f"{url.scheme}://{name}" + (f":{url.port}" if url.port else "")
    except (ValueError, UnicodeError):
        return None


class Page(HTMLParser):
    """Describe common portal landing pages without collecting page contents."""

    def __init__(self):
        super().__init__()
        self.tags = set()
        self.targets = set()

    def target(self, kind, value):
        target = origin(value)
        if target:
            self.targets.add((kind, target))

    def handle_starttag(self, tag, attrs):
        if tag in {"html", "script", "meta", "form", "iframe", "frame", "title", "body"}:
            self.tags.add(tag)
        fields = dict(attrs)
        if tag in {"iframe", "frame", "form"}:
            if value := fields.get("action" if tag == "form" else "src"):
                self.target(tag, value)
        if tag == "meta" and (fields.get("http-equiv") or "").lower() == "refresh":
            match = re.search(r"""\burl\s*=\s*(.*)""", fields.get("content") or "", re.I)
            if match:
                self.target("meta-refresh", match[1].strip(""" '" """))

    def handle_data(self, data):
        if self.lasttag == "script":
            for match in re.finditer(r"""https?://[^\s'"<>]+""", data, re.I):
                self.target("script-reference", match[0])
            for match in JS_LOCATION.finditer(data):
                self.target("script-location", match[1] or match[2])


def describe(response):
    boundary = re.search(rb"\r?\n\r?\n", response)
    if not boundary:
        return {"framing": "incomplete", "bytes": len(response)}
    headers = response[: boundary.start()].decode("latin1")
    body = response[boundary.end() :]
    page = Page()
    try:
        page.feed(body.decode("utf-8", errors="replace"))
        page.close()
    except ValueError:
        pass
    location = re.search(r"(?im)^location:[ \t]*(.+)$", headers)
    if location:
        page.target("http-location", location[1])
    status = re.match(r"HTTP/[\d.]+ (\d{3})", headers)
    return {
        "status": int(status[1]) if status else None,
        "separator": boundary.group().decode(),
        "body_bytes": len(body),
        "apple_success": body.strip().lower() in APPLE,
        "tags": sorted(page.tags),
        "targets": sorted(page.targets),
    }


def wire(address):
    deadline = time.monotonic() + 7
    data = bytearray()
    stage = "connect"
    try:
        with socket.create_connection((address, 80), timeout=3) as conn:
            stage = "write"
            conn.sendall(
                b"GET /hotspot-detect.html HTTP/1.0\r\nHost: captive.apple.com\r\n"
                b"User-Agent: CaptiveNetworkSupport\r\n\r\n"
            )
            stage = "read"
            while len(data) < 65536:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError
                conn.settimeout(min(4, remaining))
                chunk = conn.recv(min(8192, 65536 - len(data)))
                if not chunk:
                    return {"end": "eof", **describe(bytes(data))}
                data.extend(chunk)
            return {"end": "size_limit", **describe(bytes(data))}
    except OSError as error:
        return {"end": stage, "error": type(error).__name__, **describe(bytes(data))}


def http(scheme):
    # Disable curlrc and proxies for reproducible probes. Never follow a login URL.
    cmd = [
        "/usr/bin/curl",
        "-q",
        "--noproxy",
        "*",
        "-s",
        "-i",
        "--max-time",
        "3",
        "--max-filesize",
        "65536",
        "-w",
        "\nTRACE %{remote_ip} %{time_namelookup}"
        " %{time_connect} %{time_appconnect} %{time_starttransfer}",
    ]
    code, payload = run(*cmd, PROBE.replace("http:", scheme + ":"))
    response, _, metrics = payload.rpartition(b"\nTRACE ")
    return {"exit": code, "timing": metrics.decode("ascii", errors="replace"), **describe(response)}


def dns(server, family):
    code, result = run(
        "/usr/bin/dig",
        "@" + server,
        HOST,
        family,
        "+time=1",
        "+tries=1",
        "+noall",
        "+comments",
        "+answer",
        timeout=2,
    )
    rcode = re.search(rb"status: (\w+)", result)
    addresses = []
    for raw in re.findall(rb"\sIN\s+" + family.encode() + rb"\s+(\S+)", result):
        try:
            addresses.append(str(ipaddress.ip_address(raw.decode("ascii"))))
        except ValueError:
            continue
    return {"exit": code, "rcode": rcode[1].decode() if rcode else None, "addresses": addresses}


def grinch():
    if not Path(GRINCH).exists():
        return {"available": False}
    code, raw = run(GRINCH, "--test", PROBE)
    final = re.search(rb"(?m)^Final:\s+(\S+)", raw)
    browser = re.search(rb"(?m)^Browser:\s+([\w.-]+)", raw)
    return {
        "exit": code,
        "test_origin": origin(final[1].decode()) if final else None,
        "browser": browser[1].decode() if browser else None,
    }


def chrome(start, hosts, base):
    visits = set()
    errors = set()
    # Chrome can exclusively lock History. Immutable reads see checkpointed visits only.
    for path in base.glob("*/History"):
        for mode in ("mode=ro", "immutable=1"):
            try:
                db = sqlite3.connect(path.as_uri() + "?" + mode, uri=True, timeout=0.05)
                try:
                    db.create_function("trace_host", 1, lambda value: urlsplit(value).hostname)
                    marks = ",".join("?" for _ in hosts)
                    rows = db.execute(
                        "SELECT visits.visit_time,urls.url FROM visits JOIN urls ON urls.id=visits.url "
                        f"WHERE visit_time>=? AND trace_host(urls.url) IN ({marks})",
                        (int((start + 11644473600) * 1e6), *hosts),
                    )
                    for stamp, raw in rows:
                        if safe := origin(raw):
                            visits.add((stamp / 1e6 - 11644473600, safe))
                finally:
                    db.close()
                break
            except (sqlite3.Error, OSError, ValueError) as exc:
                if mode == "immutable=1":
                    errors.add(type(exc).__name__)
    return {"visits": sorted(visits), "errors": sorted(errors)}


def network(interface):
    def option(*args):
        return run("/usr/sbin/ipconfig", *args)[1].decode().strip()

    return {
        "interface": interface,
        "ip": option("getifaddr", interface),
        "gateway": option("getoption", interface, "router"),
        "dhcp_dns": option("getoption", interface, "domain_name_server").split(),
    }


def snapshot(net, pool):
    work = {
        "system_http": pool.submit(http, "http"),
        "system_https": pool.submit(http, "https"),
        "status": pool.submit(run, "abdns", "--json", "status"),
        "system_lookup": pool.submit(run, "/usr/bin/dscacheutil", "-q", "host", "-a", "name", HOST),
    }
    for server in dict.fromkeys(["127.0.0.1", *net["dhcp_dns"]]):
        for family in ("A", "AAAA"):
            work[f"dns_{server}_{family}"] = pool.submit(dns, server, family)
    for server in net["dhcp_dns"]:
        for ip in work[f"dns_{server}_A"].result()["addresses"][:2]:
            if ip not in work:
                work[ip] = pool.submit(wire, ip)
    row = {key: future.result() for key, future in work.items()}
    code, raw = row["status"]
    try:
        status = json.loads(raw)
        row["status"] = {
            k: status.get(k)
            for k in ("pid", "mode", "system_dns", "answering_server", "portal_remaining_seconds")
        }
    except ValueError:
        row["status"] = {"exit": code}
    code, raw = row["system_lookup"]
    row["system_lookup"] = {
        "exit": code,
        "answers": re.findall(r"(?m)^(?:ipv6_address|ip_address): ([0-9a-fA-F:.]+)$", raw.decode()),
    }
    return row


def browser_routes(started, offsets, hosts):
    log_dir = Path.home() / "Library/Logs/Grinch"
    for path in log_dir.glob("Grinch_*.log"):
        stat = path.stat()
        if stat.st_mtime < started or stat.st_size == offsets.get(path):
            continue
        with path.open("rb") as stream:
            stream.seek(offsets.get(path, 0))
            while line := stream.readline():
                if not line.endswith(b"\n"):
                    break
                offsets[path] = stream.tell()
                try:
                    event = json.loads(line)
                    if event.get("event") != "resolve" or event.get("ts", 0) < started:
                        continue
                    raw = event.get("url", "")
                    if urlsplit(raw).hostname in hosts:
                        yield {
                            "route_utc": datetime.fromtimestamp(event["ts"], timezone.utc).isoformat(),
                            "requested": origin(raw),
                            "final": origin(event.get("final") or raw),
                            "browser": event.get("browser"),
                            "rewritten": event.get("rewritten"),
                        }
                except (ValueError, UnicodeError):
                    continue


def follow(cmd, path, select, cleanup):
    """Copy only selected events to the capture and report any collector failure."""
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    stream = proc.stdout
    assert stream is not None

    def copy():
        with path.open("x", buffering=1) as out:
            for line in stream:
                if event := select(line.decode(errors="replace")):
                    print(json.dumps({"utc": now(), "event": event}), file=out)
            print(json.dumps({"utc": now(), "collector_exit": proc.wait()}), file=out)

    worker = threading.Thread(target=copy)
    worker.start()

    def stop():
        if proc.poll() is None:
            proc.terminate()
        worker.join(5)

    cleanup.callback(stop)


def daemon_event(line):
    match = re.match(r"^([0-9 :\-]+ UTC) (.*)", line)
    if not match:
        return None
    message = match[2]
    if message.startswith(("portal browser launch failed", "cannot start portal browser")):
        message = message.split(":", 1)[0]
    if message.startswith(("portal ", "network:", "DoH connections refreshed")) or (
        " unreachable:" in message and " " not in message.split(" unreachable:", 1)[0]
    ):
        return f"{match[1]} {message}"
    return None


def launch_event(line):
    try:
        data = json.loads(line)
    except ValueError:
        return None
    target = re.search(
        r"targeting \[app<application\.(com\.(?:google\.Chrome|grinch\.browser))\.",
        data.get("eventMessage", ""),
    )
    return {"app": target[1], "system_time": data.get("timestamp")} if target else None


def record(args, directory):
    # Grinch logs its dry run as a route. Finish it before recording real launches.
    route_test = grinch()
    started = time.time()
    profiles = Path.home() / "Library/Application Support/Google/Chrome"
    hosts = {HOST, *args.portal_host}
    offsets = {
        p: p.stat().st_size for p in (Path.home() / "Library/Logs/Grinch").glob("Grinch_*.log")
    }
    with (
        ExitStack() as cleanup,
        (directory / "trace.jsonl").open("x", buffering=1) as out,
        ThreadPoolExecutor(12) as pool,
    ):

        def emit(event, data):
            print(json.dumps({"utc": now(), "event": event, **data}), file=out)

        emit("start", {"grinch": route_test, "chrome_history": "checkpointed visits may lag"})
        log = "/var/log/abdns/abdns.log"
        tail = ["/usr/bin/tail", "-n", "0", "-F", log]
        if not os.access(log, os.R_OK):
            if run("/usr/bin/sudo", "-n", "true")[0]:
                raise SystemExit("Daemon log requires sudo. Run sudo -v in this terminal first.")
            tail = ["/usr/bin/sudo", "-n", *tail]
        follow(tail, directory / "daemon.jsonl", daemon_event, cleanup)
        predicate = (
            'process == "runningboardd" AND eventMessage CONTAINS[c] "frontmost" AND '
            '(eventMessage CONTAINS "com.google.Chrome" OR '
            'eventMessage CONTAINS "com.grinch.browser")'
        )
        follow(
            ["/usr/bin/log", "stream", "--info", "--style", "ndjson", "--predicate", predicate],
            directory / "launch.jsonl",
            launch_event,
            cleanup,
        )
        last = None
        visits = set()
        while time.time() - started < args.seconds and not (directory / "stop").exists():
            tick = time.monotonic()
            net = network(args.interface)
            if net != last:
                # Drop search domains and PAC URLs; keep resolver interfaces and server addresses.
                _, raw = run("/usr/sbin/scutil", "--dns")
                dns_lines = [
                    line.strip()
                    for line in raw.decode().splitlines()
                    if re.match(r"\s*(nameserver\[|if_index\s*:|resolver #)", line)
                ]
                _, raw = run("/usr/sbin/scutil", "--proxy")
                flags = re.findall(r"(?m)^\s*(\w+Enable)\s*:\s*(\d+)$", raw.decode())
                emit("network", {**net, "resolvers": dns_lines, "proxy_flags": flags})
                last = net
            row = snapshot(net, pool)
            for value in row.values():
                for _, target in value.get("targets", []):
                    hosts.add(urlsplit(target).hostname)
            emit("sample", {**net, **row})
            for route in browser_routes(started, offsets, hosts):
                emit("browser_route", route)
            history = chrome(started, hosts, profiles)
            current = set(history["visits"])
            for stamp, target in sorted(current - visits):
                emit(
                    "chrome_visit",
                    {"visit_utc": datetime.fromtimestamp(stamp, timezone.utc).isoformat(), "origin": target},
                )
            visits |= current
            if history["errors"]:
                emit("browser_history_error", {"errors": history["errors"]})
            time.sleep(max(0, 3 - (time.monotonic() - tick)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--interface", required=True)
    parser.add_argument("--seconds", type=int, default=600)
    parser.add_argument("--portal-host", action="append", default=[])
    args = parser.parse_args()
    if sys.platform != "darwin" or os.geteuid() == 0 or not shutil.which("abdns"):
        parser.error("run as the login user on macOS with abdns on PATH")
    if not 1 <= args.seconds <= 3600:
        parser.error("choose a duration between 1 and 3600 seconds")
    os.umask(0o077)
    directory = Path(tempfile.mkdtemp(prefix="abdns-portal-trace-"))
    print(directory, flush=True)
    record(args, directory)


if __name__ == "__main__":
    main()
