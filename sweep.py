"""Collect CheckTurn observations for an existing list of TURN candidates."""

import argparse
import errno
import http.client
import json
import os
import re
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path
from urllib.parse import urlsplit

from candidates import Candidate, read_candidates
from rank_data import (HEADER, PURITY_COLUMNS, UNKNOWN, clean_rows, fill_purity, purity_values,
                       valid_ip, write_rows)


IPPURE_URL = "https://my.ippure.com/v1/info"
IP_FALLBACK_URL = "https://api.ip.sb/ip"
GOOGLE_URL = "https://www.google.com/"
BURST_URL = "https://www.google.com/generate_204"
SPEED_BYTES = 500_000
SPEED_URL = f"https://speed.cloudflare.com/__down?bytes={SPEED_BYTES}"
GEO_URL = ("http://ip-api.com/batch?fields=status,countryCode,city,regionName,"
           "isp,org,as,proxy,hosting,query")
IPPURE_HEADERS = ("--user-agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                  "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
                  "--header", "Accept: application/json")
BRIDGE_READY = re.compile(r"^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2} "
                          r"turnbridge listening on 127\.0\.0\.1:([0-9]{1,5}) -> TURN ")
BRIDGE_AUTH_FAILED = re.compile(r"^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2} "
                                r"\[turn\] alloc slot \d+: allocate: relay returned 401$")
BRIDGE_BINARY = str(Path.cwd() / ("turnbridge.exe" if os.name == "nt" else "turnbridge"))


class Bridge:
    """Own the child process and consume its local readiness and auth reports."""

    def __init__(self, candidate: Candidate):
        self._candidate = candidate
        self._ready = threading.Event()
        self._port = None
        self.auth_failed = False
        self._process = None
        self._reader = None

    def _read_log(self, stream):
        try:
            for line in stream:
                match = BRIDGE_READY.match(line)
                if match:
                    port = int(match[1])
                    if 1 <= port <= 65535:
                        self._port = port
                        self._ready.set()
                if BRIDGE_AUTH_FAILED.match(line):
                    self.auth_failed = True
        finally:
            self._ready.set()

    def __enter__(self):
        candidate = self._candidate
        command = [BRIDGE_BINARY, "-listen", "127.0.0.1:0", "-server", candidate.address,
                   "-allocs", "1", "-max", "8"]
        if candidate.username:
            command.extend(("-u", candidate.username, "-p", candidate.password))
        self._process = subprocess.Popen(command, stdin=subprocess.DEVNULL,
                                         stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                                         encoding="utf-8", errors="replace")
        try:
            self._reader = threading.Thread(target=self._read_log, args=(self._process.stderr,),
                                            daemon=True)
            self._reader.start()
            if not self._ready.wait(5) or self._port is None:
                raise RuntimeError(f"本地桥接未报告监听地址（{candidate.address}）")
            self.ensure_running()
        except BaseException:
            self._stop()
            raise
        return self

    @property
    def proxy(self) -> str:
        return f"socks5h://127.0.0.1:{self._port}"

    def ensure_running(self):
        if self._process.poll() is not None:
            raise RuntimeError(f"本地桥接提前退出（{self._candidate.address}）")

    def _stop(self):
        process = self._process
        try:
            if process.poll() is None:
                process.terminate()
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=2)
        finally:
            if self._reader is not None and self._reader.ident is not None:
                self._reader.join(timeout=2)
            process.stderr.close()

    def __exit__(self, exc_type, exc, traceback):
        try:
            if exc_type is None:
                self.ensure_running()
        finally:
            self._stop()


@dataclass(frozen=True)
class CurlResponse:
    status: int
    body: bytes
    latency: Decimal | None
    redirect: str
    size: Decimal | None
    speed: Decimal | None


def _decimal(value) -> Decimal | None:
    if type(value) not in (int, Decimal):
        return None
    value = Decimal(value)
    return value if value.is_finite() and value >= 0 else None


def curl_probe(proxy, url, timeout, *, body_limit=None, options=()) -> CurlResponse | None:
    command = ["curl", "-q", "--silent", "--max-time", str(timeout),
               "--proxy", proxy, "--noproxy", "", "--output", "-" if body_limit else os.devnull,
               "--write-out", "\n%{json}\n"]
    if body_limit:
        command.extend(("--max-filesize", str(body_limit)))
    command.extend(options)
    command.extend(("--url", url))
    try:
        result = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, timeout=timeout + 2, check=False)
    except subprocess.TimeoutExpired:
        return None
    if result.returncode:
        if result.returncode < 0 or result.returncode in {1, 2, 3, 4, 23, 26, 27, 43, 48}:
            raise RuntimeError(f"curl 本地执行失败，状态码 {result.returncode}")
        return None

    body, separator, metadata = result.stdout.rstrip(b"\n").rpartition(b"\n")
    try:
        data = json.loads(metadata, parse_float=Decimal) if separator else None
    except (UnicodeError, ValueError):
        data = None
    if not isinstance(data, dict) or type(data.get("http_code")) is not int:
        raise RuntimeError("curl 未输出可解析的 HTTP 测量信息")
    redirect = data.get("redirect_url")
    return CurlResponse(data["http_code"], body, _decimal(data.get("time_total")),
                        redirect if isinstance(redirect, str) else "",
                        _decimal(data.get("size_download")), _decimal(data.get("speed_download")))


def _yn(value, *, invert=False):
    if not isinstance(value, bool):
        return "未取到"
    return "是" if value != invert else "否"


def _ippure_sample(proxy):
    response = curl_probe(proxy, IPPURE_URL, 8, body_limit=65_536, options=IPPURE_HEADERS)
    if response is not None and response.status == 200:
        try:
            payload = json.loads(response.body)
        except (ValueError, UnicodeError, RecursionError):
            payload = None
        if isinstance(payload, dict) and (address := valid_ip(payload.get("ip"))):
            return address, response.latency, payload
    return "", None, {}


def _ippure_fields(attributes):
    values = {}
    score = attributes.get("fraudScore")
    if type(score) is int and 0 <= score <= 100:
        values["fraud_score"] = str(score)
    residential = attributes.get("isResidential")
    if isinstance(residential, bool):
        values["residential"] = _yn(residential)
    broadcast = attributes.get("isBroadcast")
    if isinstance(broadcast, bool):
        values["native"] = _yn(broadcast, invert=True)
    return values


def _exit_ip(proxy):
    sample = _ippure_sample(proxy)
    if sample[0]:
        return (*sample, True)

    response = curl_probe(proxy, IP_FALLBACK_URL, 6, body_limit=4096)
    if response is not None and response.status == 200:
        address = valid_ip(response.body.decode("ascii", errors="replace"))
        if address:
            return address, response.latency, {}, True

    # Both sources failed to identify the exit. Use the second IPPure attempt now.
    time.sleep(1)
    return (*_ippure_sample(proxy), False)


def _precheck(candidate: Candidate) -> str:
    try:
        with socket.create_connection((candidate.host, candidate.port), timeout=3):
            return ""
    except ConnectionRefusedError:
        return "不通"
    except (socket.gaierror, TimeoutError):
        return "缺测"
    except OSError as exc:
        if exc.errno in {errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ECONNRESET, errno.ETIMEDOUT}:
            return "缺测"
        raise


def _google_observation(response: CurlResponse | None) -> tuple[str, str, str]:
    if response is None or not 100 <= response.status <= 599:
        return "", "", UNKNOWN
    code = str(response.status)
    if response.status == 429 or response.status >= 500:
        return code, "", UNKNOWN
    if 300 <= response.status < 400 and response.redirect:
        try:
            host = urlsplit(response.redirect).hostname or ""
        except ValueError:
            host = ""
        host = host.rstrip(".").lower()
        if host == "google.com.hk" or host.endswith(".google.com.hk"):
            return code, "大陆判定", "大陆判定"
        return code, response.redirect, "跳转异常"
    if response.status == 200 and not response.redirect:
        return code, "无", "正常"
    return code, response.redirect or "无", "不通"


def _bandwidth(proxy) -> str:
    response = curl_probe(proxy, SPEED_URL, 10)
    if (response is None or response.status != 200 or response.size != SPEED_BYTES
            or response.speed is None or response.speed <= 0):
        return ""
    return format(response.speed / (1024 ** 2), ".12g")


def _measure(proxy, row):
    address, latency, attributes, retry_available = _exit_ip(proxy)
    if not address:
        row[1] = row[-1] = "缺测"
        return
    row[1] = address
    row[2] = format(latency, ".6f") if latency is not None else ""
    row[7:11] = ["NA", "未取到", "未取到", "未取到"]
    fill_purity(row, _ippure_fields(attributes))
    row[3], row[4], row[-1] = _google_observation(curl_probe(proxy, GOOGLE_URL, 8))
    if row[-1] != "正常":
        return
    with ThreadPoolExecutor(max_workers=2) as executor:
        requests = [executor.submit(curl_probe, proxy, BURST_URL, 6) for _ in range(2)]
        results = [request.result() for request in requests]
    row[5] = str(sum(response is not None and response.status == 204 for response in results))
    row[6] = _bandwidth(proxy)
    if not row[6]:
        row[-1] = UNKNOWN
        return

    if retry_available and len(purity_values(row)) < len(PURITY_COLUMNS):
        retry_address, _, retry_attributes = _ippure_sample(proxy)
        if retry_address == address:
            fill_purity(row, _ippure_fields(retry_attributes))


def probe_candidate(candidate: Candidate) -> list[str]:
    row = [""] * len(HEADER)
    row[0] = candidate.uri
    if failure := _precheck(candidate):
        row[1] = row[-1] = failure
        return row
    with Bridge(candidate) as bridge:
        _measure(bridge.proxy, row)
    if row[1] == "缺测" and bridge.auth_failed:
        row[1] = row[-1] = "需要账密"
    return row


def enrich_geo(rows):
    ips = sorted({row[1] for row in rows if ":" not in row[1] and valid_ip(row[1])})
    by_ip = {}
    for start in range(0, len(ips), 15):
        chunk = ips[start:start + 15]
        request = urllib.request.Request(GEO_URL, data=json.dumps(chunk).encode("utf-8"),
                                        headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(request, timeout=20) as response:
                payload = json.loads(response.read(65_537))
            if not isinstance(payload, list):
                raise ValueError("Geo API 响应不是列表")
        except (OSError, http.client.HTTPException, ValueError, UnicodeError, RecursionError):
            print("Geo API 未取到可用数据", file=sys.stderr)
        else:
            expected = set(chunk)
            for record in payload:
                if (isinstance(record, dict) and record.get("status") == "success"
                        and (query := valid_ip(record.get("query"))) in expected):
                    by_ip[query] = record
        if start + 15 < len(ips):
            time.sleep(1.2)

    fields = ("countryCode", "city", "regionName", "isp", "as")
    for row in rows:
        record = by_ip.get(row[1])
        if record is None:
            continue
        row[11:16] = [value if isinstance(value := record.get(field), str) else "" for field in fields]
        row[16:18] = [_yn(value) if isinstance(value := record.get(field), bool) else ""
                      for field in ("proxy", "hosting")]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("candidates", nargs="?", type=Path, default=Path("candidates.txt"))
    parser.add_argument("rank", nargs="?", type=Path, default=Path("rank.csv"))
    parser.add_argument("workers", nargs="?", type=int, default=16)
    parser.add_argument("clean", nargs="?", type=Path)
    args = parser.parse_args(argv)
    if args.workers < 1:
        parser.error("worker 数量必须为正整数")
    try:
        candidates = read_candidates(args.candidates)
        rows = []
        if candidates:
            with ThreadPoolExecutor(max_workers=min(args.workers, len(candidates))) as executor:
                rows = list(executor.map(probe_candidate, candidates))
            enrich_geo(rows)
        write_rows(args.rank, rows)
        if args.clean is not None:
            write_rows(args.clean, clean_rows(rows))
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"采样失败：{exc}", file=sys.stderr)
        return 1
    print(f"candidates: {len(candidates)}")
    for verdict, count in sorted(Counter(row[-1] for row in rows).items()):
        print(f"{verdict}: {count}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
