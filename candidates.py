"""Parse the candidate formats accepted by the CheckTurn command-line tools."""

import ipaddress
import re
from dataclasses import dataclass, field
from pathlib import Path


_HOST_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
_PORT = re.compile(r"[0-9]+")
_USERINFO = re.compile(r"(?:[A-Za-z0-9._~!$&'()*+,;=:-]|%[0-9A-Fa-f]{2})*")


@dataclass(frozen=True)
class Candidate:
    uri: str = field(repr=False)
    host: str
    port: int
    username: str = field(default="", repr=False)
    password: str = field(default="", repr=False)

    @property
    def address(self) -> str:
        return f"{self.host}:{self.port}"


def _endpoint(value: str) -> tuple[str, int]:
    host, sep, port = value.rpartition(":")
    if not sep or not host or not _PORT.fullmatch(port):
        raise ValueError("中继须使用 IPv4 或主机名及端口")
    significant_port = port.lstrip("0")
    if not significant_port or len(significant_port) > 5 or int(significant_port) > 65535:
        raise ValueError("中继端口须在 1–65535 之间")

    dns_name = host.removesuffix(".")
    if len(dns_name) > 253 or not all(_HOST_LABEL.fullmatch(label) for label in dns_name.split(".")):
        raise ValueError("无效的中继主机名")
    if all(label.isdecimal() for label in dns_name.split(".")):
        try:
            host = str(ipaddress.IPv4Address(host))
        except ValueError:
            raise ValueError("无效的 IPv4 地址") from None
    return host.lower(), int(significant_port)


def parse_candidate(line: str) -> Candidate | None:
    """Return the canonical candidate, or None for an empty or comment line."""
    line = line.removesuffix("\n").removesuffix("\r")
    if "\n" in line or "\r" in line:
        raise ValueError("每行只能包含一个候选")
    value = line.split("#", 1)[0].strip()
    if not value:
        return None

    username = password = ""
    has_credentials = False
    if "|" in value:
        endpoint, *login = value.split("|")
        if len(login) == 2:
            username, password = login
        elif len(login) == 1:
            username, sep, password = login[0].partition(":")
            if not sep:
                raise ValueError("单管道格式须使用 user:pass")
        else:
            raise ValueError("无效的管道字段数量")
        has_credentials = True
    else:
        endpoint = value.removeprefix("turn://")
        if "@" in endpoint:
            credentials, _, endpoint = endpoint.partition("@")
            username, sep, password = credentials.partition(":")
            if not sep:
                raise ValueError("URI 凭据须使用 user:pass")
            has_credentials = True

    host, port = _endpoint(endpoint)
    if has_credentials and (
        not username or ":" in username
        or not _USERINFO.fullmatch(username) or not _USERINFO.fullmatch(password)
    ):
        raise ValueError("无效的中继凭据格式")

    # Reuse the exact credential text used by existing URI and bridge callers.
    userinfo = f"{username}:{password}@" if has_credentials else ""
    return Candidate(f"turn://{userinfo}{host}:{port}", host, port, username, password)


def read_candidates(path: str | Path) -> list[Candidate]:
    """Validate all lines and return each candidate once in first-seen order."""
    candidates: dict[str, Candidate] = {}
    with open(path, "rb") as handle:
        for line_number, raw in enumerate(handle, 1):
            try:
                line = raw.decode("utf-8-sig" if line_number == 1 else "utf-8")
                candidate = parse_candidate(line)
            except UnicodeDecodeError:
                raise ValueError(f"{path}:{line_number}: 候选必须采用 UTF-8 编码") from None
            except ValueError as exc:
                raise ValueError(f"{path}:{line_number}: {exc}") from None
            if candidate is not None:
                candidates.setdefault(candidate.uri, candidate)
    return list(candidates.values())
