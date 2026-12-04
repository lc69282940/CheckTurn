"""The shared CSV contract for sweep results and the published ranking."""
import csv
import ipaddress
import json
import math
import os
from pathlib import Path
import tempfile

HEADER = [
    "中继", "出口IP", "延迟秒", "Google状态码", "Google跳转", "并发", "带宽MB/s",
    "风控值", "纯净度", "是否家宽", "是否原生", "国家", "城市", "州", "运营商",
    "AS", "代理标记", "机房标记", "判定",
]
LEGACY_HEADER = [field for field in HEADER if field != "州"]
UNKNOWN = "缺测"
VERDICTS = {"正常", "不通", "需要账密", "不可达", "大陆判定", "跳转异常", UNKNOWN}
PURITY_COLUMNS = {"fraud_score": 7, "residential": 9, "native": 10}


def valid_ip(value):
    if not isinstance(value, str) or "%" in value:
        return ""
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return ""


def purity_label(score):
    if score <= 25:
        return "纯净"
    if score <= 60:
        return "中性"
    return "风险"


def purity_values(row):
    values = {}
    score = row[PURITY_COLUMNS["fraud_score"]]
    if len(score) <= 3 and score.isascii() and score.isdecimal() and int(score) <= 100:
        values["fraud_score"] = score
    for field in ("residential", "native"):
        value = row[PURITY_COLUMNS[field]]
        if value in ("是", "否"):
            values[field] = value
    return values


def fill_purity(row, values):
    """Fill missing measurements and derive a missing label from the score."""
    known = purity_values(row)
    filled = set()
    for field, column in PURITY_COLUMNS.items():
        if field in values and field not in known:
            row[column] = known[field] = values[field]
            filled.add(field)
    if row[8] in ("", "NA", "未取到", "-") and "fraud_score" in known:
        row[8] = purity_label(int(known["fraud_score"]))
    return filled


def bandwidth(row):
    if row[6] == "":
        return 0.0
    value = float(row[6])
    if not math.isfinite(value) or value < 0:
        raise ValueError("CSV bandwidth must be finite and nonnegative")
    return value


def is_qualified(row):
    return row[-1] == "正常" and bandwidth(row) > 0


def clean_rows(rows):
    return sorted((row for row in rows if is_qualified(row)), key=lambda row: (-bandwidth(row), row[0]))


def read_rows(path, *, legacy=False):
    with Path(path).open(encoding="utf-8-sig", newline="") as handle:
        reader = csv.reader(handle, strict=True)
        header = next(reader, None)
        old_format = legacy and header == LEGACY_HEADER
        if header != HEADER and not old_format:
            raise ValueError(f"{path}: invalid ranking header")
        rows = []
        for row in reader:
            line = reader.line_num
            if old_format and len(row) == len(LEGACY_HEADER):
                row.insert(HEADER.index("州"), "")
            if len(row) != len(HEADER) or not row[0] or row[-1] not in VERDICTS:
                raise ValueError(f"{path}:{line}: invalid ranking row")
            try:
                bandwidth(row)
            except ValueError as error:
                raise ValueError(f"{path}:{line}: invalid bandwidth") from error
            rows.append(row)
        return rows


def atomic_write(path, write, *, encoding="utf-8", newline=None):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = tempfile.NamedTemporaryFile(
        mode="w", dir=path.parent, encoding=encoding, newline=newline, delete=False,
    )
    try:
        with temporary as handle:
            write(handle)
        os.replace(temporary.name, path)
    finally:
        Path(temporary.name).unlink(missing_ok=True)


def write_rows(path, rows):
    def write(handle):
        writer = csv.writer(handle)
        writer.writerow(HEADER)
        writer.writerows(rows)

    atomic_write(path, write, encoding="utf-8-sig", newline="")


def write_json(path, data):
    def write(handle):
        json.dump(data, handle, ensure_ascii=False, indent=2, sort_keys=True)
        handle.write("\n")

    atomic_write(path, write)
