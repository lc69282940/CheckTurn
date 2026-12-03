#!/usr/bin/env python3
"""Prune candidates after failure on three consecutive observed calendar days."""
import argparse
import csv
from datetime import date, datetime, timedelta, timezone
from html import escape
import json
from pathlib import Path

from candidates import parse_candidate
from rank_data import UNKNOWN, atomic_write, is_qualified, read_rows, write_json

THRESHOLD = 3
PROJECT_TZ = timezone(timedelta(hours=8))


def load_failures(path):
    if not path.exists():
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path}: invalid failure state")
    failures = {}
    for uri, entry in data.items():
        if type(entry) is int and entry >= 0:
            continue  # Legacy counters have no dates to substantiate a streak.
        if (
            not isinstance(entry, dict) or type(entry.get("days")) is not int
            or not 1 <= entry["days"] < THRESHOLD
            or not isinstance(entry.get("last_failure"), str)
            or not isinstance(entry.get("run_id", ""), str)
        ):
            raise ValueError(f"{path}: invalid failure state entry")
        candidate = parse_candidate(uri)
        if candidate is None:
            raise ValueError(f"{path}: missing candidate in failure state")
        failures[candidate.uri] = {
            "days": entry["days"],
            "last_failure": date.fromisoformat(entry["last_failure"]),
            "run_id": entry.get("run_id", ""),
        }
    return failures


def update_failures(rows, failures, today, run_id=""):
    active_state = {}
    removed = set()
    seen = set()
    for row in rows:
        uri = row[0]
        if uri in seen:
            raise ValueError("duplicate candidate in full ranking")
        seen.add(uri)
        previous = failures.get(uri)
        if previous is not None and previous["last_failure"] > today:
            raise ValueError("observation day precedes recorded failures")
        if is_qualified(row):
            continue
        if row[-1] == UNKNOWN or (previous and run_id and previous["run_id"] == run_id):
            if previous is not None:
                active_state[uri] = previous
            continue
        days = 1
        if previous is not None:
            gap = (today - previous["last_failure"]).days
            if gap == 0:
                days = previous["days"]
            elif gap == 1:
                days = previous["days"] + 1
        if days >= THRESHOLD:
            removed.add(uri)
        else:
            active_state[uri] = {"days": days, "last_failure": today, "run_id": run_id}
    return active_state, removed


def prune(candidates_path, rank_path, state_path, report_path, today, run_id=""):
    candidates_path, state_path = Path(candidates_path), Path(state_path)
    lines = candidates_path.read_text(encoding="utf-8-sig").splitlines(keepends=True)
    candidates = [parse_candidate(line) for line in lines]
    valid_uris = {item.uri for item in candidates if item is not None}
    rows = read_rows(rank_path)
    if {row[0] for row in rows} != valid_uris:
        raise ValueError("full ranking does not match the current candidate list")
    failures, removed = update_failures(rows, load_failures(state_path), today, run_id)
    if removed:
        active = [line for line, item in zip(lines, candidates) if item is None or item.uri not in removed]
        atomic_write(candidates_path, lambda handle: handle.writelines(active), newline="\n")
    write_json(state_path, {
        uri: {**record, "last_failure": record["last_failure"].isoformat()}
        for uri, record in failures.items()
    })
    listed = "".join(f"<li><code>{escape(uri)}</code></li>" for uri in sorted(removed)[:20])
    report = (
        f"<p>连续三天不合格，本轮移除 {len(removed)} 个中继。</p><ul>{listed}</ul>"
        if removed else "<p>本轮没有中继被淘汰。</p>"
    )
    atomic_write(report_path, lambda handle: handle.write(report))
    print(f"candidates active: {len(valid_uris - removed)}; pruned: {len(removed)}; failures: {len(failures)}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("candidates", nargs="?", default="candidates.txt")
    parser.add_argument("rank", nargs="?", default="rank.csv")
    parser.add_argument("state", nargs="?", default="failed_days.json")
    parser.add_argument("report", nargs="?", default="pruned_today.txt")
    parser.add_argument("--date", type=date.fromisoformat, default=datetime.now(PROJECT_TZ).date())
    parser.add_argument("--run-id", default="")
    args = parser.parse_args()
    try:
        prune(args.candidates, args.rank, args.state, args.report, args.date, args.run_id)
    except (csv.Error, OSError, ValueError) as error:
        parser.exit(1, f"prune: {error}\n")


if __name__ == "__main__":
    main()
