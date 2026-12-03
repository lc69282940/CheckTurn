"""Validate a sweep's coverage and maintain the published observation state."""
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path

from candidates import parse_candidate, read_candidates
from rank_data import UNKNOWN, VERDICTS, clean_rows, is_qualified, read_rows, write_json, write_rows
from shard_candidates import partition_candidates

INCREMENTAL_LIFETIME = timedelta(hours=48)


def collect_shards(directory, candidates, count):
    expected = partition_candidates(candidates, count)
    directory = Path(directory)
    names = {f"rank-{index}.csv" for index in range(count)}
    found = {path.name for path in directory.glob("rank-*.csv")}
    if found != names:
        raise ValueError(f"shard files do not match: missing={sorted(names - found)}, unexpected={sorted(found - names)}")

    results = []
    for index, items in enumerate(expected):
        rows = read_rows(directory / f"rank-{index}.csv")
        expected_ids = {item.uri for item in items}
        actual_ids = {row[0] for row in rows}
        if len(rows) != len(actual_ids) or actual_ids != expected_ids:
            raise ValueError(f"shard {index} does not cover its {len(expected_ids)} expected candidates exactly once")
        results.extend(rows)
    return results


def status_path(clean_path):
    return Path(clean_path).with_name(f"{Path(clean_path).stem}-status.json")


def relay_id(uri):
    return hashlib.sha256(uri.encode("utf-8")).hexdigest()


def timestamp(now):
    return now.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def parse_timestamp(value):
    if not isinstance(value, str):
        raise ValueError("invalid observation timestamp")
    stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if stamp.tzinfo is None:
        raise ValueError("observation timestamp requires a timezone")
    return stamp


def load_publication(clean_path):
    path = status_path(clean_path)
    if not path.exists():
        return {}, None
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("version") != 1 or not isinstance(data.get("observations"), dict):
        raise ValueError(f"{path}: invalid observation state")
    updated_at = parse_timestamp(data.get("updated_at"))
    observations = data["observations"]
    for entry in observations.values():
        if (
            not isinstance(entry, dict)
            or entry.get("source") not in ("inventory", "incremental")
            or entry.get("verdict") not in VERDICTS
            or parse_timestamp(entry.get("checked_at")) > updated_at
        ):
            raise ValueError(f"{path}: invalid observation entry")
        success = entry.get("last_success_at")
        if success is not None and parse_timestamp(success) > updated_at:
            raise ValueError(f"{path}: invalid last success time")
    return observations, updated_at


def previous_board(path):
    if not Path(path).exists():
        return {}
    board = {}
    for row in clean_rows(read_rows(path, legacy=True)):
        candidate = parse_candidate(row[0])
        if candidate is None:
            raise ValueError(f"{path}: empty candidate in existing ranking")
        row[0] = candidate.uri
        board.setdefault(candidate.uri, row)
    return board


def update_board(rows, board, observations, inventory_ids, now):
    """Rank current successes and keep only fresh results from increment-only candidates."""
    board = board.copy()
    observations = observations.copy()
    inventory_ids = {relay_id(uri) for uri in inventory_ids}
    for ident, entry in list(observations.items()):
        if ident in inventory_ids:
            continue
        expired = now - parse_timestamp(entry["checked_at"]) >= INCREMENTAL_LIFETIME
        if expired or entry["source"] == "inventory":
            del observations[ident]
    for uri in list(board):
        ident = relay_id(uri)
        if ident not in inventory_ids and ident not in observations:
            del board[uri]

    checked_at = timestamp(now)
    for row in rows:
        uri = row[0]
        ident = relay_id(uri)
        last_success = observations.get(ident, {}).get("last_success_at")
        if is_qualified(row):
            board[uri] = row
            last_success = checked_at
        else:
            board.pop(uri, None)
        observations[ident] = {
            "source": "inventory" if ident in inventory_ids else "incremental",
            "checked_at": checked_at,
            "last_success_at": last_success,
            "verdict": row[-1],
        }
    return clean_rows(board.values()), observations


def publish(directory, rank_path, clean_path, source, inventory, count, *, full, now=None):
    rows = collect_shards(directory, read_candidates(source), count)
    if full and rows and all(row[-1] == UNKNOWN for row in rows):
        raise ValueError("every candidate is inconclusive; keep the last published ranking")
    if not full and not rows:
        print("incremental sweep: zero candidates")
        return
    now = now or datetime.now(timezone.utc)
    observations, updated_at = load_publication(clean_path)
    if updated_at is not None and now <= updated_at:
        raise ValueError("observation time is not newer than the last publication")
    inventory_ids = {candidate.uri for candidate in read_candidates(inventory)}
    board, observations = update_board(rows, previous_board(clean_path), observations, inventory_ids, now)
    write_rows(rank_path, rows)
    write_rows(clean_path, board)
    write_json(status_path(clean_path), {
        "version": 1,
        "updated_at": timestamp(now),
        "csv_sha256": hashlib.sha256(Path(clean_path).read_text(encoding="utf-8-sig").encode("utf-8")).hexdigest(),
        "observations": observations,
    })
    print(f"validated {count} shards: tested={len(rows)}, ranked={len(board)}")
