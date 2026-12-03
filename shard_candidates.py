#!/usr/bin/env python3
"""Partition normalized CheckTurn candidates across matrix jobs."""

import argparse
from collections.abc import Iterable
from pathlib import Path

from candidates import Candidate, read_candidates


def partition_candidates(candidates: Iterable[Candidate], total: int) -> list[list[Candidate]]:
    """Return a fixed number of balanced shards, in stable first-seen order."""
    if total < 1:
        raise ValueError("分片数量必须为正整数")
    buckets: list[list[Candidate]] = [[] for _ in range(total)]
    seen: set[str] = set()
    for candidate in candidates:
        if candidate.uri in seen:
            continue
        buckets[len(seen) % total].append(candidate)
        seen.add(candidate.uri)
    return buckets


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("index", type=int, help="要输出的分片编号（从 0 开始）")
    parser.add_argument("total", type=int, help="分片数量")
    parser.add_argument("src", nargs="?", type=Path, default=Path("candidates.txt"))
    parser.add_argument("out", nargs="?", type=Path, default=Path("/tmp/cands.txt"))
    args = parser.parse_args(argv)
    if not 0 <= args.index < args.total:
        parser.error("分片编号须在 0 到 total-1 之间")
    try:
        shards = partition_candidates(read_candidates(args.src), args.total)
        shard = shards[args.index]
        with args.out.open("w", encoding="utf-8", newline="\n") as handle:
            handle.writelines(f"{candidate.uri}\n" for candidate in shard)
    except (OSError, ValueError) as exc:
        parser.exit(1, f"分片失败：{exc}\n")
    print(f"shard {args.index + 1}/{args.total}: {len(shard)} candidates")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
