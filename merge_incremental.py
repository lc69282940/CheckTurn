#!/usr/bin/env python3
"""Apply validated incremental observations to the published ranking."""
import argparse
import csv

from rank_state import parse_timestamp, publish


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("shard_dir")
    parser.add_argument("rank")
    parser.add_argument("latest")
    parser.add_argument("--input", required=True)
    parser.add_argument("--candidates", default="candidates.txt")
    parser.add_argument("--shards", type=int, required=True)
    parser.add_argument("--observed-at", type=parse_timestamp)
    args = parser.parse_args()
    try:
        publish(args.shard_dir, args.rank, args.latest, args.input, args.candidates, args.shards,
                full=False, now=args.observed_at)
    except (csv.Error, OSError, ValueError) as error:
        parser.exit(1, f"incremental sweep: {error}\n")


if __name__ == "__main__":
    main()
