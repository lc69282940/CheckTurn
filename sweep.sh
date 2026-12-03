#!/bin/bash
# Usage: bash sweep.sh [candidates.txt] [rank.csv] [workers] [rank-clean.csv]
exec python3 "$(dirname -- "$0")/sweep.py" "$@"
