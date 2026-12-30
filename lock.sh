#!/usr/bin/env bash
# Rebuild the hash-locked development tools. Ignores releases newer than seven days. Needs `uv`.
set -euo pipefail
cd "$(dirname "$0")"
cutoff="${1:-$(date -u -d '7 days ago' +%Y-%m-%dT00:00:00Z)}"
uv pip compile pyproject.toml --group dev --quiet --generate-hashes --python-version 3.12 \
  --python-platform linux --only-binary :all: --exclude-newer "$cutoff" --no-header -o requirements-dev.txt
