#!/usr/bin/env bash
set -euo pipefail

# Locate or build agv-viz binary portably across any Antigravity VM or local machine
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SKILL_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
REPO_ROOT="$(cd "$SKILL_ROOT/../../.." 2>/dev/null && pwd || echo "")"

for candidate in \
  "$HOME/agv-viz/target/release/agv-viz" \
  "$REPO_ROOT/target/release/agv-viz" \
  "$HOME/.local/bin/agv-viz"; do
  if [ -n "$candidate" ] && [ -x "$candidate" ]; then
    echo "$candidate"
    exit 0
  fi
done

if [ -f "$REPO_ROOT/Cargo.toml" ]; then
  cargo build --release --manifest-path "$REPO_ROOT/Cargo.toml" >&2
  mkdir -p "$HOME/agv-viz/target/release"
  cp "$REPO_ROOT/target/release/agv-viz" "$HOME/agv-viz/target/release/agv-viz"
  echo "$HOME/agv-viz/target/release/agv-viz"
  exit 0
fi

if [ -f "$SKILL_ROOT/assets/agv-viz/Cargo.toml" ]; then
  mkdir -p "$HOME/agv-viz"
  cp -r "$SKILL_ROOT/assets/agv-viz/"* "$HOME/agv-viz/"
  cargo build --release --manifest-path "$HOME/agv-viz/Cargo.toml" >&2
  echo "$HOME/agv-viz/target/release/agv-viz"
  exit 0
fi

echo "ERROR: Could not locate agv-viz Cargo.toml to build." >&2
exit 1
