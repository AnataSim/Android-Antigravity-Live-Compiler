#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GLOBAL_SKILL_DIR="$HOME/.gemini/skills/compile"

echo "Building agv-viz (Native Rust, zero external crates)..."
cargo test --manifest-path "$REPO_DIR/Cargo.toml"
cargo build --release --manifest-path "$REPO_DIR/Cargo.toml"

mkdir -p "$HOME/agv-viz/target/release"
cp "$REPO_DIR/target/release/agv-viz" "$HOME/agv-viz/target/release/agv-viz"

echo "Installing /compile skill globally to $GLOBAL_SKILL_DIR..."
rm -rf "$GLOBAL_SKILL_DIR"
mkdir -p "$GLOBAL_SKILL_DIR/scripts" "$GLOBAL_SKILL_DIR/assets/agv-viz"
cp "$REPO_DIR/.agents/skills/compile/SKILL.md" "$GLOBAL_SKILL_DIR/SKILL.md"
cp "$REPO_DIR/.agents/skills/compile/scripts/ensure-agv-viz.sh" "$GLOBAL_SKILL_DIR/scripts/ensure-agv-viz.sh"
chmod +x "$GLOBAL_SKILL_DIR/scripts/ensure-agv-viz.sh"
cp "$REPO_DIR/Cargo.toml" "$GLOBAL_SKILL_DIR/assets/agv-viz/"
cp -r "$REPO_DIR/src" "$GLOBAL_SKILL_DIR/assets/agv-viz/"

echo "Done! /compile skill is now installed globally for all Antigravity conversations."
