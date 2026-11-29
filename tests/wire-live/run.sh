#!/usr/bin/env bash
# Layer 3: Live integration tests for BEAM <-> Gun.js wire compatibility.
#
# Usage:  ./run.sh
#
# Requires Node.js 18+ and Rust toolchain.
# Dependencies are installed automatically on first run.

set -euo pipefail
cd "$(dirname "$0")"

# Ensure Gun.js is installed
if [ ! -d "node_modules" ]; then
  echo "Installing dependencies..."
  npm ci 2>/dev/null || npm install
fi

# The located-envelope acceptance probe runs FIRST and in its own process.
# It asserts against a pristine Gun peer over raw WebSocket frames and exits
# non-zero on any failure, so a regression in the ACL shows up here rather than
# in a Rust test that cannot see the wire.
echo "Running the located-envelope acceptance probe (pristine Gun peer)..."
node _m_s_envelope_parity.mjs
echo "  located-envelope probe: PASS"

# Run the live integration tests
echo "Running BEAM <-> Gun.js live integration tests..."
cd ../..
cargo test --test wire_live -- --ignored
