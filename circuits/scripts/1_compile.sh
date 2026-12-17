#!/usr/bin/env bash
# =============================================================================
# Script 1: Compile the Circom circuit
# =============================================================================
# Prerequisites:
#   circom >= 2.1.6   (https://docs.circom.io/getting-started/installation/)
#   node / npm
#
# Install circom:
#   cargo install --git https://github.com/iden3/circom.git circom
# =============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CIRCUIT_DIR="$(dirname "$SCRIPT_DIR")"
BUILD_DIR="$CIRCUIT_DIR/build"

echo "=== [1/1] Compiling certificate_verifier.circom ==="

# Ensure circomlib is installed
if [ ! -d "$CIRCUIT_DIR/node_modules/circomlib" ]; then
  echo "  Installing npm dependencies..."
  (cd "$CIRCUIT_DIR" && npm install --silent)
fi

mkdir -p "$BUILD_DIR"

circom "$CIRCUIT_DIR/certificate_verifier.circom" \
  --r1cs                          \
  --wasm                          \
  --sym                           \
  --output "$BUILD_DIR"           \
  -l "$CIRCUIT_DIR/node_modules"

echo ""
echo "=== Compilation complete ==="
echo "  R1CS:   $BUILD_DIR/certificate_verifier.r1cs"
echo "  WASM:   $BUILD_DIR/certificate_verifier_js/certificate_verifier.wasm"
echo "  SYM:    $BUILD_DIR/certificate_verifier.sym"
echo ""

# Print constraint info
echo "=== Constraint summary ==="
npx snarkjs r1cs info "$BUILD_DIR/certificate_verifier.r1cs"
