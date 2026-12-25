#!/usr/bin/env bash
# Checks that the workflows build only the committed Cargo.lock.
#
# Usage: bash packaging/check-lockfile.sh (from the repository root)
#
# 1. Every Cargo command in the workflows that resolves dependencies must
#    have --locked.
# 2. In a temporary copy of the workspace with a manifest that does not agree
#    with Cargo.lock, `cargo check --locked` must fail before it compiles.
set -euo pipefail

unlocked="$(grep -nE '(cargo|cross) (bench|build|check|clippy|doc|metadata|run|rustc|test)( |$)' .github/workflows/*.yml |
  grep -vE '^[^:]+:[0-9]+:[[:space:]]*#|throw |--locked' || true)"
if [[ -n "${unlocked}" ]]; then
  echo "error: these Cargo commands do not use --locked:" >&2
  echo "${unlocked}" >&2
  exit 1
fi

copy="$(mktemp -d)"
trap 'rm -rf "${copy}"' EXIT
cp -R Cargo.toml Cargo.lock crates "${copy}/"
export CARGO_TARGET_DIR="${copy}/target"

# The copy must pass before the change, so the change is the cause of a failure.
cargo metadata --locked --format-version 1 --manifest-path "${copy}/Cargo.toml" > /dev/null

sed -i 's/^version = ".*"$/version = "9999.0.0"/' "${copy}/crates/cordiale-ui/Cargo.toml"
if output="$(cargo check --locked --workspace --manifest-path "${copy}/Cargo.toml" 2>&1)"; then
  echo "error: cargo accepts a Cargo.lock that does not agree with the manifests" >&2
  exit 1
fi
echo "${output}"
if ! grep -q -- '--locked' <<< "${output}"; then
  echo "error: cargo fails for a reason that is not the lockfile" >&2
  exit 1
fi
if grep -qE '^[[:space:]]*(Compiling|Checking) ' <<< "${output}"; then
  echo "error: cargo starts to compile before it fails" >&2
  exit 1
fi
cmp Cargo.lock "${copy}/Cargo.lock"
echo "A stale Cargo.lock stops the build before compilation."
