#!/usr/bin/env bash
# Reproducible contract build & provenance script for `contracts/*.solid` and
# `src/circuits/*.circuits.json` (`SDK-010`, `FRC-001`).
#
# Usage:
#   ./scripts/build-contracts.sh [--fort-repo /path/to/fort] [--fortswap-repo /path/to/fortswap-ri] \
#                                [--include-fortswap] [--forc /path/to/forc] [--verify]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
FORT_REPO="${FORT_REPO:-$(cd "$ROOT_DIR/.." && pwd)/fort}"
FORTSWAP_REPO="${FORTSWAP_REPO:-$(cd "$ROOT_DIR/.." && pwd)/fortswap-ri}"
FORC_BIN="${FORC_BIN:-${FORC:-$FORT_REPO/target/release/forc}}"
VERIFY_ONLY=0
INCLUDE_FORTSWAP=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --fort-repo)
      FORT_REPO="$2"
      shift 2
      ;;
    --fortswap-repo)
      FORTSWAP_REPO="$2"
      INCLUDE_FORTSWAP=1
      shift 2
      ;;
    --include-fortswap)
      INCLUDE_FORTSWAP=1
      shift
      ;;
    --forc)
      FORC_BIN="$2"
      shift 2
      ;;
    --verify)
      VERIFY_ONLY=1
      shift
      ;;
    -h|--help)
      sed -n '2,8p' "$0"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

if [[ ! -x "$FORC_BIN" ]]; then
  echo "ERROR: forc binary not found or not executable at $FORC_BIN" >&2
  exit 1
fi
EXAMPLES_DIR="$FORT_REPO/examples/forlica"
if [[ ! -d "$EXAMPLES_DIR" ]]; then
  echo "ERROR: fort examples/forlica not found at $EXAMPLES_DIR" >&2
  exit 1
fi

SCOPED_PERMIT_SRC="$FORTSWAP_REPO/contracts/tokens/ScopedPermitFRC20.for"
HAS_SCOPED_PERMIT=0
FORTSWAP_COMMIT=""
if [[ -d "$FORTSWAP_REPO/.git" ]]; then
  FORTSWAP_COMMIT="$(git -C "$FORTSWAP_REPO" rev-parse HEAD 2>/dev/null || echo unknown)"
fi
if [[ "$INCLUDE_FORTSWAP" -eq 1 && -f "$SCOPED_PERMIT_SRC" ]]; then
  HAS_SCOPED_PERMIT=1
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

FORC_VER="$("$FORC_BIN" --version | head -n 1)"
FORT_COMMIT="$(git -C "$FORT_REPO" rev-parse HEAD)"

for name in FRC20 FRC34 FRC734 FRC3455 FRC2634 FRC4634; do
  if [[ "$name" == "FRC20" ]]; then
    "$FORC_BIN" build "$EXAMPLES_DIR/$name.for" --storage slots \
      -o "$TMP_DIR/$name.wasm" \
      --solid "$TMP_DIR/$name.solid"
  else
    "$FORC_BIN" build "$EXAMPLES_DIR/$name.for" --storage slots \
      -o "$TMP_DIR/$name.wasm" \
      --solid "$TMP_DIR/$name.solid" \
      --circuits "$TMP_DIR/$name.circuits.json"
  fi
done

if [[ "$HAS_SCOPED_PERMIT" -eq 1 ]]; then
  "$FORC_BIN" build "$SCOPED_PERMIT_SRC" -I "$FORTSWAP_REPO/contracts" --storage slots \
    -o "$TMP_DIR/FRC2634ScopedPermit.wasm" \
    --solid "$TMP_DIR/FRC2634ScopedPermit.solid" \
    --circuits "$TMP_DIR/FRC2634ScopedPermit.circuits.json"
fi

if [[ "$VERIFY_ONLY" -eq 1 ]]; then
  for name in FRC20 FRC34 FRC734 FRC3455 FRC2634 FRC4634; do
    cmp -s "$TMP_DIR/$name.solid" "$ROOT_DIR/contracts/$name.solid" || {
      echo "ERROR: contracts/$name.solid does not match fresh forc build!" >&2
      exit 1
    }
    if [[ "$name" != "FRC20" ]]; then
      cmp -s "$TMP_DIR/$name.circuits.json" "$ROOT_DIR/src/circuits/$name.circuits.json" || {
        echo "ERROR: src/circuits/$name.circuits.json does not match fresh forc build!" >&2
        exit 1
      }
    fi
  done
  if [[ "$HAS_SCOPED_PERMIT" -eq 1 ]]; then
    cmp -s "$TMP_DIR/FRC2634ScopedPermit.circuits.json" "$ROOT_DIR/src/circuits/FRC2634ScopedPermit.circuits.json" || {
      echo "ERROR: src/circuits/FRC2634ScopedPermit.circuits.json does not match fresh forc build of $SCOPED_PERMIT_SRC!" >&2
      exit 1
    }
  fi
  # Verify contracts/contracts.provenance.json metadata, byte sizes, and SHA-256 digests against disk.
  node -e '
    const fs = require("node:fs");
    const crypto = require("node:crypto");
    const path = require("node:path");
    const [rootDir, forcVer] = process.argv.slice(1);
    const sha = (p) => crypto.createHash("sha256").update(fs.readFileSync(p)).digest("hex");
    const provPath = path.join(rootDir, "contracts/contracts.provenance.json");
    const prov = JSON.parse(fs.readFileSync(provPath, "utf8"));
    const errors = [];
    if (prov.schema !== "fortitude-contracts-provenance-v1") errors.push(`unexpected schema: ${prov.schema}`);
    if (prov.storage_mode !== "slots") errors.push(`unexpected storage_mode: ${prov.storage_mode}`);
    if (prov.forc_version !== forcVer) errors.push(`forc_version mismatch: prov=${prov.forc_version} vs bin=${forcVer}`);
    for (const name of ["FRC20", "FRC34", "FRC734", "FRC3455", "FRC2634", "FRC4634"]) {
      const entry = prov.contracts?.[name];
      if (!entry) { errors.push(`missing provenance entry for ${name}`); continue; }
      const sp = path.join(rootDir, entry.solid);
      if (sha(sp) !== entry.solid_sha256) errors.push(`${entry.solid} SHA-256 mismatch`);
      if (fs.statSync(sp).size !== entry.solid_bytes) errors.push(`${entry.solid} byte size mismatch`);
      if (name !== "FRC20") {
        const cp = path.join(rootDir, entry.circuits);
        if (sha(cp) !== entry.circuits_sha256) errors.push(`${entry.circuits} SHA-256 mismatch`);
      }
    }
    const scoped = prov.extra_circuits?.FRC2634ScopedPermit;
    if (!scoped) {
      errors.push("missing provenance entry extra_circuits.FRC2634ScopedPermit");
    } else {
      const cp = path.join(rootDir, scoped.circuits);
      if (sha(cp) !== scoped.circuits_sha256) errors.push(`${scoped.circuits} SHA-256 mismatch`);
      if (fs.statSync(cp).size !== scoped.circuits_bytes) errors.push(`${scoped.circuits} byte size mismatch`);
    }
    if (errors.length > 0) {
      for (const e of errors) console.error("ERROR:", e);
      process.exit(1);
    }
  ' "$ROOT_DIR" "$FORC_VER"
  echo "OK: all bundled contracts/*.solid, src/circuits/*.circuits.json, and contracts.provenance.json verified."
  exit 0
fi

for name in FRC20 FRC34 FRC734 FRC3455 FRC2634 FRC4634; do
  cp "$TMP_DIR/$name.solid" "$ROOT_DIR/contracts/$name.solid"
  if [[ "$name" != "FRC20" ]]; then
    cp "$TMP_DIR/$name.circuits.json" "$ROOT_DIR/src/circuits/$name.circuits.json"
  fi
done
if [[ "$HAS_SCOPED_PERMIT" -eq 1 ]]; then
  cp "$TMP_DIR/FRC2634ScopedPermit.circuits.json" "$ROOT_DIR/src/circuits/FRC2634ScopedPermit.circuits.json"
fi

node -e '
  const fs = require("node:fs");
  const crypto = require("node:crypto");
  const path = require("node:path");
  const [rootDir, fortCommit, forcVer, fortswapCommit] = process.argv.slice(1);
  const sha = (p) => crypto.createHash("sha256").update(fs.readFileSync(p)).digest("hex");
  const contracts = {};
  for (const name of ["FRC20", "FRC34", "FRC734", "FRC3455", "FRC2634", "FRC4634"]) {
    const sp = path.join(rootDir, "contracts", `${name}.solid`);
    const entry = {
      source: `examples/forlica/${name}.for`,
      solid: `contracts/${name}.solid`,
      solid_sha256: sha(sp),
      solid_bytes: fs.statSync(sp).size,
    };
    if (name !== "FRC20") {
      const cp = path.join(rootDir, "src/circuits", `${name}.circuits.json`);
      entry.circuits = `src/circuits/${name}.circuits.json`;
      entry.circuits_sha256 = sha(cp);
    }
    contracts[name] = entry;
  }
  const scopedPath = path.join(rootDir, "src/circuits/FRC2634ScopedPermit.circuits.json");
  const extra_circuits = {
    FRC2634ScopedPermit: {
      source_repo: "https://github.com/grexie/fortswap-ri",
      source_commit: fortswapCommit || "01a164aaff2b3841f4df283a4bfc101560fccb4e",
      source: "contracts/tokens/ScopedPermitFRC20.for",
      circuits: "src/circuits/FRC2634ScopedPermit.circuits.json",
      circuits_sha256: sha(scopedPath),
      circuits_bytes: fs.statSync(scopedPath).size,
    },
  };
  const prov = {
    schema: "fortitude-contracts-provenance-v1",
    fort_repo: "https://github.com/grexie/fortitude",
    fort_commit: fortCommit,
    forc_version: forcVer,
    storage_mode: "slots",
    build_script: "scripts/build-contracts.sh",
    contracts,
    extra_circuits,
  };
  fs.writeFileSync(
    path.join(rootDir, "contracts/contracts.provenance.json"),
    JSON.stringify(prov, null, 2) + "\n"
  );
' "$ROOT_DIR" "$FORT_COMMIT" "$FORC_VER" "$FORTSWAP_COMMIT"

echo "OK: contracts/*.solid, src/circuits/*.circuits.json, and contracts/contracts.provenance.json refreshed."
