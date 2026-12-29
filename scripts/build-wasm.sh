#!/usr/bin/env bash
# Reproducible build & SHA-256 provenance verification script for `wasm/fort_zk.wasm` (`SDK-012`).
#
# Usage:
#   ./scripts/build-wasm.sh [--fort-repo /path/to/fort] [--verify] [--update-pin] [--allow-dirty]
#
# Modes:
#   Default        Rebuilds `fort-zk` for `wasm32-unknown-unknown --release --locked`,
#                  verifies zero WASI/host imports and pin match BEFORE writing any files,
#                  then writes `wasm/fort_zk.wasm` + `wasm/fort_zk.wasm.provenance.json`.
#   --update-pin   Updates `FORT_ZK_WASM_SHA256` in `src/shielded.ts` (asserting the pin actually
#                  changed/matches), writes `wasm/fort_zk.wasm`, and refreshes provenance.
#   --verify       Rebuilds into a temporary directory and asserts byte-for-byte SHA-256 & full
#                  metadata match against `wasm/fort_zk.wasm`, `wasm/fort_zk.wasm.provenance.json`,
#                  and `FORT_ZK_WASM_SHA256` in `src/shielded.ts` without modifying tracked files.
#   --allow-dirty  Allow building from a dirty `fort` working tree (dev only; forbidden for releases).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
FORT_REPO="${FORT_REPO:-$(cd "$ROOT_DIR/.." && pwd)/fort}"
VERIFY_ONLY=0
UPDATE_PIN=0
ALLOW_DIRTY=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --fort-repo)
      FORT_REPO="$2"
      shift 2
      ;;
    --verify)
      VERIFY_ONLY=1
      shift
      ;;
    --update-pin)
      UPDATE_PIN=1
      shift
      ;;
    --allow-dirty)
      ALLOW_DIRTY=1
      shift
      ;;
    -h|--help)
      sed -n '2,18p' "$0"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

sha256_file() {
  if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    sha256sum "$1" | awk '{print $1}'
  fi
}

if [[ ! -d "$FORT_REPO/crates/fort-zk" ]]; then
  echo "ERROR: fort repository not found at $FORT_REPO (set --fort-repo or FORT_REPO)" >&2
  exit 1
fi

RUSTC_VER="$(rustc --version)"
CARGO_VER="$(cargo --version)"
RUSTC_SYSROOT="$(rustc --print sysroot)"
FORT_COMMIT="$(git -C "$FORT_REPO" rev-parse HEAD)"
FORT_DIRTY="$(git -C "$FORT_REPO" status --porcelain -- crates/fort-zk Cargo.toml Cargo.lock | wc -l | tr -d ' ')"

if [[ "$FORT_DIRTY" -gt 0 && "$ALLOW_DIRTY" -eq 0 ]]; then
  echo "ERROR: $FORT_REPO has uncommitted changes in crates/fort-zk / Cargo.toml / Cargo.lock ($FORT_DIRTY file(s))." >&2
  echo "Commit cleanly for release builds, or pass --allow-dirty for local development only." >&2
  exit 1
fi

# Strip local absolute paths (repo, cargo cache, AND rustc sysroot) for deterministic reproducible builds.
export RUSTFLAGS="--remap-path-prefix=$FORT_REPO=/fort --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo --remap-path-prefix=$RUSTC_SYSROOT=/rustc ${RUSTFLAGS:-}"
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1700000000}"

TMP_TARGET=""
if [[ "$VERIFY_ONLY" -eq 1 ]]; then
  TMP_TARGET="$(mktemp -d)"
  trap 'rm -rf "$TMP_TARGET"' EXIT
  CARGO_TARGET_DIR="$TMP_TARGET"
else
  CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$FORT_REPO/target}"
fi

echo "Building fort-zk (wasm32-unknown-unknown, --release --locked) from $FORT_REPO @ $FORT_COMMIT..."
(
  cd "$FORT_REPO"
  CARGO_TARGET_DIR="$CARGO_TARGET_DIR" cargo build \
    -p fort-zk \
    --target wasm32-unknown-unknown \
    --release \
    --locked
)

BUILT_WASM="$CARGO_TARGET_DIR/wasm32-unknown-unknown/release/fort_zk.wasm"
if [[ ! -f "$BUILT_WASM" ]]; then
  echo "ERROR: expected compiled artifact not found at $BUILT_WASM" >&2
  exit 1
fi

BUILT_SHA="$(sha256_file "$BUILT_WASM")"
BUILT_SIZE="$(wc -c < "$BUILT_WASM" | tr -d ' ')"

# Verify zero WASI / host imports before accepting the Wasm artifact.
IMPORT_COUNT="$(node -e '
  const fs = require("node:fs");
  const mod = new WebAssembly.Module(fs.readFileSync(process.argv[1]));
  console.log(WebAssembly.Module.imports(mod).length);
' "$BUILT_WASM")"
if [[ "$IMPORT_COUNT" != "0" ]]; then
  echo "ERROR: fort_zk.wasm must have 0 WASI/host imports, found $IMPORT_COUNT" >&2
  exit 1
fi

PINNED_SHA="$(node -e '
  const fs = require("node:fs");
  const src = fs.readFileSync(process.argv[1], "utf8");
  const m = src.match(/FORT_ZK_WASM_SHA256\s*=\s*"([0-9a-f]{64})"/);
  if (!m) {
    console.error("ERROR: FORT_ZK_WASM_SHA256 pin not found in src/shielded.ts");
    process.exit(2);
  }
  console.log(m[1]);
' "$ROOT_DIR/src/shielded.ts")"

if [[ "$VERIFY_ONLY" -eq 1 ]]; then
  SHIPPED_SHA="$(sha256_file "$ROOT_DIR/wasm/fort_zk.wasm")"
  SHIPPED_SIZE="$(wc -c < "$ROOT_DIR/wasm/fort_zk.wasm" | tr -d ' ')"
  node -e '
    const fs = require("node:fs");
    const [provPath, builtSha, builtSize, shippedSha, shippedSize, pinnedSha] = process.argv.slice(1);
    const prov = JSON.parse(fs.readFileSync(provPath, "utf8"));
    console.log(`Built SHA-256:   ${builtSha} (${builtSize} bytes)`);
    console.log(`Shipped SHA-256: ${shippedSha} (${shippedSize} bytes)`);
    console.log(`Pinned SHA-256:  ${pinnedSha}`);
    console.log(`Prov SHA-256:    ${prov.sha256} (${prov.size_bytes} bytes)`);
    const errors = [];
    if (prov.schema !== "fortitude-wasm-provenance-v1") errors.push(`unexpected provenance schema: ${prov.schema}`);
    if (prov.artifact !== "wasm/fort_zk.wasm") errors.push(`unexpected provenance artifact: ${prov.artifact}`);
    if (prov.wasi_imports !== 0) errors.push(`provenance wasi_imports must be 0, got ${prov.wasi_imports}`);
    if (prov.target !== "wasm32-unknown-unknown") errors.push(`provenance target mismatch: ${prov.target}`);
    if (prov.profile !== "release") errors.push(`provenance profile mismatch: ${prov.profile}`);
    if (prov.locked !== true) errors.push(`provenance locked must be true, got ${prov.locked}`);
    if (prov.fort_dirty === true) errors.push("provenance records fort_dirty=true");
    if (builtSha !== shippedSha) errors.push("built SHA-256 != shipped wasm/fort_zk.wasm SHA-256");
    if (builtSha !== pinnedSha) errors.push("built SHA-256 != FORT_ZK_WASM_SHA256 in src/shielded.ts");
    if (builtSha !== prov.sha256) errors.push("built SHA-256 != provenance sha256");
    if (Number(builtSize) !== Number(shippedSize) || Number(builtSize) !== Number(prov.size_bytes)) {
      errors.push(`size mismatch: built=${builtSize}, shipped=${shippedSize}, prov=${prov.size_bytes}`);
    }
    if (errors.length > 0) {
      for (const e of errors) console.error("ERROR:", e);
      process.exit(1);
    }
  ' "$ROOT_DIR/wasm/fort_zk.wasm.provenance.json" \
    "$BUILT_SHA" "$BUILT_SIZE" "$SHIPPED_SHA" "$SHIPPED_SIZE" "$PINNED_SHA"
  echo "OK: fort_zk.wasm and provenance reproduced byte-for-byte with 0 WASI imports."
  exit 0
fi

# Fail BEFORE modifying wasm/fort_zk.wasm or provenance if SHA differs and --update-pin was not requested.
if [[ "$UPDATE_PIN" -eq 0 && "$BUILT_SHA" != "$PINNED_SHA" ]]; then
  echo "ERROR: Built SHA-256 ($BUILT_SHA) differs from pinned FORT_ZK_WASM_SHA256 ($PINNED_SHA)." >&2
  echo "Refusing to overwrite wasm/fort_zk.wasm or provenance; re-run with --update-pin if intentional." >&2
  exit 1
fi

if [[ "$UPDATE_PIN" -eq 1 ]]; then
  node -e '
    const fs = require("node:fs");
    const [p, sha] = process.argv.slice(1);
    const src = fs.readFileSync(p, "utf8");
    const re = /FORT_ZK_WASM_SHA256\s*=\s*"([0-9a-f]{64})"/;
    const match = src.match(re);
    if (!match) {
      console.error("ERROR: could not locate FORT_ZK_WASM_SHA256 literal in src/shielded.ts");
      process.exit(1);
    }
    const next = src.replace(re, `FORT_ZK_WASM_SHA256 =\n  "${sha}"`);
    const verify = next.match(re);
    if (!verify || verify[1] !== sha) {
      console.error("ERROR: FORT_ZK_WASM_SHA256 replacement verification failed");
      process.exit(1);
    }
    fs.writeFileSync(p, next);
  ' "$ROOT_DIR/src/shielded.ts" "$BUILT_SHA"
  echo "Updated FORT_ZK_WASM_SHA256 -> $BUILT_SHA"
fi

cp "$BUILT_WASM" "$ROOT_DIR/wasm/fort_zk.wasm"

node -e '
  const fs = require("node:fs");
  const [outPath, sha256, sizeBytes, fortCommit, rustcVer, cargoVer, dirtyCount] = process.argv.slice(1);
  const prov = {
    schema: "fortitude-wasm-provenance-v1",
    artifact: "wasm/fort_zk.wasm",
    sha256,
    size_bytes: Number(sizeBytes),
    wasi_imports: 0,
    fort_repo: "https://github.com/grexie/fortitude",
    fort_commit: fortCommit,
    fort_crate: "fort-zk",
    fort_dirty: Number(dirtyCount) > 0,
    target: "wasm32-unknown-unknown",
    profile: "release",
    locked: true,
    rustc: rustcVer,
    cargo: cargoVer,
    build_script: "scripts/build-wasm.sh"
  };
  fs.writeFileSync(outPath, JSON.stringify(prov, null, 2) + "\n");
' "$ROOT_DIR/wasm/fort_zk.wasm.provenance.json" \
  "$BUILT_SHA" "$BUILT_SIZE" "$FORT_COMMIT" "$RUSTC_VER" "$CARGO_VER" "$FORT_DIRTY"

echo "OK: wasm/fort_zk.wasm ($BUILT_SIZE bytes, sha256=$BUILT_SHA) and provenance updated."
