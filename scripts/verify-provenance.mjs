#!/usr/bin/env node
/**
 * Verifies reproducible provenance & integrity for all bundled binary/circuit artifacts in `libfortitude` (`SDK-002`):
 * 1. `wasm/fort_zk.wasm`: SHA-256 matches `wasm/fort_zk.wasm.provenance.json` and `FORT_ZK_WASM_SHA256`
 *    in `src/shielded.ts`, exact byte size, valid provenance metadata, and 0 WASI/host imports.
 * 2. `contracts/contracts.provenance.json`: schema, 40-char commit SHAs, `storage_mode === "slots"`,
 *    and exact SHA-256 + byte size match for every `contracts/*.solid` and `src/circuits/*.circuits.json`
 *    file on disk (failing closed on any untracked or tampered artifact).
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");

function sha256File(filePath) {
  return crypto.createHash("sha256").update(fs.readFileSync(filePath)).digest("hex");
}

function assertHex(val, len, label, errors) {
  if (typeof val !== "string" || !new RegExp(`^[0-9a-f]{${len}}$`).test(val)) {
    errors.push(`${label} must be a ${len}-char lowercase hex string, got ${JSON.stringify(val)}`);
  }
}

const errors = [];

// 1. Verify wasm/fort_zk.wasm provenance, pin, size, and 0 host/WASI imports.
const wasmPath = path.join(rootDir, "wasm/fort_zk.wasm");
const wasmProvPath = path.join(rootDir, "wasm/fort_zk.wasm.provenance.json");
const shieldedPath = path.join(rootDir, "src/shielded.ts");

if (!fs.existsSync(wasmPath)) {
  errors.push("missing wasm/fort_zk.wasm");
} else if (!fs.existsSync(wasmProvPath)) {
  errors.push("missing wasm/fort_zk.wasm.provenance.json");
} else {
  const wasmBytes = fs.readFileSync(wasmPath);
  const wasmSha = crypto.createHash("sha256").update(wasmBytes).digest("hex");
  const wasmProv = JSON.parse(fs.readFileSync(wasmProvPath, "utf8"));
  const shielded = fs.readFileSync(shieldedPath, "utf8");
  const pinMatch = shielded.match(/FORT_ZK_WASM_SHA256\s*=\s*"([0-9a-f]{64})"/);

  if (!pinMatch) {
    errors.push("FORT_ZK_WASM_SHA256 pin not found in src/shielded.ts");
  } else if (wasmSha !== pinMatch[1]) {
    errors.push(`wasm/fort_zk.wasm SHA-256 mismatch vs src/shielded.ts: disk=${wasmSha} pin=${pinMatch[1]}`);
  }
  if (wasmProv.schema !== "fortitude-wasm-provenance-v1") {
    errors.push(`unexpected wasm provenance schema: ${wasmProv.schema}`);
  }
  if (wasmSha !== wasmProv.sha256) {
    errors.push(`wasm/fort_zk.wasm SHA-256 mismatch vs provenance: disk=${wasmSha} prov=${wasmProv.sha256}`);
  }
  if (wasmBytes.length !== wasmProv.size_bytes) {
    errors.push(`wasm/fort_zk.wasm size mismatch: disk=${wasmBytes.length} prov=${wasmProv.size_bytes}`);
  }
  assertHex(wasmProv.fort_commit, 40, "wasm provenance fort_commit", errors);
  if (wasmProv.fort_dirty !== false) {
    errors.push(`wasm provenance fort_dirty must be false, got ${wasmProv.fort_dirty}`);
  }
  if (wasmProv.locked !== true) {
    errors.push(`wasm provenance locked must be true, got ${wasmProv.locked}`);
  }
  if (wasmProv.wasi_imports !== 0) {
    errors.push(`wasm provenance wasi_imports must be 0, got ${wasmProv.wasi_imports}`);
  }
  const wasmMod = new WebAssembly.Module(wasmBytes);
  const imports = WebAssembly.Module.imports(wasmMod);
  if (imports.length !== 0) {
    errors.push(`wasm/fort_zk.wasm must have 0 WASI/host imports, found ${imports.length}`);
  }
  if (
    process.env.REQUIRE_OVERFLOW_CHECKS_WASM === "1" &&
    wasmProv.fort_commit === "63d57c11d05d64ce935c289333c2c9ccbc3fafc7"
  ) {
    errors.push("wasm/fort_zk.wasm was built before fort commit 07808df (overflow-checks = true)");
  }
}

// 2. Verify contracts/contracts.provenance.json against all bundled .solid and .circuits.json files.
const contractsProvPath = path.join(rootDir, "contracts/contracts.provenance.json");
if (!fs.existsSync(contractsProvPath)) {
  errors.push("missing contracts/contracts.provenance.json");
} else {
  const prov = JSON.parse(fs.readFileSync(contractsProvPath, "utf8"));
  if (prov.schema !== "fortitude-contracts-provenance-v1") {
    errors.push(`unexpected contracts provenance schema: ${prov.schema}`);
  }
  if (prov.storage_mode !== "slots") {
    errors.push(`unexpected contracts storage_mode: ${prov.storage_mode}`);
  }
  if (prov.target !== "wasm32-wasip2") {
    errors.push(`unexpected contracts target: ${prov.target}`);
  }
  assertHex(prov.fort_commit, 40, "contracts provenance fort_commit", errors);
  assertHex(prov.forc_commit, 40, "contracts provenance forc_commit", errors);
  assertHex(prov.fortswap_commit, 40, "contracts provenance fortswap_commit", errors);
  assertHex(prov.forc_sha256, 64, "contracts provenance forc_sha256", errors);

  const trackedSolid = new Set();
  const trackedCircuits = new Set();

  for (const name of ["FRC20", "FRC34", "FRC734", "FRC3455", "FRC2634", "FRC4634"]) {
    const entry = prov.contracts?.[name];
    if (!entry) {
      errors.push(`missing contracts provenance entry for ${name}`);
      continue;
    }
    const sp = path.join(rootDir, entry.solid);
    trackedSolid.add(path.resolve(sp));
    if (!fs.existsSync(sp)) {
      errors.push(`missing bundled artifact ${entry.solid}`);
    } else {
      const actualSha = sha256File(sp);
      const actualSize = fs.statSync(sp).size;
      if (actualSha !== entry.solid_sha256) {
        errors.push(`${entry.solid} SHA-256 mismatch: disk=${actualSha} prov=${entry.solid_sha256}`);
      }
      if (actualSize !== entry.solid_bytes) {
        errors.push(`${entry.solid} size mismatch: disk=${actualSize} prov=${entry.solid_bytes}`);
      }
    }
    if (name !== "FRC20") {
      const cp = path.join(rootDir, entry.circuits);
      trackedCircuits.add(path.resolve(cp));
      if (!fs.existsSync(cp)) {
        errors.push(`missing bundled circuit ${entry.circuits}`);
      } else {
        const actualSha = sha256File(cp);
        if (actualSha !== entry.circuits_sha256) {
          errors.push(`${entry.circuits} SHA-256 mismatch: disk=${actualSha} prov=${entry.circuits_sha256}`);
        }
        const parsed = JSON.parse(fs.readFileSync(cp, "utf8"));
        if (!Array.isArray(parsed) || parsed.length === 0) {
          errors.push(`${entry.circuits} must be a non-empty JSON array of compiled circuits`);
        }
      }
    }
  }

  const scoped = prov.extra_circuits?.FRC2634ScopedPermit;
  if (!scoped) {
    errors.push("missing contracts provenance entry extra_circuits.FRC2634ScopedPermit");
  } else {
    assertHex(scoped.source_commit, 40, "FRC2634ScopedPermit source_commit", errors);
    const cp = path.join(rootDir, scoped.circuits);
    trackedCircuits.add(path.resolve(cp));
    if (!fs.existsSync(cp)) {
      errors.push(`missing bundled extra circuit ${scoped.circuits}`);
    } else {
      const actualSha = sha256File(cp);
      const actualSize = fs.statSync(cp).size;
      if (actualSha !== scoped.circuits_sha256) {
        errors.push(`${scoped.circuits} SHA-256 mismatch: disk=${actualSha} prov=${scoped.circuits_sha256}`);
      }
      if (actualSize !== scoped.circuits_bytes) {
        errors.push(`${scoped.circuits} size mismatch: disk=${actualSize} prov=${scoped.circuits_bytes}`);
      }
      const parsed = JSON.parse(fs.readFileSync(cp, "utf8"));
      if (!Array.isArray(parsed) || parsed.length === 0) {
        errors.push(`${scoped.circuits} must be a non-empty JSON array of compiled circuits`);
      }
    }
  }

  // Fail closed if any untracked .solid or .circuits.json exists on disk without provenance.
  for (const f of fs.readdirSync(path.join(rootDir, "contracts"))) {
    if (f.endsWith(".solid")) {
      const full = path.resolve(rootDir, "contracts", f);
      if (!trackedSolid.has(full)) {
        errors.push(`untracked .solid artifact without provenance entry: contracts/${f}`);
      }
    }
  }
  for (const f of fs.readdirSync(path.join(rootDir, "src/circuits"))) {
    if (f.endsWith(".circuits.json")) {
      const full = path.resolve(rootDir, "src/circuits", f);
      if (!trackedCircuits.has(full)) {
        errors.push(`untracked .circuits.json artifact without provenance entry: src/circuits/${f}`);
      }
    }
  }
}

if (errors.length > 0) {
  for (const err of errors) {
    console.error("PROVENANCE ERROR:", err);
  }
  process.exit(1);
}

console.log("OK: fort_zk.wasm (0 imports) and all bundled contracts/*.solid + src/circuits/*.circuits.json provenance verified.");
