/**
 * Fortitude (FORT) v0.9.2 Client-Side Post-Quantum Privacy Engine (Browser + Node.js).
 *
 * Loads the compiled Rust `fort_zk.wasm` (Plonky3 KoalaBear `p = 2^31 - 2^24 + 1` + Poseidon2-16
 * FRI ZK-STARK leaf prover with HidingFriPcs + 124-bit Merkle salts, Protocol V17 `q = 54`
 * queries + `batch_pow_bits = 20` + `ood_pow_bits = 12`, >= 100b composite proven soundness,
 * zero trusted setup, recursive Proof Network aggregation ready) and provides:
 *   - Client-side FIP-118 ML-KEM-1024 note encryption, trial decryption, and scanning
 *   - Shareable `forts3:...` unlinkable Shielded Payment Addresses
 *   - Real PQ FRI ZK-STARK shielded FORT transfers (hiding sender, recipient, amount & balance)
 *   - Real PQ FRI ZK-STARK anonymous contract invocations (zero `fort1...` or ML-DSA-65 pubkey exposed!)
 */

import { sha256 } from "@noble/hashes/sha2";
import { ml_kem768, ml_kem1024 } from "@noble/post-quantum/ml-kem";
import {
  FIXED_FORT_FEES,
  fixedResourceBaseFee,
  MAX_DEPLOY_CODE_BYTES,
  maxDeployCodeBytesForProtocol,
} from "./economics.js";
import {
  ACTIVE_KEM_ALG,
  bytesToHex,
  concatBytes,
  decodeFortAddress,
  decodeU128Le,
  deriveContractAddress,
  deriveShieldedDisplayId,
  encodeFortAddress,
  FINAL_TESTNET_CHAIN_ID,
  FortKeypair,
  hexToBytes,
  KEM_ALG_ML_KEM_1024,
  KEM_ALG_ML_KEM_768,
  LEGACY_TESTNET_4080_CHAIN_ID,
  MAINNET_CHAIN_ID,
  MAINNET_GENESIS_HASH,
  MARANAIA_GENESIS_HASH,
  ML_KEM_1024_CT_BYTES,
  ML_KEM_1024_EK_BYTES,
  ML_KEM_768_CT_BYTES,
  ML_KEM_768_EK_BYTES,
  sha3256,
  shake256Xof,
  signMlDsa65,
  StateKey,
  u128le,
  u32le,
  u64le,
  verifyMlDsa65,
} from "./crypto.js";
import type {
  ShieldedPaymentAddress,
  ShieldedPaymentAddressWire,
  WebAuthnPrfWallet,
} from "./webauthn-prf.js";
import { DerivedTag40, deriveTag40, encodeTag40Base36 } from "./tag40.js";

export const NATIVE_FORT_ASSET_ID = new Uint8Array(32);
export const FIXED_NOTE_PLAINTEXT_LEN = 16 + 32 + 32 + 64; // 144 bytes
export const SHIELDED_TREE_DEPTH = 20;
export const SHIELDED_STARK_PROOF_VERSION = 3;
export const SHIELDED_CALLER_TAG_PROOF_VERSION = 4;
export const KOALA_PRIME = 0x7f000001;
export const FIP103_SPONSOR_FUND_MAGIC = new TextEncoder().encode("FORT103F");
const SPONSOR_ID_DOMAIN = new TextEncoder().encode("fort:sponsor:id:v1:");
const SPONSOR_ID_DOMAIN_CANONICAL = new TextEncoder().encode("fort:fip103:sponsor-id:v1:");
const SPONSOR_SIGN_DOMAIN = new TextEncoder().encode("fort:fip103:sponsor:v1:");
const SPONSOR_UNSIGNED_BODY_DOMAIN = new TextEncoder().encode("fort:fip103:sponsor:body:v5:");
const SPONSOR_REGISTRY_DOMAIN = new TextEncoder().encode("fort:fip103:sponsor-registry:v1:");

/** Canonical 256-row FIP-114 L2 circuit for FIP-103 Mode B0 zero-note authenticated `caller_tag` proofs. */
export const CALLER_TAG_AUTH_L2_PROGRAM = {
  name: "fort:fip103:mode-b0:caller-tag:v1",
  log_rows: 8,
  num_public_blocks: 3,
  num_witness_digests: 2,
  num_merkle_paths: 0,
  ops: [
    {
      Poseidon2Sponge: {
        dom: 0x4654_0106, // DOM_TAG_CTX
        inputs: [{ Pub: 0 }, { Witness: 1 }],
        out_reg: 0,
        bind_pub: null,
        bind_pub_if_active: null,
      },
    },
    {
      Poseidon2Sponge: {
        dom: 0x4654_0107, // DOM_CALLER_TAG
        inputs: [{ Witness: 0 }, { Reg: 0 }],
        out_reg: null,
        bind_pub: 1,
        bind_pub_if_active: null,
      },
    },
    {
      Move: {
        src: { Pub: 2 },
        out_reg: null,
        bind_pub: null,
        bind_pub_if_active: null,
      },
    },
  ],
} as const;
/**
 * Pinned SHA-256 hex digest of the canonical `wasm/fort_zk.wasm` artifact (`[LIB-01]`).
 * `initFortZk()` computes SHA-256 over the fetched/loaded Wasm bytes and fails closed on mismatch
 * before calling `WebAssembly.instantiate()`.
 */
export const FORT_ZK_WASM_SHA256 =
  "4c2f15c523508dffb59af3c3183c78d28ec56125d8eb0b1569d94ee49fc6c0ec";

const te = new TextEncoder();
const GENESIS_DOMAIN = te.encode("fort:genesis:v1:");
const ACL_DOMAIN = te.encode("fort:tx:acl:v1:");
const ENC_NOTE_SINGLE_DOMAIN = te.encode("fort:enc-note:v1:");
const ENC_NOTE_SINGLE_DOMAIN_V2 = te.encode("fort:enc-note:v2:");
const ENC_NOTE_SINGLE_DOMAIN_V3 = te.encode("fort:enc-note:v3:");
const ENC_NOTES_HASH_DOMAIN = te.encode("fort:enc-notes:v1:");
const ENC_NOTES_HASH_DOMAIN_V2 = te.encode("fort:enc-notes:v2:");
const ETAG_DOMAIN = te.encode("fort:etag:v1:");
const ENC_KEY_DOMAIN = te.encode("fort:enc:v1:");
const MAC_DOMAIN = te.encode("fort:mac:v1:");
const ETAG_DOMAIN_V3 = te.encode("fort:etag:v3:");
const ENC_KEY_DOMAIN_V3 = te.encode("fort:enc:v3:");
const MAC_DOMAIN_V3 = te.encode("fort:mac:v3:");
const ETAG_DOMAIN_V4 = te.encode("fort:etag:v4:");
const ENC_KEY_DOMAIN_V4 = te.encode("fort:enc:v4:");
const MAC_DOMAIN_V4 = te.encode("fort:mac:v4:");
const PROOF_CHALLENGE_DOMAIN = te.encode("fort:zk:fs:v2:");
const FORTS2_CHECKSUM_DOMAIN = te.encode("fort:forts2:v1:");
const FORTS3_CHECKSUM_DOMAIN = te.encode("fort:forts3:v1:");

export interface EncryptedNote {
  /** Explicit FIP-118 KEM algorithm header ID (`0x02` = ML-KEM-1024 on V16+; `0x01` = legacy ML-KEM-768). */
  kem_alg?: number;
  kem_ciphertext: number[];
  ephemeral_tag: [number, number, number, number];
  ciphertext: number[];
  mac: number[];
}

export interface ShieldedNoteRecord {
  leaf_index: number;
  commitment: number[];
  encrypted_note: EncryptedNote;
}

export interface NoteMerklePath {
  leaf_index: number;
  siblings: Array<[boolean, number[]]>;
}

/**
 * Wire-format `NoteMerklePath` returned by raw `/note-path/:i` RPC endpoints where each sibling
 * may be a `"0x..."` hex string, `Uint8Array`, or `number[]` (`SDK-004`).
 */
export interface NoteMerklePathWire {
  leaf_index: number;
  siblings: Array<[boolean, number[] | Uint8Array | string]>;
}

export interface ShieldedNote {
  value: bigint;
  stealth_pk_hash: Uint8Array;
  asset_id: Uint8Array;
  blinding: Uint8Array;
  memo: Uint8Array;
  shared_secret: Uint8Array;
  commitment: Uint8Array;
}

export interface OwnedShieldedNote extends ShieldedNote {
  leaf_index: number;
  nullifier: Uint8Array;
  nullifier_hex: string;
}

export interface FeeSponsorAuth {
  sponsor_id: number[] | string;
  profile: number[] | string;
  sponsor_nonce: number | bigint;
  max_sponsored_fee: bigint | number | string;
  expiry_height: number | bigint;
  target_scope: string | null;
  sig_alg: "MlDsa65";
  sponsor_pubkey: number[] | string;
  sponsor_signature: number[] | string;
}

export interface ShieldedTxEnvelope {
  body: {
    chain_id: number;
    gas_limit: number;
    gas_price: bigint | number;
    read_set: StateKey[];
    write_set: StateKey[];
    kind: {
      Shielded: {
        anchor_root: number[];
        nullifiers: number[][];
        output_commitments: number[][];
        encrypted_notes: EncryptedNote[];
        attached_value_commitment: number[];
        disclosed_value: bigint | number | null;
        has_mode_b_deposit?: boolean;
        fee: bigint | number;
        caller_tag: number[];
        target_contract: string | null;
        deploy_salt: number[] | null;
        payload: number[];
        fee_sponsor?: FeeSponsorAuth | null;
      };
    };
  };
  witness: {
    Shielded: {
      version: number;
      stark_proof: number[];
    };
  };
}

interface FortZkExports {
  memory: WebAssembly.Memory;
  fort_zk_alloc(len: number): number;
  fort_zk_dealloc(ptr: number, len: number): void;
  fort_zk_out_ptr(): number;
  fort_zk_out_len(): number;
  fort_zk_hash_op(ptr: number, len: number): number;
  fort_zk_prove(ptr: number, len: number): number;
  fort_zk_prove_l2(ptr: number, len: number): number;
  fort_zk_verify_l2(ptr: number, len: number): number;
}

let zkExports: FortZkExports | null = null;
let zkInitPromise: Promise<FortZkExports> | null = null;

function randomBytes32(): Uint8Array {
  const b = new Uint8Array(32);
  if (typeof globalThis.crypto?.getRandomValues === "function") {
    globalThis.crypto.getRandomValues(b);
    return b;
  }
  throw new Error("crypto.getRandomValues is unavailable in this environment");
}

function randomBit(): boolean {
  const b = new Uint8Array(1);
  if (typeof globalThis.crypto?.getRandomValues === "function") {
    globalThis.crypto.getRandomValues(b);
    return (b[0] & 1) === 1;
  }
  throw new Error("crypto.getRandomValues is unavailable in this environment");
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

export interface InitFortZkOptions {
  /**
   * Optional explicit 64-hex-char SHA-256 digest override for custom `fort_zk.wasm` builds.
   * Defaults to the pinned `FORT_ZK_WASM_SHA256`.
   */
  expectedSha256?: string;
}

/**
 * Loads, verifies SHA-256 integrity (`[LIB-01]`), and instantiates `fort_zk.wasm`
 * (Rust Plonky3 KoalaBear + Poseidon2 PQ FRI ZK-STARK prover).
 * - In browsers: pass a URL (defaults to `"/fort_zk.wasm"`) or `ArrayBuffer`/`Uint8Array`.
 * - In Node.js: automatically loads the bundled `wasm/fort_zk.wasm` when omitted.
 * - Fails closed before `WebAssembly.instantiate()` if the SHA-256 digest does not match
 *   `options?.expectedSha256 ?? FORT_ZK_WASM_SHA256`.
 */
export async function initFortZk(
  wasmSource?: Uint8Array | ArrayBuffer | string | URL,
  options?: InitFortZkOptions
): Promise<void> {
  if (zkExports) return;
  if (!zkInitPromise) {
    zkInitPromise = (async () => {
      const expectedHexRaw = options?.expectedSha256 ?? FORT_ZK_WASM_SHA256;
      const expectedHex = expectedHexRaw.trim().replace(/^0x/i, "").toLowerCase();
      if (!/^[0-9a-f]{64}$/.test(expectedHex)) {
        throw new Error("initFortZk expectedSha256 must be a 64-character hex SHA-256 digest");
      }
      const expectedDigest = hexToBytes(expectedHex);

      let rawBytes: Uint8Array;
      if (wasmSource instanceof Uint8Array) {
        rawBytes = wasmSource;
      } else if (wasmSource instanceof ArrayBuffer) {
        rawBytes = new Uint8Array(wasmSource);
      } else if (typeof wasmSource === "string" || wasmSource instanceof URL) {
        const res = await fetch(String(wasmSource));
        if (!res.ok) throw new Error(`Failed to fetch fort_zk.wasm (${res.status})`);
        rawBytes = new Uint8Array(await res.arrayBuffer());
      } else if (typeof window !== "undefined") {
        const res = await fetch("/fort_zk.wasm");
        if (!res.ok) throw new Error(`Failed to fetch /fort_zk.wasm (${res.status})`);
        rawBytes = new Uint8Array(await res.arrayBuffer());
      } else {
        // Node.js automatic resolution relative to package root (opaque specifiers keep browser esbuild pure)
        const dynImport = (m: string) => import(/* @vite-ignore */ m);
        const fs = await dynImport("node:fs/promises");
        const url = await dynImport("node:url");
        const path = await dynImport("node:path");
        const here = path.dirname(url.fileURLToPath(import.meta.url));
        const candidates = [
          path.resolve(here, "../../wasm/fort_zk.wasm"),
          path.resolve(here, "../wasm/fort_zk.wasm"),
        ];
        let loaded: Uint8Array | null = null;
        for (const c of candidates) {
          try {
            loaded = await fs.readFile(c);
            break;
          } catch {
            // try next candidate
          }
        }
        if (!loaded) {
          throw new Error("Could not locate fort_zk.wasm; pass wasmSource explicitly to initFortZk()");
        }
        rawBytes = loaded instanceof Uint8Array ? loaded : new Uint8Array(loaded);
      }

      const actualDigest = sha256(rawBytes);
      if (!bytesEqual(actualDigest, expectedDigest)) {
        throw new Error(
          `fort_zk.wasm SHA-256 integrity mismatch: expected ${expectedHex}, got ${bytesToHex(actualDigest)}`
        );
      }

      const { instance } = await WebAssembly.instantiate(rawBytes as BufferSource, {});
      zkExports = instance.exports as unknown as FortZkExports;
      return zkExports;
    })().catch((err) => {
      zkInitPromise = null;
      throw err;
    });
  }
  await zkInitPromise;
}

export function isFortZkReady(): boolean {
  return zkExports !== null;
}

/**
 * Zeroizes the entire `fort_zk.wasm` linear memory buffer and releases the instantiated module (`SDK-009`).
 * Call on wallet lock to ensure no residual witness/spend-key bytes remain in the WASM heap.
 * Subsequent ZK operations require calling `await initFortZk()` again.
 */
export function resetFortZk(): void {
  if (zkExports) {
    try {
      new Uint8Array(zkExports.memory.buffer).fill(0);
    } catch {
      // Ignore if memory buffer is detached.
    }
  }
  zkExports = null;
  zkInitPromise = null;
}

function callZkJson(
  fnName: "fort_zk_hash_op" | "fort_zk_prove" | "fort_zk_prove_l2" | "fort_zk_verify_l2",
  payload: unknown
): any {
  if (!zkExports) {
    throw new Error("fort-zk Wasm module not initialized; await initFortZk() first");
  }
  const reqBytes = te.encode(JSON.stringify(payload));
  let inPtr = 0;
  let outPtr = 0;
  let outLen = 0;
  let outBytes: Uint8Array | null = null;
  try {
    if (reqBytes.length > 0) {
      inPtr = zkExports.fort_zk_alloc(reqBytes.length);
      if (inPtr <= 0) {
        inPtr = 0;
        throw new Error("fort-zk Wasm allocation failed (OOM)");
      }
      if (inPtr + reqBytes.length > zkExports.memory.buffer.byteLength) {
        throw new Error("fort-zk Wasm allocation out of linear memory bounds");
      }
      new Uint8Array(zkExports.memory.buffer, inPtr, reqBytes.length).set(reqBytes);
    }
    outLen = zkExports[fnName](inPtr, reqBytes.length);
    outPtr = zkExports.fort_zk_out_ptr();
    if (outPtr < 0 || outLen < 0 || outPtr + outLen > zkExports.memory.buffer.byteLength) {
      throw new Error(`fort-zk ${fnName} returned invalid output buffer bounds`);
    }
    outBytes = new Uint8Array(zkExports.memory.buffer, outPtr, outLen).slice();
    const resp = JSON.parse(new TextDecoder().decode(outBytes));
    if (!resp.ok) {
      throw new Error(resp.error || `fort-zk ${fnName} failed`);
    }
    return resp;
  } finally {
    reqBytes.fill(0);
    if (outBytes) outBytes.fill(0);
    if (inPtr !== 0 && reqBytes.length > 0) {
      try {
        if (inPtr + reqBytes.length <= zkExports.memory.buffer.byteLength) {
          new Uint8Array(zkExports.memory.buffer, inPtr, reqBytes.length).fill(0);
        }
        zkExports.fort_zk_dealloc(inPtr, reqBytes.length);
      } catch {
        // Post-trap Wasm memory or allocator may be unrecoverable; do not mask original error.
      }
    }
    if (outPtr !== 0 && outLen > 0) {
      try {
        if (outPtr + outLen <= zkExports.memory.buffer.byteLength) {
          new Uint8Array(zkExports.memory.buffer, outPtr, outLen).fill(0);
        }
        zkExports.fort_zk_dealloc(outPtr, outLen);
      } catch {
        // Post-trap Wasm memory or allocator may be unrecoverable; do not mask original error.
      }
    }
  }
}

// ================================================================================================
// Algebraic Poseidon2-16 (KoalaBear p = 2^31 - 2^24 + 1) Primitives Executed via fort_zk.wasm
// ================================================================================================

export function zkDeriveSpendPk(spendKey: Uint8Array): Uint8Array {
  const r = callZkJson("fort_zk_hash_op", {
    op: "DeriveSpendPk",
    spend_key_hex: bytesToHex(spendKey),
  });
  return hexToBytes(r.hex);
}

export function zkDeriveStealthPkHash(
  spendPk: Uint8Array,
  sharedSecret: Uint8Array,
  blinding: Uint8Array
): Uint8Array {
  const r = callZkJson("fort_zk_hash_op", {
    op: "DeriveStealthPkHash",
    spend_pk_hex: bytesToHex(spendPk),
    shared_secret_hex: bytesToHex(sharedSecret),
    blinding_hex: bytesToHex(blinding),
  });
  return hexToBytes(r.hex);
}

export function zkNoteCommitment(
  value: bigint,
  stealthPkHash: Uint8Array,
  assetId: Uint8Array,
  blinding: Uint8Array
): Uint8Array {
  const r = callZkJson("fort_zk_hash_op", {
    op: "NoteCommitment",
    value: value.toString(),
    stealth_pk_hash_hex: bytesToHex(stealthPkHash),
    asset_id_hex: bytesToHex(assetId),
    blinding_hex: bytesToHex(blinding),
  });
  return hexToBytes(r.hex);
}

export function zkNullifier(spendKey: Uint8Array, commitment: Uint8Array): Uint8Array {
  const r = callZkJson("fort_zk_hash_op", {
    op: "Nullifier",
    spend_key_hex: bytesToHex(spendKey),
    commitment_hex: bytesToHex(commitment),
  });
  return hexToBytes(r.hex);
}

export function zkValueCommitment(value: bigint, blinding: Uint8Array): Uint8Array {
  const r = callZkJson("fort_zk_hash_op", {
    op: "ValueCommitment",
    value: value.toString(),
    blinding_hex: bytesToHex(blinding),
  });
  return hexToBytes(r.hex);
}

/** FIP-114 Level 1/2: KoalaBear width-16 Poseidon2 algebraic sponge hash over arbitrary bytes (<= 64 KiB). */
export function zkPoseidon2HashBytes(data: Uint8Array): Uint8Array {
  const r = callZkJson("fort_zk_hash_op", {
    op: "Poseidon2HashBytes",
    data_hex: bytesToHex(data),
  });
  return hexToBytes(r.hex);
}

/** FIP-114 Level 1/2: Strict 2-to-1 KoalaBear Poseidon2-16 Merkle compression. */
export function zkPoseidon2Compress(left: Uint8Array, right: Uint8Array): Uint8Array {
  const r = callZkJson("fort_zk_hash_op", {
    op: "Poseidon2Compress",
    left_hex: bytesToHex(left),
    right_hex: bytesToHex(right),
  });
  return hexToBytes(r.hex);
}

/** FIP-114 Level 2: Domain-separated Poseidon2-16 algebraic sponge over 0..=16 canonical KoalaBear 32B digests. */
export function zkPoseidon2Sponge(domain: number, inputs: readonly Uint8Array[]): Uint8Array {
  const r = callZkJson("fort_zk_hash_op", {
    op: "Poseidon2Sponge",
    domain,
    inputs_hex: inputs.map((b) => bytesToHex(b)),
  });
  return hexToBytes(r.hex);
}

/** FIP-114 Level 2: Canonical 5x26-bit limb + 3-zero-padded 32B KoalaBear encoding of a u128 integer. */
export function zkU128ToLimbs5Pad8(value: bigint): Uint8Array {
  if (value < 0n || value > (1n << 128n) - 1n) {
    throw new RangeError("u128 value out of range");
  }
  const r = callZkJson("fort_zk_hash_op", {
    op: "U128ToLimbs5Pad8",
    value: value.toString(),
  });
  return hexToBytes(r.hex);
}

/** FIP-114 Level 2: Returns the 21 canonical KoalaBear depth-0..=20 empty Merkle subtree hashes. */
export function zkEmptySubtreeHashes(): Uint8Array[] {
  const r = callZkJson("fort_zk_hash_op", { op: "EmptySubtreeHashes" });
  const raw = hexToBytes(r.hex);
  const out: Uint8Array[] = [];
  for (let i = 0; i + 32 <= raw.length; i += 32) {
    out.push(raw.slice(i, i + 32));
  }
  return out;
}

export interface Fip114L2ProveRequest {
  program: unknown;
  init_regs_hex: string[];
  digests_hex: string[];
  values: string[];
  active_flag: boolean;
  merkle_paths: Array<Array<[boolean, string]>>;
  public_blocks_hex: string[];
  zk_blinding_seed_hex?: string;
  /** Optional `ZK-010` `FTL2PF02`/`FTL2ST02` chain ID (must be paired with `contract_address_hex` or `contractAddress`). */
  chain_id?: number;
  /** Optional `ZK-010` `FTL2PF02`/`FTL2ST02` 32B contract address hex. */
  contract_address_hex?: string;
  /** Ergonomic alias for `chain_id` (`number | bigint`, paired with `contractAddress`). */
  chainId?: number | bigint;
  /** Ergonomic alias for `contract_address_hex` (`fort1...` Bech32m, 64-char hex, or 32B `Uint8Array`). */
  contractAddress?: string | Uint8Array;
}

export interface Fip114L2VerifyOptions {
  /** Expected `ZK-010` `FTL2PF02`/`FTL2ST02` chain ID (must be paired with `contractAddress`). */
  chainId?: number | bigint;
  /** Expected `ZK-010` `FTL2PF02`/`FTL2ST02` contract address (`fort1...`, 64-char hex, or 32B `Uint8Array`). */
  contractAddress?: string | Uint8Array;
  /** Wire alias for `chainId`. */
  chain_id?: number | bigint;
  /** Wire alias for `contractAddress`. */
  contract_address_hex?: string | Uint8Array;
}

export interface Fip114L2ProveResult {
  verifierId: Uint8Array;
  descriptor: Uint8Array;
  proofWeight: number;
  proof: Uint8Array;
  statementEnvelope: Uint8Array;
}

function normalizeL2DomainBinding(
  rawChainId: number | bigint | undefined,
  rawContractAddr: string | Uint8Array | undefined,
  label: string
): { chain_id: number; contract_address_hex: string } | null {
  if (rawChainId === undefined && rawContractAddr === undefined) {
    return null;
  }
  if (rawChainId === undefined || rawContractAddr === undefined) {
    throw new Error(
      `${label} must specify both chainId and contractAddress (for FTL2PF02/FTL2ST02), or neither`
    );
  }
  let cidNum: number;
  if (typeof rawChainId === "bigint") {
    if (rawChainId < 0n || rawChainId > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw new RangeError(`${label} chainId out of safe u64 range: ${rawChainId}`);
    }
    cidNum = Number(rawChainId);
  } else if (typeof rawChainId === "number") {
    if (!Number.isSafeInteger(rawChainId) || rawChainId < 0) {
      throw new RangeError(`${label} chainId must be a non-negative safe integer (got ${rawChainId})`);
    }
    cidNum = rawChainId;
  } else {
    throw new TypeError(`${label} chainId must be a number or bigint`);
  }
  let addrBytes: Uint8Array;
  if (rawContractAddr instanceof Uint8Array) {
    addrBytes = rawContractAddr;
  } else if (typeof rawContractAddr === "string") {
    const trimmed = rawContractAddr.trim();
    addrBytes = trimmed.toLowerCase().startsWith("fort1")
      ? decodeFortAddress(trimmed)
      : hexToBytes(trimmed);
  } else {
    throw new TypeError(`${label} contractAddress must be a fort1... string, 32B hex, or Uint8Array`);
  }
  if (addrBytes.length !== 32) {
    throw new Error(`${label} contractAddress must be exactly 32 bytes (got ${addrBytes.length})`);
  }
  return { chain_id: cidNum, contract_address_hex: bytesToHex(addrBytes) };
}

/**
 * Generates a real blinded Plonky3 KoalaBear + Poseidon2-16 FIP-114 Level 2 ZK-STARK proof in Wasm.
 * When `chainId` + `contractAddress` (or `chain_id` + `contract_address_hex`) are provided, emits a
 * `ZK-010` domain-bound `FTL2PF02` proof and `FTL2ST02` statement envelope required by `forc 0.8.7` contracts.
 */
export function zkProveFip114L2(req: Fip114L2ProveRequest): Fip114L2ProveResult {
  const domain = normalizeL2DomainBinding(
    req.chainId ?? req.chain_id,
    req.contractAddress ?? req.contract_address_hex,
    "zkProveFip114L2"
  );
  const generatedSeed = req.zk_blinding_seed_hex ? null : randomBytes32();
  try {
    const seedHex = req.zk_blinding_seed_hex ?? bytesToHex(generatedSeed!);
    const { chainId: _c, contractAddress: _a, chain_id: _c2, contract_address_hex: _a2, ...base } = req;
    const r = callZkJson("fort_zk_prove_l2", {
      ...base,
      zk_blinding_seed_hex: seedHex,
      ...(domain ?? {}),
    });
    return {
      verifierId: hexToBytes(r.verifier_id_hex),
      descriptor: hexToBytes(r.descriptor_hex),
      proofWeight: Number(r.proof_weight),
      proof: hexToBytes(r.proof_hex),
      statementEnvelope: hexToBytes(r.statement_envelope_hex),
    };
  } finally {
    if (generatedSeed) generatedSeed.fill(0);
  }
}

/**
 * Cold-verifies a FIP-114 Level 2 proof against its statement envelope and pinned `verifierId`.
 * Pass `domain: { chainId, contractAddress }` to verify `ZK-010` `FTL2PF02` / `FTL2ST02` proofs;
 * omit `domain` for legacy v1 `FTL2PF01` / `FTL2ST01` proofs.
 */
export function zkVerifyFip114L2(
  verifierId: Uint8Array | string,
  proof: Uint8Array | string,
  statementEnvelope: Uint8Array | string,
  domain?: Fip114L2VerifyOptions
): { proofWeight: number } {
  const toHex = (v: Uint8Array | string) => (typeof v === "string" ? v : bytesToHex(v));
  const binding = domain
    ? normalizeL2DomainBinding(
        domain.chainId ?? domain.chain_id,
        domain.contractAddress ?? domain.contract_address_hex,
        "zkVerifyFip114L2"
      )
    : null;
  const r = callZkJson("fort_zk_verify_l2", {
    verifier_id_hex: toHex(verifierId),
    proof_hex: toHex(proof),
    statement_envelope_hex: toHex(statementEnvelope),
    ...(binding ?? {}),
  });
  return { proofWeight: Number(r.proof_weight) };
}

export function zkCallerTag(
  spendKey: Uint8Array,
  targetContractBytes: Uint8Array,
  ephemeralSalt?: Uint8Array | null
): Uint8Array {
  const r = callZkJson("fort_zk_hash_op", {
    op: "CallerTag",
    spend_key_hex: bytesToHex(spendKey),
    target_contract_hex: bytesToHex(targetContractBytes),
    ephemeral_salt_hex: ephemeralSalt ? bytesToHex(ephemeralSalt) : null,
  });
  return hexToBytes(r.hex);
}

// ================================================================================================
// Shareable `forts1:...` Unlinkable Shielded Payment Addresses
// ================================================================================================

function bytesToBase64Url(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function base64UrlToBytes(str: string): Uint8Array {
  const pad = str.length % 4 === 0 ? "" : "=".repeat(4 - (str.length % 4));
  const b64 = str.replace(/-/g, "+").replace(/_/g, "/") + pad;
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

// Reject coercions, mismatched identifiers and noncanonical key encodings
// before accepting a public address from a wallet, file or custody service.
// Accepts canonical Rust `fort-crypto`/`fort-node` `"0x..."` hex strings alongside
// `Uint8Array` and byte arrays (`SDK-004`).
function publicBytes(value: unknown, size: number): Uint8Array {
  if (value instanceof Uint8Array) {
    if (value.length !== size) throw new Error("invalid payment key length");
    return new Uint8Array(value);
  }
  if (typeof value === "string") {
    const trimmed = value.trim();
    const clean = trimmed.startsWith("0x") || trimmed.startsWith("0X") ? trimmed.slice(2) : trimmed;
    if (clean.length !== size * 2 || !/^[0-9a-fA-F]+$/.test(clean)) {
      throw new Error("invalid payment key length");
    }
    return hexToBytes(trimmed);
  }
  if (!Array.isArray(value) || value.length !== size) throw new Error("invalid payment key length");
  for (const b of value) {
    if (!Number.isInteger(b) || b < 0 || b > 255) throw new Error("invalid payment key byte");
  }
  return Uint8Array.from(value);
}

/** Returns true iff `spk` is a 32-byte canonical v0.5.0 KoalaBear digest (8 × u32 LE `< 2^31 - 2^24 + 1`). */
export function isCanonicalKoalaSpendPk(spk: Uint8Array): boolean {
  if (spk.length !== 32) return false;
  const view = new DataView(spk.buffer, spk.byteOffset, 32);
  for (let offset = 0; offset < 32; offset += 4) {
    if (view.getUint32(offset, true) >= KOALA_PRIME) return false;
  }
  return true;
}

export interface ShieldedAddressOptions {
  /**
   * Opt-in ONLY for reading/encoding legacy FIP-101 draft records or Chain 4080 Goldilocks archives.
   * Disabled by default so Protocol V8 KoalaBear canonicality (`isCanonicalKoalaSpendPk`) is enforced.
   */
  allowLegacyGoldilocks?: boolean;
  /**
   * Opt-in ONLY for reading historical pre-V16 ML-KEM-768 (`forts2:`/`forts1:`) archives and
   * retired pre-DAO manifests. Disabled by default per FIP-118 §3/§4 so Protocol V16 wallets
   * strictly reject legacy `forts2:`/`forts1:` addresses and never send funds to undecryptable targets.
   */
  allowLegacyMlKem768?: boolean;
}

function validateMlKemEkCanonical(ek: Uint8Array, nttBytes: number): void {
  for (let i = 0; i < nttBytes; i += 3) {
    const a = ek[i] | ((ek[i + 1] & 15) << 8);
    const b = (ek[i + 1] >> 4) | (ek[i + 2] << 4);
    if (a >= 3329 || b >= 3329) throw new Error("noncanonical viewing key");
  }
}

function checkedAddress(
  spend: unknown,
  viewing: unknown,
  supplied?: unknown,
  opts?: ShieldedAddressOptions,
  suppliedKemAlg?: number
): ShieldedPaymentAddress {
  const spk = publicBytes(spend, 32);
  if (opts?.allowLegacyGoldilocks) {
    const lanes = new DataView(spk.buffer, spk.byteOffset, 32);
    for (let offset = 0; offset < 32; offset += 8) {
      if (lanes.getBigUint64(offset, true) >= 0xffffffff00000001n) {
        throw new Error("noncanonical spend key");
      }
    }
  } else if (!isCanonicalKoalaSpendPk(spk)) {
    throw new Error("noncanonical KoalaBear spend key");
  }

  // Determine whether this is FIP-118 ML-KEM-1024 (1,568 B) or legacy ML-KEM-768 (1,184 B)
  const rawLen =
    viewing instanceof Uint8Array
      ? viewing.length
      : Array.isArray(viewing)
        ? viewing.length
        : typeof viewing === "string"
          ? viewing.trim().replace(/^0x/i, "").length / 2
          : -1;
  const effectiveAlg =
    suppliedKemAlg ?? (rawLen === ML_KEM_1024_EK_BYTES ? KEM_ALG_ML_KEM_1024 : KEM_ALG_ML_KEM_768);

  if (effectiveAlg === KEM_ALG_ML_KEM_1024) {
    const ek = publicBytes(viewing, ML_KEM_1024_EK_BYTES);
    // ML-KEM-1024 encodes k=4 polynomials (4 * 384 = 1,536 NTT bytes) + 32 seed bytes = 1,568 bytes.
    validateMlKemEkCanonical(ek, 1536);
    const display_id = deriveShieldedDisplayId(spk, ek, KEM_ALG_ML_KEM_1024);
    if (supplied !== undefined && supplied !== display_id) throw new Error("display ID mismatch");
    return { kem_alg: KEM_ALG_ML_KEM_1024, display_id, spend_pk: Array.from(spk), viewing_ek: Array.from(ek) };
  }

  if (effectiveAlg === KEM_ALG_ML_KEM_768) {
    if (!opts?.allowLegacyMlKem768 && !opts?.allowLegacyGoldilocks) {
      throw new Error(
        "Legacy ML-KEM-768 (forts2:/forts1:) shielded address rejected on Protocol V16 (FIP-118 requires ML-KEM-1024 forts3:)"
      );
    }
    const ek = publicBytes(viewing, ML_KEM_768_EK_BYTES);
    // ML-KEM-768 encodes k=3 polynomials (3 * 384 = 1,152 NTT bytes) + 32 seed bytes = 1,184 bytes.
    validateMlKemEkCanonical(ek, 1152);
    const display_id = deriveShieldedDisplayId(spk, ek, KEM_ALG_ML_KEM_768);
    if (supplied !== undefined && supplied !== display_id) throw new Error("display ID mismatch");
    return { kem_alg: KEM_ALG_ML_KEM_768, display_id, spend_pk: Array.from(spk), viewing_ek: Array.from(ek) };
  }

  throw new Error(`Unsupported FIP-118 KEM algorithm ID: ${effectiveAlg}`);
}

/**
 * Encode a canonical Protocol V16+ FIP-118 `ML-KEM-1024` checksummed receiving address (`forts3:...`):
 * `forts3:<base64url(0x02 || spend_pk[32] || viewing_ek[1568] || sha3_256("fort:forts3:v1:" || pub)[0..4])>` (2,147 chars).
 */
export function encodeShieldedAddressV3(
  addr: ShieldedPaymentAddress | (ShieldedPaymentAddressWire & { display_id: string }),
  opts?: ShieldedAddressOptions
): string {
  if (typeof addr?.display_id !== "string") throw new Error("missing display ID");
  const a = checkedAddress(addr.spend_pk, addr.viewing_ek, addr.display_id, opts, KEM_ALG_ML_KEM_1024);
  const pub = concatBytes(
    new Uint8Array([KEM_ALG_ML_KEM_1024]),
    Uint8Array.from(a.spend_pk),
    Uint8Array.from(a.viewing_ek)
  );
  const checksum = sha3256(concatBytes(FORTS3_CHECKSUM_DOMAIN, pub)).slice(0, 4);
  return "forts3:" + bytesToBase64Url(concatBytes(pub, checksum));
}

/** Encode legacy unpadded base64url (`forts1:...`) for historical ML-KEM-768 records. */
export function encodeShieldedAddress(
  addr: ShieldedPaymentAddress | (ShieldedPaymentAddressWire & { display_id: string }),
  opts?: ShieldedAddressOptions
): string {
  if (typeof addr?.display_id !== "string") throw new Error("missing display ID");
  const a = checkedAddress(
    addr.spend_pk,
    addr.viewing_ek,
    addr.display_id,
    { ...opts, allowLegacyMlKem768: true },
    KEM_ALG_ML_KEM_768
  );
  return "forts1:" + bytesToBase64Url(concatBytes(Uint8Array.from(a.spend_pk), Uint8Array.from(a.viewing_ek)));
}

/**
 * Encode a legacy Protocol V8–V15 ML-KEM-768 checksummed receiving address (`forts2:...`):
 * `forts2:<base64url(public || sha3_256("fort:forts2:v1:" || public)[0..4])>`.
 */
export function encodeShieldedAddressV2(
  addr: ShieldedPaymentAddress | (ShieldedPaymentAddressWire & { display_id: string }),
  opts?: ShieldedAddressOptions
): string {
  if (typeof addr?.display_id !== "string") throw new Error("missing display ID");
  const a = checkedAddress(
    addr.spend_pk,
    addr.viewing_ek,
    addr.display_id,
    { ...opts, allowLegacyMlKem768: true },
    KEM_ALG_ML_KEM_768
  );
  const pub = concatBytes(Uint8Array.from(a.spend_pk), Uint8Array.from(a.viewing_ek));
  const checksum = sha3256(concatBytes(FORTS2_CHECKSUM_DOMAIN, pub)).slice(0, 4);
  return "forts2:" + bytesToBase64Url(concatBytes(pub, checksum));
}

/**
 * Decode a canonical receiving address (`forts3:...` FIP-118 ML-KEM-1024; legacy `forts2:`/`forts1:`
 * rejected by default on Protocol V16 unless `opts.allowLegacyMlKem768` is set) or validate a public JSON record.
 */
export function decodeShieldedAddress(
  input: string,
  opts?: ShieldedAddressOptions
): ShieldedPaymentAddress {
  const trimmed = input.trim();
  if (trimmed.startsWith("forts3:")) {
    if (!/^forts3:[A-Za-z0-9_-]{2140}$/.test(trimmed)) throw new Error("invalid forts3: address");
    const body = trimmed.slice(7);
    const raw = base64UrlToBytes(body);
    if (raw.length !== 1605 || bytesToBase64Url(raw) !== body) {
      throw new Error("noncanonical forts3: address encoding");
    }
    const pub = raw.slice(0, 1601);
    const suppliedChecksum = raw.slice(1601, 1605);
    const expectedChecksum = sha3256(concatBytes(FORTS3_CHECKSUM_DOMAIN, pub)).slice(0, 4);
    if (!bytesEqual(suppliedChecksum, expectedChecksum)) {
      throw new Error("forts3: address checksum mismatch");
    }
    const kemAlg = pub[0];
    if (kemAlg !== KEM_ALG_ML_KEM_1024) {
      throw new Error(`unsupported forts3: KEM algorithm ID 0x${kemAlg.toString(16)} (expected 0x02 ML-KEM-1024)`);
    }
    return checkedAddress(pub.slice(1, 33), pub.slice(33, 1601), undefined, opts, KEM_ALG_ML_KEM_1024);
  }
  if (trimmed.startsWith("forts2:")) {
    if (!opts?.allowLegacyMlKem768 && !opts?.allowLegacyGoldilocks) {
      throw new Error(
        "Legacy forts2: (ML-KEM-768) address is rejected on Protocol V16; request a FIP-118 ML-KEM-1024 forts3: address"
      );
    }
    if (!/^forts2:[A-Za-z0-9_-]{1627}$/.test(trimmed)) throw new Error("invalid forts2: address");
    const body = trimmed.slice(7);
    const raw = base64UrlToBytes(body);
    if (raw.length !== 1220 || bytesToBase64Url(raw) !== body) {
      throw new Error("noncanonical forts2: address encoding");
    }
    const pub = raw.slice(0, 1216);
    const suppliedChecksum = raw.slice(1216, 1220);
    const expectedChecksum = sha3256(concatBytes(FORTS2_CHECKSUM_DOMAIN, pub)).slice(0, 4);
    if (!bytesEqual(suppliedChecksum, expectedChecksum)) {
      throw new Error("forts2: address checksum mismatch");
    }
    return checkedAddress(pub.slice(0, 32), pub.slice(32), undefined, opts, KEM_ALG_ML_KEM_768);
  }
  if (trimmed.startsWith("forts1:")) {
    if (!opts?.allowLegacyMlKem768 && !opts?.allowLegacyGoldilocks) {
      throw new Error(
        "Legacy forts1: address is rejected on Protocol V16; request a FIP-118 ML-KEM-1024 forts3: address"
      );
    }
    if (!/^forts1:[A-Za-z0-9_-]{1622}$/.test(trimmed)) throw new Error("invalid forts1: address");
    const body = trimmed.slice(7);
    const raw = base64UrlToBytes(body);
    if (bytesToBase64Url(raw) !== body) throw new Error("noncanonical address encoding");
    return checkedAddress(raw.slice(0, 32), raw.slice(32), undefined, opts, KEM_ALG_ML_KEM_768);
  }
  if (trimmed.startsWith("{")) {
    const a = JSON.parse(trimmed);
    return checkedAddress(a.spend_pk, a.viewing_ek, a.display_id, opts, a.kem_alg);
  }
  throw new Error("Expected a FIP-118 shielded payment address (forts3:...)");
}

// ================================================================================================
// FIP-118 ML-KEM-1024 Encrypted Notes (Bit-for-Bit Identical to fort-crypto/src/privacy.rs)
// ================================================================================================

function deriveEphemeralTagV1(sharedSecret: Uint8Array): [number, number, number, number] {
  const input = concatBytes(ETAG_DOMAIN, sharedSecret);
  try {
    const h = sha3256(input);
    return [h[0], h[1], h[2], h[3]];
  } finally {
    input.fill(0);
  }
}

function deriveKeystreamV1(sharedSecret: Uint8Array, len: number): Uint8Array {
  const input = concatBytes(ENC_KEY_DOMAIN, sharedSecret);
  try {
    return shake256Xof(input, len);
  } finally {
    input.fill(0);
  }
}

function computeNoteMacV1(
  sharedSecret: Uint8Array,
  kemCt: Uint8Array,
  ciphertext: Uint8Array
): Uint8Array {
  const input = concatBytes(MAC_DOMAIN, sharedSecret, kemCt, ciphertext);
  try {
    return sha3256(input);
  } finally {
    input.fill(0);
  }
}

function deriveEphemeralTagV3(
  kemAlg: number,
  sharedSecret: Uint8Array,
  kemCt: Uint8Array
): [number, number, number, number] {
  const input = concatBytes(ETAG_DOMAIN_V3, new Uint8Array([kemAlg]), sharedSecret, kemCt);
  try {
    const h = sha3256(input);
    return [h[0], h[1], h[2], h[3]];
  } finally {
    input.fill(0);
  }
}

function deriveKeystreamV3(
  kemAlg: number,
  sharedSecret: Uint8Array,
  kemCt: Uint8Array,
  len: number
): Uint8Array {
  const input = concatBytes(ENC_KEY_DOMAIN_V3, new Uint8Array([kemAlg]), sharedSecret, kemCt);
  try {
    return shake256Xof(input, len);
  } finally {
    input.fill(0);
  }
}

function computeNoteMacV3(
  kemAlg: number,
  sharedSecret: Uint8Array,
  kemCt: Uint8Array,
  ciphertext: Uint8Array
): Uint8Array {
  const input = concatBytes(MAC_DOMAIN_V3, new Uint8Array([kemAlg]), sharedSecret, kemCt, ciphertext);
  try {
    return sha3256(input);
  } finally {
    input.fill(0);
  }
}

function deriveEphemeralTagV4(
  kemAlg: number,
  sharedSecret: Uint8Array,
  chainId: number,
  noteCommitment: Uint8Array,
  kemCt: Uint8Array
): [number, number, number, number] {
  const input = concatBytes(
    ETAG_DOMAIN_V4,
    new Uint8Array([kemAlg]),
    sharedSecret,
    u64le(chainId),
    noteCommitment,
    kemCt
  );
  try {
    const h = sha3256(input);
    return [h[0], h[1], h[2], h[3]];
  } finally {
    input.fill(0);
  }
}

function deriveKeystreamV4(
  kemAlg: number,
  sharedSecret: Uint8Array,
  chainId: number,
  noteCommitment: Uint8Array,
  kemCt: Uint8Array,
  len: number
): Uint8Array {
  const input = concatBytes(
    ENC_KEY_DOMAIN_V4,
    new Uint8Array([kemAlg]),
    sharedSecret,
    u64le(chainId),
    noteCommitment,
    kemCt
  );
  try {
    return shake256Xof(input, len);
  } finally {
    input.fill(0);
  }
}

function computeNoteMacV4(
  kemAlg: number,
  sharedSecret: Uint8Array,
  chainId: number,
  noteCommitment: Uint8Array,
  kemCt: Uint8Array,
  ciphertext: Uint8Array
): Uint8Array {
  const input = concatBytes(
    MAC_DOMAIN_V4,
    new Uint8Array([kemAlg]),
    sharedSecret,
    u64le(chainId),
    noteCommitment,
    kemCt,
    ciphertext
  );
  try {
    return sha3256(input);
  } finally {
    input.fill(0);
  }
}

export function sealShieldedNote(
  recipient: ShieldedPaymentAddress | ShieldedPaymentAddressWire,
  value: bigint,
  assetId: Uint8Array = NATIVE_FORT_ASSET_ID,
  memo: Uint8Array = new Uint8Array(),
  chainId?: number
): { note: ShieldedNote; encrypted: EncryptedNote } {
  if (value < 0n) {
    throw new Error("Shielded note value must be non-negative");
  }
  if (assetId.length !== 32 || !bytesEqual(assetId, NATIVE_FORT_ASSET_ID)) {
    throw new Error("Only native FORT asset_id (32 zero bytes) is supported for shielded notes");
  }
  if (memo.length > 64) {
    throw new Error(`Shielded note memo exceeds 64-byte maximum (${memo.length} bytes)`);
  }
  const viewingEk = publicBytes(recipient?.viewing_ek, ML_KEM_1024_EK_BYTES);
  const spendPk = publicBytes(recipient?.spend_pk, 32);
  if (!isCanonicalKoalaSpendPk(spendPk)) {
    throw new Error("recipient spend_pk is not a canonical Protocol V8 KoalaBear digest");
  }
  const { cipherText: kemCt, sharedSecret } = ml_kem1024.encapsulate(viewingEk);
  const blinding = randomBytes32();
  const stealthPkHash = zkDeriveStealthPkHash(spendPk, sharedSecret, blinding);
  const commitment = zkNoteCommitment(value, stealthPkHash, assetId, blinding);

  const paddedMemo = new Uint8Array(64);
  paddedMemo.set(memo);

  const plaintext = concatBytes(u128le(value), assetId, blinding, paddedMemo);
  const keystream =
    chainId !== undefined
      ? deriveKeystreamV4(KEM_ALG_ML_KEM_1024, sharedSecret, chainId, commitment, kemCt, FIXED_NOTE_PLAINTEXT_LEN)
      : deriveKeystreamV3(KEM_ALG_ML_KEM_1024, sharedSecret, kemCt, FIXED_NOTE_PLAINTEXT_LEN);
  const ciphertext = new Uint8Array(FIXED_NOTE_PLAINTEXT_LEN);
  try {
    for (let i = 0; i < FIXED_NOTE_PLAINTEXT_LEN; i++) {
      ciphertext[i] = plaintext[i] ^ keystream[i];
    }
  } finally {
    plaintext.fill(0);
    keystream.fill(0);
  }
  const ephemeralTag =
    chainId !== undefined
      ? deriveEphemeralTagV4(KEM_ALG_ML_KEM_1024, sharedSecret, chainId, commitment, kemCt)
      : deriveEphemeralTagV3(KEM_ALG_ML_KEM_1024, sharedSecret, kemCt);
  const mac =
    chainId !== undefined
      ? computeNoteMacV4(KEM_ALG_ML_KEM_1024, sharedSecret, chainId, commitment, kemCt, ciphertext)
      : computeNoteMacV3(KEM_ALG_ML_KEM_1024, sharedSecret, kemCt, ciphertext);

  return {
    note: {
      value,
      stealth_pk_hash: stealthPkHash,
      asset_id: assetId,
      blinding,
      memo: paddedMemo,
      shared_secret: sharedSecret,
      commitment,
    },
    encrypted: {
      kem_alg: KEM_ALG_ML_KEM_1024,
      kem_ciphertext: Array.from(kemCt),
      ephemeral_tag: ephemeralTag,
      ciphertext: Array.from(ciphertext),
      mac: Array.from(mac),
    },
  };
}

/**
 * Exact byte length of a canonical FIP-115 + FIP-118 `custody.emitSealedOutput` sealed envelope:
 * `stealth_pk_hash(32) || blinding(32) || kem_alg(1=0x02) || kem_ciphertext(1568) || ephemeral_tag(4) || mac(32) || ciphertext(144) = 1813 bytes`.
 */
export const CUSTODY_SEALED_ENVELOPE_BYTES =
  32 + 32 + 1 + ML_KEM_1024_CT_BYTES + 4 + 32 + FIXED_NOTE_PLAINTEXT_LEN;

export interface EncodedCustodySealedEnvelope {
  /** Exact 1,813-byte canonical wire envelope accepted by Forlica `custody.emitSealedOutput(amount, envelope)`. */
  envelope: Uint8Array;
  /** Lowercase hex string (no `0x` prefix) of `envelope`. */
  envelopeHex: string;
  /** Deterministic 32-byte shielded note commitment that the host emits on-chain. */
  noteCommitment: Uint8Array;
  note: ShieldedNote;
  encrypted: EncryptedNote;
}

/**
 * Seals a fresh CSPRNG FIP-118 ML-KEM-1024 shielded FORT output note for `recipient` (`forts3:...`
 * or `ShieldedPaymentAddress`) and packs it into the exact 1,813-byte FIP-115 `custody.emitSealedOutput`
 * wire format (`stealth_pk_hash[32] || blinding[32] || kem_alg[1=0x02] || kem_ct[1568] || ephemeral_tag[4] || mac[32] || ct[144]`).
 * Pass `chainId` to bind the note encryption via V4 chain-scoped AEAD (`SDK-003`).
 */
export function encodeCustodySealedEnvelope(
  recipient: ShieldedPaymentAddress | ShieldedPaymentAddressWire | string,
  amount: bigint,
  memo: Uint8Array = new Uint8Array(),
  chainId?: number
): EncodedCustodySealedEnvelope {
  if (amount <= 0n || amount > (1n << 128n) - 1n) {
    throw new RangeError("Custody sealed envelope amount must be in 1..=2^128-1");
  }
  const addr = typeof recipient === "string" ? decodeShieldedAddress(recipient) : recipient;
  const { note, encrypted } = sealShieldedNote(addr, amount, NATIVE_FORT_ASSET_ID, memo, chainId);
  const kemCt = Uint8Array.from(encrypted.kem_ciphertext);
  const epTag = Uint8Array.from(encrypted.ephemeral_tag);
  const mac = Uint8Array.from(encrypted.mac);
  const ct = Uint8Array.from(encrypted.ciphertext);
  if (
    kemCt.length !== ML_KEM_1024_CT_BYTES ||
    epTag.length !== 4 ||
    mac.length !== 32 ||
    ct.length !== FIXED_NOTE_PLAINTEXT_LEN
  ) {
    throw new Error("Internal error: sealed note component lengths do not match canonical FIP-115/FIP-118 layout");
  }
  const envelope = concatBytes(
    note.stealth_pk_hash,
    note.blinding,
    new Uint8Array([KEM_ALG_ML_KEM_1024]),
    kemCt,
    epTag,
    mac,
    ct
  );
  return {
    envelope,
    envelopeHex: bytesToHex(envelope),
    noteCommitment: note.commitment,
    note,
    encrypted,
  };
}

/**
 * Unpacks a 1,813-byte canonical FIP-115 + FIP-118 `custody.emitSealedOutput` envelope into its constituent fields (`SDK-011`).
 * Note: bytes `0..32` hold the one-time `stealthPkHash` (`zkDeriveStealthPkHash`), NOT static `spend_pk`.
 */
export function decodeCustodySealedEnvelope(raw: Uint8Array | string): {
  /** One-time 32-byte `stealth_pk_hash` derived from recipient `spend_pk`, KEM `shared_secret`, and `blinding`. */
  stealthPkHash: Uint8Array;
  blinding: Uint8Array;
  kemAlg: number;
  kemCiphertext: Uint8Array;
  ephemeralTag: [number, number, number, number];
  mac: Uint8Array;
  ciphertext: Uint8Array;
  encrypted: EncryptedNote;
} {
  const bytes = typeof raw === "string" ? hexToBytes(raw) : raw;
  if (bytes.length !== CUSTODY_SEALED_ENVELOPE_BYTES) {
    throw new Error(
      `Invalid FIP-115 custody sealed envelope length: expected ${CUSTODY_SEALED_ENVELOPE_BYTES} bytes, got ${bytes.length}`
    );
  }
  const stealthPkHash = bytes.slice(0, 32);
  const blinding = bytes.slice(32, 64);
  const kemAlg = bytes[64];
  if (kemAlg !== KEM_ALG_ML_KEM_1024) {
    throw new Error(
      `Invalid FIP-118 KEM algorithm ID 0x${kemAlg.toString(16)} in custody sealed envelope (expected 0x02 ML-KEM-1024)`
    );
  }
  const kemCiphertext = bytes.slice(65, 65 + ML_KEM_1024_CT_BYTES);
  const offTag = 65 + ML_KEM_1024_CT_BYTES; // 1633
  const ephemeralTag: [number, number, number, number] = [
    bytes[offTag],
    bytes[offTag + 1],
    bytes[offTag + 2],
    bytes[offTag + 3],
  ];
  const mac = bytes.slice(offTag + 4, offTag + 36);
  const ciphertext = bytes.slice(offTag + 36, CUSTODY_SEALED_ENVELOPE_BYTES);
  return {
    stealthPkHash,
    blinding,
    kemAlg,
    kemCiphertext,
    ephemeralTag,
    mac,
    ciphertext,
    encrypted: {
      kem_alg: kemAlg,
      kem_ciphertext: Array.from(kemCiphertext),
      ephemeral_tag: ephemeralTag,
      mac: Array.from(mac),
      ciphertext: Array.from(ciphertext),
    },
  };
}

export function sealDecoyNote(chainId?: number): { note: ShieldedNote; encrypted: EncryptedNote } {
  const throwaway = ml_kem1024.keygen();
  const dummySpendKey = randomBytes32();
  try {
    const dummySpk = zkDeriveSpendPk(dummySpendKey);
    return sealShieldedNote(
      {
        kem_alg: KEM_ALG_ML_KEM_1024,
        display_id: "fort1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqk3k93z",
        spend_pk: Array.from(dummySpk),
        viewing_ek: Array.from(throwaway.publicKey),
      },
      0n,
      NATIVE_FORT_ASSET_ID,
      new Uint8Array(),
      chainId
    );
  } finally {
    throwaway.secretKey.fill(0);
    dummySpendKey.fill(0);
  }
}

/** Well-known Fortitude chain IDs attempted for FIP-118 `v4` trial decryption when `opts.chainId` is omitted (`FS-V090-3`). */
const WELL_KNOWN_V4_CHAIN_IDS: readonly number[] = [
  MAINNET_CHAIN_ID,
  FINAL_TESTNET_CHAIN_ID,
  LEGACY_TESTNET_4080_CHAIN_ID,
];

export interface TryOpenShieldedNoteOptions {
  /**
   * Allow opening non-native asset_id notes (default `false` so non-FORT asset spoofing
   * is rejected on Protocol V8 native shielded note scanning — `[LIB-06]`).
   */
  allowNonNative?: boolean;
  /**
   * Optional chain ID for FIP-118 `v4` chain- and commitment-bound decryption.
   * - When specified, strictly attempts `v4` with this exact `chainId` (preserving strict
   *   cross-chain isolation so specifying `{ chainId: 4134 }` never opens a `4314` note),
   *   falling back to legacy `v3` unless `allowLegacyV3: false`.
   * - When omitted, attempts legacy `v3` (unless `allowLegacyV3: false`) and falls back across
   *   the well-known Fortitude chain IDs (`4134`, `4314`, `4080`) for `v4` notes (`FS-V090-3`).
   */
  chainId?: number;
  /**
   * Allow legacy `v3` note decryption fallback when `v4` does not match (default `true`).
   * Set to `false` to require FIP-118 `v4` chain- and commitment-bound notes exclusively.
   */
  allowLegacyV3?: boolean;
}

function normalizeWireBytes(raw: number[] | Uint8Array | string, label: string): Uint8Array {
  if (raw instanceof Uint8Array) return raw;
  if (Array.isArray(raw)) return new Uint8Array(raw);
  if (typeof raw === "string") {
    const clean = raw.startsWith("0x") || raw.startsWith("0X") ? raw.slice(2) : raw;
    if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
      throw new Error(`Invalid hex encoding for ${label}`);
    }
    const out = new Uint8Array(clean.length / 2);
    for (let i = 0; i < out.length; i++) {
      out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }
  throw new Error(`Unsupported byte field type for ${label}`);
}

export function tryOpenShieldedNote(
  wallet: WebAuthnPrfWallet,
  expectedCommitment: Uint8Array,
  encrypted: EncryptedNote,
  opts?: TryOpenShieldedNoteOptions
): ShieldedNote | null {
  wallet.assertNotZeroized();
  if (!isFortZkReady()) {
    throw new Error("fort-zk Wasm module not initialized; await initFortZk() first");
  }
  let sharedSecret: Uint8Array | null = null;
  let ks: Uint8Array | null = null;
  let pt: Uint8Array | null = null;
  let blinding: Uint8Array | null = null;
  let returned = false;
  try {
    const kemCt = normalizeWireBytes(encrypted.kem_ciphertext as number[] | Uint8Array | string, "kem_ciphertext");
    const ct = normalizeWireBytes(encrypted.ciphertext as number[] | Uint8Array | string, "ciphertext");
    const mac = normalizeWireBytes(encrypted.mac as number[] | Uint8Array | string, "mac");
    const epTag = normalizeWireBytes(encrypted.ephemeral_tag as number[] | Uint8Array | string, "ephemeral_tag");
    if (ct.length !== FIXED_NOTE_PLAINTEXT_LEN || epTag.length !== 4) return null;

    const noteKemAlg = encrypted.kem_alg ?? (kemCt.length === ML_KEM_1024_CT_BYTES ? KEM_ALG_ML_KEM_1024 : KEM_ALG_ML_KEM_768);
    if (noteKemAlg !== wallet.viewing.alg) return null;
    if (noteKemAlg === KEM_ALG_ML_KEM_1024) {
      if (kemCt.length !== ML_KEM_1024_CT_BYTES) return null;
      sharedSecret = ml_kem1024.decapsulate(kemCt, wallet.viewing.decapsulationKey);
      const tryV4 = (cid: number): Uint8Array | null => {
        const etag4 = deriveEphemeralTagV4(noteKemAlg, sharedSecret!, cid, expectedCommitment, kemCt);
        if (
          etag4[0] === epTag[0] &&
          etag4[1] === epTag[1] &&
          etag4[2] === epTag[2] &&
          etag4[3] === epTag[3] &&
          bytesEqual(computeNoteMacV4(noteKemAlg, sharedSecret!, cid, expectedCommitment, kemCt, ct), mac)
        ) {
          return deriveKeystreamV4(noteKemAlg, sharedSecret!, cid, expectedCommitment, kemCt, FIXED_NOTE_PLAINTEXT_LEN);
        }
        return null;
      };
      const tryV3 = (): Uint8Array | null => {
        const etag3 = deriveEphemeralTagV3(noteKemAlg, sharedSecret!, kemCt);
        if (
          etag3[0] === epTag[0] &&
          etag3[1] === epTag[1] &&
          etag3[2] === epTag[2] &&
          etag3[3] === epTag[3] &&
          bytesEqual(computeNoteMacV3(noteKemAlg, sharedSecret!, kemCt, ct), mac)
        ) {
          return deriveKeystreamV3(noteKemAlg, sharedSecret!, kemCt, FIXED_NOTE_PLAINTEXT_LEN);
        }
        return null;
      };
      const allowLegacyV3 = opts?.allowLegacyV3 !== false;
      if (opts?.chainId !== undefined) {
        ks = tryV4(opts.chainId);
        if (!ks && allowLegacyV3) {
          ks = tryV3();
        }
      } else {
        if (allowLegacyV3) {
          ks = tryV3();
        }
        if (!ks) {
          for (const candidateChainId of WELL_KNOWN_V4_CHAIN_IDS) {
            ks = tryV4(candidateChainId);
            if (ks) break;
          }
        }
      }
      if (!ks) {
        return null;
      }
    } else if (noteKemAlg === KEM_ALG_ML_KEM_768) {
      if (kemCt.length !== ML_KEM_768_CT_BYTES) return null;
      sharedSecret = ml_kem768.decapsulate(kemCt, wallet.viewing.decapsulationKey);
      const etag = deriveEphemeralTagV1(sharedSecret);
      if (
        etag[0] !== epTag[0] ||
        etag[1] !== epTag[1] ||
        etag[2] !== epTag[2] ||
        etag[3] !== epTag[3]
      ) {
        return null;
      }
      if (!bytesEqual(computeNoteMacV1(sharedSecret, kemCt, ct), mac)) {
        return null;
      }
      ks = deriveKeystreamV1(sharedSecret, FIXED_NOTE_PLAINTEXT_LEN);
    } else {
      return null;
    }

    pt = new Uint8Array(FIXED_NOTE_PLAINTEXT_LEN);
    for (let i = 0; i < FIXED_NOTE_PLAINTEXT_LEN; i++) pt[i] = ct[i] ^ ks![i];

    const value = decodeU128Le(pt.slice(0, 16));
    const assetId = pt.slice(16, 48);
    if (!opts?.allowNonNative && !bytesEqual(assetId, NATIVE_FORT_ASSET_ID)) {
      return null;
    }
    blinding = pt.slice(48, 80);
    const memo = pt.slice(80, 144);
    const spendPk = zkDeriveSpendPk(wallet.spendKey);
    const stealthPkHash = zkDeriveStealthPkHash(spendPk, sharedSecret, blinding);
    const commitment = zkNoteCommitment(value, stealthPkHash, assetId, blinding);
    if (!bytesEqual(commitment, expectedCommitment)) return null;

    returned = true;
    return {
      value,
      stealth_pk_hash: stealthPkHash,
      asset_id: assetId,
      blinding,
      memo,
      shared_secret: sharedSecret,
      commitment,
    };
  } catch {
    return null;
  } finally {
    if (ks) ks.fill(0);
    if (pt) pt.fill(0);
    if (!returned) {
      if (sharedSecret) sharedSecret.fill(0);
      if (blinding) blinding.fill(0);
    }
  }
}

export function scanOwnedNotes(
  wallet: WebAuthnPrfWallet,
  records: ShieldedNoteRecord[],
  opts?: TryOpenShieldedNoteOptions
): OwnedShieldedNote[] {
  wallet.assertNotZeroized();
  if (!isFortZkReady()) {
    throw new Error("fort-zk Wasm module not initialized; await initFortZk() first");
  }
  const owned: OwnedShieldedNote[] = [];
  for (const rec of records) {
    const cm = normalizeWireBytes(rec.commitment as number[] | Uint8Array | string, "commitment");
    const note = tryOpenShieldedNote(wallet, cm, rec.encrypted_note, opts);
    if (note) {
      const nf = zkNullifier(wallet.spendKey, note.commitment);
      owned.push({
        ...note,
        leaf_index: rec.leaf_index,
        nullifier: nf,
        nullifier_hex: bytesToHex(nf),
      });
    }
  }
  return owned;
}

// ================================================================================================
// Canonical ShieldedPublicInputs Digest & Client-Side KoalaBear FRI STARK Transaction Builders
// ================================================================================================

/**
 * Computes the legacy chain-ID-only deterministic genesis hash
 * `SHA3-256("fort:genesis:v1:" || u64le(chainId))`, matching Rust
 * `fort_node::types::default_genesis_hash(chain_id)` for local `--dev` nodes launched
 * without a `GenesisDocument` and pre-v0.8.10 historical archives.
 */
export function legacyDefaultGenesisHash(chainId: number): Uint8Array {
  return sha3256(concatBytes(GENESIS_DOMAIN, u64le(chainId)));
}

/**
 * Returns the canonical default 32-byte genesis hash for `chainId` (`LIVE-004`, `SDK-003`):
 * - For Mainnet (`chainId === 4134`): throws fail-closed while `MAINNET_GENESIS_HASH === null`
 *   (or returns `hexToBytes(MAINNET_GENESIS_HASH)` once pinned).
 * - For Maranaia Testnet (`chainId === 4314`): returns the pinned `MARANAIA_GENESIS_HASH`
 *   (`GenesisDocument::canonical_hash()` of `deploy/genesis/maranaia-v0.9.5.json`,
 *   `0xc75bd28546165c461e1d2d49f44cfd314a4e84cbd72f27852d20c3012bd5f5c7`).
 * - For all other chain IDs (e.g., `4080`, custom local devnets): returns
 *   `legacyDefaultGenesisHash(chainId)`.
 *
 * When targeting a local `--dev` node on chain `4314` without `--genesis`, pass
 * `hexToBytes(status.genesis_hash)` from `rpc.getStatus()` or `legacyDefaultGenesisHash(4314)`
 * explicitly as `genesisHash` / `expectedGenesisHash`.
 */
export function defaultGenesisHash(chainId: number): Uint8Array {
  if (chainId === MAINNET_CHAIN_ID) {
    if (MAINNET_GENESIS_HASH === null) {
      throw new Error(
        "Mainnet (chainId 4134) genesis hash is not yet pinned (MAINNET_GENESIS_HASH === null); pass an explicit genesisHash or use legacyDefaultGenesisHash(4134) for local devnets (SDK-003)"
      );
    }
    return hexToBytes(MAINNET_GENESIS_HASH);
  }
  if (chainId === FINAL_TESTNET_CHAIN_ID) {
    return hexToBytes(MARANAIA_GENESIS_HASH);
  }
  return legacyDefaultGenesisHash(chainId);
}

function resolveBuilderGenesisHash(chainId: number, genesisHash?: Uint8Array): Uint8Array {
  if (genesisHash !== undefined) {
    if (!(genesisHash instanceof Uint8Array) || genesisHash.length !== 32) {
      throw new Error("genesisHash must be 32 bytes");
    }
    return genesisHash;
  }
  if (chainId === MAINNET_CHAIN_ID) {
    throw new Error("Explicit genesisHash is required for Mainnet (chainId === 4134) (PQ-004)");
  }
  return defaultGenesisHash(chainId);
}

function hashEncryptedNotes(notes: EncryptedNote[]): Uint8Array {
  const chunks: Uint8Array[] = [ENC_NOTES_HASH_DOMAIN, u32le(notes.length)];
  for (const n of notes) {
    const kemCt = normalizeWireBytes(n.kem_ciphertext as number[] | Uint8Array | string, "kem_ciphertext");
    const ct = normalizeWireBytes(n.ciphertext as number[] | Uint8Array | string, "ciphertext");
    const etag = normalizeWireBytes(n.ephemeral_tag as number[] | Uint8Array | string, "ephemeral_tag");
    const mac = normalizeWireBytes(n.mac as number[] | Uint8Array | string, "mac");
    const kemAlg = n.kem_alg ?? (kemCt.length === ML_KEM_1024_CT_BYTES ? ACTIVE_KEM_ALG : KEM_ALG_ML_KEM_768);
    const h =
      kemAlg >= KEM_ALG_ML_KEM_1024
        ? sha3256(
            concatBytes(
              ENC_NOTE_SINGLE_DOMAIN_V2,
              new Uint8Array([kemAlg]),
              u32le(kemCt.length),
              kemCt,
              etag,
              u32le(ct.length),
              ct,
              mac
            )
          )
        : sha3256(
            concatBytes(
              ENC_NOTE_SINGLE_DOMAIN,
              u32le(kemCt.length),
              kemCt,
              etag,
              u32le(ct.length),
              ct,
              mac
            )
          );
    chunks.push(h);
  }
  return sha3256(concatBytes(...chunks));
}

/**
 * Protocol V17+ (`PQ-010` / `G2.5`) canonical encrypted-note list digest matching Rust
 * `fort_crypto::hash_encrypted_notes_for_protocol(notes, 17)`: absorbs `kem_alg` unconditionally
 * under `b"fort:enc-note:v3:"` and frames the list under `b"fort:enc-notes:v2:"`.
 */
function hashEncryptedNotesV2(notes: EncryptedNote[]): Uint8Array {
  const chunks: Uint8Array[] = [ENC_NOTES_HASH_DOMAIN_V2, u32le(notes.length)];
  for (const n of notes) {
    const kemCt = normalizeWireBytes(n.kem_ciphertext as number[] | Uint8Array | string, "kem_ciphertext");
    const ct = normalizeWireBytes(n.ciphertext as number[] | Uint8Array | string, "ciphertext");
    const etag = normalizeWireBytes(n.ephemeral_tag as number[] | Uint8Array | string, "ephemeral_tag");
    const mac = normalizeWireBytes(n.mac as number[] | Uint8Array | string, "mac");
    const kemAlg = n.kem_alg ?? (kemCt.length === ML_KEM_1024_CT_BYTES ? ACTIVE_KEM_ALG : KEM_ALG_ML_KEM_768);
    const h = sha3256(
      concatBytes(
        ENC_NOTE_SINGLE_DOMAIN_V3,
        new Uint8Array([kemAlg]),
        u32le(kemCt.length),
        kemCt,
        etag,
        u32le(ct.length),
        ct,
        mac
      )
    );
    chunks.push(h);
  }
  return sha3256(concatBytes(...chunks));
}

function encodeStateKeys(keys: StateKey[]): Uint8Array {
  const parts: Uint8Array[] = [u32le(keys.length)];
  for (const k of keys) {
    parts.push(decodeFortAddress(k.contract), u32le(k.key.length), new Uint8Array(k.key));
  }
  return concatBytes(...parts);
}

function computeAccessListHash(readSet: StateKey[], writeSet: StateKey[]): Uint8Array {
  return sha3256(concatBytes(ACL_DOMAIN, encodeStateKeys(readSet), encodeStateKeys(writeSet)));
}

export function computeShieldedPubInputsDigest(args: {
  chainId: number;
  genesisHash: Uint8Array;
  anchorRoot: Uint8Array;
  nullifiers: Uint8Array[];
  outputCommitments: Uint8Array[];
  encryptedNotes: EncryptedNote[];
  attachedValueCommitment: Uint8Array;
  disclosedValue: bigint | null;
  hasModeBDeposit?: boolean;
  fee: bigint;
  gasLimit: number;
  gasPrice: bigint;
  readSet: StateKey[];
  writeSet: StateKey[];
  callerTag: Uint8Array;
  targetContractBytes: Uint8Array;
  deploySalt: Uint8Array | null;
  payload: Uint8Array;
  /** Protocol version controlling encrypted-notes digest domain (`>= 17` uses `v2`/`v3` per `PQ-010`; defaults to `17`). */
  protocolVersion?: number;
}): Uint8Array {
  const protocolVersion = args.protocolVersion ?? 17;
  const chunks: Uint8Array[] = [
    PROOF_CHALLENGE_DOMAIN,
    u64le(args.chainId),
    args.genesisHash,
    args.anchorRoot,
    u32le(args.nullifiers.length),
    ...args.nullifiers,
    u32le(args.outputCommitments.length),
    ...args.outputCommitments,
    protocolVersion >= 17
      ? hashEncryptedNotesV2(args.encryptedNotes)
      : hashEncryptedNotes(args.encryptedNotes),
    args.attachedValueCommitment,
  ];
  if (args.disclosedValue !== null) {
    chunks.push(new Uint8Array([1]), u128le(args.disclosedValue));
  } else {
    chunks.push(new Uint8Array([0]));
  }
  chunks.push(new Uint8Array([args.hasModeBDeposit ? 1 : 0]));
  chunks.push(
    u128le(args.fee),
    u64le(args.gasLimit),
    u128le(args.gasPrice),
    computeAccessListHash(args.readSet, args.writeSet),
    args.callerTag,
    args.targetContractBytes
  );
  if (args.deploySalt !== null) {
    chunks.push(new Uint8Array([1]), args.deploySalt);
  } else {
    chunks.push(new Uint8Array([0]));
  }
  const payloadHash = args.payload.length === 0 ? new Uint8Array(32) : sha3256(args.payload);
  chunks.push(payloadHash);
  return sha3256(concatBytes(...chunks));
}

export interface ShieldedSpendArg {
  note: OwnedShieldedNote;
  merklePath: NoteMerklePath | NoteMerklePathWire;
}

function makeDummyInput(wallet: WebAuthnPrfWallet): {
  wasmInput: any;
  nullifier: Uint8Array;
} {
  const ss = randomBytes32();
  const blind = randomBytes32();
  try {
    const spk = zkDeriveSpendPk(wallet.spendKey);
    const stealth = zkDeriveStealthPkHash(spk, ss, blind);
    const cm = zkNoteCommitment(0n, stealth, NATIVE_FORT_ASSET_ID, blind);
    const nf = zkNullifier(wallet.spendKey, cm);
    const zeroHex = "00".repeat(32);
    const siblings: Array<[boolean, string]> = Array.from({ length: SHIELDED_TREE_DEPTH }, () => [
      true,
      zeroHex,
    ]);
    return {
      wasmInput: {
        active: false,
        spend_key_hex: bytesToHex(wallet.spendKey),
        shared_secret_hex: bytesToHex(ss),
        value: "0",
        blinding_hex: bytesToHex(blind),
        siblings,
      },
      nullifier: nf,
    };
  } finally {
    ss.fill(0);
    blind.fill(0);
  }
}

function toWasmRealInput(wallet: WebAuthnPrfWallet, sp: ShieldedSpendArg): any {
  return {
    active: true,
    spend_key_hex: bytesToHex(wallet.spendKey),
    shared_secret_hex: bytesToHex(sp.note.shared_secret),
    value: sp.note.value.toString(),
    blinding_hex: bytesToHex(sp.note.blinding),
    siblings: sp.merklePath.siblings.map(([isRight, sib], lvl) => {
      const sibBytes = normalizeWireBytes(
        sib as number[] | Uint8Array | string,
        `merklePath.siblings[${lvl}]`
      );
      if (sibBytes.length !== 32) {
        throw new Error(
          `merklePath.siblings[${lvl}] must be 32 bytes (got ${sibBytes.length})`
        );
      }
      return [Boolean(isRight), bytesToHex(sibBytes)];
    }),
  };
}

function validateShieldedSpends(spends: ShieldedSpendArg[]): void {
  if (spends.length < 1 || spends.length > 2) {
    throw new Error("Shielded transaction supports 1 or 2 input notes");
  }
  for (const sp of spends) {
    if (sp.note.value < 0n) {
      throw new Error("Input shielded note value must be non-negative");
    }
    if (sp.note.asset_id.length !== 32 || !bytesEqual(sp.note.asset_id, NATIVE_FORT_ASSET_ID)) {
      throw new Error("Only native FORT asset_id (32 zero bytes) is supported for shielded spends");
    }
    if (sp.note.nullifier.length !== 32) {
      throw new Error("Input shielded note nullifier must be 32 bytes");
    }
    if (sp.merklePath.siblings.length !== SHIELDED_TREE_DEPTH) {
      throw new Error(`Expected ${SHIELDED_TREE_DEPTH} Merkle siblings for shielded input`);
    }
    for (let lvl = 0; lvl < SHIELDED_TREE_DEPTH; lvl++) {
      const sibBytes = normalizeWireBytes(
        sp.merklePath.siblings[lvl][1] as number[] | Uint8Array | string,
        `merklePath.siblings[${lvl}]`
      );
      if (sibBytes.length !== 32) {
        throw new Error(`Expected 32-byte Merkle sibling at level ${lvl} (got ${sibBytes.length})`);
      }
    }
  }
  if (spends.length === 2 && bytesEqual(spends[0].note.nullifier, spends[1].note.nullifier)) {
    throw new Error("Duplicate input nullifiers in shielded transaction");
  }
}

/**
 * Builds and proves a **real post-quantum Plonky3 KoalaBear + Poseidon2 FRI ZK-STARK private FORT transfer**.
 * Hides sender, recipient, amount, and note positions on-chain with zero `fort1...` address leakage,
 * and randomly permutes output slots (and active 2-input slots) using CSPRNG (`PRIVACY-007`).
 */
export function buildShieldedTransferTx(params: {
  wallet: WebAuthnPrfWallet;
  spends: ShieldedSpendArg[];
  recipient: ShieldedPaymentAddress | ShieldedPaymentAddressWire;
  amount: bigint;
  fee?: bigint;
  gasLimit?: number;
  gasPrice?: bigint;
  readSet?: StateKey[];
  writeSet?: StateKey[];
  anchorRoot: Uint8Array;
  chainId: number;
  genesisHash?: Uint8Array;
  memo?: Uint8Array;
}): ShieldedTxEnvelope {
  const { wallet, spends, recipient, amount, anchorRoot, chainId } = params;
  wallet.assertNotZeroized();
  validateShieldedSpends(spends);
  if (anchorRoot.length !== 32) {
    throw new Error("anchorRoot must be 32 bytes");
  }
  const fee = params.fee ?? FIXED_FORT_FEES.transfer;
  const gasLimit = params.gasLimit ?? 200_000;
  const gasPrice = params.gasPrice ?? 1_000_000n;
  const readSet = params.readSet ?? [];
  const writeSet = params.writeSet ?? [];
  if (amount < 0n) throw new Error("Shielded transfer amount must be non-negative");
  if (fee < 0n) throw new Error("Shielded transfer fee must be non-negative");
  if (gasPrice < 0n) throw new Error("Shielded transfer gasPrice must be non-negative");
  if (!Number.isSafeInteger(gasLimit) || gasLimit < 0) {
    throw new Error("Shielded transfer gasLimit must be a non-negative safe integer");
  }
  if (params.memo && params.memo.length > 64) {
    throw new Error(`Shielded note memo exceeds 64-byte maximum (${params.memo.length} bytes)`);
  }
  const totalIn = spends.reduce((acc, s) => acc + s.note.value, 0n);
  if (totalIn < amount + fee) {
    throw new Error("Insufficient shielded FORT balance for amount + fee");
  }
  const change = totalIn - amount - fee;

  let recipOut: { note: ShieldedNote; encrypted: EncryptedNote } | null = null;
  let changeOut: { note: ShieldedNote; encrypted: EncryptedNote } | null = null;
  const valBlind = randomBytes32();
  const tagSalt = randomBytes32();
  const zkBlindingSeed = randomBytes32();
  try {
    const selfPayAddr = getWalletShieldedAddress(wallet);
    recipOut = sealShieldedNote(recipient, amount, NATIVE_FORT_ASSET_ID, params.memo ?? new Uint8Array(), chainId);
    changeOut =
      change > 0n
        ? sealShieldedNote(selfPayAddr, change, NATIVE_FORT_ASSET_ID, te.encode("change"), chainId)
        : sealDecoyNote(chainId);

    // `PRIVACY-007`: Randomly permute output slots `[out0, out1]` using CSPRNG so observers
    // cannot heuristically distinguish recipient (`slot 0`) from change (`slot 1`).
    const swapOutputs = randomBit();
    const out0 = swapOutputs ? changeOut : recipOut;
    const out1 = swapOutputs ? recipOut : changeOut;

    let in0Wasm: any;
    let nf0: Uint8Array;
    let in1Wasm: any;
    let nf1: Uint8Array;
    if (spends.length === 2) {
      // `PRIVACY-007`: When both inputs are active, randomly permute `[in0, in1]` via CSPRNG.
      const swapInputs = randomBit();
      const firstSpend = swapInputs ? spends[1] : spends[0];
      const secondSpend = swapInputs ? spends[0] : spends[1];
      in0Wasm = toWasmRealInput(wallet, firstSpend);
      nf0 = firstSpend.note.nullifier;
      in1Wasm = toWasmRealInput(wallet, secondSpend);
      nf1 = secondSpend.note.nullifier;
    } else {
      // `FortV05KoalaAir` requires active input at slot 0 and optional dummy at `active1`-gated slot 1.
      in0Wasm = toWasmRealInput(wallet, spends[0]);
      nf0 = spends[0].note.nullifier;
      const dummy = makeDummyInput(wallet);
      in1Wasm = dummy.wasmInput;
      nf1 = dummy.nullifier;
    }

    const valCm = zkValueCommitment(0n, valBlind);
    const zeroContract = new Uint8Array(32);
    const callerTag = zkCallerTag(wallet.spendKey, zeroContract, tagSalt);
    const genesisHash = resolveBuilderGenesisHash(chainId, params.genesisHash);

    const pubDigest = computeShieldedPubInputsDigest({
      chainId,
      genesisHash,
      anchorRoot,
      nullifiers: [nf0, nf1],
      outputCommitments: [out0.note.commitment, out1.note.commitment],
      encryptedNotes: [out0.encrypted, out1.encrypted],
      attachedValueCommitment: valCm,
      disclosedValue: null,
      fee,
      gasLimit,
      gasPrice,
      readSet,
      writeSet,
      callerTag,
      targetContractBytes: zeroContract,
      deploySalt: null,
      payload: new Uint8Array(),
    });

    const proveResp = callZkJson("fort_zk_prove", {
      inputs: [in0Wasm, in1Wasm],
      outputs: [
        {
          value: out0.note.value.toString(),
          stealth_pk_hash_hex: bytesToHex(out0.note.stealth_pk_hash),
          blinding_hex: bytesToHex(out0.note.blinding),
        },
        {
          value: out1.note.value.toString(),
          stealth_pk_hash_hex: bytesToHex(out1.note.stealth_pk_hash),
          blinding_hex: bytesToHex(out1.note.blinding),
        },
      ],
      anchor_root_hex: bytesToHex(anchorRoot),
      nullifiers_hex: [bytesToHex(nf0), bytesToHex(nf1)],
      output_commitments_hex: [bytesToHex(out0.note.commitment), bytesToHex(out1.note.commitment)],
      attached_value: "0",
      attached_value_blinding_hex: bytesToHex(valBlind),
      attached_value_commitment_hex: bytesToHex(valCm),
      fee: fee.toString(),
      asset_id_hex: bytesToHex(NATIVE_FORT_ASSET_ID),
      target_contract_hex: bytesToHex(zeroContract),
      tag_salt_hex: bytesToHex(tagSalt),
      caller_tag_hex: bytesToHex(callerTag),
      disclosed_value: null,
      pub_inputs_digest_hex: bytesToHex(pubDigest),
      zk_blinding_seed_hex: bytesToHex(zkBlindingSeed),
    });

    return {
      body: {
        chain_id: chainId,
        gas_limit: gasLimit,
        gas_price: gasPrice,
        read_set: readSet,
        write_set: writeSet,
        kind: {
          Shielded: {
            anchor_root: Array.from(anchorRoot),
            nullifiers: [Array.from(nf0), Array.from(nf1)],
            output_commitments: [Array.from(out0.note.commitment), Array.from(out1.note.commitment)],
            encrypted_notes: [out0.encrypted, out1.encrypted],
            attached_value_commitment: Array.from(valCm),
            disclosed_value: null,
            fee,
            caller_tag: Array.from(callerTag),
            target_contract: null,
            deploy_salt: null,
            payload: [],
          },
        },
      },
      witness: {
        Shielded: {
          version: SHIELDED_STARK_PROOF_VERSION,
          stark_proof: Array.from(hexToBytes(proveResp.proof_hex)),
        },
      },
    };
  } finally {
    valBlind.fill(0);
    tagSalt.fill(0);
    zkBlindingSeed.fill(0);
    recipOut?.note.blinding.fill(0);
    recipOut?.note.shared_secret.fill(0);
    changeOut?.note.blinding.fill(0);
    changeOut?.note.shared_secret.fill(0);
  }
}

/**
 * Builds and proves a **real PQ FRI ZK-STARK anonymous contract call** (e.g., private `tFRC20`
 * transfer or Forlica contract invocation).
 *
 * Pays gas privately from shielded FORT notes and proves `caller_tag` ownership inside the STARK
 * — exposing **ZERO `fort1...` address or ML-DSA-65 public key on-chain!**
 * - For `FIP-115` Mode A deposits (`attachedValue > 0`), pass `disclosedValue: attachedValue`.
 * - For `FIP-115` Mode B confidential deposits (`attachedValue > 0`), pass `modeBDeposit: true`
 *   with `disclosedValue` omitted/`null` (`SDK-011`).
 */
export function buildShieldedContractCallTx(params: {
  wallet: WebAuthnPrfWallet;
  spends: ShieldedSpendArg[];
  contractAddress: string;
  payload: Uint8Array;
  fee?: bigint;
  gasLimit?: number;
  gasPrice?: bigint;
  readSet?: StateKey[];
  writeSet?: StateKey[];
  attachedValue?: bigint;
  disclosedValue?: bigint | null;
  /** Explicit opt-in for FIP-115 Mode B confidential deposits (`attachedValue > 0`, `disclosedValue === null` — `SDK-011`). */
  modeBDeposit?: boolean;
  scoped?: boolean;
  anchorRoot: Uint8Array;
  chainId: number;
  genesisHash?: Uint8Array;
}): ShieldedTxEnvelope {
  const { wallet, spends, contractAddress, payload, anchorRoot, chainId } = params;
  wallet.assertNotZeroized();
  validateShieldedSpends(spends);
  if (anchorRoot.length !== 32) {
    throw new Error("anchorRoot must be 32 bytes");
  }
  const defaultCallFuel = 800_000;
  const defaultCallFee = fixedResourceBaseFee({ kind: "call", fuelLimit: BigInt(defaultCallFuel) });
  const gasLimit =
    params.gasLimit !== undefined
      ? params.gasLimit
      : params.fee !== undefined &&
          params.fee >= FIXED_FORT_FEES.simpleCall &&
          params.fee < defaultCallFee
        ? Math.max(Number(FIXED_FORT_FEES.simpleCallFuel), Number(params.fee / 1_000_000n))
        : defaultCallFuel;
  const fee =
    params.fee ??
    fixedResourceBaseFee({ kind: "call", fuelLimit: BigInt(Math.max(1, gasLimit)) });
  const gasPrice = params.gasPrice ?? 1_000_000n;
  const readSet = params.readSet ?? [];
  const writeSet = params.writeSet ?? [];
  const attachedValue = params.attachedValue ?? 0n;
  const disclosedValue = params.disclosedValue ?? null;
  const modeBDeposit = params.modeBDeposit === true;
  if (fee < 0n) throw new Error("Shielded contract call fee must be non-negative");
  if (gasPrice < 0n) throw new Error("Shielded contract call gasPrice must be non-negative");
  if (!Number.isSafeInteger(gasLimit) || gasLimit < 0) {
    throw new Error("Shielded contract call gasLimit must be a non-negative safe integer");
  }
  if (attachedValue < 0n) {
    throw new Error("Shielded contract call attachedValue must be non-negative");
  }
  if (modeBDeposit) {
    if (attachedValue <= 0n) {
      throw new Error("modeBDeposit: true requires attachedValue > 0");
    }
    if (disclosedValue !== null) {
      throw new Error(
        "modeBDeposit: true must omit disclosedValue (Mode B confidential deposits hide attached value)"
      );
    }
  } else {
    // `[AUD-03]` Fail closed if `attachedValue > 0n` without matching `disclosedValue` unless `modeBDeposit: true` (`SDK-011`).
    if (attachedValue > 0n && disclosedValue !== attachedValue) {
      throw new Error(
        "attachedValue > 0 requires disclosedValue === attachedValue under FIP-115 Mode A (or pass modeBDeposit: true for FIP-115 Mode B confidential deposits)"
      );
    }
    if (disclosedValue !== null && disclosedValue !== attachedValue) {
      throw new Error("disclosedValue must equal attachedValue when specified");
    }
  }
  const totalIn = spends.reduce((acc, s) => acc + s.note.value, 0n);
  if (totalIn < fee + attachedValue) {
    throw new Error("Insufficient shielded FORT balance for contract call fee + attached value");
  }
  const change = totalIn - fee - attachedValue;

  let changeOut: { note: ShieldedNote; encrypted: EncryptedNote } | null = null;
  let decoyOut: { note: ShieldedNote; encrypted: EncryptedNote } | null = null;
  const tagSalt = params.scoped === false ? randomBytes32() : null;
  const valBlind = randomBytes32();
  const zkBlindingSeed = randomBytes32();
  try {
    const contractBytes = decodeFortAddress(contractAddress);
    const selfPayAddr = getWalletShieldedAddress(wallet);
    changeOut =
      change > 0n
        ? sealShieldedNote(selfPayAddr, change, NATIVE_FORT_ASSET_ID, te.encode("call-chg"), chainId)
        : sealDecoyNote(chainId);
    decoyOut = sealDecoyNote(chainId);

    // `PRIVACY-007`: Randomly permute `[out0, out1]` via CSPRNG.
    const swapOutputs = randomBit();
    const out0 = swapOutputs ? decoyOut : changeOut;
    const out1 = swapOutputs ? changeOut : decoyOut;

    let in0Wasm: any;
    let nf0: Uint8Array;
    let in1Wasm: any;
    let nf1: Uint8Array;
    if (spends.length === 2) {
      const swapInputs = randomBit();
      const firstSpend = swapInputs ? spends[1] : spends[0];
      const secondSpend = swapInputs ? spends[0] : spends[1];
      in0Wasm = toWasmRealInput(wallet, firstSpend);
      nf0 = firstSpend.note.nullifier;
      in1Wasm = toWasmRealInput(wallet, secondSpend);
      nf1 = secondSpend.note.nullifier;
    } else {
      in0Wasm = toWasmRealInput(wallet, spends[0]);
      nf0 = spends[0].note.nullifier;
      const dummy = makeDummyInput(wallet);
      in1Wasm = dummy.wasmInput;
      nf1 = dummy.nullifier;
    }

    const callerTag = zkCallerTag(wallet.spendKey, contractBytes, tagSalt);
    const valCm = zkValueCommitment(attachedValue, valBlind);
    const genesisHash = resolveBuilderGenesisHash(chainId, params.genesisHash);
    const hasModeBDeposit = modeBDeposit;

    const pubDigest = computeShieldedPubInputsDigest({
      chainId,
      genesisHash,
      anchorRoot,
      nullifiers: [nf0, nf1],
      outputCommitments: [out0.note.commitment, out1.note.commitment],
      encryptedNotes: [out0.encrypted, out1.encrypted],
      attachedValueCommitment: valCm,
      disclosedValue,
      hasModeBDeposit,
      fee,
      gasLimit,
      gasPrice,
      readSet,
      writeSet,
      callerTag,
      targetContractBytes: contractBytes,
      deploySalt: null,
      payload,
    });

    const proveResp = callZkJson("fort_zk_prove", {
      inputs: [in0Wasm, in1Wasm],
      outputs: [
        {
          value: out0.note.value.toString(),
          stealth_pk_hash_hex: bytesToHex(out0.note.stealth_pk_hash),
          blinding_hex: bytesToHex(out0.note.blinding),
        },
        {
          value: out1.note.value.toString(),
          stealth_pk_hash_hex: bytesToHex(out1.note.stealth_pk_hash),
          blinding_hex: bytesToHex(out1.note.blinding),
        },
      ],
      anchor_root_hex: bytesToHex(anchorRoot),
      nullifiers_hex: [bytesToHex(nf0), bytesToHex(nf1)],
      output_commitments_hex: [bytesToHex(out0.note.commitment), bytesToHex(out1.note.commitment)],
      attached_value: attachedValue.toString(),
      attached_value_blinding_hex: bytesToHex(valBlind),
      attached_value_commitment_hex: bytesToHex(valCm),
      fee: fee.toString(),
      asset_id_hex: bytesToHex(NATIVE_FORT_ASSET_ID),
      target_contract_hex: bytesToHex(contractBytes),
      tag_salt_hex: tagSalt ? bytesToHex(tagSalt) : null,
      caller_tag_hex: bytesToHex(callerTag),
      disclosed_value: disclosedValue !== null ? disclosedValue.toString() : null,
      has_mode_b_deposit: hasModeBDeposit,
      pub_inputs_digest_hex: bytesToHex(pubDigest),
      zk_blinding_seed_hex: bytesToHex(zkBlindingSeed),
    });

    return {
      body: {
        chain_id: chainId,
        gas_limit: gasLimit,
        gas_price: gasPrice,
        read_set: readSet,
        write_set: writeSet,
        kind: {
          Shielded: {
            anchor_root: Array.from(anchorRoot),
            nullifiers: [Array.from(nf0), Array.from(nf1)],
            output_commitments: [Array.from(out0.note.commitment), Array.from(out1.note.commitment)],
            encrypted_notes: [out0.encrypted, out1.encrypted],
            attached_value_commitment: Array.from(valCm),
            disclosed_value: disclosedValue,
            has_mode_b_deposit: hasModeBDeposit,
            fee,
            caller_tag: Array.from(callerTag),
            target_contract: contractAddress,
            deploy_salt: null,
            payload: Array.from(payload),
          },
        },
      },
      witness: {
        Shielded: {
          version: SHIELDED_STARK_PROOF_VERSION,
          stark_proof: Array.from(hexToBytes(proveResp.proof_hex)),
        },
      },
    };
  } finally {
    valBlind.fill(0);
    if (tagSalt) tagSalt.fill(0);
    zkBlindingSeed.fill(0);
    changeOut?.note.blinding.fill(0);
    changeOut?.note.shared_secret.fill(0);
    decoyOut?.note.blinding.fill(0);
    decoyOut?.note.shared_secret.fill(0);
  }
}

// ================================================================================================
// FIP-103 Native Layer 1 Gas Sponsorship & Mode B0 Zero-Note Authenticated Caller Tag Proofs
// ================================================================================================

/** Returns the deterministic Layer 1 FIP-103 native Sponsor Registry precompile address. */
export function fip103SponsorRegistryAddress(): string {
  return encodeFortAddress(sha3256(SPONSOR_REGISTRY_DOMAIN));
}

/** Encodes a canonical 72-byte `FORT103F` Layer 1 sponsor budget funding payload. */
export function encodeFip103SponsorFundPayload(
  sponsorId: Uint8Array | string,
  maxFeePerTx: bigint,
  maxSpendPerEpoch: bigint
): Uint8Array {
  const idBytes = typeof sponsorId === "string" ? hexToBytes(sponsorId) : sponsorId;
  if (idBytes.length !== 32) {
    throw new Error(`sponsorId must be 32 bytes (got ${idBytes.length})`);
  }
  if (idBytes.every((b) => b === 0)) {
    throw new Error("sponsorId cannot be all-zero");
  }
  if (maxFeePerTx <= 0n) {
    throw new Error("maxFeePerTx must be positive");
  }
  if (maxSpendPerEpoch < maxFeePerTx) {
    throw new Error("maxSpendPerEpoch must be >= maxFeePerTx");
  }
  return concatBytes(
    FIP103_SPONSOR_FUND_MAGIC,
    idBytes,
    u128le(maxFeePerTx),
    u128le(maxSpendPerEpoch)
  );
}

const MAX_U64_VAL = (1n << 64n) - 1n;
const MAX_U128_VAL = (1n << 128n) - 1n;

function parseSafeU64(v: number | bigint, label: string): bigint {
  if (typeof v === "number") {
    if (!Number.isSafeInteger(v) || v < 0) {
      throw new RangeError(`${label} must be a non-negative safe integer (got ${v})`);
    }
    return BigInt(v);
  }
  if (typeof v === "bigint") {
    if (v < 0n || v > MAX_U64_VAL) {
      throw new RangeError(`${label} out of u64 bounds`);
    }
    return v;
  }
  throw new TypeError(`${label} must be a number or bigint`);
}

function parseSafeU128(v: bigint | number | string, label: string): bigint {
  if (typeof v === "bigint") {
    if (v < 0n || v > MAX_U128_VAL) {
      throw new RangeError(`${label} out of u128 bounds`);
    }
    return v;
  }
  if (typeof v === "number") {
    if (!Number.isSafeInteger(v) || v < 0) {
      throw new RangeError(`${label} must be a non-negative safe integer (got ${v})`);
    }
    return BigInt(v);
  }
  if (typeof v === "string") {
    const clean = v.trim();
    if (!/^\d+$/.test(clean)) {
      throw new RangeError(`${label} must be an unsigned decimal integer`);
    }
    const parsed = BigInt(clean);
    if (parsed < 0n || parsed > MAX_U128_VAL) {
      throw new RangeError(`${label} out of u128 bounds`);
    }
    return parsed;
  }
  throw new TypeError(`${label} must be a bigint, safe integer, or decimal string`);
}

/** Derives canonical `sponsor_id = SHA3-256("fort:fip103:sponsor-id:v1:" || sponsor_pubkey)` matching `FIP-103` §2 (`SDK-002`). */
export function deriveSponsorId(sponsorPubkey: Uint8Array): Uint8Array {
  return sha3256(concatBytes(SPONSOR_ID_DOMAIN_CANONICAL, sponsorPubkey));
}

/**
 * Computes canonical binary SHA3-256 digest of a shielded transaction body EXCLUDING `fee_sponsor`,
 * byte-for-byte identical to Rust `TxBody::unsigned_sponsored_body_digest_for_protocol(protocol_version)`.
 * Defaults to Protocol V17 (`hashEncryptedNotesV2`, absorbing `kem_alg` unconditionally — `PQ-004`).
 */
export function computeUnsignedSponsoredBodyDigest(
  body: ShieldedTxEnvelope["body"],
  protocolVersion = 17
): Uint8Array {
  const s = body.kind.Shielded;
  const anchorRoot = normalizeWireBytes(s.anchor_root, "anchor_root");
  if (anchorRoot.length !== 32) throw new Error("anchor_root must be 32 bytes");
  const nfs = s.nullifiers.map((nf, i) => {
    const b = normalizeWireBytes(nf, `nullifiers[${i}]`);
    if (b.length !== 32) throw new Error(`nullifiers[${i}] must be 32 bytes`);
    return b;
  });
  const outCms = s.output_commitments.map((cm, i) => {
    const b = normalizeWireBytes(cm, `output_commitments[${i}]`);
    if (b.length !== 32) throw new Error(`output_commitments[${i}] must be 32 bytes`);
    return b;
  });
  const valCm = normalizeWireBytes(s.attached_value_commitment, "attached_value_commitment");
  if (valCm.length !== 32) throw new Error("attached_value_commitment must be 32 bytes");
  const callerTag = normalizeWireBytes(s.caller_tag, "caller_tag");
  if (callerTag.length !== 32) throw new Error("caller_tag must be 32 bytes");
  const payload = normalizeWireBytes(s.payload, "payload");

  const chunks: Uint8Array[] = [
    SPONSOR_UNSIGNED_BODY_DOMAIN,
    u64le(body.chain_id),
    u64le(body.gas_limit),
    u128le(BigInt(body.gas_price)),
    computeAccessListHash(body.read_set, body.write_set),
    new Uint8Array([1]),
    anchorRoot,
    u32le(nfs.length),
    ...nfs,
    u32le(outCms.length),
    ...outCms,
    protocolVersion >= 17
      ? hashEncryptedNotesV2(s.encrypted_notes)
      : hashEncryptedNotes(s.encrypted_notes),
    valCm,
  ];
  if (s.disclosed_value !== null && s.disclosed_value !== undefined) {
    chunks.push(new Uint8Array([1]), u128le(BigInt(s.disclosed_value)));
  } else {
    chunks.push(new Uint8Array([0]));
  }
  // Unconditional 1-byte discriminant (`ZK-006`, `PQ-004`): NEVER omit `0`!
  chunks.push(new Uint8Array([s.has_mode_b_deposit ? 1 : 0]));
  chunks.push(u128le(BigInt(s.fee)), callerTag);
  if (s.target_contract !== null && s.target_contract !== undefined) {
    chunks.push(new Uint8Array([1]), decodeFortAddress(s.target_contract));
  } else {
    chunks.push(new Uint8Array([0]));
  }
  if (s.deploy_salt !== null && s.deploy_salt !== undefined) {
    const salt = normalizeWireBytes(s.deploy_salt, "deploy_salt");
    if (salt.length !== 32) throw new Error("deploy_salt must be 32 bytes");
    chunks.push(new Uint8Array([1]), salt);
  } else {
    chunks.push(new Uint8Array([0]));
  }
  chunks.push(u32le(payload.length), payload);
  return sha3256(concatBytes(...chunks));
}

/** Computes canonical `FIP-103` §2 sponsor signing digest matching `FeeSponsorAuth::signing_digest()`. */
export function computeFeeSponsorSigningDigest(args: {
  chainId: number;
  genesisHash: Uint8Array;
  profile: Uint8Array;
  sponsorId: Uint8Array;
  sponsorNonce: number | bigint;
  maxSponsoredFee: bigint;
  expiryHeight: number | bigint;
  targetScope: string | null;
  unsignedBodyDigest: Uint8Array;
}): Uint8Array {
  const sponsorNonce = parseSafeU64(args.sponsorNonce, "sponsorNonce");
  const expiryHeight = parseSafeU64(args.expiryHeight, "expiryHeight");
  const maxSponsoredFee = parseSafeU128(args.maxSponsoredFee, "maxSponsoredFee");
  const chunks: Uint8Array[] = [
    SPONSOR_SIGN_DOMAIN,
    u64le(args.chainId),
    args.genesisHash,
    args.profile,
    args.sponsorId,
    u64le(sponsorNonce),
    u128le(maxSponsoredFee),
    u64le(expiryHeight),
  ];
  if (args.targetScope !== null && args.targetScope !== undefined) {
    chunks.push(new Uint8Array([1]), decodeFortAddress(args.targetScope));
  } else {
    chunks.push(new Uint8Array([0]));
  }
  chunks.push(args.unsignedBodyDigest);
  return sha3256(concatBytes(...chunks));
}

/** Signs a `FeeSponsorAuth` over an unsigned shielded `TxBody` using an ML-DSA-65 sponsor keypair. */
export function signFeeSponsorAuth(args: {
  body: ShieldedTxEnvelope["body"];
  genesisHash: Uint8Array;
  profile: Uint8Array;
  sponsorNonce: number | bigint;
  maxSponsoredFee: bigint;
  expiryHeight: number | bigint;
  targetScope: string | null;
  sponsorKeypair: FortKeypair;
  protocolVersion?: number;
}): FeeSponsorAuth {
  const sponsorNonce = parseSafeU64(args.sponsorNonce, "sponsorNonce");
  const expiryHeight = parseSafeU64(args.expiryHeight, "expiryHeight");
  const maxSponsoredFee = parseSafeU128(args.maxSponsoredFee, "maxSponsoredFee");
  const sponsorId = deriveSponsorId(args.sponsorKeypair.publicKey);
  const unsignedBodyDigest = computeUnsignedSponsoredBodyDigest(
    args.body,
    args.protocolVersion ?? 17
  );
  const digest = computeFeeSponsorSigningDigest({
    chainId: args.body.chain_id,
    genesisHash: args.genesisHash,
    profile: args.profile,
    sponsorId,
    sponsorNonce,
    maxSponsoredFee,
    expiryHeight,
    targetScope: args.targetScope,
    unsignedBodyDigest,
  });
  const sig = signMlDsa65(args.sponsorKeypair.secretKey, digest);
  return {
    sponsor_id: Array.from(sponsorId),
    profile: Array.from(args.profile),
    sponsor_nonce:
      sponsorNonce <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(sponsorNonce) : sponsorNonce,
    max_sponsored_fee: maxSponsoredFee,
    expiry_height:
      expiryHeight <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(expiryHeight) : expiryHeight,
    target_scope: args.targetScope,
    sig_alg: "MlDsa65",
    sponsor_pubkey: Array.from(args.sponsorKeypair.publicKey),
    sponsor_signature: Array.from(sig),
  };
}

/** Independently verifies a returned `FeeSponsorAuth` against an unsigned `TxBody` before broadcast. */
export function verifyFeeSponsorAuth(args: {
  auth: FeeSponsorAuth;
  body: ShieldedTxEnvelope["body"];
  genesisHash: Uint8Array;
  protocolVersion?: number;
}): boolean {
  try {
    const { auth, body, genesisHash } = args;
    if (auth.sig_alg !== "MlDsa65") return false;
    const pubkey = normalizeWireBytes(auth.sponsor_pubkey, "sponsor_pubkey");
    const sig = normalizeWireBytes(auth.sponsor_signature, "sponsor_signature");
    const sponsorId = normalizeWireBytes(auth.sponsor_id, "sponsor_id");
    const profile = normalizeWireBytes(auth.profile, "profile");
    if (sponsorId.length !== 32 || profile.length !== 32) return false;
    if (
      !bytesEqual(deriveSponsorId(pubkey), sponsorId) &&
      !bytesEqual(sha3256(concatBytes(SPONSOR_ID_DOMAIN, pubkey)), sponsorId)
    ) {
      return false;
    }
    const sponsorNonce = parseSafeU64(auth.sponsor_nonce, "sponsor_nonce");
    const expiryHeight = parseSafeU64(auth.expiry_height, "expiry_height");
    const maxSponsoredFee = parseSafeU128(auth.max_sponsored_fee, "max_sponsored_fee");
    const s = body.kind.Shielded;
    const bodyFee = parseSafeU128(s.fee, "fee");
    if (maxSponsoredFee < bodyFee) {
      return false;
    }
    if (auth.target_scope !== null && auth.target_scope !== undefined) {
      if (!s.target_contract) return false;
      if (!bytesEqual(decodeFortAddress(auth.target_scope), decodeFortAddress(s.target_contract))) {
        return false;
      }
    }
    const unsignedBodyDigest = computeUnsignedSponsoredBodyDigest(
      body,
      args.protocolVersion ?? 17
    );
    const digest = computeFeeSponsorSigningDigest({
      chainId: body.chain_id,
      genesisHash,
      profile,
      sponsorId,
      sponsorNonce,
      maxSponsoredFee,
      expiryHeight,
      targetScope: auth.target_scope ?? null,
      unsignedBodyDigest,
    });
    return verifyMlDsa65(pubkey, digest, sig);
  } catch {
    return false;
  }
}

/**
 * Builds and proves a **FIP-103 Mode B0 zero-note authenticated `caller_tag` contract call**
 * (`ShieldedProof { version: 4 }`, 256-row KoalaBear FRI STARK).
 *
 * Requires **0 FORT** and **0 shielded notes** in the caller's wallet! The caller's `spendKey`
 * never leaves the device; the returned unsigned `env.body` is sent to a FIP-103 paymaster
 * (e.g. `POST /api/sponsor/sign`) to obtain `fee_sponsor`, which is verified and attached
 * to `env.body.kind.Shielded.fee_sponsor` before submitting to `/tx`.
 *
 * **SECURITY WARNING (`SDK-001`):** Mode B0 zero-note proofs carry `nullifiers: []` and omit
 * any L1 user-side nonce or sponsor binding from `pubDigest`. Any observer holding a funded
 * FIP-103 sponsor key can re-sponsor and replay a Mode B0 proof under a fresh `sponsor_nonce`
 * unless the target contract enforces its own per-caller replay protection (e.g., monotonic
 * per-caller nonce, consumed nullifier, or idempotent state transition). Callers MUST explicitly
 * attest `contractEnforcesReplayProtection: true` to confirm the target contract is replay-safe.
 */
export function buildZeroNoteSponsoredContractCallTx(params: {
  wallet: WebAuthnPrfWallet;
  contractAddress: string;
  payload: Uint8Array;
  /**
   * Required explicit attestation (`SDK-001`) that the target contract enforces its own
   * per-caller replay protection (nonce, nullifier, or idempotency) against Mode B0 re-sponsorship replay.
   */
  contractEnforcesReplayProtection: true;
  gasLimit?: number;
  gasPrice?: bigint;
  readSet?: StateKey[];
  writeSet?: StateKey[];
  scoped?: boolean;
  chainId: number;
  genesisHash?: Uint8Array;
}): ShieldedTxEnvelope {
  const { wallet, contractAddress, payload, chainId } = params;
  wallet.assertNotZeroized();
  if (params.contractEnforcesReplayProtection !== true) {
    throw new Error(
      "FIP-103 Mode B0 zero-note proofs lack L1 user-side replay protection and can be re-sponsored; " +
        "pass contractEnforcesReplayProtection: true ONLY when the target contract enforces its own per-caller nonce/nullifier/idempotency (SDK-001)"
    );
  }
  const gasLimit = params.gasLimit ?? 1_500_000;
  const gasPrice = params.gasPrice ?? 1_000_000n;
  const readSet = params.readSet ?? [];
  const writeSet = params.writeSet ?? [];
  if (!Number.isSafeInteger(gasLimit) || gasLimit <= 0) {
    throw new Error("Sponsored contract call gasLimit must be a positive safe integer");
  }
  if (gasPrice <= 0n) {
    throw new Error("Sponsored contract call gasPrice must be positive");
  }

  const tagSalt = params.scoped === false ? randomBytes32() : null;
  const zkBlindingSeed = randomBytes32();
  let skDigest: Uint8Array | null = null;
  let saltDigest: Uint8Array | null = null;
  try {
    const contractBytes = decodeFortAddress(contractAddress);
    if (contractBytes.every((b) => b === 0)) {
      throw new Error("contractAddress cannot be all-zero");
    }
    const zero32 = new Uint8Array(32);
    const callerTag = zkCallerTag(wallet.spendKey, contractBytes, tagSalt);
    const genesisHash = resolveBuilderGenesisHash(chainId, params.genesisHash);

    const pubDigest = computeShieldedPubInputsDigest({
      chainId,
      genesisHash,
      anchorRoot: zero32,
      nullifiers: [],
      outputCommitments: [],
      encryptedNotes: [],
      attachedValueCommitment: zero32,
      disclosedValue: null,
      hasModeBDeposit: false,
      fee: 0n,
      gasLimit,
      gasPrice,
      readSet,
      writeSet,
      callerTag,
      targetContractBytes: contractBytes,
      deploySalt: null,
      payload,
    });

    skDigest = zkPoseidon2HashBytes(wallet.spendKey);
    saltDigest =
      tagSalt && tagSalt.some((b) => b !== 0) ? zkPoseidon2HashBytes(tagSalt) : zero32;
    const targetDigest = zkPoseidon2HashBytes(contractBytes);
    const pubDigestKoala = zkPoseidon2HashBytes(pubDigest);

    const l2Res = zkProveFip114L2({
      program: CALLER_TAG_AUTH_L2_PROGRAM,
      init_regs_hex: [],
      digests_hex: [bytesToHex(skDigest), bytesToHex(saltDigest)],
      values: [],
      active_flag: true,
      merkle_paths: [],
      public_blocks_hex: [
        bytesToHex(targetDigest),
        bytesToHex(callerTag),
        bytesToHex(pubDigestKoala),
      ],
      zk_blinding_seed_hex: bytesToHex(zkBlindingSeed),
    });

    return {
      body: {
        chain_id: chainId,
        gas_limit: gasLimit,
        gas_price: gasPrice,
        read_set: readSet,
        write_set: writeSet,
        kind: {
          Shielded: {
            anchor_root: Array.from(zero32),
            nullifiers: [],
            output_commitments: [],
            encrypted_notes: [],
            attached_value_commitment: Array.from(zero32),
            disclosed_value: null,
            has_mode_b_deposit: false,
            fee: 0n,
            caller_tag: Array.from(callerTag),
            target_contract: contractAddress,
            deploy_salt: null,
            payload: Array.from(payload),
            fee_sponsor: null,
          },
        },
      },
      witness: {
        Shielded: {
          version: SHIELDED_CALLER_TAG_PROOF_VERSION,
          stark_proof: Array.from(l2Res.proof),
        },
      },
    };
  } finally {
    if (tagSalt) tagSalt.fill(0);
    zkBlindingSeed.fill(0);
    if (skDigest) skDigest.fill(0);
    if (saltDigest) saltDigest.fill(0);
  }
}

const FORTDEP1_MAGIC = new TextEncoder().encode("FORTDEP1");
const FORTCLN1_MAGIC = new TextEncoder().encode("FORTCLN1");

/**
 * Wraps contract bytecode in a Protocol V12 `FORTDEP1` creator-locked deploy envelope:
 * `b"FORTDEP1" || creator_tag(32B) || bytecode`.
 * Until `creator_tag` completes `0x00000000` (`init`), every other caller is blocked at the host level.
 */
export function encodeFortDeployEnvelope(
  creatorTag: Uint8Array,
  bytecode: Uint8Array
): Uint8Array {
  if (!(creatorTag instanceof Uint8Array) || creatorTag.length !== 32) {
    throw new Error("creatorTag must be 32 bytes");
  }
  if (!(bytecode instanceof Uint8Array) || bytecode.length === 0) {
    throw new Error("bytecode must be non-empty");
  }
  return concatBytes(FORTDEP1_MAGIC, creatorTag, bytecode);
}

/**
 * Encodes a Protocol V12 `FORTCLN1` code-copy deploy payload (exact 72 bytes):
 * `b"FORTCLN1" || source_contract_addr(32B) || creator_tag(32B)`.
 * Copies deployed bytecode from `sourceContractAddress` without re-uploading it, locking `0x00000000`
 * (`init`) strictly to `creatorTag` (pass 32 zero bytes for stateless contracts without `init`).
 */
export function encodeFortClonePayload(
  sourceContractAddress: string,
  creatorTag: Uint8Array
): Uint8Array {
  if (!(creatorTag instanceof Uint8Array) || creatorTag.length !== 32) {
    throw new Error("creatorTag must be 32 bytes");
  }
  const srcBytes = decodeFortAddress(sourceContractAddress);
  return concatBytes(FORTCLN1_MAGIC, srcBytes, creatorTag);
}

/**
 * Builds and proves a Protocol V12 anonymous code-copy deployment (`FORTCLN1`) copying bytecode from
 * an existing deployed contract (`sourceContractAddress` + `sourceCodeHash`) to a fresh deterministic
 * address, with `0x00000000` (`init`) locked exclusively to the creator wallet's scoped `caller_tag`!
 */
export function buildShieldedCloneDeployTx(params: {
  wallet: WebAuthnPrfWallet;
  spends: ShieldedSpendArg[];
  sourceContractAddress: string;
  sourceCodeHash: Uint8Array | string;
  deploySalt?: Uint8Array | string;
  callerTagSalt?: Uint8Array | string;
  creatorOnlyInit?: boolean;
  fee?: bigint;
  gasLimit?: number;
  gasPrice?: bigint;
  readSet?: StateKey[];
  writeSet?: StateKey[];
  anchorRoot: Uint8Array;
  chainId: number;
  genesisHash?: Uint8Array;
}): { tx: ShieldedTxEnvelope; contractAddress: string; creatorTag: Uint8Array } {
  const codeHash =
    typeof params.sourceCodeHash === "string"
      ? hexToBytes(params.sourceCodeHash.trim())
      : params.sourceCodeHash.slice();
  if (codeHash.length !== 32) {
    throw new Error(`sourceCodeHash must be 32 bytes (got ${codeHash.length})`);
  }
  const deploySalt =
    params.deploySalt === undefined
      ? randomBytes32()
      : typeof params.deploySalt === "string"
        ? hexToBytes(params.deploySalt.trim())
        : params.deploySalt.slice();
  if (deploySalt.length !== 32) {
    throw new Error(`deploySalt must be 32 bytes (got ${deploySalt.length})`);
  }
  const zeroContract = new Uint8Array(32);
  const tagSalt =
    params.callerTagSalt === undefined
      ? randomBytes32()
      : typeof params.callerTagSalt === "string"
        ? hexToBytes(params.callerTagSalt.trim())
        : params.callerTagSalt.slice();
  if (tagSalt.length !== 32) {
    throw new Error(`callerTagSalt must be 32 bytes (got ${tagSalt.length})`);
  }
  const deployCallerTag = zkCallerTag(params.wallet.spendKey, zeroContract, tagSalt);
  const contractAddress = deriveContractAddress(deployCallerTag, deploySalt, codeHash);
  const creatorTag =
    params.creatorOnlyInit === false
      ? new Uint8Array(32)
      : zkCallerTag(params.wallet.spendKey, decodeFortAddress(contractAddress), null);
  const payload = encodeFortClonePayload(params.sourceContractAddress, creatorTag);
  const tx = buildShieldedDeployTx({
    wallet: params.wallet,
    spends: params.spends,
    bytecode: payload,
    deploySalt,
    callerTagSalt: tagSalt,
    fee: params.fee,
    gasLimit: params.gasLimit,
    gasPrice: params.gasPrice,
    readSet: params.readSet,
    writeSet: params.writeSet,
    anchorRoot: params.anchorRoot,
    chainId: params.chainId,
    genesisHash: params.genesisHash,
  });
  return { tx, contractAddress, creatorTag };
}

/**
 * Builds and proves a **real post-quantum Plonky3 KoalaBear + Poseidon2 FRI ZK-STARK anonymous
 * contract deployment** (`.solid` envelope or WASI Preview 2 `.wasm` component).
 *
 * Pays deployment gas privately from shielded FORT notes using a fresh ephemeral `caller_tag`
 * and commits `deploySalt` + `SHA3-256(bytecode)` inside the STARK public-inputs digest —
 * exposing **ZERO deployer `fort1...` address or ML-DSA-65 public key on-chain!**
 */
export function buildShieldedDeployTx(params: {
  wallet: WebAuthnPrfWallet;
  spends: ShieldedSpendArg[];
  bytecode: Uint8Array;
  deploySalt?: Uint8Array | string;
  callerTagSalt?: Uint8Array | string;
  fee?: bigint;
  gasLimit?: number;
  gasPrice?: bigint;
  readSet?: StateKey[];
  writeSet?: StateKey[];
  anchorRoot: Uint8Array;
  chainId: number;
  genesisHash?: Uint8Array;
  /** Optional target protocol version for deploy cap & fee calculation (defaults to active V18 `128 KiB`). */
  protocolVersion?: number;
}): ShieldedTxEnvelope {
  const { wallet, spends, bytecode, anchorRoot, chainId } = params;
  wallet.assertNotZeroized();
  validateShieldedSpends(spends);
  if (anchorRoot.length !== 32) {
    throw new Error("anchorRoot must be 32 bytes");
  }
  if (!(bytecode instanceof Uint8Array) || bytecode.length === 0) {
    throw new Error("Shielded deploy bytecode must be a non-empty Uint8Array");
  }
  const deploySalt =
    params.deploySalt === undefined
      ? randomBytes32()
      : typeof params.deploySalt === "string"
        ? hexToBytes(params.deploySalt.trim())
        : params.deploySalt.slice();
  if (deploySalt.length !== 32) {
    throw new Error(`deploySalt must be 32 bytes (got ${deploySalt.length})`);
  }
  // `[AUD-15]` Mirror Rust `scheduler.rs`: strip the 40-byte `FORTDEP1` creator-init envelope
  // when computing `fixedResourceBaseFee` so contracts up to `maxDeployBytes` (128 KiB on V18,
  // 64 KiB on V17) succeed even with the 40-byte `FORTDEP1` prefix!
  const isFortDep1 =
    bytecode.length > 40 &&
    bytecode[0] === 0x46 &&
    bytecode[1] === 0x4f &&
    bytecode[2] === 0x52 &&
    bytecode[3] === 0x54 &&
    bytecode[4] === 0x44 &&
    bytecode[5] === 0x45 &&
    bytecode[6] === 0x50 &&
    bytecode[7] === 0x31;
  const maxDeployBytes =
    params.protocolVersion !== undefined
      ? maxDeployCodeBytesForProtocol(params.protocolVersion)
      : MAX_DEPLOY_CODE_BYTES;
  const effectiveCodeBytes =
    isFortDep1 && bytecode.length > maxDeployBytes && bytecode.length <= maxDeployBytes + 40
      ? BigInt(bytecode.length - 40)
      : BigInt(bytecode.length);
  const gasLimit = params.gasLimit ?? Math.max(1_000_000, 350_000 + bytecode.length * 20);
  const gasPrice = params.gasPrice ?? 1_000_000n;
  const fee =
    params.fee ??
    fixedResourceBaseFee({ kind: "deploy", codeBytes: effectiveCodeBytes }, params.protocolVersion);
  const readSet = params.readSet ?? [];
  const writeSet = params.writeSet ?? [];
  if (fee < 0n) throw new Error("Shielded deploy fee must be non-negative");
  if (gasPrice < 0n) throw new Error("Shielded deploy gasPrice must be non-negative");
  if (!Number.isSafeInteger(gasLimit) || gasLimit < 0) {
    throw new Error("Shielded deploy gasLimit must be a non-negative safe integer");
  }
  const totalIn = spends.reduce((acc, s) => acc + s.note.value, 0n);
  if (totalIn < fee) {
    throw new Error("Insufficient shielded FORT balance for deploy fee");
  }
  const change = totalIn - fee;

  let changeOut: { note: ShieldedNote; encrypted: EncryptedNote } | null = null;
  let decoyOut: { note: ShieldedNote; encrypted: EncryptedNote } | null = null;
  const valBlind = randomBytes32();
  const tagSalt =
    params.callerTagSalt === undefined
      ? randomBytes32()
      : typeof params.callerTagSalt === "string"
        ? hexToBytes(params.callerTagSalt.trim())
        : params.callerTagSalt.slice();
  if (tagSalt.length !== 32) {
    throw new Error(`callerTagSalt must be 32 bytes (got ${tagSalt.length})`);
  }
  const zkBlindingSeed = randomBytes32();
  try {
    const selfPayAddr = getWalletShieldedAddress(wallet);
    changeOut =
      change > 0n
        ? sealShieldedNote(selfPayAddr, change, NATIVE_FORT_ASSET_ID, te.encode("deploy-chg"), chainId)
        : sealDecoyNote(chainId);
    decoyOut = sealDecoyNote(chainId);

    // `PRIVACY-007`: Randomly permute `[out0, out1]` via CSPRNG.
    const swapOutputs = randomBit();
    const out0 = swapOutputs ? decoyOut : changeOut;
    const out1 = swapOutputs ? changeOut : decoyOut;

    let in0Wasm: any;
    let nf0: Uint8Array;
    let in1Wasm: any;
    let nf1: Uint8Array;
    if (spends.length === 2) {
      const swapInputs = randomBit();
      const firstSpend = swapInputs ? spends[1] : spends[0];
      const secondSpend = swapInputs ? spends[0] : spends[1];
      in0Wasm = toWasmRealInput(wallet, firstSpend);
      nf0 = firstSpend.note.nullifier;
      in1Wasm = toWasmRealInput(wallet, secondSpend);
      nf1 = secondSpend.note.nullifier;
    } else {
      in0Wasm = toWasmRealInput(wallet, spends[0]);
      nf0 = spends[0].note.nullifier;
      const dummy = makeDummyInput(wallet);
      in1Wasm = dummy.wasmInput;
      nf1 = dummy.nullifier;
    }

    const zeroContract = new Uint8Array(32);
    const callerTag = zkCallerTag(wallet.spendKey, zeroContract, tagSalt);
    const valCm = zkValueCommitment(0n, valBlind);
    const genesisHash = resolveBuilderGenesisHash(chainId, params.genesisHash);

    const pubDigest = computeShieldedPubInputsDigest({
      chainId,
      genesisHash,
      anchorRoot,
      nullifiers: [nf0, nf1],
      outputCommitments: [out0.note.commitment, out1.note.commitment],
      encryptedNotes: [out0.encrypted, out1.encrypted],
      attachedValueCommitment: valCm,
      disclosedValue: null,
      fee,
      gasLimit,
      gasPrice,
      readSet,
      writeSet,
      callerTag,
      targetContractBytes: zeroContract,
      deploySalt,
      payload: bytecode,
    });

    const proveResp = callZkJson("fort_zk_prove", {
      inputs: [in0Wasm, in1Wasm],
      outputs: [
        {
          value: out0.note.value.toString(),
          stealth_pk_hash_hex: bytesToHex(out0.note.stealth_pk_hash),
          blinding_hex: bytesToHex(out0.note.blinding),
        },
        {
          value: out1.note.value.toString(),
          stealth_pk_hash_hex: bytesToHex(out1.note.stealth_pk_hash),
          blinding_hex: bytesToHex(out1.note.blinding),
        },
      ],
      anchor_root_hex: bytesToHex(anchorRoot),
      nullifiers_hex: [bytesToHex(nf0), bytesToHex(nf1)],
      output_commitments_hex: [bytesToHex(out0.note.commitment), bytesToHex(out1.note.commitment)],
      attached_value: "0",
      attached_value_blinding_hex: bytesToHex(valBlind),
      attached_value_commitment_hex: bytesToHex(valCm),
      fee: fee.toString(),
      asset_id_hex: bytesToHex(NATIVE_FORT_ASSET_ID),
      target_contract_hex: bytesToHex(zeroContract),
      tag_salt_hex: bytesToHex(tagSalt),
      caller_tag_hex: bytesToHex(callerTag),
      disclosed_value: null,
      pub_inputs_digest_hex: bytesToHex(pubDigest),
      zk_blinding_seed_hex: bytesToHex(zkBlindingSeed),
    });

    return {
      body: {
        chain_id: chainId,
        gas_limit: gasLimit,
        gas_price: gasPrice,
        read_set: readSet,
        write_set: writeSet,
        kind: {
          Shielded: {
            anchor_root: Array.from(anchorRoot),
            nullifiers: [Array.from(nf0), Array.from(nf1)],
            output_commitments: [Array.from(out0.note.commitment), Array.from(out1.note.commitment)],
            encrypted_notes: [out0.encrypted, out1.encrypted],
            attached_value_commitment: Array.from(valCm),
            disclosed_value: null,
            fee,
            caller_tag: Array.from(callerTag),
            target_contract: null,
            deploy_salt: Array.from(deploySalt),
            payload: Array.from(bytecode),
          },
        },
      },
      witness: {
        Shielded: {
          version: SHIELDED_STARK_PROOF_VERSION,
          stark_proof: Array.from(hexToBytes(proveResp.proof_hex)),
        },
      },
    };
  } finally {
    valBlind.fill(0);
    tagSalt.fill(0);
    zkBlindingSeed.fill(0);
    changeOut?.note.blinding.fill(0);
    changeOut?.note.shared_secret.fill(0);
    decoyOut?.note.blinding.fill(0);
    decoyOut?.note.shared_secret.fill(0);
  }
}

/** Returns the wallet's canonical v0.5.1 KoalaBear + Poseidon2 `ShieldedPaymentAddress` (requires `initFortZk()`). */
export function getWalletShieldedAddress(wallet: WebAuthnPrfWallet): ShieldedPaymentAddress {
  wallet.assertNotZeroized();
  const spk = zkDeriveSpendPk(wallet.spendKey);
  const ek = wallet.viewing.encapsulationKey;
  return {
    kem_alg: KEM_ALG_ML_KEM_1024,
    display_id: deriveShieldedDisplayId(spk, ek, KEM_ALG_ML_KEM_1024),
    spend_pk: Array.from(spk),
    viewing_ek: Array.from(ek),
  };
}

/** Returns the wallet's unforgeable STARK-provable contract-scoped anonymous `tag32` (32 bytes). */
export function getWalletShieldedContractTag(
  wallet: WebAuthnPrfWallet,
  contractAddress: string,
  ephemeralSalt?: Uint8Array | null
): Uint8Array {
  wallet.assertNotZeroized();
  return zkCallerTag(wallet.spendKey, decodeFortAddress(contractAddress), ephemeralSalt ?? null);
}

/**
 * Returns the wallet's canonical `v0.9.4` contract-and-chain-bound `tag40` (`{ raw, bytes, base36 }`,
 * `ft1...` Base36) for `(contractAddress, chainId, ephemeralSalt?)`.
 */
export function getWalletShieldedContractTag40(
  wallet: WebAuthnPrfWallet,
  contractAddress: string,
  chainId: bigint | number,
  ephemeralSalt?: Uint8Array | null
): DerivedTag40 {
  const raw = getWalletShieldedContractTag(wallet, contractAddress, ephemeralSalt);
  const bytes = deriveTag40(raw, chainId, contractAddress);
  return { raw, bytes, base36: encodeTag40Base36(bytes) };
}

// ================================================================================================
// Pure-TypeScript KoalaBear Poseidon2-16 Note-Tree Merkle Path Helper (`[LIB-H09]`)
// Exact match with `p3-koala-bear` v0.9.0-rc.2 `default_koalabear_poseidon2_16` & `fort-state/src/trie.rs`.
// ================================================================================================

const KB_P = 0x7f000001n; // 2^31 - 2^24 + 1 = 2130706433
const KB_RC_EXT_INIT: readonly (readonly bigint[])[] = [
  [
    0x7ee56a48n, 0x11367045n, 0x12e41941n, 0x7ebbc12bn, 0x1970b7d5n, 0x662b60e8n, 0x3e4990c6n,
    0x679f91f5n, 0x350813bbn, 0x00874ad4n, 0x28a0081an, 0x18fa5872n, 0x5f25b071n, 0x5e5d5998n,
    0x5e6fd3e7n, 0x5b2e2660n,
  ],
  [
    0x6f1837bfn, 0x3fe6182bn, 0x1edd7ac5n, 0x57470d00n, 0x43d486d5n, 0x1982c70fn, 0x0ea53af9n,
    0x61d6165bn, 0x51639c00n, 0x2dec352cn, 0x2950e531n, 0x2d2cb947n, 0x08256cefn, 0x1a0109f6n,
    0x1f51faf3n, 0x5cef1c62n,
  ],
  [
    0x3d65e50en, 0x33d91626n, 0x133d5a1en, 0x0ff49b0dn, 0x38900cd1n, 0x2c22cc3fn, 0x28852bb2n,
    0x06c65a02n, 0x7b2cf7bcn, 0x68016e1an, 0x15e16bc0n, 0x5248149an, 0x6dd212a0n, 0x18d6830an,
    0x5001be82n, 0x64dac34en,
  ],
  [
    0x5902b287n, 0x426583a0n, 0x0c921632n, 0x3fe028a5n, 0x245f8e49n, 0x43bb297en, 0x7873dbd9n,
    0x3cc987dfn, 0x286bb4cen, 0x640a8dcdn, 0x512a8e36n, 0x03a4cf55n, 0x481837a2n, 0x03d6da84n,
    0x73726ac7n, 0x760e7fdfn,
  ],
];

const KB_RC_EXT_FINAL: readonly (readonly bigint[])[] = [
  [
    0x43e7dc24n, 0x259a5d61n, 0x27e85a3bn, 0x1b9133fan, 0x343e5628n, 0x485cd4c2n, 0x16e269f5n,
    0x165b60c6n, 0x25f683d9n, 0x124f81f9n, 0x174331f9n, 0x77344dc5n, 0x5a821dban, 0x5fc4177fn,
    0x54153bf5n, 0x5e3f1194n,
  ],
  [
    0x3bdbf191n, 0x088c84a3n, 0x68256c9bn, 0x3c90bbc6n, 0x6846166an, 0x03f4238dn, 0x463335fbn,
    0x5e3d3551n, 0x6e59ae6fn, 0x32d06cc0n, 0x596293f3n, 0x6c87edb2n, 0x08fc60b5n, 0x34bcca80n,
    0x24f007f3n, 0x62731c6fn,
  ],
  [
    0x1e1db6c6n, 0x0ca409bbn, 0x585c1e78n, 0x56e94edcn, 0x16d22734n, 0x18e11467n, 0x7b2c3730n,
    0x770075e4n, 0x35d1b18cn, 0x22be3db5n, 0x4fb1fbb7n, 0x477cb3edn, 0x7d5311c6n, 0x5b62ae7dn,
    0x559c5fa8n, 0x77f15048n,
  ],
  [
    0x3211570bn, 0x490fef6an, 0x77ec311fn, 0x2247171bn, 0x4e0ac711n, 0x2edf69c9n, 0x3b5a8850n,
    0x65809421n, 0x5619b4aan, 0x362019a7n, 0x6bf9d4edn, 0x5b413dffn, 0x617e181en, 0x5e7ab57bn,
    0x33ad7833n, 0x3466c7can,
  ],
];

const KB_RC_INT: readonly bigint[] = [
  0x54dfeb5dn, 0x7d40afd6n, 0x722cb316n, 0x106a4573n, 0x45a7ccdbn, 0x44061375n, 0x154077a5n,
  0x45744faan, 0x4eb5e5een, 0x3794e83fn, 0x47c7093cn, 0x5694903cn, 0x69cb6299n, 0x373df84cn,
  0x46a0df58n, 0x46b8758an, 0x3241ebcbn, 0x0b09d233n, 0x1af42357n, 0x1e66cec2n,
];

function kbAdd(a: bigint, b: bigint): bigint {
  const s = a + b;
  return s >= KB_P ? s - KB_P : s;
}

function kbSub(a: bigint, b: bigint): bigint {
  return a >= b ? a - b : a + KB_P - b;
}

function kbMul(a: bigint, b: bigint): bigint {
  return (a * b) % KB_P;
}

function kbPow(base: bigint, exp: bigint): bigint {
  let r = 1n;
  let b = base % KB_P;
  let e = exp;
  while (e > 0n) {
    if ((e & 1n) === 1n) r = (r * b) % KB_P;
    b = (b * b) % KB_P;
    e >>= 1n;
  }
  return r;
}

const KB_INV2 = (KB_P + 1n) / 2n;
const KB_INV8 = kbPow(KB_INV2, 3n);
const KB_INV16 = kbPow(KB_INV2, 4n);
const KB_INV256 = kbPow(KB_INV2, 8n);
const KB_INV2_24 = kbPow(KB_INV2, 24n);

// Internal diagonal V for width 16:
// [-2, 1, 2, 1/2, 3, 4, -1/2, -3, -4, 1/2^8, 1/8, 1/2^24, -1/2^8, -1/8, -1/16, -1/2^24]
const KB_DIAG16: readonly bigint[] = [
  KB_P - 2n,
  1n,
  2n,
  KB_INV2,
  3n,
  4n,
  KB_P - KB_INV2,
  KB_P - 3n,
  KB_P - 4n,
  KB_INV256,
  KB_INV8,
  KB_INV2_24,
  KB_P - KB_INV256,
  KB_P - KB_INV8,
  KB_P - KB_INV16,
  KB_P - KB_INV2_24,
];

function kbSbox3(x: bigint): bigint {
  const x2 = (x * x) % KB_P;
  return (x2 * x) % KB_P;
}

function kbMdsLight16(s: bigint[]): void {
  for (let off = 0; off < 16; off += 4) {
    const x0 = s[off];
    const x1 = s[off + 1];
    const x2 = s[off + 2];
    const x3 = s[off + 3];
    const t01 = kbAdd(x0, x1);
    const t23 = kbAdd(x2, x3);
    const t0123 = kbAdd(t01, t23);
    const t01123 = kbAdd(t0123, x1);
    const t01233 = kbAdd(t0123, x3);
    s[off + 3] = kbAdd(t01233, kbAdd(x0, x0));
    s[off + 1] = kbAdd(t01123, kbAdd(x2, x2));
    s[off] = kbAdd(t01123, t01);
    s[off + 2] = kbAdd(t01233, t23);
  }
  const sums = [0n, 0n, 0n, 0n];
  for (let i = 0; i < 16; i++) sums[i & 3] = kbAdd(sums[i & 3], s[i]);
  for (let i = 0; i < 16; i++) s[i] = kbAdd(s[i], sums[i & 3]);
}

/** Exact width-16 KoalaBear Poseidon2 permutation matching `p3-koala-bear::default_koalabear_poseidon2_16`. */
export function koalaPoseidon2Permute16(state: bigint[]): void {
  if (state.length !== 16) throw new Error("Poseidon2-16 state must have 16 elements");
  kbMdsLight16(state);
  for (let r = 0; r < 4; r++) {
    const rc = KB_RC_EXT_INIT[r];
    for (let i = 0; i < 16; i++) state[i] = kbSbox3(kbAdd(state[i], rc[i]));
    kbMdsLight16(state);
  }
  for (let r = 0; r < 20; r++) {
    state[0] = kbSbox3(kbAdd(state[0], KB_RC_INT[r]));
    let sum = 0n;
    for (let i = 0; i < 16; i++) sum = kbAdd(sum, state[i]);
    for (let i = 0; i < 16; i++) state[i] = kbAdd(sum, kbMul(KB_DIAG16[i], state[i]));
  }
  for (let r = 0; r < 4; r++) {
    const rc = KB_RC_EXT_FINAL[r];
    for (let i = 0; i < 16; i++) state[i] = kbSbox3(kbAdd(state[i], rc[i]));
    kbMdsLight16(state);
  }
}

function kbHashBytesToFelts8(bytes: Uint8Array): bigint[] {
  const st = new Array<bigint>(16).fill(0n);
  st[8] = 0x4654_0108n; // DOM_BYTES_HASH
  const len = BigInt(bytes.length);
  const felts: bigint[] = [len & 0x00ff_ffffn, (len >> 24n) & 0x00ff_ffffn];
  for (let o = 0; o < bytes.length; o += 3) {
    const b0 = bytes[o] ?? 0;
    const b1 = bytes[o + 1] ?? 0;
    const b2 = bytes[o + 2] ?? 0;
    felts.push(BigInt(b0 | (b1 << 8) | (b2 << 16)));
  }
  for (let o = 0; o < felts.length; o += 8) {
    for (let i = 0; i < 8; i++) st[i] = felts[o + i] ?? 0n;
    koalaPoseidon2Permute16(st);
  }
  return st.slice(0, 8);
}

function kbBytes32ToFelts8(bytes: Uint8Array): bigint[] {
  if (bytes.length !== 32) throw new Error("expected 32 bytes for KoalaBear digest");
  if (isCanonicalKoalaSpendPk(bytes)) {
    const view = new DataView(bytes.buffer, bytes.byteOffset, 32);
    const out = new Array<bigint>(8);
    for (let i = 0; i < 8; i++) out[i] = BigInt(view.getUint32(i * 4, true));
    return out;
  }
  return kbHashBytesToFelts8(bytes);
}

function kbFelts8ToBytes32(felts: bigint[]): Uint8Array {
  const out = new Uint8Array(32);
  const view = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) view.setUint32(i * 4, Number(felts[i]), true);
  return out;
}

/** Canonical 2-to-1 KoalaBear Poseidon2 note-tree Merkle hash matching `fort_zk::koala::koala_merkle_hash_bytes32`. */
export function koalaMerkleHash(left: Uint8Array, right: Uint8Array): Uint8Array {
  const l = kbBytes32ToFelts8(left);
  const r = kbBytes32ToFelts8(right);
  const st = [...l, ...r];
  koalaPoseidon2Permute16(st);
  return kbFelts8ToBytes32(st.slice(0, 8));
}

let cachedKoalaZeroHashes: Uint8Array[] | null = null;

/** Precomputed empty-subtree hashes for depths `0..=SHIELDED_TREE_DEPTH` (20). */
export function koalaEmptySubtreeHashes(): readonly Uint8Array[] {
  if (!cachedKoalaZeroHashes) {
    const zeros: Uint8Array[] = [new Uint8Array(32)];
    for (let lvl = 0; lvl < SHIELDED_TREE_DEPTH; lvl++) {
      zeros.push(koalaMerkleHash(zeros[lvl], zeros[lvl]));
    }
    cachedKoalaZeroHashes = zeros;
  }
  return cachedKoalaZeroHashes;
}

/**
 * Verifies a depth-20 shielded note-tree `NoteMerklePath` against a certified `expectedNoteRoot`
 * using canonical KoalaBear Poseidon2-16 hashing (`[LIB-H09]`).
 */
export function verifyNoteMerklePath(
  commitment: Uint8Array,
  path: NoteMerklePath | NoteMerklePathWire,
  expectedNoteRoot: Uint8Array
): boolean {
  if (
    commitment.length !== 32 ||
    expectedNoteRoot.length !== 32 ||
    !Number.isSafeInteger(path.leaf_index) ||
    path.leaf_index < 0 ||
    path.leaf_index >= 1 << SHIELDED_TREE_DEPTH ||
    path.siblings.length !== SHIELDED_TREE_DEPTH
  ) {
    return false;
  }
  let cur: Uint8Array = commitment;
  for (let lvl = 0; lvl < SHIELDED_TREE_DEPTH; lvl++) {
    const [isRight, sibArr] = path.siblings[lvl];
    const expectedIsRight = ((path.leaf_index >>> lvl) & 1) === 0;
    if (isRight !== expectedIsRight) return false;
    const sib = normalizeWireBytes(sibArr as number[] | Uint8Array | string, `siblings[${lvl}]`);
    if (sib.length !== 32) return false;
    cur = isRight ? koalaMerkleHash(cur, sib) : koalaMerkleHash(sib, cur);
  }
  return bytesEqual(cur, expectedNoteRoot);
}

/**
 * Locally builds the canonical depth-20 KoalaBear Poseidon2 note commitment Merkle tree from
 * all epoch note `commitments` and extracts the verified `NoteMerklePath` and `noteRoot` for
 * `leafIndex`, avoiding blind reliance on untrusted RPC `/note-path/:i` responses (`[LIB-H09]`).
 */
export function computeLocalNoteMerklePath(
  commitments: readonly Uint8Array[],
  leafIndex: number
): { noteRoot: Uint8Array; path: NoteMerklePath } {
  if (
    !Number.isSafeInteger(leafIndex) ||
    leafIndex < 0 ||
    leafIndex >= commitments.length ||
    commitments.length > 1 << SHIELDED_TREE_DEPTH
  ) {
    throw new RangeError(
      `leafIndex ${leafIndex} out of bounds for ${commitments.length} commitments`
    );
  }
  for (let i = 0; i < commitments.length; i++) {
    if (commitments[i].length !== 32) {
      throw new Error(`commitment[${i}] must be 32 bytes`);
    }
  }
  const zeros = koalaEmptySubtreeHashes();
  let level: Uint8Array[] = commitments.map((c) => new Uint8Array(c));
  const siblings: Array<[boolean, number[]]> = [];
  let idx = leafIndex;
  for (let depth = 0; depth < SHIELDED_TREE_DEPTH; depth++) {
    const isRight = (idx & 1) === 0;
    const sibIdx = isRight ? idx + 1 : idx - 1;
    const sib = sibIdx < level.length ? level[sibIdx] : zeros[depth];
    siblings.push([isRight, Array.from(sib)]);
    const nextLen = Math.ceil(level.length / 2);
    const next: Uint8Array[] = new Array(nextLen);
    for (let i = 0; i < nextLen; i++) {
      const left = level[i * 2];
      const right = i * 2 + 1 < level.length ? level[i * 2 + 1] : zeros[depth];
      next[i] = koalaMerkleHash(left, right);
    }
    level = next;
    idx = Math.floor(idx / 2);
  }
  const noteRoot = level[0] ?? zeros[SHIELDED_TREE_DEPTH];
  return {
    noteRoot,
    path: { leaf_index: leafIndex, siblings },
  };
}
