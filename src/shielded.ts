/**
 * Fortitude (FORT) v0.5.0 Client-Side Post-Quantum Privacy Engine (Browser + Node.js).
 *
 * Loads the compiled Rust `fort_zk.wasm` (Plonky3 KoalaBear `p = 2^31 - 2^24 + 1` + Poseidon2-16
 * FRI ZK-STARK leaf prover with HidingFriPcs + 124-bit Merkle salts, 120-bit post-quantum security,
 * zero trusted setup, recursive Proof Network aggregation ready) and provides:
 *   - Client-side ML-KEM-768 note encryption, trial decryption, and scanning
 *   - Shareable `forts1:...` unlinkable Shielded Payment Addresses
 *   - Real PQ FRI ZK-STARK shielded FORT transfers (hiding sender, recipient, amount & balance)
 *   - Real PQ FRI ZK-STARK anonymous contract invocations (zero `fort1...` or ML-DSA-65 pubkey exposed!)
 */

import { ml_kem768 } from "@noble/post-quantum/ml-kem";
import {
  bytesToHex,
  concatBytes,
  decodeFortAddress,
  decodeU128Le,
  deriveFortAddress,
  hexToBytes,
  sha3256,
  shake256Xof,
  StateKey,
  u128le,
  u32le,
  u64le,
} from "./crypto.js";
import type { ShieldedPaymentAddress, WebAuthnPrfWallet } from "./webauthn-prf.js";

export const NATIVE_FORT_ASSET_ID = new Uint8Array(32);
export const FIXED_NOTE_PLAINTEXT_LEN = 16 + 32 + 32 + 64; // 144 bytes
export const SHIELDED_TREE_DEPTH = 20;
export const SHIELDED_STARK_PROOF_VERSION = 3;
export const KOALA_PRIME = 0x7f000001;

const te = new TextEncoder();
const GENESIS_DOMAIN = te.encode("fort:genesis:v1:");
const ACL_DOMAIN = te.encode("fort:tx:acl:v1:");
const ENC_NOTES_HASH_DOMAIN = te.encode("fort:enc-notes:v1:");
const ETAG_DOMAIN = te.encode("fort:etag:v1:");
const ENC_KEY_DOMAIN = te.encode("fort:enc:v1:");
const MAC_DOMAIN = te.encode("fort:mac:v1:");
const PROOF_CHALLENGE_DOMAIN = te.encode("fort:zk:fs:v2:");

export interface EncryptedNote {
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
        fee: bigint | number;
        caller_tag: number[];
        target_contract: string | null;
        deploy_salt: number[] | null;
        payload: number[];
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

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

/**
 * Loads and instantiates `fort_zk.wasm` (Rust Plonky3 KoalaBear + Poseidon2 PQ FRI ZK-STARK prover).
 * - In browsers: pass a URL (defaults to `"/fort_zk.wasm"`) or `ArrayBuffer`/`Uint8Array`.
 * - In Node.js: automatically loads the bundled `wasm/fort_zk.wasm` when omitted.
 */
export async function initFortZk(
  wasmSource?: Uint8Array | ArrayBuffer | string | URL
): Promise<void> {
  if (zkExports) return;
  if (!zkInitPromise) {
    zkInitPromise = (async () => {
      let bytes: BufferSource;
      if (wasmSource instanceof Uint8Array || wasmSource instanceof ArrayBuffer) {
        bytes = wasmSource as BufferSource;
      } else if (typeof wasmSource === "string" || wasmSource instanceof URL) {
        const res = await fetch(String(wasmSource));
        if (!res.ok) throw new Error(`Failed to fetch fort_zk.wasm (${res.status})`);
        bytes = await res.arrayBuffer();
      } else if (typeof window !== "undefined") {
        const res = await fetch("/fort_zk.wasm");
        if (!res.ok) throw new Error(`Failed to fetch /fort_zk.wasm (${res.status})`);
        bytes = await res.arrayBuffer();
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
        bytes = loaded as BufferSource;
      }
      const { instance } = await WebAssembly.instantiate(bytes, {});
      zkExports = instance.exports as unknown as FortZkExports;
      return zkExports;
    })();
  }
  await zkInitPromise;
}

export function isFortZkReady(): boolean {
  return zkExports !== null;
}

function callZkJson(fnName: "fort_zk_hash_op" | "fort_zk_prove", payload: unknown): any {
  if (!zkExports) {
    throw new Error("fort-zk Wasm module not initialized; await initFortZk() first");
  }
  const reqBytes = te.encode(JSON.stringify(payload));
  const inPtr = zkExports.fort_zk_alloc(reqBytes.length);
  new Uint8Array(zkExports.memory.buffer, inPtr, reqBytes.length).set(reqBytes);
  try {
    const outLen = zkExports[fnName](inPtr, reqBytes.length);
    const outPtr = zkExports.fort_zk_out_ptr();
    const outBytes = new Uint8Array(zkExports.memory.buffer, outPtr, outLen).slice();
    zkExports.fort_zk_dealloc(outPtr, outLen);
    const resp = JSON.parse(new TextDecoder().decode(outBytes));
    if (!resp.ok) {
      throw new Error(resp.error || `fort-zk ${fnName} failed`);
    }
    return resp;
  } finally {
    zkExports.fort_zk_dealloc(inPtr, reqBytes.length);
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
function publicBytes(value: unknown, size: number): Uint8Array {
  if (value instanceof Uint8Array && value.length === size) return new Uint8Array(value);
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

function checkedAddress(spend: unknown, viewing: unknown, supplied?: unknown): ShieldedPaymentAddress {
  const spk = publicBytes(spend, 32);
  const ek = publicBytes(viewing, 1184);
  const lanes = new DataView(spk.buffer, spk.byteOffset, 32);
  for (let offset = 0; offset < 32; offset += 8) {
    if (lanes.getBigUint64(offset, true) >= 0xffffffff00000001n) {
      throw new Error("noncanonical spend key");
    }
  }
  // ML-KEM-768 encodes two coefficients in each three bytes, then 32 seed bytes.
  for (let i = 0; i < 1152; i += 3) {
    const a = ek[i] | ((ek[i + 1] & 15) << 8);
    const b = (ek[i + 1] >> 4) | (ek[i + 2] << 4);
    if (a >= 3329 || b >= 3329) throw new Error("noncanonical viewing key");
  }
  const display_id = deriveFortAddress(concatBytes(spk, ek));
  if (supplied !== undefined && supplied !== display_id) throw new Error("display ID mismatch");
  return {display_id, spend_pk: Array.from(spk), viewing_ek: Array.from(ek)};
}

/** Encode the two public keys using unpadded base64url. */
export function encodeShieldedAddress(addr: ShieldedPaymentAddress): string {
  if (typeof addr?.display_id !== "string") throw new Error("missing display ID");
  const a = checkedAddress(addr.spend_pk, addr.viewing_ek, addr.display_id);
  return "forts1:" + bytesToBase64Url(concatBytes(Uint8Array.from(a.spend_pk), Uint8Array.from(a.viewing_ek)));
}

/** Decode a canonical receiving address or validate a public JSON record. */
export function decodeShieldedAddress(input: string): ShieldedPaymentAddress {
  const trimmed = input.trim();
  if (trimmed.startsWith("forts1:")) {
    if (!/^forts1:[A-Za-z0-9_-]{1622}$/.test(trimmed)) throw new Error("invalid forts1: address");
    const body = trimmed.slice(7);
    const raw = base64UrlToBytes(body);
    if (bytesToBase64Url(raw) !== body) throw new Error("noncanonical address encoding");
    return checkedAddress(raw.slice(0, 32), raw.slice(32));
  }
  if (trimmed.startsWith("{")) {
    const a = JSON.parse(trimmed);
    return checkedAddress(a.spend_pk, a.viewing_ek, a.display_id);
  }
  throw new Error("Expected a shielded payment address (forts1:...)");
}

// ================================================================================================
// ML-KEM-768 Encrypted Notes (Bit-for-Bit Identical to fort-crypto/src/privacy.rs)
// ================================================================================================

function deriveEphemeralTag(sharedSecret: Uint8Array): [number, number, number, number] {
  const h = sha3256(concatBytes(ETAG_DOMAIN, sharedSecret));
  return [h[0], h[1], h[2], h[3]];
}

function deriveKeystream(sharedSecret: Uint8Array, len: number): Uint8Array {
  return shake256Xof(concatBytes(ENC_KEY_DOMAIN, sharedSecret), len);
}

function computeNoteMac(
  sharedSecret: Uint8Array,
  kemCt: Uint8Array,
  ciphertext: Uint8Array
): Uint8Array {
  return sha3256(concatBytes(MAC_DOMAIN, sharedSecret, kemCt, ciphertext));
}

export function sealShieldedNote(
  recipient: ShieldedPaymentAddress,
  value: bigint,
  assetId: Uint8Array = NATIVE_FORT_ASSET_ID,
  memo: Uint8Array = new Uint8Array()
): { note: ShieldedNote; encrypted: EncryptedNote } {
  const viewingEk = new Uint8Array(recipient.viewing_ek);
  const spendPk = new Uint8Array(recipient.spend_pk);
  const { cipherText: kemCt, sharedSecret } = ml_kem768.encapsulate(viewingEk);
  const blinding = randomBytes32();
  const stealthPkHash = zkDeriveStealthPkHash(spendPk, sharedSecret, blinding);

  const paddedMemo = new Uint8Array(64);
  paddedMemo.set(memo.slice(0, 64));

  const plaintext = concatBytes(u128le(value), assetId, blinding, paddedMemo);
  const keystream = deriveKeystream(sharedSecret, FIXED_NOTE_PLAINTEXT_LEN);
  const ciphertext = new Uint8Array(FIXED_NOTE_PLAINTEXT_LEN);
  for (let i = 0; i < FIXED_NOTE_PLAINTEXT_LEN; i++) {
    ciphertext[i] = plaintext[i] ^ keystream[i];
  }
  const ephemeralTag = deriveEphemeralTag(sharedSecret);
  const mac = computeNoteMac(sharedSecret, kemCt, ciphertext);
  const commitment = zkNoteCommitment(value, stealthPkHash, assetId, blinding);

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
      kem_ciphertext: Array.from(kemCt),
      ephemeral_tag: ephemeralTag,
      ciphertext: Array.from(ciphertext),
      mac: Array.from(mac),
    },
  };
}

export function sealDecoyNote(): { note: ShieldedNote; encrypted: EncryptedNote } {
  const throwaway = ml_kem768.keygen();
  const dummySpk = zkDeriveSpendPk(randomBytes32());
  return sealShieldedNote(
    {
      display_id: "fort1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqk3k93z",
      spend_pk: Array.from(dummySpk),
      viewing_ek: Array.from(throwaway.publicKey),
    },
    0n,
    NATIVE_FORT_ASSET_ID,
    new Uint8Array()
  );
}

export function tryOpenShieldedNote(
  wallet: WebAuthnPrfWallet,
  expectedCommitment: Uint8Array,
  encrypted: EncryptedNote
): ShieldedNote | null {
  try {
    const kemCt = new Uint8Array(encrypted.kem_ciphertext);
    const ct = new Uint8Array(encrypted.ciphertext);
    const mac = new Uint8Array(encrypted.mac);
    if (ct.length !== FIXED_NOTE_PLAINTEXT_LEN) return null;

    const sharedSecret = ml_kem768.decapsulate(kemCt, wallet.viewing.decapsulationKey);
    const etag = deriveEphemeralTag(sharedSecret);
    if (
      etag[0] !== encrypted.ephemeral_tag[0] ||
      etag[1] !== encrypted.ephemeral_tag[1] ||
      etag[2] !== encrypted.ephemeral_tag[2] ||
      etag[3] !== encrypted.ephemeral_tag[3]
    ) {
      return null;
    }
    if (!bytesEqual(computeNoteMac(sharedSecret, kemCt, ct), mac)) {
      return null;
    }
    const ks = deriveKeystream(sharedSecret, FIXED_NOTE_PLAINTEXT_LEN);
    const pt = new Uint8Array(FIXED_NOTE_PLAINTEXT_LEN);
    for (let i = 0; i < FIXED_NOTE_PLAINTEXT_LEN; i++) pt[i] = ct[i] ^ ks[i];

    const value = decodeU128Le(pt.slice(0, 16));
    const assetId = pt.slice(16, 48);
    const blinding = pt.slice(48, 80);
    const memo = pt.slice(80, 144);
    const spendPk = zkDeriveSpendPk(wallet.spendKey);
    const stealthPkHash = zkDeriveStealthPkHash(spendPk, sharedSecret, blinding);
    const commitment = zkNoteCommitment(value, stealthPkHash, assetId, blinding);
    if (!bytesEqual(commitment, expectedCommitment)) return null;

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
  }
}

export function scanOwnedNotes(
  wallet: WebAuthnPrfWallet,
  records: ShieldedNoteRecord[]
): OwnedShieldedNote[] {
  const owned: OwnedShieldedNote[] = [];
  for (const rec of records) {
    const cm = new Uint8Array(rec.commitment);
    const note = tryOpenShieldedNote(wallet, cm, rec.encrypted_note);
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

export function defaultGenesisHash(chainId: number): Uint8Array {
  return sha3256(concatBytes(GENESIS_DOMAIN, u64le(chainId)));
}

function hashEncryptedNotes(notes: EncryptedNote[]): Uint8Array {
  const chunks: Uint8Array[] = [ENC_NOTES_HASH_DOMAIN, u32le(notes.length)];
  for (const n of notes) {
    const kemCt = new Uint8Array(n.kem_ciphertext);
    const ct = new Uint8Array(n.ciphertext);
    const etag = new Uint8Array(n.ephemeral_tag);
    const mac = new Uint8Array(n.mac);
    const h = sha3256(
      concatBytes(
        ENC_NOTES_HASH_DOMAIN,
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

function computeShieldedPubInputsDigest(args: {
  chainId: number;
  genesisHash: Uint8Array;
  anchorRoot: Uint8Array;
  nullifiers: Uint8Array[];
  outputCommitments: Uint8Array[];
  encryptedNotes: EncryptedNote[];
  attachedValueCommitment: Uint8Array;
  disclosedValue: bigint | null;
  fee: bigint;
  gasLimit: number;
  gasPrice: bigint;
  readSet: StateKey[];
  writeSet: StateKey[];
  callerTag: Uint8Array;
  targetContractBytes: Uint8Array;
  deploySalt: Uint8Array | null;
  payload: Uint8Array;
}): Uint8Array {
  const chunks: Uint8Array[] = [
    PROOF_CHALLENGE_DOMAIN,
    u64le(args.chainId),
    args.genesisHash,
    args.anchorRoot,
    u32le(args.nullifiers.length),
    ...args.nullifiers,
    u32le(args.outputCommitments.length),
    ...args.outputCommitments,
    hashEncryptedNotes(args.encryptedNotes),
    args.attachedValueCommitment,
  ];
  if (args.disclosedValue !== null) {
    chunks.push(new Uint8Array([1]), u128le(args.disclosedValue));
  } else {
    chunks.push(new Uint8Array([0]));
  }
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
  merklePath: NoteMerklePath;
}

function makeDummyInput(wallet: WebAuthnPrfWallet): {
  wasmInput: any;
  nullifier: Uint8Array;
} {
  const ss = randomBytes32();
  const blind = randomBytes32();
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
}

function toWasmRealInput(wallet: WebAuthnPrfWallet, sp: ShieldedSpendArg): any {
  return {
    active: true,
    spend_key_hex: bytesToHex(wallet.spendKey),
    shared_secret_hex: bytesToHex(sp.note.shared_secret),
    value: sp.note.value.toString(),
    blinding_hex: bytesToHex(sp.note.blinding),
    siblings: sp.merklePath.siblings.map(([isRight, sib]) => [
      isRight,
      bytesToHex(new Uint8Array(sib)),
    ]),
  };
}

/**
 * Builds and proves a **real post-quantum Plonky3 KoalaBear + Poseidon2 FRI ZK-STARK private FORT transfer**.
 * Hides sender, recipient, amount, and note positions on-chain with zero `fort1...` address leakage.
 */
export function buildShieldedTransferTx(params: {
  wallet: WebAuthnPrfWallet;
  spends: ShieldedSpendArg[];
  recipient: ShieldedPaymentAddress;
  amount: bigint;
  fee?: bigint;
  anchorRoot: Uint8Array;
  chainId: number;
  genesisHash?: Uint8Array;
  memo?: Uint8Array;
}): ShieldedTxEnvelope {
  const { wallet, spends, recipient, amount, anchorRoot, chainId } = params;
  if (spends.length < 1 || spends.length > 2) {
    throw new Error("Shielded transfer supports 1 or 2 input notes per transaction");
  }
  const fee = params.fee ?? 5_000_000n;
  const totalIn = spends.reduce((acc, s) => acc + s.note.value, 0n);
  if (totalIn < amount + fee) {
    throw new Error("Insufficient shielded FORT balance for amount + fee");
  }
  const change = totalIn - amount - fee;

  const selfPayAddr = getWalletShieldedAddress(wallet);
  const out0 = sealShieldedNote(recipient, amount, NATIVE_FORT_ASSET_ID, params.memo ?? new Uint8Array());
  const out1 =
    change > 0n
      ? sealShieldedNote(selfPayAddr, change, NATIVE_FORT_ASSET_ID, te.encode("change"))
      : sealDecoyNote();

  const in0Wasm = toWasmRealInput(wallet, spends[0]);
  const nf0 = spends[0].note.nullifier;
  let in1Wasm: any;
  let nf1: Uint8Array;
  if (spends.length === 2) {
    in1Wasm = toWasmRealInput(wallet, spends[1]);
    nf1 = spends[1].note.nullifier;
  } else {
    const dummy = makeDummyInput(wallet);
    in1Wasm = dummy.wasmInput;
    nf1 = dummy.nullifier;
  }

  const valBlind = randomBytes32();
  const valCm = zkValueCommitment(0n, valBlind);
  const tagSalt = randomBytes32();
  const zeroContract = new Uint8Array(32);
  const callerTag = zkCallerTag(wallet.spendKey, zeroContract, tagSalt);
  const genesisHash = params.genesisHash ?? defaultGenesisHash(chainId);
  const gasLimit = 200_000;
  const gasPrice = 100n;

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
    readSet: [],
    writeSet: [],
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
    zk_blinding_seed_hex: bytesToHex(randomBytes32()),
  });

  return {
    body: {
      chain_id: chainId,
      gas_limit: gasLimit,
      gas_price: gasPrice,
      read_set: [],
      write_set: [],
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
}

/**
 * Builds and proves a **real PQ FRI ZK-STARK anonymous contract call** (e.g., private `tFRC20`
 * transfer or Forlica contract invocation).
 *
 * Pays gas privately from shielded FORT notes and proves `caller_tag` ownership inside the STARK
 * — exposing **ZERO `fort1...` address or ML-DSA-65 public key on-chain!**
 */
export function buildShieldedContractCallTx(params: {
  wallet: WebAuthnPrfWallet;
  spends: ShieldedSpendArg[];
  contractAddress: string;
  payload: Uint8Array;
  fee?: bigint;
  gasLimit?: number;
  attachedValue?: bigint;
  disclosedValue?: bigint | null;
  scoped?: boolean;
  anchorRoot: Uint8Array;
  chainId: number;
  genesisHash?: Uint8Array;
}): ShieldedTxEnvelope {
  const { wallet, spends, contractAddress, payload, anchorRoot, chainId } = params;
  if (spends.length < 1 || spends.length > 2) {
    throw new Error("Shielded contract call supports 1 or 2 input notes");
  }
  const fee = params.fee ?? 10_000_000n;
  const gasLimit = params.gasLimit ?? 800_000;
  const gasPrice = 100n;
  const attachedValue = params.attachedValue ?? 0n;
  const disclosedValue = params.disclosedValue ?? null;
  const totalIn = spends.reduce((acc, s) => acc + s.note.value, 0n);
  if (totalIn < fee + attachedValue) {
    throw new Error("Insufficient shielded FORT balance for contract call fee + attached value");
  }
  const change = totalIn - fee - attachedValue;

  const selfPayAddr = getWalletShieldedAddress(wallet);
  const out0 =
    change > 0n
      ? sealShieldedNote(selfPayAddr, change, NATIVE_FORT_ASSET_ID, te.encode("call-chg"))
      : sealDecoyNote();
  const out1 = sealDecoyNote();

  const in0Wasm = toWasmRealInput(wallet, spends[0]);
  const nf0 = spends[0].note.nullifier;
  let in1Wasm: any;
  let nf1: Uint8Array;
  if (spends.length === 2) {
    in1Wasm = toWasmRealInput(wallet, spends[1]);
    nf1 = spends[1].note.nullifier;
  } else {
    const dummy = makeDummyInput(wallet);
    in1Wasm = dummy.wasmInput;
    nf1 = dummy.nullifier;
  }

  const contractBytes = decodeFortAddress(contractAddress);
  const tagSalt = params.scoped === false ? randomBytes32() : null;
  const callerTag = zkCallerTag(wallet.spendKey, contractBytes, tagSalt);
  const valBlind = randomBytes32();
  const valCm = zkValueCommitment(attachedValue, valBlind);
  const genesisHash = params.genesisHash ?? defaultGenesisHash(chainId);

  const pubDigest = computeShieldedPubInputsDigest({
    chainId,
    genesisHash,
    anchorRoot,
    nullifiers: [nf0, nf1],
    outputCommitments: [out0.note.commitment, out1.note.commitment],
    encryptedNotes: [out0.encrypted, out1.encrypted],
    attachedValueCommitment: valCm,
    disclosedValue,
    fee,
    gasLimit,
    gasPrice,
    readSet: [],
    writeSet: [],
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
    pub_inputs_digest_hex: bytesToHex(pubDigest),
    zk_blinding_seed_hex: bytesToHex(randomBytes32()),
  });

  return {
    body: {
      chain_id: chainId,
      gas_limit: gasLimit,
      gas_price: gasPrice,
      read_set: [],
      write_set: [],
      kind: {
        Shielded: {
          anchor_root: Array.from(anchorRoot),
          nullifiers: [Array.from(nf0), Array.from(nf1)],
          output_commitments: [Array.from(out0.note.commitment), Array.from(out1.note.commitment)],
          encrypted_notes: [out0.encrypted, out1.encrypted],
          attached_value_commitment: Array.from(valCm),
          disclosed_value: disclosedValue,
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
}

/** Returns the wallet's canonical v0.5.0 KoalaBear + Poseidon2 `ShieldedPaymentAddress` (requires `initFortZk()`). */
export function getWalletShieldedAddress(wallet: WebAuthnPrfWallet): ShieldedPaymentAddress {
  const spk = zkDeriveSpendPk(wallet.spendKey);
  const ek = wallet.viewing.encapsulationKey;
  return {
    display_id: deriveFortAddress(concatBytes(spk, ek)),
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
  return zkCallerTag(wallet.spendKey, decodeFortAddress(contractAddress), ephemeralSalt ?? null);
}
