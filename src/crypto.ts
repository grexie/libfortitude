import { sha3_256, shake256 } from "@noble/hashes/sha3";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa";
import { ml_kem768 } from "@noble/post-quantum/ml-kem";
import { getMessage } from "@noble/post-quantum/utils";
import { bech32m } from "@scure/base";

export const FORT_ADDRESS_HRP = "fort";
export const LEGACY_TESTNET_4080_CHAIN_ID = 4080;
export const FINAL_TESTNET_CHAIN_ID = 4314;
export const DEFAULT_CHAIN_ID = 4314;
export const MAINNET_CHAIN_ID = 4134;
export const FORT_DECIMALS = 18;

const te = new TextEncoder();
const ADDR_DOMAIN_SEP = te.encode("fort:addr:v1:");
const CONTRACT_DOMAIN_SEP = te.encode("fort:contract:v1:");
const FORT_SIG_CONTEXT = te.encode("fort:sig:v1");
const SPEND_PK_DOMAIN = te.encode("fort:spend-pk:v1:");
const CALLTAG_SCOPED_DOMAIN = te.encode("fort:calltag:scoped:v1:");
const CALLTAG_EPHEMERAL_DOMAIN = te.encode("fort:calltag:ephem:v1:");
const TX_BODY_V2_DOMAIN = te.encode("fort:tx:body:v2:");
const TX_BODY_V3_DOMAIN = te.encode("fort:tx:body:v3:");

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.startsWith("0x") || hex.startsWith("0X") ? hex.slice(2) : hex;
  if (clean.length % 2 !== 0) throw new Error("invalid hex string length");
  if (!/^[0-9a-fA-F]*$/.test(clean)) throw new Error("invalid hex characters");
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function concatBytes(...chunks: Uint8Array[]): Uint8Array {
  const total = chunks.reduce((acc, c) => acc + c.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.length;
  }
  return out;
}

export function u8le(n: bigint | number): Uint8Array {
  if (typeof n === "number" && !Number.isInteger(n)) throw new Error("u8 out of range");
  const v = typeof n === "bigint" ? n : BigInt(n);
  if (v < 0n || v > 0xffn) throw new Error("u8 out of range");
  return new Uint8Array([Number(v)]);
}

export function decodeU8(bytes: Uint8Array): number {
  if (bytes.length !== 1) throw new Error("expected 1-byte u8");
  return bytes[0];
}

export function i8le(n: bigint | number): Uint8Array {
  if (typeof n === "number" && !Number.isInteger(n)) throw new Error("i8 out of range");
  const v = typeof n === "bigint" ? n : BigInt(n);
  if (v < -128n || v > 127n) throw new Error("i8 out of range");
  return new Uint8Array([Number(v < 0n ? 256n + v : v)]);
}

export function decodeI8(bytes: Uint8Array): number {
  if (bytes.length !== 1) throw new Error("expected 1-byte i8");
  return bytes[0] >= 128 ? bytes[0] - 256 : bytes[0];
}

export function u16le(n: bigint | number): Uint8Array {
  if (typeof n === "number" && !Number.isInteger(n)) throw new Error("u16 out of range");
  const v = typeof n === "bigint" ? n : BigInt(n);
  if (v < 0n || v > 0xffffn) throw new Error("u16 out of range");
  const b = new Uint8Array(2);
  new DataView(b.buffer).setUint16(0, Number(v), true);
  return b;
}

export function decodeU16Le(bytes: Uint8Array): number {
  if (bytes.length !== 2) throw new Error("expected 2-byte u16 LE");
  return new DataView(bytes.buffer, bytes.byteOffset, 2).getUint16(0, true);
}

export function i16le(n: bigint | number): Uint8Array {
  if (typeof n === "number" && !Number.isInteger(n)) throw new Error("i16 out of range");
  const v = typeof n === "bigint" ? n : BigInt(n);
  if (v < -32768n || v > 32767n) throw new Error("i16 out of range");
  const b = new Uint8Array(2);
  new DataView(b.buffer).setInt16(0, Number(v), true);
  return b;
}

export function decodeI16Le(bytes: Uint8Array): number {
  if (bytes.length !== 2) throw new Error("expected 2-byte i16 LE");
  return new DataView(bytes.buffer, bytes.byteOffset, 2).getInt16(0, true);
}

export function u32le(n: bigint | number): Uint8Array {
  if (typeof n === "number" && !Number.isInteger(n)) {
    throw new Error("u32 out of range");
  }
  const v = typeof n === "bigint" ? n : BigInt(n);
  if (v < 0n || v > 0xffffffffn) {
    throw new Error("u32 out of range");
  }
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, Number(v), true);
  return b;
}

export function decodeU32Le(bytes: Uint8Array): number {
  if (bytes.length !== 4) throw new Error("expected 4-byte u32 LE");
  return new DataView(bytes.buffer, bytes.byteOffset, 4).getUint32(0, true);
}

export function i32le(n: bigint | number): Uint8Array {
  if (typeof n === "number" && !Number.isInteger(n)) throw new Error("i32 out of range");
  const v = typeof n === "bigint" ? n : BigInt(n);
  if (v < -0x80000000n || v > 0x7fffffffn) throw new Error("i32 out of range");
  const b = new Uint8Array(4);
  new DataView(b.buffer).setInt32(0, Number(v), true);
  return b;
}

export function decodeI32Le(bytes: Uint8Array): number {
  if (bytes.length !== 4) throw new Error("expected 4-byte i32 LE");
  return new DataView(bytes.buffer, bytes.byteOffset, 4).getInt32(0, true);
}

export function u64le(n: bigint | number): Uint8Array {
  if (typeof n === "number" && (!Number.isSafeInteger(n) || n < 0)) {
    throw new Error("u64 out of range");
  }
  const v = BigInt(n);
  if (v < 0n || v > 0xffffffffffffffffn) {
    throw new Error("u64 out of range");
  }
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, v, true);
  return b;
}

export function decodeU64Le(bytes: Uint8Array): bigint {
  if (bytes.length !== 8) throw new Error("expected 8-byte u64 LE");
  return new DataView(bytes.buffer, bytes.byteOffset, 8).getBigUint64(0, true);
}

export function i64le(n: bigint | number): Uint8Array {
  if (typeof n === "number" && !Number.isSafeInteger(n)) throw new Error("i64 out of range");
  const v = BigInt(n);
  if (v < -(1n << 63n) || v > (1n << 63n) - 1n) throw new Error("i64 out of range");
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigInt64(0, v, true);
  return b;
}

export function decodeI64Le(bytes: Uint8Array): bigint {
  if (bytes.length !== 8) throw new Error("expected 8-byte i64 LE");
  return new DataView(bytes.buffer, bytes.byteOffset, 8).getBigInt64(0, true);
}

export function u128le(n: bigint | number): Uint8Array {
  if (typeof n === "number" && (!Number.isSafeInteger(n) || n < 0)) {
    throw new Error("u128 out of range");
  }
  let v = BigInt(n);
  if (v < 0n || v >= 1n << 128n) throw new Error("u128 out of range");
  const b = new Uint8Array(16);
  for (let i = 0; i < 16; i++) {
    b[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return b;
}

export function decodeU128Le(bytes: Uint8Array): bigint {
  if (bytes.length !== 16) throw new Error("expected 16-byte u128 LE");
  let v = 0n;
  for (let i = 15; i >= 0; i--) {
    v = (v << 8n) | BigInt(bytes[i]);
  }
  return v;
}

export function i128le(n: bigint | number): Uint8Array {
  if (typeof n === "number" && !Number.isSafeInteger(n)) throw new Error("i128 out of range");
  let v = BigInt(n);
  const min = -(1n << 127n);
  const max = (1n << 127n) - 1n;
  if (v < min || v > max) throw new Error("i128 out of range");
  if (v < 0n) v = (1n << 128n) + v;
  return u128le(v);
}

export function decodeI128Le(bytes: Uint8Array): bigint {
  const u = decodeU128Le(bytes);
  return u >= 1n << 127n ? u - (1n << 128n) : u;
}

export function u256le(n: bigint | number): Uint8Array {
  if (typeof n === "number" && (!Number.isSafeInteger(n) || n < 0)) {
    throw new Error("uint256 out of range");
  }
  let v = BigInt(n);
  if (v < 0n || v >= 1n << 256n) throw new Error("uint256 out of range");
  const b = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    b[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return b;
}

export function decodeU256Le(bytes: Uint8Array): bigint {
  if (bytes.length !== 32) throw new Error("expected 32-byte uint256 LE");
  let v = 0n;
  for (let i = 31; i >= 0; i--) {
    v = (v << 8n) | BigInt(bytes[i]);
  }
  return v;
}

export function i256le(n: bigint | number): Uint8Array {
  if (typeof n === "number" && !Number.isSafeInteger(n)) {
    throw new Error("int256 out of range");
  }
  let v = BigInt(n);
  const min = -(1n << 255n);
  const max = (1n << 255n) - 1n;
  if (v < min || v > max) throw new Error("int256 out of range");
  if (v < 0n) v = (1n << 256n) + v;
  return u256le(v);
}

export function decodeI256Le(bytes: Uint8Array): bigint {
  const u = decodeU256Le(bytes);
  return u >= 1n << 255n ? u - (1n << 256n) : u;
}

/**
 * Serializes a JSON object while emitting `bigint` fields as exact unquoted JSON integers
 * (preserves full 18-decimal `u128`/`uint256` precision above `Number.MAX_SAFE_INTEGER`).
 */
export function stringifyJsonWithBigInt(value: unknown): string {
  const nonce = new Uint8Array(12);
  globalThis.crypto.getRandomValues(nonce);
  const sentinel = `__FORT_BIGINT_${bytesToHex(nonce)}__`;
  const raw = JSON.stringify(value, (_k, v) =>
    typeof v === "bigint" ? `${sentinel}${v.toString()}${sentinel}` : v
  );
  if (raw === undefined) {
    throw new TypeError("Value cannot be serialized to JSON");
  }
  return raw.replace(new RegExp(`"${sentinel}(-?\\d+)${sentinel}"`, "g"), "$1");
}

export function sha3256(data: Uint8Array): Uint8Array {
  return sha3_256(data);
}

export function shake256Xof(seed: Uint8Array, dkLen: number): Uint8Array {
  return shake256(seed, { dkLen });
}

/** Derives canonical 32-byte Fortitude address bytes from an ML-DSA public key. */
export function deriveAddressBytes(pubkey: Uint8Array): Uint8Array {
  return sha3_256(concatBytes(ADDR_DOMAIN_SEP, pubkey));
}

const PUB_CALLTAG_DOMAIN_SEP = new TextEncoder().encode("fort:pub-calltag:v1:");

/**
 * Derives the contract-scoped 32-byte `caller_tag` passed to `solid:chain-ctx::caller_tag()`
 * when a public ML-DSA-65 account invokes `contractAddr` (`SHA3-256("fort:pub-calltag:v1:" || sender || contract)`).
 */
export function derivePublicCallerTag(
  sender: Uint8Array | string,
  contract: Uint8Array | string
): Uint8Array {
  const s = typeof sender === "string" ? decodeFortAddress(sender.trim()) : sender;
  const c = typeof contract === "string" ? decodeFortAddress(contract.trim()) : contract;
  return sha3_256(concatBytes(PUB_CALLTAG_DOMAIN_SEP, s, c));
}

/** Encodes a 32-byte address into canonical `fort1...` Bech32m format. */
export function encodeFortAddress(addrBytes: Uint8Array): string {
  if (addrBytes.length !== 32) throw new Error("Fortitude address must be 32 bytes");
  return bech32m.encode(FORT_ADDRESS_HRP, bech32m.toWords(addrBytes));
}

/** Decodes a `fort1...` / `FORT1...` Bech32m or 64-char hex address into 32 raw bytes. */
export function decodeFortAddress(address: string): Uint8Array {
  const trimmed = address.trim();
  const lower = trimmed.toLowerCase();
  if (lower.startsWith(`${FORT_ADDRESS_HRP}1`)) {
    if (trimmed !== lower && trimmed !== trimmed.toUpperCase()) {
      throw new Error("mixed-case Bech32m Fortitude address is invalid");
    }
    const decoded = bech32m.decode(lower as `${string}1${string}`);
    if (decoded.prefix !== FORT_ADDRESS_HRP) {
      throw new Error(`unexpected HRP ${decoded.prefix}`);
    }
    const bytes = new Uint8Array(bech32m.fromWords(decoded.words));
    if (bytes.length !== 32) throw new Error("invalid Fortitude address byte length");
    return bytes;
  }
  const raw = hexToBytes(trimmed);
  if (raw.length !== 32) throw new Error("invalid hex address length");
  return raw;
}

export function deriveFortAddress(pubkey: Uint8Array): string {
  return encodeFortAddress(deriveAddressBytes(pubkey));
}

function parseRaw32(v: Uint8Array | string, label: string): Uint8Array {
  const b = typeof v === "string" ? hexToBytes(v.trim()) : v;
  if (b.length !== 32) throw new Error(`${label} must be 32 bytes (got ${b.length})`);
  return b;
}

/**
 * Deterministically derives the raw 32-byte contract address matching `fort_crypto::Address::derive_contract`:
 * `SHA3-256("fort:contract:v1:" || deployer_tag || deploy_salt || code_hash)`.
 */
export function deriveContractAddressBytes(
  deployerTag: Uint8Array | string,
  deploySalt: Uint8Array | string,
  codeHash: Uint8Array | string
): Uint8Array {
  return sha3_256(
    concatBytes(
      CONTRACT_DOMAIN_SEP,
      parseRaw32(deployerTag, "deployerTag"),
      parseRaw32(deploySalt, "deploySalt"),
      parseRaw32(codeHash, "codeHash")
    )
  );
}

/**
 * Deterministically derives the Bech32m `fort1...` contract address matching `fort_crypto::Address::derive_contract`.
 * Note: `codeHash` is `sha3256(componentBytes)` (for raw `.wasm` component bytes, `sha3256(wasmBytes)`; for `.solid`
 * envelopes, the node unwraps the envelope's inner Wasm component before hashing and returns the exact
 * `deployed_contract` address in `TxReceipt`).
 */
export function deriveContractAddress(
  deployerTag: Uint8Array | string,
  deploySalt: Uint8Array | string,
  codeHash: Uint8Array | string
): string {
  return encodeFortAddress(deriveContractAddressBytes(deployerTag, deploySalt, codeHash));
}

/**
 * @deprecated Legacy SHA3-256 spend public key derivation — INCOMPATIBLE with Protocol V8
 * KoalaBear + Poseidon2 shielded notes (`[LIB-C03]`, `[LIB-08]`).
 * WARNING: Funds sent to a shielded payment address built with `deriveSpendPk()` are
 * permanently UNSPENDABLE on Protocol V8 networks! Use `zkDeriveSpendPk()` /
 * `wallet.shieldedPaymentAddress` / `getWalletShieldedAddress(wallet)` instead.
 */
export function deriveSpendPk(spendKey: Uint8Array): Uint8Array {
  return sha3_256(concatBytes(SPEND_PK_DOMAIN, spendKey));
}

export interface FortKeypair {
  alg: "MlDsa65";
  seed: Uint8Array;
  publicKey: Uint8Array;
  secretKey: Uint8Array;
  address: string;
  addressBytes: Uint8Array;
}

export interface FortKemKeypair {
  seed: Uint8Array;
  encapsulationKey: Uint8Array;
  decapsulationKey: Uint8Array;
}

export function mlDsa65FromSeed(seed32: Uint8Array): FortKeypair {
  if (seed32.length !== 32) throw new Error("ML-DSA-65 seed must be 32 bytes");
  const { publicKey, secretKey } = ml_dsa65.keygen(seed32);
  const addressBytes = deriveAddressBytes(publicKey);
  return {
    alg: "MlDsa65",
    seed: new Uint8Array(seed32),
    publicKey,
    secretKey,
    addressBytes,
    address: encodeFortAddress(addressBytes),
  };
}

export function mlKem768FromSeed(seed64: Uint8Array): FortKemKeypair {
  if (seed64.length !== 64) throw new Error("ML-KEM-768 seed must be 64 bytes");
  const { publicKey, secretKey } = ml_kem768.keygen(seed64);
  return {
    seed: new Uint8Array(seed64),
    encapsulationKey: publicKey,
    decapsulationKey: secretKey,
  };
}

export function signMlDsa65(secretKey: Uint8Array, msg: Uint8Array): Uint8Array {
  // Deterministic FIPS 204 ML-DSA-65 with exact domain-separated context `fort:sig:v1`
  const framed = getMessage(msg, FORT_SIG_CONTEXT);
  return ml_dsa65.internal.sign(secretKey, framed, new Uint8Array(32));
}

export function verifyMlDsa65(publicKey: Uint8Array, msg: Uint8Array, sig: Uint8Array): boolean {
  try {
    const framed = getMessage(msg, FORT_SIG_CONTEXT);
    return ml_dsa65.internal.verify(publicKey, framed, sig);
  } catch {
    return false;
  }
}

/**
 * @deprecated Legacy SHA3-256 caller tag derivation — INCOMPATIBLE with Protocol V8
 * KoalaBear + Poseidon2 STARK-provable contract tags (`[LIB-C03]`, `[LIB-08]`).
 * WARNING: Contract balances or permissions keyed by `deriveCallerTag()` CANNOT be spent
 * or proven with Protocol V8 STARKs! Use `zkCallerTag()` / `wallet.deriveContractTag()` /
 * `getWalletShieldedContractTag()` instead.
 */
export function deriveCallerTag(
  spendKey: Uint8Array,
  contractAddress: string,
  ephemeralSalt?: Uint8Array
): Uint8Array {
  const contractBytes = decodeFortAddress(contractAddress);
  if (ephemeralSalt) {
    return sha3_256(concatBytes(CALLTAG_EPHEMERAL_DOMAIN, spendKey, contractBytes, ephemeralSalt));
  }
  return sha3_256(concatBytes(CALLTAG_SCOPED_DOMAIN, spendKey, contractBytes));
}

export interface StateKey {
  contract: string;
  key: number[];
}

export interface PublicTxBody {
  /** Verified sender `fort1...` address bound into v3 tx signing & lookup ID (`[P1-05]`). */
  sender?: string;
  nonce: number;
  to: string | null;
  value: number | bigint;
  data: number[];
}

export interface TxBody {
  chain_id: number;
  gas_limit: number;
  gas_price: number | bigint;
  read_set: StateKey[];
  write_set: StateKey[];
  kind: { Public: PublicTxBody };
}

export interface TxEnvelope {
  body: TxBody;
  witness: {
    PqSig: {
      sig_alg: "MlDsa65";
      pubkey: number[];
      signature: number[];
    };
  };
}

function encodeStateKeys(keys: StateKey[]): Uint8Array {
  const parts: Uint8Array[] = [u32le(keys.length)];
  for (const k of keys) {
    parts.push(decodeFortAddress(k.contract));
    parts.push(u32le(k.key.length));
    parts.push(new Uint8Array(k.key));
  }
  return concatBytes(...parts);
}

/** Computes canonical binary SHA3-256 hash of a public `TxBody` (bit-for-bit identical to fort-node v0.2.0). */
export function hashPublicTxBody(body: TxBody): Uint8Array {
  const p = body.kind.Public;
  const domain = p.sender ? TX_BODY_V3_DOMAIN : TX_BODY_V2_DOMAIN;
  const parts: Uint8Array[] = [
    domain,
    u64le(body.chain_id),
    u64le(body.gas_limit),
    u128le(body.gas_price),
    encodeStateKeys(body.read_set),
    encodeStateKeys(body.write_set),
    new Uint8Array([2]), // TxKind::Public tag
  ];
  if (p.sender) {
    parts.push(decodeFortAddress(p.sender));
  }
  parts.push(u64le(p.nonce));
  if (p.to) {
    parts.push(new Uint8Array([1]));
    parts.push(decodeFortAddress(p.to));
  } else {
    parts.push(new Uint8Array([0]));
  }
  parts.push(u128le(p.value));
  parts.push(u32le(p.data.length));
  parts.push(new Uint8Array(p.data));
  return sha3_256(concatBytes(...parts));
}

/** Builds and signs a canonical v3 sender-bound ML-DSA-65 `TxEnvelope` ready for `POST /tx`. */
export function signPublicTx(body: TxBody, keypair: FortKeypair): TxEnvelope {
  if (typeof body.gas_price === "number" && (!Number.isSafeInteger(body.gas_price) || body.gas_price < 0)) {
    throw new Error("signPublicTx gas_price must be a non-negative safe integer or bigint");
  }
  if (
    typeof body.kind.Public.value === "number" &&
    (!Number.isSafeInteger(body.kind.Public.value) || body.kind.Public.value < 0)
  ) {
    throw new Error("signPublicTx value must be a non-negative safe integer or bigint");
  }
  if (body.kind.Public.sender !== undefined) {
    const suppliedBytes = decodeFortAddress(body.kind.Public.sender);
    if (bytesToHex(suppliedBytes) !== bytesToHex(keypair.addressBytes)) {
      throw new Error(
        `signPublicTx sender mismatch: body sender ${body.kind.Public.sender} !== keypair address ${keypair.address}`
      );
    }
  }
  const boundBody: TxBody = {
    ...body,
    gas_price: BigInt(body.gas_price),
    kind: {
      Public: {
        ...body.kind.Public,
        sender: keypair.address,
        value: BigInt(body.kind.Public.value),
      },
    },
  };
  const hash = hashPublicTxBody(boundBody);
  const sig = signMlDsa65(keypair.secretKey, hash);
  return {
    body: boundBody,
    witness: {
      PqSig: {
        sig_alg: "MlDsa65",
        pubkey: Array.from(keypair.publicKey),
        signature: Array.from(sig),
      },
    },
  };
}
