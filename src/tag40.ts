/**
 * Contract-and-chain-bound 40-byte caller tags (`tag40`, `ft1...` Base36).
 *
 * Byte-for-byte parity with Rust `crates/fort-crypto/src/tag40.rs` (`FIP-4` / `FIP-115` / `FIP-116`):
 *
 * ```text
 * tag40 (40 bytes) = raw_tag (32 bytes) || checksum (8 bytes)
 *
 * If raw_tag == [0; 32]:
 *   tag40 = [0; 40]   // canonical zero / null sentinel `tag40(0)` (`ft1` + 62 `'0'`)
 * Else:
 *   checksum = SHA3-256("fort:tag40:v1:" || u64le(chain_id) || contract_addr[32] || raw_tag[32])[0..8]
 * ```
 *
 * Human string format: `"ft1"` + 62-character lowercase Base36 (`0-9a-z`, big-endian 320-bit unsigned
 * integer, left-padded with `'0'`) = 65 characters total.
 */

import {
  concatBytes,
  decodeFortAddress,
  encodeFortAddress,
  hexToBytes,
  sha3256,
  u64le,
} from "./crypto.js";

const te = new TextEncoder();

/** Domain separation prefix for the 8-byte `tag40` contract+chain checksum (`b"fort:tag40:v1:"`). */
export const TAG40_DOMAIN_SEP: Uint8Array = te.encode("fort:tag40:v1:");
/** Human-readable prefix for Base36-encoded `tag40` strings (`ft1` + 62 Base36 chars = 65 chars). */
export const TAG40_PREFIX = "ft1" as const;
/** Fixed width of the Base36 body (`ceil(320 / log2(36)) = 62`). */
export const TAG40_BASE36_LEN = 62;
/** Total canonical string length (`"ft1"` + 62 Base36 digits). */
export const TAG40_STR_LEN = 65;
/** Canonical wire length in bytes (`32B raw_tag || 8B checksum`). */
export const TAG40_BYTE_LEN = 40;
/** Canonical 40-byte zero sentinel `tag40(0)` (`[0; 40]`). */
export const TAG40_ZERO: Uint8Array = new Uint8Array(TAG40_BYTE_LEN);
/** Canonical 65-character Base36 zero sentinel (`"ft1" + "0".repeat(62)`). */
export const TAG40_ZERO_BASE36: string = `${TAG40_PREFIX}${"0".repeat(TAG40_BASE36_LEN)}`;

const MAX_TAG40_UINT320 = 1n << 320n;

export interface DerivedTag40 {
  /** Raw 32-byte KoalaBear Poseidon2 contract-scoped caller tag. */
  raw: Uint8Array;
  /** Canonical 40-byte wire `tag40` (`raw[32] || checksum[8]`). */
  bytes: Uint8Array;
  /** Canonical 65-character lowercase Base36 human string (`ft1...`). */
  base36: string;
}

export interface ParseTag40Options {
  /** When `true`, strictly rejects the canonical zero sentinel `tag40(0)` (`[0; 40]`). */
  nonZero?: boolean;
}

function parseContractAddr32(contractAddr: string | Uint8Array): Uint8Array {
  if (contractAddr instanceof Uint8Array) {
    if (contractAddr.length !== 32) {
      throw new Error(`contractAddr must be exactly 32 bytes (got ${contractAddr.length})`);
    }
    return contractAddr.slice();
  }
  if (typeof contractAddr === "string") {
    const trimmed = contractAddr.trim();
    if (trimmed.toLowerCase().startsWith("ft1")) {
      throw new Error("contractAddr must be a 32-byte fort1... address or 64-char hex, not a tag40");
    }
    return decodeFortAddress(trimmed);
  }
  throw new TypeError("contractAddr must be a fort1... string, 64-char hex string, or 32-byte Uint8Array");
}

function parseRawTag32(rawTag: Uint8Array | string): Uint8Array {
  if (rawTag instanceof Uint8Array) {
    if (rawTag.length !== 32) {
      throw new Error(`rawTag must be exactly 32 bytes (got ${rawTag.length})`);
    }
    return rawTag.slice();
  }
  if (typeof rawTag === "string") {
    const trimmed = rawTag.trim();
    const lower = trimmed.toLowerCase();
    if (lower.startsWith("fort1") || lower.startsWith("ft1")) {
      throw new Error("rawTag must be 32 raw bytes or 64-char hex (not a fort1... address or ft1... tag40)");
    }
    const bytes = hexToBytes(trimmed);
    if (bytes.length !== 32) {
      throw new Error(`rawTag must be exactly 32 bytes (got ${bytes.length})`);
    }
    return bytes;
  }
  throw new TypeError("rawTag must be a 32-byte Uint8Array or 64-char hex string");
}

function isAllZero(bytes: Uint8Array): boolean {
  for (let i = 0; i < bytes.length; i++) {
    if (bytes[i] !== 0) return false;
  }
  return true;
}

/**
 * Computes the 8-byte contract-and-chain-bound NIST FIPS 202 `SHA3-256` checksum for a 32-byte `rawTag`:
 * `SHA3-256("fort:tag40:v1:" || u64le(chainId) || contractAddr[32] || rawTag[32])[0..8]`.
 */
export function tag40Checksum(
  chainId: bigint | number,
  contractAddr: string | Uint8Array,
  rawTag: Uint8Array | string
): Uint8Array {
  const chainBytes = u64le(chainId);
  const contractBytes = parseContractAddr32(contractAddr);
  const rawBytes = parseRawTag32(rawTag);
  const digest = sha3256(concatBytes(TAG40_DOMAIN_SEP, chainBytes, contractBytes, rawBytes));
  return digest.slice(0, 8);
}

/**
 * Derives the canonical 40-byte `tag40` for `(rawTag, chainId, contractAddr)`.
 * Returns `[0; 40]` for the canonical zero sentinel `rawTag == [0; 32]`.
 */
export function deriveTag40(
  rawTag: Uint8Array | string,
  chainId: bigint | number,
  contractAddr: string | Uint8Array
): Uint8Array {
  const rawBytes = parseRawTag32(rawTag);
  // Validate chainId & contractAddr even for the zero sentinel so caller bugs fail fast.
  const chainBytes = u64le(chainId);
  const contractBytes = parseContractAddr32(contractAddr);
  if (isAllZero(rawBytes)) {
    return new Uint8Array(TAG40_BYTE_LEN);
  }
  const digest = sha3256(concatBytes(TAG40_DOMAIN_SEP, chainBytes, contractBytes, rawBytes));
  const out = new Uint8Array(TAG40_BYTE_LEN);
  out.set(rawBytes, 0);
  out.set(digest.subarray(0, 8), 32);
  return out;
}

/**
 * Encodes a 40-byte `tag40` into its canonical 65-character `"ft1" + 62-char lowercase Base36` form.
 */
export function encodeTag40Base36(tag40: Uint8Array): string {
  if (!(tag40 instanceof Uint8Array) || tag40.length !== TAG40_BYTE_LEN) {
    throw new Error(`tag40 must be exactly ${TAG40_BYTE_LEN} bytes (got ${tag40?.length ?? "invalid"})`);
  }
  let val = 0n;
  for (let i = 0; i < TAG40_BYTE_LEN; i++) {
    val = (val << 8n) | BigInt(tag40[i]);
  }
  const body = val.toString(36).padStart(TAG40_BASE36_LEN, "0");
  return `${TAG40_PREFIX}${body}`;
}

/**
 * Decodes a `"ft1" + 62-char Base36` string into raw 40 bytes without checking contract binding.
 * Accepts `"ft1"` or `"FT1"` prefix and case-insensitive ASCII Base36 digits.
 * Strictly rejects wrong prefix, wrong length, non-Base36 characters, and values `>= 2^320`.
 */
export function decodeTag40Base36Unchecked(s: string): Uint8Array {
  if (typeof s !== "string") {
    throw new TypeError("tag40 Base36 value must be a string");
  }
  const trimmed = s.trim();
  let body: string;
  if (trimmed.startsWith(TAG40_PREFIX)) {
    body = trimmed.slice(TAG40_PREFIX.length);
  } else if (trimmed.startsWith("FT1")) {
    body = trimmed.slice(3);
  } else {
    throw new Error(`tag40 must start with '${TAG40_PREFIX}' prefix`);
  }
  if (body.length !== TAG40_BASE36_LEN) {
    throw new Error(
      `tag40 must be ${TAG40_STR_LEN} characters ('${TAG40_PREFIX}' + ${TAG40_BASE36_LEN} base36 chars), got ${trimmed.length}`
    );
  }
  let val = 0n;
  for (let i = 0; i < body.length; i++) {
    const ch = body.charCodeAt(i);
    let digit: number;
    if (ch >= 0x30 && ch <= 0x39) {
      digit = ch - 0x30;
    } else if (ch >= 0x61 && ch <= 0x7a) {
      digit = ch - 0x61 + 10;
    } else if (ch >= 0x41 && ch <= 0x5a) {
      digit = ch - 0x41 + 10;
    } else {
      throw new Error(`invalid base36 character '${body[i]}' in tag40`);
    }
    val = val * 36n + BigInt(digit);
  }
  if (val >= MAX_TAG40_UINT320) {
    throw new Error("tag40 base36 value overflows 40 bytes (320 bits)");
  }
  const out = new Uint8Array(TAG40_BYTE_LEN);
  for (let i = TAG40_BYTE_LEN - 1; i >= 0; i--) {
    out[i] = Number(val & 0xffn);
    val >>= 8n;
  }
  return out;
}

/**
 * Parses a 40-byte `tag40` (`ft1...` / `FT1...` Base36, 80-char hex with optional `0x`, or `Uint8Array(40)`)
 * WITHOUT verifying contract/chain checksum binding. Rejects `fort1...` addresses and non-40-byte inputs.
 */
export function parseTag40Unchecked(input: Uint8Array | string): Uint8Array {
  if (input instanceof Uint8Array) {
    if (input.length !== TAG40_BYTE_LEN) {
      throw new Error(`tag40 must be exactly ${TAG40_BYTE_LEN} bytes (got ${input.length})`);
    }
    return input.slice();
  }
  if (typeof input === "string") {
    const trimmed = input.trim();
    const lower = trimmed.toLowerCase();
    if (lower.startsWith("fort1")) {
      throw new Error(
        "tag40 rejects raw fort1... addresses; pass a 40-byte contract+chain-bound tag40 (ft1... Base36, 80-char hex, or Uint8Array(40))"
      );
    }
    if (trimmed.startsWith(TAG40_PREFIX) || trimmed.startsWith("FT1")) {
      return decodeTag40Base36Unchecked(trimmed);
    }
    if (lower.startsWith(TAG40_PREFIX)) {
      throw new Error(`tag40 must start with '${TAG40_PREFIX}' or 'FT1' prefix`);
    }
    const bytes = hexToBytes(trimmed);
    if (bytes.length !== TAG40_BYTE_LEN) {
      throw new Error(
        `tag40 must be exactly ${TAG40_BYTE_LEN} bytes (80 hex chars or ${TAG40_STR_LEN}-char ${TAG40_PREFIX}... Base36), got ${bytes.length} bytes`
      );
    }
    return bytes;
  }
  throw new TypeError("tag40 must be a 40-byte Uint8Array, ft1... Base36 string, or 80-char hex string");
}

/**
 * Verifies that `tag40` is either the canonical zero sentinel `[0; 40]` or carries the valid
 * 8-byte checksum for `(chainId, contractAddr)`.
 * Rejects malformed zero tags (`[0; 32] || nonzero_checksum`) as well as any contract/chain mismatch.
 */
export function verifyTag40(
  tag40: Uint8Array | string,
  chainId: bigint | number,
  contractAddr: string | Uint8Array
): boolean {
  const chainBytes = u64le(chainId);
  const contractBytes = parseContractAddr32(contractAddr);
  let bytes: Uint8Array;
  try {
    bytes = parseTag40Unchecked(tag40);
  } catch {
    return false;
  }
  const raw = bytes.subarray(0, 32);
  const cksum = bytes.subarray(32, 40);
  if (isAllZero(raw)) {
    return isAllZero(cksum);
  }
  const expected = sha3256(concatBytes(TAG40_DOMAIN_SEP, chainBytes, contractBytes, raw));
  let diff = 0;
  for (let i = 0; i < 8; i++) {
    diff |= cksum[i] ^ expected[i];
  }
  return diff === 0;
}

/** Strictly verifies a non-zero `tag40` for `(chainId, contractAddr)`. */
export function verifyTag40NonZero(
  tag40: Uint8Array | string,
  chainId: bigint | number,
  contractAddr: string | Uint8Array
): boolean {
  const chainBytes = u64le(chainId);
  const contractBytes = parseContractAddr32(contractAddr);
  let bytes: Uint8Array;
  try {
    bytes = parseTag40Unchecked(tag40);
  } catch {
    return false;
  }
  const raw = bytes.subarray(0, 32);
  if (isAllZero(raw)) {
    return false;
  }
  const expected = sha3256(concatBytes(TAG40_DOMAIN_SEP, chainBytes, contractBytes, raw));
  let diff = 0;
  for (let i = 0; i < 8; i++) {
    diff |= bytes[32 + i] ^ expected[i];
  }
  return diff === 0;
}

/**
 * Decodes a `"ft1..."` Base36 `tag40` and verifies its 8-byte checksum against `(chainId, contractAddr)`.
 */
export function decodeTag40Base36(
  s: string,
  chainId: bigint | number,
  contractAddr: string | Uint8Array
): Uint8Array {
  const contractBytes = parseContractAddr32(contractAddr);
  const bytes = decodeTag40Base36Unchecked(s);
  if (!verifyTag40(bytes, chainId, contractBytes)) {
    throw new Error(
      `tag40 checksum mismatch: this tag is not designated for contract ${encodeFortAddress(contractBytes)} on chain ${BigInt(chainId)}`
    );
  }
  return bytes;
}

/** Convenience helper: derives `tag40` from a 32-byte `rawTag` and formats it as `"ft1..."` Base36. */
export function formatTag40(
  rawTag: Uint8Array | string,
  chainId: bigint | number,
  contractAddr: string | Uint8Array
): string {
  return encodeTag40Base36(deriveTag40(rawTag, chainId, contractAddr));
}

/**
 * Parses a user/SDK `tag40` input (`ft1...` Base36, 80-char hex with optional `0x`, or `Uint8Array(40)`)
 * and strictly verifies its 8-byte contract+chain checksum against `(chainId, contractAddr)`.
 */
export function parseTag40Input(
  input: Uint8Array | string,
  chainId: bigint | number,
  contractAddr: string | Uint8Array,
  options?: ParseTag40Options
): Uint8Array {
  const contractBytes = parseContractAddr32(contractAddr);
  const bytes = parseTag40Unchecked(input);
  if (!verifyTag40(bytes, chainId, contractBytes)) {
    throw new Error(
      `tag40 checksum mismatch: this tag is not designated for contract ${encodeFortAddress(contractBytes)} on chain ${BigInt(chainId)}`
    );
  }
  if (options?.nonZero && isAllZero(bytes)) {
    throw new Error("tag40 must be non-zero");
  }
  return bytes;
}
