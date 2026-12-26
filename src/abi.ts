/**
 * FIP-4: Fortitude Deterministic Binary ABI & 4-Byte SHA3-256 Method Selectors.
 *
 * Every contract method selector is 1-for-1 reproducible across Rust, TypeScript, Go, and Python:
 *   selector(signature) = SHA3-256(UTF8(signature))[0..4]
 *
 * Every FRC-165 interface ID is the bitwise XOR of all core method selectors in that interface.
 */

import { bytesToHex, concatBytes, sha3256 } from "./crypto.js";

const te = new TextEncoder();
const td = new TextDecoder();

/**
 * Canonical reserved 4-byte constructor / `init` opcode selector (`0x00000000`, never SHA3-hashed).
 * Enables universal host-level creator/copier enforcement on `init` across all contracts (`Protocol V12`).
 */
export const INIT_SELECTOR: Uint8Array = new Uint8Array([0x00, 0x00, 0x00, 0x00]);

/**
 * Computes the canonical 4-byte FIP-4 method selector:
 * - Special-cased opcode `0x00000000` for `init` / `init(...)` (never SHA3-hashed).
 * - `SHA3-256(sig)[0..4]` for all other methods.
 */
export function fip4Selector(signature: string): Uint8Array {
  if (signature === "init" || signature.startsWith("init(")) {
    return INIT_SELECTOR.slice();
  }
  return sha3256(te.encode(signature)).slice(0, 4);
}

/** Computes the canonical 4-byte FIP-4 selector as `0x`-prefixed lowercase hex. */
export function fip4SelectorHex(signature: string): string {
  return "0x" + bytesToHex(fip4Selector(signature));
}

/** Computes the canonical 4-byte FRC-165 interface ID (XOR of member FIP-4 selectors). */
export function frc165InterfaceId(signatures: readonly string[]): Uint8Array {
  const id = new Uint8Array(4);
  for (const sig of signatures) {
    const sel = fip4Selector(sig);
    for (let i = 0; i < 4; i++) id[i] ^= sel[i];
  }
  return id;
}

export function encodeFip4String(value: string): Uint8Array {
  const bytes = te.encode(value);
  if (bytes.length > 0xffff) throw new Error("FIP-4 string exceeds u16 length");
  const len = new Uint8Array(2);
  new DataView(len.buffer).setUint16(0, bytes.length, true);
  return concatBytes(len, bytes);
}

export function decodeFip4String(bytes: Uint8Array, offset = 0): { value: string; nextOffset: number } {
  if (!Number.isSafeInteger(offset) || offset < 0) {
    throw new Error("FIP-4 string offset must be a non-negative safe integer");
  }
  if (offset + 2 > bytes.length) throw new Error("truncated FIP-4 string length");
  const len = new DataView(bytes.buffer, bytes.byteOffset + offset, 2).getUint16(0, true);
  const start = offset + 2;
  const end = start + len;
  if (end > bytes.length) throw new Error("truncated FIP-4 string body");
  return { value: td.decode(bytes.slice(start, end)), nextOffset: end };
}

export const FRC165_INTERFACE_ID = frc165InterfaceId(["supportsInterface(bytes4)"]);

export function encodeSupportsInterface(interfaceId: Uint8Array): Uint8Array {
  if (interfaceId.length !== 4) throw new Error("FRC-165 interfaceId must be 4 bytes");
  return concatBytes(fip4Selector("supportsInterface(bytes4)"), interfaceId);
}

/** Formats an integer base-unit `bigint` as a decimal string (e.g. 18 decimals for FORT & tFRC20). */
export function formatUnits(raw: bigint, decimals = 18, maxFrac = 6): string {
  if (!Number.isInteger(decimals) || decimals < 0 || decimals > 255) {
    throw new RangeError("decimals must be an integer in 0..=255");
  }
  if (!Number.isInteger(maxFrac) || maxFrac < 0) {
    throw new RangeError("maxFrac must be a non-negative integer");
  }
  const neg = raw < 0n;
  const abs = neg ? -raw : raw;
  const base = 10n ** BigInt(decimals);
  const whole = abs / base;
  const frac = abs % base;
  const wholeStr = whole.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ",");
  const prefix = neg ? "-" : "";
  if (decimals === 0 || frac === 0n) return `${prefix}${wholeStr}`;
  const fracStr = frac
    .toString()
    .padStart(decimals, "0")
    .slice(0, maxFrac)
    .replace(/0+$/, "");
  return fracStr ? `${prefix}${wholeStr}.${fracStr}` : `${prefix}${wholeStr}`;
}

/**
 * Parses a human-readable decimal string (e.g. `"1.5"`) into exact base-unit `bigint`.
 * Strictly rejects commas and ambiguous locale separators (e.g. `"1,5"`) to prevent 10x input errors (`[P1-09]`).
 */
export function parseUnits(input: string, decimals = 18): bigint {
  if (!Number.isInteger(decimals) || decimals < 0 || decimals > 255) {
    throw new RangeError("decimals must be an integer in 0..=255");
  }
  const clean = String(input || "").trim();
  if (clean.includes(",")) {
    throw new Error(
      "Commas are not allowed in amounts (ambiguous decimal/thousands separator); use digits and optional '.' (e.g. 1.5)"
    );
  }
  if (!/^\d+(\.\d+)?$/.test(clean)) {
    throw new Error("Enter a valid positive decimal number using digits and optional '.'");
  }
  const [wholePart, fracPart = ""] = clean.split(".");
  if (fracPart.length > decimals) {
    throw new Error(`At most ${decimals} decimal places allowed`);
  }
  const paddedFrac = fracPart.padEnd(decimals, "0");
  return BigInt(wholePart) * 10n ** BigInt(decimals) + BigInt(paddedFrac || "0");
}
