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

/** Computes the canonical 4-byte FIP-4 method selector (`SHA3-256(sig)[0..4]`). */
export function fip4Selector(signature: string): Uint8Array {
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
