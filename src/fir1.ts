/**
 * FIR1 — Fortitude Implementation Reference 1 (ERC-20 Equivalent Private Token ABI).
 * Deterministic little-endian binary calldata encoder & return decoder.
 */

import { concatBytes, decodeFortAddress, hexToBytes, u128le, u64le } from "./crypto.js";

const te = new TextEncoder();
const td = new TextDecoder();

function parseTag32(tag: Uint8Array | string): Uint8Array {
  let bytes: Uint8Array;
  if (typeof tag === "string") {
    const trimmed = tag.trim();
    bytes = trimmed.toLowerCase().startsWith("fort1")
      ? decodeFortAddress(trimmed)
      : hexToBytes(trimmed);
  } else {
    bytes = tag;
  }
  if (bytes.length !== 32) throw new Error("FIR1 owner_tag must be exactly 32 bytes");
  return bytes;
}

export function decodeU128Le(bytes: Uint8Array): bigint {
  if (bytes.length !== 16) throw new Error("expected 16-byte u128 LE");
  let v = 0n;
  for (let i = 15; i >= 0; i--) {
    v = (v << 8n) | BigInt(bytes[i]);
  }
  return v;
}

export function encodeFir1Init(params: {
  name: string;
  symbol: string;
  decimals: number;
  initialSupply: bigint;
  holderTag: Uint8Array | string;
  faucetDripAmount: bigint;
  faucetCooldownBlocks: bigint | number;
}): Uint8Array {
  const nameB = te.encode(params.name);
  const symB = te.encode(params.symbol);
  return concatBytes(
    new Uint8Array([0x00, nameB.length]),
    nameB,
    new Uint8Array([symB.length]),
    symB,
    new Uint8Array([params.decimals & 0xff]),
    u128le(params.initialSupply),
    parseTag32(params.holderTag),
    u128le(params.faucetDripAmount),
    u64le(params.faucetCooldownBlocks)
  );
}

export function encodeFir1Metadata(): Uint8Array {
  return new Uint8Array([0x01]);
}

export function encodeFir1BalanceOf(ownerTag: Uint8Array | string): Uint8Array {
  return concatBytes(new Uint8Array([0x02]), parseTag32(ownerTag));
}

export function encodeFir1Transfer(toTag: Uint8Array | string, amount: bigint): Uint8Array {
  return concatBytes(new Uint8Array([0x03]), parseTag32(toTag), u128le(amount));
}

export function encodeFir1Approve(spenderTag: Uint8Array | string, amount: bigint): Uint8Array {
  return concatBytes(new Uint8Array([0x04]), parseTag32(spenderTag), u128le(amount));
}

export function encodeFir1Allowance(
  ownerTag: Uint8Array | string,
  spenderTag: Uint8Array | string
): Uint8Array {
  return concatBytes(new Uint8Array([0x05]), parseTag32(ownerTag), parseTag32(spenderTag));
}

export function encodeFir1TransferFrom(
  fromTag: Uint8Array | string,
  toTag: Uint8Array | string,
  amount: bigint
): Uint8Array {
  return concatBytes(
    new Uint8Array([0x06]),
    parseTag32(fromTag),
    parseTag32(toTag),
    u128le(amount)
  );
}

export function encodeFir1FaucetDrip(toTag: Uint8Array | string): Uint8Array {
  return concatBytes(new Uint8Array([0x07]), parseTag32(toTag));
}

/** Computes the canonical `solid:chain-state/kv` storage key for a FIR1 holder's balance (`b:` || tag). */
export function fir1BalanceStorageKeyHex(ownerTag: Uint8Array | string): string {
  const key = concatBytes(te.encode("b:"), parseTag32(ownerTag));
  return Array.from(key, (b) => b.toString(16).padStart(2, "0")).join("");
}

export interface Fir1Metadata {
  decimals: number;
  totalSupply: bigint;
  name: string;
  symbol: string;
}

export function decodeFir1Metadata(bytes: Uint8Array): Fir1Metadata {
  if (bytes.length < 19) throw new Error("truncated FIR1 metadata response");
  const decimals = bytes[0];
  const totalSupply = decodeU128Le(bytes.slice(1, 17));
  let pos = 17;
  const nameLen = bytes[pos++];
  const name = td.decode(bytes.slice(pos, pos + nameLen));
  pos += nameLen;
  const symLen = bytes[pos++];
  const symbol = td.decode(bytes.slice(pos, pos + symLen));
  return { decimals, totalSupply, name, symbol };
}
