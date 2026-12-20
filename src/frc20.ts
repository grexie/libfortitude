/**
 * FRC-20 — Fortitude Fungible Token Standard (+ FRC-165 + Separate Testnet Faucet Extension).
 * Uses canonical FIP-4 4-byte SHA3-256 method selectors (`SHA3-256(signature)[0..4]`).
 */

import { encodeFip4String, fip4Selector, frc165InterfaceId } from "./abi.js";
import { concatBytes, decodeFortAddress, hexToBytes, u128le, u64le } from "./crypto.js";

const te = new TextEncoder();

export const FRC20_SIGNATURES = [
  "name()",
  "symbol()",
  "decimals()",
  "iconUrl()",
  "totalSupply()",
  "balanceOf(tag32)",
  "transfer(tag32,u128)",
  "approve(tag32,u128)",
  "allowance(tag32,tag32)",
  "transferFrom(tag32,tag32,u128)",
] as const;

/** Canonical FRC-165 interface ID for FRC-20 (`0x786fdb69`). */
export const FRC20_INTERFACE_ID = frc165InterfaceId(FRC20_SIGNATURES);

export function parseTag32(tag: Uint8Array | string): Uint8Array {
  let bytes: Uint8Array;
  if (typeof tag === "string") {
    const trimmed = tag.trim();
    bytes = trimmed.toLowerCase().startsWith("fort1")
      ? decodeFortAddress(trimmed)
      : hexToBytes(trimmed);
  } else {
    bytes = tag;
  }
  if (bytes.length !== 32) throw new Error("FRC-20 tag32 must be exactly 32 bytes");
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

/** Encodes `init(string,string,u8,string,u128,tag32)` (`0x889e6831`). */
export function encodeFrc20Init(params: {
  name: string;
  symbol: string;
  decimals: number;
  iconUrl: string;
  initialSupply: bigint;
  initialHolder: Uint8Array | string;
}): Uint8Array {
  return concatBytes(
    fip4Selector("init(string,string,u8,string,u128,tag32)"),
    encodeFip4String(params.name),
    encodeFip4String(params.symbol),
    new Uint8Array([params.decimals & 0xff]),
    encodeFip4String(params.iconUrl),
    u128le(params.initialSupply),
    parseTag32(params.initialHolder)
  );
}

export function encodeFrc20Name(): Uint8Array {
  return fip4Selector("name()");
}

export function encodeFrc20Symbol(): Uint8Array {
  return fip4Selector("symbol()");
}

export function encodeFrc20Decimals(): Uint8Array {
  return fip4Selector("decimals()");
}

export function encodeFrc20IconUrl(): Uint8Array {
  return fip4Selector("iconUrl()");
}

export function encodeFrc20TotalSupply(): Uint8Array {
  return fip4Selector("totalSupply()");
}

export function encodeFrc20BalanceOf(ownerTag: Uint8Array | string): Uint8Array {
  return concatBytes(fip4Selector("balanceOf(tag32)"), parseTag32(ownerTag));
}

export function encodeFrc20Transfer(toTag: Uint8Array | string, amount: bigint): Uint8Array {
  return concatBytes(fip4Selector("transfer(tag32,u128)"), parseTag32(toTag), u128le(amount));
}

export function encodeFrc20Approve(spenderTag: Uint8Array | string, amount: bigint): Uint8Array {
  return concatBytes(fip4Selector("approve(tag32,u128)"), parseTag32(spenderTag), u128le(amount));
}

export function encodeFrc20Allowance(
  ownerTag: Uint8Array | string,
  spenderTag: Uint8Array | string
): Uint8Array {
  return concatBytes(
    fip4Selector("allowance(tag32,tag32)"),
    parseTag32(ownerTag),
    parseTag32(spenderTag)
  );
}

export function encodeFrc20TransferFrom(
  fromTag: Uint8Array | string,
  toTag: Uint8Array | string,
  amount: bigint
): Uint8Array {
  return concatBytes(
    fip4Selector("transferFrom(tag32,tag32,u128)"),
    parseTag32(fromTag),
    parseTag32(toTag),
    u128le(amount)
  );
}

/**
 * Non-standard Testnet-Only Faucet Extension (NOT part of core FRC-20):
 * `configureFaucet(u128,u64)` (`0xd434e8e8`).
 */
export function encodeTestnetConfigureFaucet(
  dripAmount: bigint,
  cooldownBlocks: bigint | number
): Uint8Array {
  return concatBytes(
    fip4Selector("configureFaucet(u128,u64)"),
    u128le(dripAmount),
    u64le(cooldownBlocks)
  );
}

/**
 * Non-standard Testnet-Only Faucet Extension (NOT part of core FRC-20):
 * `faucetDrip(tag32)` (`0x786bbb90`).
 */
export function encodeTestnetFaucetDrip(toTag: Uint8Array | string): Uint8Array {
  return concatBytes(fip4Selector("faucetDrip(tag32)"), parseTag32(toTag));
}

/** Computes canonical KV storage key hex for an FRC-20 holder balance (`b:` || tag32). */
export function frc20BalanceStorageKeyHex(ownerTag: Uint8Array | string): string {
  const key = concatBytes(te.encode("b:"), parseTag32(ownerTag));
  return Array.from(key, (b) => b.toString(16).padStart(2, "0")).join("");
}

/** Computes canonical KV storage key hex for a UTF-8 metadata key (`m:name`, `m:sym`, `m:dec`, `m:icon`, `m:supply`). */
export function frc20MetaStorageKeyHex(key: "m:name" | "m:sym" | "m:dec" | "m:icon" | "m:supply"): string {
  return Array.from(te.encode(key), (b) => b.toString(16).padStart(2, "0")).join("");
}

export interface Frc20Metadata {
  name: string;
  symbol: string;
  decimals: number;
  iconUrl: string;
  totalSupply: bigint;
}
