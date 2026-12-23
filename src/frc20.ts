/**
 * FRC-20 — Fortitude Fungible Token Standard (uint256, FRC-165, Forlica base spec).
 * Uses canonical FIP-4 4-byte SHA3-256 method selectors (`SHA3-256(signature)[0..4]`).
 */

import { encodeFip4String, fip4Selector, frc165InterfaceId } from "./abi.js";
import { concatBytes, derivePublicCallerTag, hexToBytes, u256le, u64le } from "./crypto.js";

const te = new TextEncoder();

export const FRC20_SIGNATURES = [
  "name()",
  "symbol()",
  "decimals()",
  "iconUrl()",
  "totalSupply()",
  "balanceOf(tag32)",
  "transfer(tag32,uint256)",
  "approve(tag32,uint256)",
  "allowance(tag32,tag32)",
  "transferFrom(tag32,tag32,uint256)",
] as const;

/** Canonical FRC-165 interface ID for FRC-20 (`0xb03c3088`). */
export const FRC20_INTERFACE_ID = frc165InterfaceId(FRC20_SIGNATURES);

/**
 * Parses a raw 32-byte FRC-20 holder `tag32` (32-byte `Uint8Array` or 64-char hex string).
 * Strictly rejects `fort1...` Bech32m addresses (`[P1-09]`): call `resolveFrc20RecipientTag(addr, contractAddr)`
 * or `encodeFrc20TransferToAddress(addr, contractAddr, amount)` to convert a public address into its
 * contract-scoped holder tag safely.
 */
export function parseTag32(tag: Uint8Array | string): Uint8Array {
  let bytes: Uint8Array;
  if (typeof tag === "string") {
    const trimmed = tag.trim();
    if (trimmed.toLowerCase().startsWith("fort1")) {
      throw new Error(
        "parseTag32 rejects raw fort1... addresses to prevent wrong-key sends; use resolveFrc20RecipientTag(address, contractAddress) or encodeFrc20TransferToAddress(...)"
      );
    }
    bytes = hexToBytes(trimmed);
  } else {
    bytes = tag;
  }
  if (bytes.length !== 32) throw new Error("FRC-20 tag32 must be exactly 32 bytes");
  return bytes;
}

/**
 * Safely resolves either a public `fort1...` address (deriving its contract-scoped `caller_tag`
 * against `contractAddress`) OR an explicit 64-char hex / 32-byte raw `tag32` (`[P1-09]`).
 */
export function resolveFrc20RecipientTag(
  recipient: Uint8Array | string,
  contractAddress: string
): Uint8Array {
  if (typeof recipient === "string" && recipient.trim().toLowerCase().startsWith("fort1")) {
    return derivePublicCallerTag(recipient.trim(), contractAddress);
  }
  return parseTag32(recipient);
}

/** Encodes `transfer(tag32,uint256)` safely for a public `fort1...` recipient address (`[P1-09]`). */
export function encodeFrc20TransferToAddress(
  toAddress: string,
  contractAddress: string,
  amount: bigint
): Uint8Array {
  const tag = resolveFrc20RecipientTag(toAddress, contractAddress);
  return encodeFrc20Transfer(tag, amount);
}

/** Encodes `init(string,string,u8,string,uint256,tag32)` (`0x012306a7`). */
export function encodeFrc20Init(params: {
  name: string;
  symbol: string;
  decimals: number;
  iconUrl: string;
  initialSupply: bigint;
  initialHolder: Uint8Array | string;
}): Uint8Array {
  if (!Number.isInteger(params.decimals) || params.decimals < 0 || params.decimals > 255) {
    throw new RangeError("FRC-20 decimals must be an integer in 0..=255");
  }
  return concatBytes(
    fip4Selector("init(string,string,u8,string,uint256,tag32)"),
    encodeFip4String(params.name),
    encodeFip4String(params.symbol),
    new Uint8Array([params.decimals]),
    encodeFip4String(params.iconUrl),
    u256le(params.initialSupply),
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
  return concatBytes(fip4Selector("transfer(tag32,uint256)"), parseTag32(toTag), u256le(amount));
}

export function encodeFrc20Approve(spenderTag: Uint8Array | string, amount: bigint): Uint8Array {
  return concatBytes(fip4Selector("approve(tag32,uint256)"), parseTag32(spenderTag), u256le(amount));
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
    fip4Selector("transferFrom(tag32,tag32,uint256)"),
    parseTag32(fromTag),
    parseTag32(toTag),
    u256le(amount)
  );
}

/**
 * Non-standard Testnet-Only Faucet Extension (NOT part of core FRC-20):
 * `configureFaucet(uint256,u64)` (`0x052d988e`).
 */
export function encodeTestnetConfigureFaucet(
  dripAmount: bigint,
  cooldownBlocks: bigint | number
): Uint8Array {
  return concatBytes(
    fip4Selector("configureFaucet(uint256,u64)"),
    u256le(dripAmount),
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
