/**
 * FRC-20 — Fortitude Fungible Token Standard (`v0.9.4` `tag40`-native, uint256, FRC-165, Forlica base spec).
 * Uses canonical FIP-4 4-byte SHA3-256 method selectors (`SHA3-256(signature)[0..4]`).
 */

import { encodeFip4Bytes, encodeFip4String, fip4Selector, frc165InterfaceId } from "./abi.js";
import {
  concatBytes,
  decodeFortAddress,
  DEFAULT_CHAIN_ID,
  derivePublicCallerTag,
  hexToBytes,
  u256le,
  u64le,
} from "./crypto.js";
import {
  deriveTag40,
  parseTag40Input,
  parseTag40Unchecked,
  TAG40_BYTE_LEN,
} from "./tag40.js";

const te = new TextEncoder();

export const FRC20_SIGNATURES = [
  "name()",
  "symbol()",
  "decimals()",
  "iconUrl()",
  "totalSupply()",
  "balanceOf(tag40)",
  "transfer(tag40,uint256)",
  "approve(tag40,uint256)",
  "allowance(tag40,tag40)",
  "transferFrom(tag40,tag40,uint256)",
] as const;

/** Canonical FRC-165 interface ID for `v0.9.4` `tag40`-native FRC-20 (`0x4b0d7034`). */
export const FRC20_INTERFACE_ID = frc165InterfaceId(FRC20_SIGNATURES);

/** Canonical `IFRC20Push` single-tx push transfer extension (`FRC-004`, `0x5c766278`). */
export const FRC20_PUSH_SIGNATURES = ["transferAndCall(address,uint256,bytes)"] as const;
export const FRC20_PUSH_INTERFACE_ID = frc165InterfaceId(FRC20_PUSH_SIGNATURES);

/** Canonical `IFRC20Receiver` push-deposit callback interface (`0xad537fe0`). */
export const FRC20_RECEIVER_SIGNATURES = ["onFRC20Received(bytes40,uint256,bytes)"] as const;
export const FRC20_RECEIVER_INTERFACE_ID = frc165InterfaceId(FRC20_RECEIVER_SIGNATURES);

/** Magic return value (`0x150b7a02`) required from `IFRC20Receiver.onFRC20Received`. */
export const FRC20_RECEIVER_MAGIC = new Uint8Array([0x15, 0x0b, 0x7a, 0x02]);

// Canonical `v0.9.4` `tag40`-native public FRC-165 interface definitions & IDs
export const FRC721_SIGNATURES = [
  "balanceOf(tag40)",
  "ownerOf(uint256)",
  "transferFrom(tag40,tag40,uint256)",
  "approve(tag40,uint256)",
  "getApproved(uint256)",
  "setApprovalForAll(tag40,bool)",
  "isApprovedForAll(tag40,tag40)",
  "tokenURI(uint256)",
] as const;
/** Canonical FRC-165 interface ID for `v0.9.4` `IFRC721` (`0xa5c4de59`). */
export const FRC721_INTERFACE_ID = frc165InterfaceId(FRC721_SIGNATURES);

export const FRC721_PUSH_SIGNATURES = [
  "safeTransferFrom(tag40,tag40,uint256,bytes)",
  "transferAndCall(address,uint256,bytes)",
] as const;
/** Canonical FRC-165 interface ID for `v0.9.4` `IFRC721Push` (`0x58708dd5`). */
export const FRC721_PUSH_INTERFACE_ID = frc165InterfaceId(FRC721_PUSH_SIGNATURES);

export const FRC721_RECEIVER_SIGNATURES = [
  "onFRC721Received(bytes40,bytes40,uint256,bytes)",
] as const;
/** Canonical FRC-165 interface ID for `v0.9.4` `IFRC721Receiver` (`0x1394f8fe`). */
export const FRC721_RECEIVER_INTERFACE_ID = frc165InterfaceId(FRC721_RECEIVER_SIGNATURES);

export const FRC1155_SIGNATURES = [
  "balanceOf(tag40,uint256)",
  "balanceOfBatch(tag40[],uint256[])",
  "setApprovalForAll(tag40,bool)",
  "isApprovedForAll(tag40,tag40)",
  "safeTransferFrom(tag40,tag40,uint256,uint256,bytes)",
  "safeBatchTransferFrom(tag40,tag40,uint256[],uint256[],bytes)",
  "uri(uint256)",
] as const;
/** Canonical FRC-165 interface ID for `v0.9.4` `IFRC1155` (`0x00fa2733`). */
export const FRC1155_INTERFACE_ID = frc165InterfaceId(FRC1155_SIGNATURES);

export const FRC1155_PUSH_SIGNATURES = [
  "transferAndCall(address,uint256,uint256,bytes)",
  "batchTransferAndCall(address,uint256[],uint256[],bytes)",
] as const;
/** Canonical FRC-165 interface ID for `v0.9.4` `IFRC1155Push` (`0xa5459cbf`). */
export const FRC1155_PUSH_INTERFACE_ID = frc165InterfaceId(FRC1155_PUSH_SIGNATURES);

export const FRC1155_RECEIVER_SIGNATURES = [
  "onFRC1155Received(bytes40,bytes40,uint256,uint256,bytes)",
  "onFRC1155BatchReceived(bytes40,bytes40,uint256[],uint256[],bytes)",
] as const;
/** Canonical FRC-165 interface ID for `v0.9.4` `IFRC1155Receiver` (`0xf2b481dc`). */
export const FRC1155_RECEIVER_INTERFACE_ID = frc165InterfaceId(FRC1155_RECEIVER_SIGNATURES);

export const FRC4626_SIGNATURES = [
  "asset()",
  "totalAssets()",
  "convertToShares(uint256)",
  "convertToAssets(uint256)",
  "deposit(uint256,tag40)",
  "mint(uint256,tag40)",
  "withdraw(uint256,bytes40,tag40)",
  "redeem(uint256,bytes40,tag40)",
] as const;
/** Canonical FRC-165 interface ID for `v0.9.4` `IFRC4626` (`0xa9c00f7e`). */
export const FRC4626_INTERFACE_ID = frc165InterfaceId(FRC4626_SIGNATURES);

export const FRC135_ALIAS_REGISTRY_SIGNATURES = [
  "register(bytes,bytes4)",
  "registerFor(bytes,bytes4,u64,bytes,bytes)",
  "registerSponsored(bytes,bytes4,u64,bytes,bytes)",
  "resolve(bytes32)",
  "rotate(bytes32,bytes,bytes4)",
  "revoke(bytes32)",
  "rotateSigned(bytes32,bytes,bytes4,u64,u64,bytes,bytes)",
  "revokeSigned(bytes32,u64,u64,bytes,bytes)",
  "claimCallerTagOwnership(bytes32,u64,u64,bytes,bytes)",
  "pkAuthNonce(bytes32)",
  "callerNonce(bytes32)",
  "getAlias(bytes32)",
  "isActive(bytes32)",
] as const;
/** Canonical FRC-165 interface ID for `IFRC135AliasRegistry` (`0xfcee43e3`). */
export const FRC135_ALIAS_REGISTRY_INTERFACE_ID = frc165InterfaceId(FRC135_ALIAS_REGISTRY_SIGNATURES);

export interface Tag40VerifyContext {
  chainId: bigint | number;
  contractAddress: string | Uint8Array;
}

/**
 * Parses a canonical 40-byte `v0.9.4` FRC-20 holder `tag40` (`ft1...` Base36, 80-char hex, or `Uint8Array(40)`).
 * Strictly rejects `fort1...` Bech32m addresses and raw 32-byte tags.
 * When `verifyCtx` (`{ chainId, contractAddress }`) is supplied, verifies the 8-byte contract+chain checksum.
 */
export function parseTag40(
  tag: Uint8Array | string,
  verifyCtx?: Tag40VerifyContext
): Uint8Array {
  if (verifyCtx) {
    return parseTag40Input(tag, verifyCtx.chainId, verifyCtx.contractAddress);
  }
  return parseTag40Unchecked(tag);
}

/**
 * Parses a legacy raw 32-byte FRC-20 holder `tag32` (32-byte `Uint8Array` or 64-char hex string).
 * Strictly rejects `fort1...` Bech32m addresses (`[P1-09]`, `FRC-003`) and 40-byte `ft1...` tags.
 * For `v0.9.4` contracts, prefer `parseTag40` / `wallet.deriveCallerTag40(tokenAddress, chainId)`.
 */
export function parseTag32(tag: Uint8Array | string): Uint8Array {
  let bytes: Uint8Array;
  if (typeof tag === "string") {
    const trimmed = tag.trim();
    const lower = trimmed.toLowerCase();
    if (lower.startsWith("fort1")) {
      throw new Error(
        "parseTag32 rejects raw fort1... addresses to prevent permanent token burn; pass the recipient's contract-scoped tag derived via wallet.deriveCallerTag40(tokenAddress, chainId)"
      );
    }
    if (lower.startsWith("ft1")) {
      throw new Error("parseTag32 expects a legacy 32-byte tag32, got 40-byte ft1... tag40 (use parseTag40)");
    }
    bytes = hexToBytes(trimmed);
  } else {
    bytes = tag;
  }
  if (bytes.length !== 32) throw new Error("FRC-20 tag32 must be exactly 32 bytes");
  return bytes;
}

function parseContractAddress32(addr: Uint8Array | string): Uint8Array {
  if (addr instanceof Uint8Array) {
    if (addr.length !== 32) {
      throw new Error(`FRC-20 receiver contract address must be exactly 32 bytes (got ${addr.length})`);
    }
    return addr;
  }
  if (typeof addr === "string") {
    const trimmed = addr.trim();
    if (trimmed.toLowerCase().startsWith("ft1")) {
      throw new Error(
        "transferAndCall(address,uint256,bytes) expects a 32-byte receiver contract address (fort1... or 64-char hex), not a 40-byte ft1... tag40"
      );
    }
    return decodeFortAddress(trimmed);
  }
  throw new TypeError("FRC-20 receiver contract address must be a fort1... string, 64-char hex, or Uint8Array(32)");
}

export interface LegacyFrc20RecipientOptions {
  /**
   * Explicit opt-in ONLY for historical pre-V5 public ML-DSA-65 accounts (`TxKind::Public`).
   * MUST remain `false`/omitted on shielded-only networks (`4314`, `4134`) where legacy
   * `fort:pub-calltag:v1:` tags are permanently unspendable (`FRC-003`).
   */
  allowLegacyPublicAccount?: boolean;
  /** Chain ID for `tag40` derivation/verification (defaults to `DEFAULT_CHAIN_ID` when deriving legacy tags). */
  chainId?: bigint | number;
}

/**
 * Resolves an explicit 40-byte `tag40` recipient for `v0.9.4` FRC-20 calls.
 * Rejects `fort1...` addresses by default (`FRC-003`) because deriving legacy `fort:pub-calltag:v1:`
 * permanently burns tokens on shielded-only chains (`4314`/`4134`). Pass
 * `{ allowLegacyPublicAccount: true }` ONLY when targeting a historical pre-V5 public account.
 */
export function resolveFrc20RecipientTag(
  recipient: Uint8Array | string,
  contractAddress: string,
  options?: LegacyFrc20RecipientOptions
): Uint8Array {
  if (typeof recipient === "string" && recipient.trim().toLowerCase().startsWith("fort1")) {
    if (options?.allowLegacyPublicAccount !== true) {
      throw new Error(
        "resolveFrc20RecipientTag rejects fort1... addresses on shielded-only chains (legacy pub-calltag permanently burns tokens; pass the recipient's contract-scoped 40-byte tag40 (ft1...) or explicit { allowLegacyPublicAccount: true } for pre-V5 accounts)"
      );
    }
    const raw32 = derivePublicCallerTag(recipient.trim(), contractAddress);
    return deriveTag40(raw32, options.chainId ?? DEFAULT_CHAIN_ID, contractAddress);
  }
  if (options?.chainId !== undefined) {
    return parseTag40Input(recipient, options.chainId, contractAddress);
  }
  return parseTag40(recipient);
}

/**
 * @deprecated Legacy pre-V5 helper — throws by default on `fort1...` addresses (`FRC-003`) to
 * prevent permanent token burn on shielded-only chains (`4314`/`4134`). Use `encodeFrc20Transfer(tag40, amount)`
 * with the recipient's contract-scoped `tag40` (`ft1...`), or pass `{ allowLegacyPublicAccount: true }` ONLY
 * for historical pre-V5 public accounts.
 */
export function encodeFrc20TransferToAddress(
  toAddress: string,
  contractAddress: string,
  amount: bigint,
  options?: LegacyFrc20RecipientOptions
): Uint8Array {
  const tag = resolveFrc20RecipientTag(toAddress, contractAddress, options);
  return encodeFrc20Transfer(tag, amount);
}

/** Encodes `init(string,string,u8,string,uint256,tag40)` (`0x00000000`, Protocol V12 reserved init opcode). */
export function encodeFrc20Init(params: {
  name: string;
  symbol: string;
  decimals: number;
  iconUrl: string;
  initialSupply: bigint;
  initialHolder: Uint8Array | string;
  chainId?: bigint | number;
  contractAddress?: string | Uint8Array;
}): Uint8Array {
  if (!Number.isInteger(params.decimals) || params.decimals < 0 || params.decimals > 255) {
    throw new RangeError("FRC-20 decimals must be an integer in 0..=255");
  }
  const verifyCtx =
    params.chainId !== undefined && params.contractAddress !== undefined
      ? { chainId: params.chainId, contractAddress: params.contractAddress }
      : undefined;
  return concatBytes(
    fip4Selector("init(string,string,u8,string,uint256,tag40)"),
    encodeFip4String(params.name),
    encodeFip4String(params.symbol),
    new Uint8Array([params.decimals]),
    encodeFip4String(params.iconUrl),
    u256le(params.initialSupply),
    parseTag40(params.initialHolder, verifyCtx)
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

/** Encodes `balanceOf(tag40)` (`0x900a5b6b`). */
export function encodeFrc20BalanceOf(
  ownerTag: Uint8Array | string,
  verifyCtx?: Tag40VerifyContext
): Uint8Array {
  return concatBytes(fip4Selector("balanceOf(tag40)"), parseTag40(ownerTag, verifyCtx));
}

/** Encodes `transfer(tag40,uint256)` (`0x0983a48d`). */
export function encodeFrc20Transfer(
  toTag: Uint8Array | string,
  amount: bigint,
  verifyCtx?: Tag40VerifyContext
): Uint8Array {
  return concatBytes(
    fip4Selector("transfer(tag40,uint256)"),
    parseTag40(toTag, verifyCtx),
    u256le(amount)
  );
}

/** Encodes `approve(tag40,uint256)` (`0x3ae532dd`). */
export function encodeFrc20Approve(
  spenderTag: Uint8Array | string,
  amount: bigint,
  verifyCtx?: Tag40VerifyContext
): Uint8Array {
  return concatBytes(
    fip4Selector("approve(tag40,uint256)"),
    parseTag40(spenderTag, verifyCtx),
    u256le(amount)
  );
}

/** Encodes `allowance(tag40,tag40)` (`0xc6a48dc1`). */
export function encodeFrc20Allowance(
  ownerTag: Uint8Array | string,
  spenderTag: Uint8Array | string,
  verifyCtx?: Tag40VerifyContext
): Uint8Array {
  return concatBytes(
    fip4Selector("allowance(tag40,tag40)"),
    parseTag40(ownerTag, verifyCtx),
    parseTag40(spenderTag, verifyCtx)
  );
}

/** Encodes `transferFrom(tag40,tag40,uint256)` (`0x62bc3bd8`). */
export function encodeFrc20TransferFrom(
  fromTag: Uint8Array | string,
  toTag: Uint8Array | string,
  amount: bigint,
  verifyCtx?: Tag40VerifyContext
): Uint8Array {
  return concatBytes(
    fip4Selector("transferFrom(tag40,tag40,uint256)"),
    parseTag40(fromTag, verifyCtx),
    parseTag40(toTag, verifyCtx),
    u256le(amount)
  );
}

/**
 * Encodes `IFRC20Push.transferAndCall(address,uint256,bytes)` (`0x5c766278`) for atomic EOA push
 * deposits (`FRC-004`). `toContract` is the 32-byte receiver contract `address` (`fort1...`, 64-char hex, or `Uint8Array(32)`).
 */
export function encodeFrc20TransferAndCall(
  toContract: Uint8Array | string,
  amount: bigint,
  data: Uint8Array = new Uint8Array(0)
): Uint8Array {
  return concatBytes(
    fip4Selector("transferAndCall(address,uint256,bytes)"),
    parseContractAddress32(toContract),
    u256le(amount),
    encodeFip4Bytes(data)
  );
}

/**
 * Encodes `IFRC20Receiver.onFRC20Received(bytes40,uint256,bytes)` (`0xad537fe0`).
 * `fromTag40` is passed as unverified `bytes40` (40B `tag40` scoped to the calling token contract).
 */
export function encodeFrc20OnReceived(
  fromTag40: Uint8Array | string,
  amount: bigint,
  data: Uint8Array = new Uint8Array(0)
): Uint8Array {
  return concatBytes(
    fip4Selector("onFRC20Received(bytes40,uint256,bytes)"),
    parseTag40(fromTag40),
    u256le(amount),
    encodeFip4Bytes(data)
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
 * `faucetDrip(tag40)` (`0xa731138a`).
 */
export function encodeTestnetFaucetDrip(
  toTag: Uint8Array | string,
  verifyCtx?: Tag40VerifyContext
): Uint8Array {
  return concatBytes(fip4Selector("faucetDrip(tag40)"), parseTag40(toTag, verifyCtx));
}

/**
 * Computes canonical KV storage key hex for an FRC-20 holder balance (`b:` || raw_tag[32]).
 * Accepts either a 40-byte `tag40` (`ft1...` Base36, 80-char hex, or `Uint8Array(40)` — extracting the
 * 32-byte raw tag prefix stored on-chain) or a raw 32-byte `tag32` (64-char hex or `Uint8Array(32)`).
 * Strictly rejects `fort1...` addresses.
 */
export function frc20BalanceStorageKeyHex(ownerTag: Uint8Array | string): string {
  let raw32: Uint8Array;
  if (ownerTag instanceof Uint8Array) {
    if (ownerTag.length === TAG40_BYTE_LEN) {
      raw32 = ownerTag.subarray(0, 32);
    } else if (ownerTag.length === 32) {
      raw32 = ownerTag;
    } else {
      throw new Error(`FRC-20 owner tag must be 40 bytes (tag40) or 32 bytes (raw tag), got ${ownerTag.length}`);
    }
  } else if (typeof ownerTag === "string") {
    const trimmed = ownerTag.trim();
    const lower = trimmed.toLowerCase();
    if (lower.startsWith("fort1")) {
      throw new Error(
        "frc20BalanceStorageKeyHex rejects raw fort1... addresses; pass a contract-scoped tag40 (ft1...) or 32-byte raw tag"
      );
    }
    if (trimmed.startsWith("ft1") || trimmed.startsWith("FT1")) {
      raw32 = parseTag40Unchecked(trimmed).subarray(0, 32);
    } else {
      const b = hexToBytes(trimmed);
      if (b.length === TAG40_BYTE_LEN) {
        raw32 = b.subarray(0, 32);
      } else if (b.length === 32) {
        raw32 = b;
      } else {
        throw new Error(`FRC-20 owner tag hex must be 40 bytes (tag40) or 32 bytes (raw tag), got ${b.length}`);
      }
    }
  } else {
    throw new TypeError("FRC-20 owner tag must be a Uint8Array or string");
  }
  const key = concatBytes(te.encode("b:"), raw32);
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
