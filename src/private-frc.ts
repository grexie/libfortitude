/**
 * Fortitude `v0.5.3` Private Shielded ZK FRC Suite (`FIP-114` Level 2 — Protocol V9):
 *   - `FRC-34`:   Fully Shielded-Map Fungible Token Standard (isolated KV map, zero wallet addresses)
 *   - `FRC-734`:  Private Non-Fungible Token (NFT) Standard (URI-bound, monotonic totalMinted/totalBurned)
 *   - `FRC-3455`: Private Multi-Token Batch Integer Standard (atomic multi-class batches, mint nullifiers)
 *   - `FRC-2634`: Private Gasless Permit Interface (domainSeparator, ownerCommit, spendCommit, private deadline)
 *   - `FRC-4634`: Private Tokenized Vault Interface (asymmetric virtual offsets, attested deposits/yield, claimable redemptions)
 *
 * Every cryptographic hash, commitment, nullifier, Merkle path, and FRI ZK-STARK proof is
 * executed via the Rust `fort_zk.wasm` KoalaBear + Poseidon2-16 engine with zero JS drift.
 */

import { encodeFip4Bytes, encodeFip4String, fip4Selector, frc165InterfaceId } from "./abi.js";
import { bytesToHex, concatBytes, decodeFortAddress, hexToBytes, u128le, u32le, u64le } from "./crypto.js";
import {
  Fip114L2ProveResult,
  isCanonicalKoalaSpendPk,
  SHIELDED_TREE_DEPTH,
  zkEmptySubtreeHashes,
  zkPoseidon2Compress,
  zkPoseidon2HashBytes,
  zkPoseidon2Sponge,
  zkProveFip114L2,
  zkU128ToLimbs5Pad8,
} from "./shielded.js";

// ================================================================================================
// Canonical KoalaBear Domain Separators (EXACT match with `crates/fort-zk/src/koala/hash.rs`!)
// ================================================================================================

export const DOM_SPEND_PK = 0x4654_0101;
export const DOM_TAG_CTX = 0x4654_0106;
export const DOM_CALLER_TAG = 0x4654_0107;
export const DOM_FRC34_OWNER = 0x4654_3401;
export const DOM_FRC34_MAP = 0x4654_3402;
export const DOM_FRC34_ENTRY = 0x4654_3403;
export const DOM_FRC34_NF = 0x4654_3404;
export const DOM_FRC34_KV = 0x4654_3405;
export const DOM_FRC34_CTX = 0x4654_3406;
export const DOM_FRC34_MINT_NF = 0x4654_3407;
export const DOM_FRC34_KV_INIT = 0x4654_3408;
export const DOM_FRC734_NFT = 0x4654_3701;
export const DOM_FRC734_NF = 0x4654_3702;
export const DOM_FRC3455_ENTRY = 0x4654_3501;
export const DOM_FRC3455_NF = 0x4654_3502;
export const DOM_FRC3455_MINT_NF = 0x4654_3503;
export const DOM_FRC2634_SPENDER = 0x4654_2601;
export const DOM_FRC2634_PERMIT = 0x4654_2602;
export const DOM_FRC2634_NF = 0x4654_2603;
export const DOM_FRC2634_CONSUME_NF = 0x4654_2604;
export const DOM_FRC2634_SPEND = 0x4654_2605;
export const DOM_FRC2634_SCOPED_SCOPE = 0x4654_2606;
export const DOM_FRC2634_SCOPED_NF = 0x4654_2607;
export const DOM_FRC2634_SCOPED_DIGEST = 0x4654_2608;
export const DOM_FRC4634_SHARE = 0x4654_4601;
export const DOM_FRC4634_NF = 0x4654_4602;
export const DOM_FRC4634_DEPOSIT_NF = 0x4654_4603;
export const DOM_FRC4634_YIELD_NF = 0x4654_4604;
export const DOM_FRC4634_CLAIM = 0x4654_4605;
export const DOM_FRC4634_CLAIM_NF = 0x4654_4606;

/** Exact consensus `MAX_L2_PROOF_BYTES` from `crates/fort-zk/src/koala/l2.rs` (`256 KiB`). */
export const MAX_L2_STARK_PROOF_BYTES = 262_144;

// ================================================================================================
// Canonical FIP-4 Signatures & FRC-165 Interface IDs (Hardened v0.5.3 ABIs)
// ================================================================================================

export const FRC34_SIGNATURES = [
  "name()",
  "symbol()",
  "decimals()",
  "iconUrl()",
  "domainSeparator()",
  "totalSupply()",
  "maxSupply()",
  "minterCommitment()",
  "merkleRoot()",
  "nextLeafIndex()",
  "isValidRoot(bytes32)",
  "isNullified(bytes32)",
  "kvMerkleRoot()",
  "kvNextLeafIndex()",
  "isValidKvRoot(bytes32)",
  "isKvNullified(bytes32)",
  "shieldedMint(bytes32,uint128,bytes32,bytes32,bytes32,bytes32,bytes32,bytes,bytes)",
  "shieldedTransfer(bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes,bytes)",
  "shieldedBurn(bytes32,bytes32,bytes32,bytes32,bytes32,uint128,bytes32,bytes,bytes)",
  "shieldedMapCreate(bytes32,bytes32,bytes32,bytes32,bytes,bytes)",
  "shieldedMapUpdate(bytes32,bytes32,bytes32,bytes32,bytes32,bytes,bytes)",
] as const;

export const FRC734_SIGNATURES = [
  "name()",
  "symbol()",
  "iconUrl()",
  "domainSeparator()",
  "totalMinted()",
  "totalBurned()",
  "minterCommitment()",
  "merkleRoot()",
  "nextLeafIndex()",
  "isValidRoot(bytes32)",
  "isNullified(bytes32)",
  "isTokenMinted(bytes32)",
  "tokenURI(bytes32)",
  "shieldedMintNFT(bytes32,bytes32,bytes32,bytes32,string,bytes32,bytes,bytes)",
  "shieldedTransferNFT(bytes32,bytes32,bytes32,bytes32,bytes32,bytes,bytes)",
  "shieldedBurnNFT(bytes32,bytes32,bytes32,bytes32,bytes)",
] as const;

export const FRC3455_SIGNATURES = [
  "name()",
  "symbol()",
  "iconUrl()",
  "domainSeparator()",
  "minterCommitment()",
  "totalSupplyOf(bytes32)",
  "uri(bytes32)",
  "merkleRoot()",
  "nextLeafIndex()",
  "isValidRoot(bytes32)",
  "isNullified(bytes32)",
  "shieldedMintClass(bytes32,bytes32,bytes32,bytes32,uint128,string,bytes32,bytes32,bytes32,bytes,bytes)",
  "shieldedTransferSingle(bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes,bytes)",
  "shieldedTransferBatch2(bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes,bytes)",
  "shieldedBurnClass(bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,uint128,bytes32,bytes,bytes)",
] as const;

export const FRC2634_SIGNATURES = [
  "domainSeparator()",
  "merkleRoot()",
  "nextLeafIndex()",
  "isValidRoot(bytes32)",
  "isNullified(bytes32)",
  "permitDeadline(bytes32)",
  "totalPermitsConsumed()",
  "shieldedPermit(bytes32,bytes32,bytes32,bytes32,u64,bytes32,bytes,bytes)",
  "shieldedConsumePermit(bytes32,bytes32,bytes32,bytes32,u64,bytes32,bytes,bytes)",
] as const;

export const FRC2634_REVOCABLE_SIGNATURES = [
  "totalPermitsRevoked()",
  "shieldedRevokePermit(bytes32,bytes32,bytes32,bytes32,bytes)",
] as const;

/**
 * Canonical `IFRC2634ScopedPermit` extension signatures (`v0.9.4`, `FRC-001`, `PRIVACY-002`):
 * `consumeScopedPermitAndCall` takes `(bytes32 tokenOwnerTag, address spender, ...)` (selector `0xc6d5e2bd`),
 * matching `IFRC2634ScopedPermit.for`, `ScopedPermitFRC20.for`, and `WFORT.for`.
 */
export const FRC2634_SCOPED_PERMIT_SIGNATURES = [
  "domainSeparator()",
  "genesisHash()",
  "isPermitNullified(bytes32)",
  "consumeScopedPermitAndCall(bytes32,address,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,uint128,uint128,u64,bytes,bytes)",
] as const;

export const FRC4634_SIGNATURES = [
  "name()",
  "symbol()",
  "decimals()",
  "iconUrl()",
  "domainSeparator()",
  "asset()",
  "totalAssets()",
  "totalShares()",
  "virtualSharesOffset()",
  "virtualAssetsOffset()",
  "stewardCommitment()",
  "convertToShares(uint256)",
  "convertToAssets(uint256)",
  "merkleRoot()",
  "nextLeafIndex()",
  "isValidRoot(bytes32)",
  "isNullified(bytes32)",
  "redeemClaimAssets(bytes32)",
  "shieldedDeposit(bytes32,bytes32,bytes32,uint128,uint128,uint128,bytes32,bytes32,bytes32,bytes,bytes)",
  "shieldedTransferShares(bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes,bytes)",
  "shieldedRedeem(bytes32,bytes32,bytes32,bytes32,bytes32,uint128,uint128,bytes32,bytes32,bytes,bytes)",
  "shieldedClaimRedemption(bytes32,bytes32,bytes32,bytes32,bytes32,bytes,bytes)",
  "shieldedAccrueYield(bytes32,bytes32,bytes32,uint128,bytes32,bytes)",
] as const;

export const FRC34_INTERFACE_ID = frc165InterfaceId(FRC34_SIGNATURES);
export const FRC734_INTERFACE_ID = frc165InterfaceId(FRC734_SIGNATURES);
export const FRC3455_INTERFACE_ID = frc165InterfaceId(FRC3455_SIGNATURES);
export const FRC2634_INTERFACE_ID = frc165InterfaceId(FRC2634_SIGNATURES);
/** Canonical FRC-165 interface ID for `IFRC2634Revocable` (`Adv FRC-010`). */
export const FRC2634_REVOCABLE_INTERFACE_ID = frc165InterfaceId(FRC2634_REVOCABLE_SIGNATURES);
/** Canonical FRC-165 interface ID for `IFRC2634ScopedPermit` (`0x3d5937a6`, `v0.9.4`, `FRC-001`, `PRIVACY-002`). */
export const FRC2634_SCOPED_PERMIT_INTERFACE_ID = frc165InterfaceId(FRC2634_SCOPED_PERMIT_SIGNATURES);
export const FRC4634_INTERFACE_ID = frc165InterfaceId(FRC4634_SIGNATURES);

// ================================================================================================
// Strict Validation & Binary Encoding Helpers
// ================================================================================================

const MAX_U128 = (1n << 128n) - 1n;
const MAX_U64 = (1n << 64n) - 1n;

function assertU8(v: number, label: string): number {
  if (!Number.isInteger(v) || v < 0 || v > 255) {
    throw new RangeError(`${label} must be an integer in 0..=255 (got ${v})`);
  }
  return v;
}

function assertPositiveU64(v: bigint | number, label: string): bigint {
  if (typeof v === "number") {
    if (!Number.isSafeInteger(v) || v <= 0) {
      throw new RangeError(`${label} must be a positive safe integer (got ${v})`);
    }
    return BigInt(v);
  }
  if (v <= 0n || v > MAX_U64) {
    throw new RangeError(`${label} must be in 1..=2^64-1`);
  }
  return v;
}

function assertU64(v: bigint | number, label: string): bigint {
  if (typeof v === "number") {
    if (!Number.isSafeInteger(v) || v < 0) {
      throw new RangeError(`${label} must be a non-negative safe integer (got ${v})`);
    }
    return BigInt(v);
  }
  if (v < 0n || v > MAX_U64) {
    throw new RangeError(`${label} must be in 0..=2^64-1`);
  }
  return v;
}

function assertU128(v: bigint, label: string): bigint {
  if (v < 0n || v > MAX_U128) {
    throw new RangeError(`${label} must be in 0..=2^128-1`);
  }
  return v;
}

/** Parses and defensively clones a 32-byte value so caller zeroization can never alias internal buffers. */
function parseBytes32(v: Uint8Array | string, label = "bytes32"): Uint8Array {
  const b = typeof v === "string" ? hexToBytes(v) : v.slice();
  if (b.length !== 32) {
    throw new Error(`${label} must be exactly 32 bytes (got ${b.length})`);
  }
  return b;
}

function parseCanonicalDigest(v: Uint8Array | string, label = "digest"): Uint8Array {
  const b = parseBytes32(v, label);
  if (!isCanonicalKoalaSpendPk(b)) {
    throw new Error(`${label} is not a canonical KoalaBear 8x31-bit digest (hash arbitrary bytes via zkPoseidon2HashBytes first)`);
  }
  return b;
}

// `encodeFip4Bytes` is imported from `./abi.js`.

/**
 * Encodes the trailing `zkProof` parameter on `FIP-114` Level 2 `external shielded` functions
 * using the canonical 4-byte `u32 LE` length prefix (`<= 262,144 B`).
 */
export function encodeL2Proof(proof: Uint8Array): Uint8Array {
  if (proof.length === 0 || proof.length > MAX_L2_STARK_PROOF_BYTES) {
    throw new RangeError(
      `FIP-114 L2 zkProof length ${proof.length} out of bounds (1..=${MAX_L2_STARK_PROOF_BYTES})`
    );
  }
  return concatBytes(u32le(proof.length), proof);
}

// ================================================================================================
// Client-Side Depth-20 KoalaBear Shielded Map Merkle Tree (O(20) Incremental Levels, Copy-Safe)
// ================================================================================================

/** Single authentication step for `FIP-114` L2 `MerklePath` (`currentIsRight = (pos & 1) === 1`). */
export type L2MerklePathStep = [currentIsRight: boolean, sibling: Uint8Array];

/**
 * Exact client-side depth-20 KoalaBear Poseidon2-16 incremental Merkle tree mirroring
 * Forlica's on-chain `noteset` tree bit-for-bit with O(20) inserts, O(1) root reads,
 * O(20) path generation, strict canonical leaf validation, and defensive buffer copies.
 */
export class ShieldedMapTree {
  readonly leaves: Uint8Array[] = [];
  readonly zeros: Uint8Array[];
  private readonly levels: Uint8Array[][];
  private cachedRoot: Uint8Array;

  constructor(initialLeaves?: readonly (Uint8Array | string)[]) {
    this.zeros = zkEmptySubtreeHashes();
    if (this.zeros.length !== SHIELDED_TREE_DEPTH + 1) {
      throw new Error(`unexpected empty subtree hash count: ${this.zeros.length}`);
    }
    this.levels = Array.from({ length: SHIELDED_TREE_DEPTH + 1 }, () => []);
    this.cachedRoot = this.zeros[SHIELDED_TREE_DEPTH].slice();
    if (initialLeaves) {
      for (const leaf of initialLeaves) {
        this.insert(leaf);
      }
    }
  }

  insert(leaf: Uint8Array | string): number {
    const idx = this.leaves.length;
    if (idx >= 1 << SHIELDED_TREE_DEPTH) {
      throw new Error("ShieldedMapTree capacity (2^20) exhausted");
    }
    const clean = parseCanonicalDigest(leaf, "leaf");
    this.leaves.push(clean);
    this.levels[0][idx] = clean;

    let pos = idx;
    let cur = clean;
    for (let lv = 0; lv < SHIELDED_TREE_DEPTH; lv++) {
      const isRight = (pos & 1) === 1;
      const left = isRight ? this.levels[lv][pos - 1] : cur;
      const right = isRight ? cur : this.levels[lv][pos + 1] ?? this.zeros[lv];
      cur = zkPoseidon2Compress(left, right);
      pos >>= 1;
      this.levels[lv + 1][pos] = cur;
    }
    this.cachedRoot = cur;
    return idx;
  }

  root(): Uint8Array {
    return this.cachedRoot.slice();
  }

  /**
   * Returns a defensively cloned depth-20 Merkle path as `[currentIsRight, siblingBytes][]`
   * matching `Fip114L2Witness.merkle_paths` (`currentIsRight = true` when the node is a right child,
   * i.e., `sibling_is_left = true`). Note: opposite bit sense from L1 `NoteMerklePath.sibling_is_right`.
   */
  merklePath(leafIdx: number): L2MerklePathStep[] {
    if (!Number.isInteger(leafIdx) || leafIdx < 0 || leafIdx >= this.leaves.length) {
      throw new RangeError(`leaf index ${leafIdx} out of bounds (0..${this.leaves.length})`);
    }
    let pos = leafIdx;
    const path: L2MerklePathStep[] = [];
    for (let lv = 0; lv < SHIELDED_TREE_DEPTH; lv++) {
      const isRight = (pos & 1) === 1;
      const sibPos = isRight ? pos - 1 : pos + 1;
      const sib = (sibPos < this.levels[lv].length ? this.levels[lv][sibPos] : this.zeros[lv]).slice();
      path.push([isRight, sib]);
      pos >>= 1;
    }
    return path;
  }
}

// ================================================================================================
// Canonical Algebraic Helpers for All 5 Private FRC Standards
// ================================================================================================

/** Parses either a `fort1...` Bech32m address, 64-char hex string, or 32-byte `Uint8Array`. */
function parseAddressOrBytes32(v: Uint8Array | string, label = "address"): Uint8Array {
  if (typeof v === "string") {
    const trimmed = v.trim();
    if (trimmed.toLowerCase().startsWith("fort1")) {
      return decodeFortAddress(trimmed);
    }
    return parseBytes32(trimmed, label);
  }
  return parseBytes32(v, label);
}

export function contractAddressKoalaDigest(contractAddress: string | Uint8Array): Uint8Array {
  return zkPoseidon2HashBytes(parseAddressOrBytes32(contractAddress, "contractAddress"));
}

/**
 * Computes the canonical on-chain `domainSeparator = poseidon2Compress(poseidon2(contractAddr), poseidon2(chainId))`
 * shared across `FRC-34`, `FRC-734`, `FRC-3455`, `FRC-2634`, and `FRC-4634`.
 */
export function computeFrcDomainSeparator(
  contractAddress: string | Uint8Array,
  chainId: bigint | number
): Uint8Array {
  const cid = assertPositiveU64(chainId, "chainId");
  return zkPoseidon2Compress(
    contractAddressKoalaDigest(contractAddress),
    zkPoseidon2HashBytes(u64le(cid))
  );
}

/**
 * Converts a raw 32-byte wallet `spendKey` (e.g., `WebAuthnPrfWallet.spendKey`) into its canonical
 * KoalaBear L2 `spendSk` digest (`bytes32_to_koala_hashed`), guaranteeing exact parity with
 * `zkDeriveSpendPk(wallet.spendKey) === deriveFrcOwnerPk(deriveFrcKoalaSpendSk(wallet.spendKey))`.
 */
export function deriveFrcKoalaSpendSk(rawSpendKey: Uint8Array | string): Uint8Array {
  return zkPoseidon2HashBytes(parseBytes32(rawSpendKey, "rawSpendKey"));
}

export function deriveFrcOwnerPk(koalaSpendSk: Uint8Array | string): Uint8Array {
  return zkPoseidon2Sponge(DOM_SPEND_PK, [parseCanonicalDigest(koalaSpendSk, "koalaSpendSk")]);
}

export function deriveFrcStealthOwner(
  ownerPk: Uint8Array | string,
  tweak: Uint8Array | string
): Uint8Array {
  return zkPoseidon2Sponge(DOM_FRC34_OWNER, [
    parseCanonicalDigest(ownerPk, "ownerPk"),
    parseCanonicalDigest(tweak, "tweak"),
  ]);
}

// --- FRC-34 ---
export function deriveFrc34MapTag(
  domainSep: Uint8Array | string,
  mapId: Uint8Array | string,
  slotKey: Uint8Array | string
): Uint8Array {
  return zkPoseidon2Sponge(DOM_FRC34_MAP, [
    parseCanonicalDigest(domainSep, "domainSep"),
    parseCanonicalDigest(mapId, "mapId"),
    parseCanonicalDigest(slotKey, "slotKey"),
  ]);
}

export function deriveFrc34EntryCommitment(
  mapTag: Uint8Array | string,
  stealthOwner: Uint8Array | string,
  value: bigint,
  blinding: Uint8Array | string
): Uint8Array {
  return zkPoseidon2Sponge(DOM_FRC34_ENTRY, [
    parseCanonicalDigest(mapTag, "mapTag"),
    parseCanonicalDigest(stealthOwner, "stealthOwner"),
    zkU128ToLimbs5Pad8(assertU128(value, "value")),
    parseCanonicalDigest(blinding, "blinding"),
  ]);
}

export function deriveFrc34KvCommitment(
  mapTag: Uint8Array | string,
  stealthOwner: Uint8Array | string,
  valHash: Uint8Array | string,
  blinding: Uint8Array | string
): Uint8Array {
  return zkPoseidon2Sponge(DOM_FRC34_KV, [
    parseCanonicalDigest(mapTag, "mapTag"),
    parseCanonicalDigest(stealthOwner, "stealthOwner"),
    parseCanonicalDigest(valHash, "valHash"),
    parseCanonicalDigest(blinding, "blinding"),
  ]);
}

export function deriveFrc34Nullifier(
  domainSep: Uint8Array | string,
  koalaSpendSk: Uint8Array | string,
  commitment: Uint8Array | string
): Uint8Array {
  return zkPoseidon2Sponge(DOM_FRC34_NF, [
    parseCanonicalDigest(domainSep, "domainSep"),
    parseCanonicalDigest(koalaSpendSk, "koalaSpendSk"),
    parseCanonicalDigest(commitment, "commitment"),
  ]);
}

export function deriveFrc34MintNullifier(
  domainSep: Uint8Array | string,
  minterSk: Uint8Array | string,
  mintNonce: Uint8Array | string
): Uint8Array {
  return zkPoseidon2Sponge(DOM_FRC34_MINT_NF, [
    parseCanonicalDigest(domainSep, "domainSep"),
    parseCanonicalDigest(minterSk, "minterSk"),
    parseCanonicalDigest(mintNonce, "mintNonce"),
  ]);
}

export function deriveFrc34KvInitNullifier(
  domainSep: Uint8Array | string,
  koalaSpendSk: Uint8Array | string,
  mapTag: Uint8Array | string
): Uint8Array {
  return zkPoseidon2Sponge(DOM_FRC34_KV_INIT, [
    parseCanonicalDigest(domainSep, "domainSep"),
    parseCanonicalDigest(koalaSpendSk, "koalaSpendSk"),
    parseCanonicalDigest(mapTag, "mapTag"),
  ]);
}

// --- FRC-734 ---
export function deriveFrc734NftCommitment(
  domainSep: Uint8Array | string,
  tokenIdHash: Uint8Array | string,
  stealthOwner: Uint8Array | string,
  metaHash: Uint8Array | string,
  blinding: Uint8Array | string
): Uint8Array {
  return zkPoseidon2Sponge(DOM_FRC734_NFT, [
    parseCanonicalDigest(domainSep, "domainSep"),
    parseCanonicalDigest(tokenIdHash, "tokenIdHash"),
    parseCanonicalDigest(stealthOwner, "stealthOwner"),
    parseCanonicalDigest(metaHash, "metaHash"),
    parseCanonicalDigest(blinding, "blinding"),
  ]);
}

export function deriveFrc734Nullifier(
  domainSep: Uint8Array | string,
  koalaSpendSk: Uint8Array | string,
  nftCommitment: Uint8Array | string
): Uint8Array {
  return zkPoseidon2Sponge(DOM_FRC734_NF, [
    parseCanonicalDigest(domainSep, "domainSep"),
    parseCanonicalDigest(koalaSpendSk, "koalaSpendSk"),
    parseCanonicalDigest(nftCommitment, "nftCommitment"),
  ]);
}

export function deriveFrcUriAuxHash(uri: string, encryptedNote: Uint8Array): Uint8Array {
  return zkPoseidon2Compress(
    zkPoseidon2HashBytes(new TextEncoder().encode(uri)),
    zkPoseidon2HashBytes(encryptedNote)
  );
}

// --- FRC-3455 ---
export function deriveFrc3455EntryCommitment(
  domainSep: Uint8Array | string,
  tokenClassHash: Uint8Array | string,
  stealthOwner: Uint8Array | string,
  value: bigint,
  blinding: Uint8Array | string
): Uint8Array {
  return zkPoseidon2Sponge(DOM_FRC3455_ENTRY, [
    parseCanonicalDigest(domainSep, "domainSep"),
    parseCanonicalDigest(tokenClassHash, "tokenClassHash"),
    parseCanonicalDigest(stealthOwner, "stealthOwner"),
    zkU128ToLimbs5Pad8(assertU128(value, "value")),
    parseCanonicalDigest(blinding, "blinding"),
  ]);
}

export function deriveFrc3455Nullifier(
  domainSep: Uint8Array | string,
  koalaSpendSk: Uint8Array | string,
  entryCommitment: Uint8Array | string
): Uint8Array {
  return zkPoseidon2Sponge(DOM_FRC3455_NF, [
    parseCanonicalDigest(domainSep, "domainSep"),
    parseCanonicalDigest(koalaSpendSk, "koalaSpendSk"),
    parseCanonicalDigest(entryCommitment, "entryCommitment"),
  ]);
}

export function deriveFrc3455MintNullifier(
  domainSep: Uint8Array | string,
  minterSk: Uint8Array | string,
  mintNonce: Uint8Array | string
): Uint8Array {
  return zkPoseidon2Sponge(DOM_FRC3455_MINT_NF, [
    parseCanonicalDigest(domainSep, "domainSep"),
    parseCanonicalDigest(minterSk, "minterSk"),
    parseCanonicalDigest(mintNonce, "mintNonce"),
  ]);
}

// --- FRC-2634 ---
export function deriveFrc2634SpenderCommit(
  spenderPk: Uint8Array | string,
  permitSalt: Uint8Array | string
): Uint8Array {
  return zkPoseidon2Sponge(DOM_FRC2634_SPENDER, [
    parseCanonicalDigest(spenderPk, "spenderPk"),
    parseCanonicalDigest(permitSalt, "permitSalt"),
  ]);
}

export function deriveFrc2634PermitCommitment(
  domainSep: Uint8Array | string,
  ownerCommit: Uint8Array | string,
  spenderCommit: Uint8Array | string,
  valueCap: bigint,
  deadlineHeight: bigint | number,
  permitSalt: Uint8Array | string
): Uint8Array {
  return zkPoseidon2Sponge(DOM_FRC2634_PERMIT, [
    parseCanonicalDigest(domainSep, "domainSep"),
    parseCanonicalDigest(ownerCommit, "ownerCommit"),
    parseCanonicalDigest(spenderCommit, "spenderCommit"),
    zkU128ToLimbs5Pad8(assertU128(valueCap, "valueCap")),
    zkU128ToLimbs5Pad8(assertPositiveU64(deadlineHeight, "deadlineHeight")),
    parseCanonicalDigest(permitSalt, "permitSalt"),
  ]);
}

export function deriveFrc2634RegisterNullifier(
  domainSep: Uint8Array | string,
  ownerSk: Uint8Array | string,
  permitNonce: Uint8Array | string
): Uint8Array {
  return zkPoseidon2Sponge(DOM_FRC2634_NF, [
    parseCanonicalDigest(domainSep, "domainSep"),
    parseCanonicalDigest(ownerSk, "ownerSk"),
    parseCanonicalDigest(permitNonce, "permitNonce"),
  ]);
}

/**
 * Derives the shared private FRC-2634 permit lifecycle nullifier used by BOTH
 * `shieldedConsumePermit` and `shieldedRevokePermit` (`Adv FRC-010`):
 * `poseidon2(DOM_FRC2634_CONSUME_NF, domainSep, permitCm, permitSalt)`.
 */
export function deriveFrc2634ConsumeNullifier(
  domainSep: Uint8Array | string,
  permitCm: Uint8Array | string,
  permitSalt: Uint8Array | string
): Uint8Array {
  return zkPoseidon2Sponge(DOM_FRC2634_CONSUME_NF, [
    parseCanonicalDigest(domainSep, "domainSep"),
    parseCanonicalDigest(permitCm, "permitCm"),
    parseCanonicalDigest(permitSalt, "permitSalt"),
  ]);
}

/** Alias for `deriveFrc2634ConsumeNullifier` used by `IFRC2634Revocable.shieldedRevokePermit` (`Adv FRC-010`). */
export const deriveFrc2634RevokeNullifier = deriveFrc2634ConsumeNullifier;

export function deriveFrc2634SpendCommit(
  domainSep: Uint8Array | string,
  ownerCommit: Uint8Array | string,
  spendAmount: bigint,
  spendBlind: Uint8Array | string
): Uint8Array {
  return zkPoseidon2Sponge(DOM_FRC2634_SPEND, [
    parseCanonicalDigest(domainSep, "domainSep"),
    parseCanonicalDigest(ownerCommit, "ownerCommit"),
    zkU128ToLimbs5Pad8(assertU128(spendAmount, "spendAmount")),
    parseCanonicalDigest(spendBlind, "spendBlind"),
  ]);
}

// --- IFRC2634ScopedPermit (`FRC-001`) ---
/**
 * Computes canonical `IFRC2634ScopedPermit` `domainSeparator`:
 * `P2Compress(P2Compress(P2(tokenAddress), P2(u64_le(chainId))), P2(genesisHash))`.
 */
export function computeFrc2634ScopedDomainSeparator(
  tokenAddress: string | Uint8Array,
  chainId: bigint | number,
  genesisHash: Uint8Array | string
): Uint8Array {
  const baseDom = computeFrcDomainSeparator(tokenAddress, chainId);
  const genDigest = zkPoseidon2HashBytes(parseBytes32(genesisHash, "genesisHash"));
  return zkPoseidon2Compress(baseDom, genDigest);
}

/**
 * Computes `IFRC2634ScopedPermit` `scopeHash = P2Sponge(0x46542606, domainSep, genesisDigest, assetHash, spenderHash, operationHash)`.
 */
export function deriveFrc2634ScopedScopeHash(
  domainSep: Uint8Array | string,
  genesisDigest: Uint8Array | string,
  assetHash: Uint8Array | string,
  spenderHash: Uint8Array | string,
  operationHash: Uint8Array | string
): Uint8Array {
  return zkPoseidon2Sponge(DOM_FRC2634_SCOPED_SCOPE, [
    parseCanonicalDigest(domainSep, "domainSep"),
    parseCanonicalDigest(genesisDigest, "genesisDigest"),
    parseCanonicalDigest(assetHash, "assetHash"),
    parseCanonicalDigest(spenderHash, "spenderHash"),
    parseCanonicalDigest(operationHash, "operationHash"),
  ]);
}

/**
 * Computes `IFRC2634ScopedPermit` `permitDigest = P2Sponge(0x46542608, scopeHash, tokenOwnerTag, limbs5(maxAmount), limbs5(expiryMs), permitNonce)`.
 */
export function deriveFrc2634ScopedPermitDigest(
  scopeHash: Uint8Array | string,
  tokenOwnerTag: Uint8Array | string,
  maxAmount: bigint,
  expiryMs: bigint | number,
  permitNonce: Uint8Array | string
): Uint8Array {
  return zkPoseidon2Sponge(DOM_FRC2634_SCOPED_DIGEST, [
    parseCanonicalDigest(scopeHash, "scopeHash"),
    parseCanonicalDigest(tokenOwnerTag, "tokenOwnerTag"),
    zkU128ToLimbs5Pad8(assertU128(maxAmount, "maxAmount")),
    zkU128ToLimbs5Pad8(assertPositiveU64(expiryMs, "expiryMs")),
    parseCanonicalDigest(permitNonce, "permitNonce"),
  ]);
}

/**
 * Computes `IFRC2634ScopedPermit` `permitNf = P2Sponge(0x46542607, domainSep, koalaSpendSk, permitDigest)`.
 */
export function deriveFrc2634ScopedPermitNullifier(
  domainSep: Uint8Array | string,
  koalaSpendSk: Uint8Array | string,
  permitDigest: Uint8Array | string
): Uint8Array {
  return zkPoseidon2Sponge(DOM_FRC2634_SCOPED_NF, [
    parseCanonicalDigest(domainSep, "domainSep"),
    parseCanonicalDigest(koalaSpendSk, "koalaSpendSk"),
    parseCanonicalDigest(permitDigest, "permitDigest"),
  ]);
}

// --- FRC-4634 ---
export function deriveFrc4634ShareCommitment(
  domainSep: Uint8Array | string,
  mapId: Uint8Array | string,
  stealthOwner: Uint8Array | string,
  shares: bigint,
  blinding: Uint8Array | string
): Uint8Array {
  return zkPoseidon2Sponge(DOM_FRC4634_SHARE, [
    parseCanonicalDigest(domainSep, "domainSep"),
    parseCanonicalDigest(mapId, "mapId"),
    parseCanonicalDigest(stealthOwner, "stealthOwner"),
    zkU128ToLimbs5Pad8(assertU128(shares, "shares")),
    parseCanonicalDigest(blinding, "blinding"),
  ]);
}

export function deriveFrc4634Nullifier(
  domainSep: Uint8Array | string,
  koalaSpendSk: Uint8Array | string,
  shareCommitment: Uint8Array | string
): Uint8Array {
  return zkPoseidon2Sponge(DOM_FRC4634_NF, [
    parseCanonicalDigest(domainSep, "domainSep"),
    parseCanonicalDigest(koalaSpendSk, "koalaSpendSk"),
    parseCanonicalDigest(shareCommitment, "shareCommitment"),
  ]);
}

export function deriveFrc4634DepositNullifier(
  domainSep: Uint8Array | string,
  stewardSk: Uint8Array | string,
  assets: bigint,
  depositNonce: Uint8Array | string
): Uint8Array {
  return zkPoseidon2Sponge(DOM_FRC4634_DEPOSIT_NF, [
    parseCanonicalDigest(domainSep, "domainSep"),
    parseCanonicalDigest(stewardSk, "stewardSk"),
    zkU128ToLimbs5Pad8(assertU128(assets, "assets")),
    parseCanonicalDigest(depositNonce, "depositNonce"),
  ]);
}

export function deriveFrc4634YieldNullifier(
  domainSep: Uint8Array | string,
  stewardSk: Uint8Array | string,
  yieldAssets: bigint,
  yieldNonce: Uint8Array | string
): Uint8Array {
  return zkPoseidon2Sponge(DOM_FRC4634_YIELD_NF, [
    parseCanonicalDigest(domainSep, "domainSep"),
    parseCanonicalDigest(stewardSk, "stewardSk"),
    zkU128ToLimbs5Pad8(assertU128(yieldAssets, "yieldAssets")),
    parseCanonicalDigest(yieldNonce, "yieldNonce"),
  ]);
}

export function deriveFrc4634ClaimCommitment(
  domainSep: Uint8Array | string,
  claimSecret: Uint8Array | string,
  claimNonce: Uint8Array | string
): Uint8Array {
  return zkPoseidon2Sponge(DOM_FRC4634_CLAIM, [
    parseCanonicalDigest(domainSep, "domainSep"),
    parseCanonicalDigest(claimSecret, "claimSecret"),
    parseCanonicalDigest(claimNonce, "claimNonce"),
  ]);
}

export function deriveFrc4634ClaimNullifier(
  domainSep: Uint8Array | string,
  claimSecret: Uint8Array | string,
  claimCommitment: Uint8Array | string
): Uint8Array {
  return zkPoseidon2Sponge(DOM_FRC4634_CLAIM_NF, [
    parseCanonicalDigest(domainSep, "domainSep"),
    parseCanonicalDigest(claimSecret, "claimSecret"),
    parseCanonicalDigest(claimCommitment, "claimCommitment"),
  ]);
}

// ================================================================================================
// Generic `forc --circuits` Witness Assembler & Prover (EXACT Rust serde JSON schema match!)
// ================================================================================================

export type ForlicaPrivateBindingJson =
  | { InitReg: { name: string; reg_idx: number } }
  | { WitnessDigest: { name: string; witness_idx: number } }
  | { Uint128Val: { name: string; val_idx: number } }
  | { ActiveBool: { name: string } }
  | { MerklePath20: { name: string; path_idx: number } };

export type ForlicaPublicBindingJson =
  | "ContractAddress"
  | { CanonicalDigest: { param_name: string } }
  | { HashedBytes32: { param_name: string } }
  | { Uint128Limbs: { param_name: string } }
  | { ScalarU64Limbs: { param_name: string } };

export interface CompiledForlicaCircuitJson {
  function_name: string;
  signature: string;
  selector: string;
  verifier_id_hex: string;
  descriptor_hex: string;
  log_rows: number;
  proof_weight: number;
  num_public_blocks: number;
  program: unknown;
  private_bindings: ForlicaPrivateBindingJson[];
  public_bindings: ForlicaPublicBindingJson[];
}

export function proveForlicaCircuit(
  circuit: CompiledForlicaCircuitJson,
  contractAddress: string | Uint8Array,
  witness: {
    privateDigests?: Record<string, Uint8Array | string>;
    privateU128s?: Record<string, bigint>;
    privateBools?: Record<string, boolean>;
    privateMerklePaths?: Record<string, readonly L2MerklePathStep[]>;
    publicBytes32?: Record<string, Uint8Array | string>;
    publicU128s?: Record<string, bigint>;
    publicU64s?: Record<string, bigint | number>;
    zkBlindingSeedHex?: string;
    /**
     * Required `ZK-010` chain ID to emit a domain-bound `FTL2PF02` proof & `FTL2ST02` statement
     * envelope bound to `(chainId, contractAddress)` (`SDK-003`).
     */
    chainId: number | bigint;
  }
): Fip114L2ProveResult {
  if (witness?.chainId === undefined || witness?.chainId === null) {
    throw new Error(
      "proveForlicaCircuit requires witness.chainId to emit domain-bound FTL2PF02 proofs (SDK-003)"
    );
  }
  const zeroHex = "00".repeat(32);
  const initRegs = Array(8).fill(zeroHex);
  const values = Array(8).fill("0");
  let activeFlag = false;

  let maxWd = 0;
  let maxMp = 0;
  for (const pb of circuit.private_bindings) {
    if ("WitnessDigest" in pb) maxWd = Math.max(maxWd, pb.WitnessDigest.witness_idx + 1);
    if ("MerklePath20" in pb) maxMp = Math.max(maxMp, pb.MerklePath20.path_idx + 1);
  }
  const digests = Array(maxWd).fill(zeroHex);
  const merklePaths: Array<Array<[boolean, string]>> = Array.from({ length: maxMp }, () => []);

  for (const pb of circuit.private_bindings) {
    if ("InitReg" in pb) {
      const { name, reg_idx } = pb.InitReg;
      if (!Number.isInteger(reg_idx) || reg_idx < 0 || reg_idx >= 8) {
        throw new RangeError(`invalid InitReg index ${reg_idx} for '${name}'`);
      }
      const v = witness.privateDigests?.[name];
      if (!v) throw new Error(`missing private digest '${name}'`);
      initRegs[reg_idx] = bytesToHex(parseCanonicalDigest(v, name));
    } else if ("WitnessDigest" in pb) {
      const { name, witness_idx } = pb.WitnessDigest;
      const v = witness.privateDigests?.[name];
      if (!v) throw new Error(`missing private digest '${name}'`);
      digests[witness_idx] = bytesToHex(parseCanonicalDigest(v, name));
    } else if ("Uint128Val" in pb) {
      const { name, val_idx } = pb.Uint128Val;
      if (!Number.isInteger(val_idx) || val_idx < 0 || val_idx >= 8) {
        throw new RangeError(`invalid Uint128Val index ${val_idx} for '${name}'`);
      }
      if (name.startsWith("__pub_")) {
        const pubName = name.slice("__pub_".length);
        const v =
          witness.publicU128s?.[pubName] !== undefined
            ? assertU128(witness.publicU128s[pubName], pubName)
            : witness.publicU64s?.[pubName] !== undefined
            ? assertU64(witness.publicU64s[pubName], pubName)
            : undefined;
        if (v === undefined) throw new Error(`missing public integer '${pubName}'`);
        values[val_idx] = v.toString();
      } else {
        const v = witness.privateU128s?.[name];
        if (v === undefined) throw new Error(`missing private uint128 '${name}'`);
        values[val_idx] = assertU128(v, name).toString();
      }
    } else if ("ActiveBool" in pb) {
      const v = witness.privateBools?.[pb.ActiveBool.name];
      if (v === undefined) throw new Error(`missing private bool '${pb.ActiveBool.name}'`);
      activeFlag = Boolean(v);
    } else if ("MerklePath20" in pb) {
      const { name, path_idx } = pb.MerklePath20;
      const p = witness.privateMerklePaths?.[name];
      if (!p) throw new Error(`missing private merkle20 '${name}'`);
      if (p.length !== SHIELDED_TREE_DEPTH) {
        throw new RangeError(`merkle20 '${name}' must have ${SHIELDED_TREE_DEPTH} levels (got ${p.length})`);
      }
      merklePaths[path_idx] = p.map(([dir, sib], lv) => [
        Boolean(dir),
        bytesToHex(parseCanonicalDigest(sib, `${name}[${lv}]`)),
      ]);
    } else {
      throw new Error(`unrecognized Forlica private_binding variant: ${JSON.stringify(pb)}`);
    }
  }

  const contractRaw = parseAddressOrBytes32(contractAddress, "contractAddress");
  const contractDigest = zkPoseidon2HashBytes(contractRaw);
  const publicBlocksHex: string[] = [];
  for (const b of circuit.public_bindings) {
    if (b === "ContractAddress") {
      publicBlocksHex.push(bytesToHex(contractDigest));
    } else if (typeof b === "object" && b !== null && "CanonicalDigest" in b) {
      const pname = b.CanonicalDigest.param_name;
      const v = witness.publicBytes32?.[pname];
      if (!v) throw new Error(`missing public canonical bytes32 '${pname}'`);
      publicBlocksHex.push(bytesToHex(parseCanonicalDigest(v, pname)));
    } else if (typeof b === "object" && b !== null && "HashedBytes32" in b) {
      const pname = b.HashedBytes32.param_name;
      const v = witness.publicBytes32?.[pname];
      if (!v) throw new Error(`missing public hashed bytes32 '${pname}'`);
      publicBlocksHex.push(bytesToHex(zkPoseidon2HashBytes(parseBytes32(v, pname))));
    } else if (typeof b === "object" && b !== null && "Uint128Limbs" in b) {
      const pname = b.Uint128Limbs.param_name;
      const v = witness.publicU128s?.[pname];
      if (v === undefined) throw new Error(`missing public uint128 '${pname}'`);
      publicBlocksHex.push(bytesToHex(zkU128ToLimbs5Pad8(assertU128(v, pname))));
    } else if (typeof b === "object" && b !== null && "ScalarU64Limbs" in b) {
      const pname = b.ScalarU64Limbs.param_name;
      const v = witness.publicU64s?.[pname];
      if (v === undefined) throw new Error(`missing public u64 '${pname}'`);
      publicBlocksHex.push(bytesToHex(zkU128ToLimbs5Pad8(assertU64(v, pname))));
    } else {
      throw new Error(`unrecognized Forlica public_binding variant: ${JSON.stringify(b)}`);
    }
  }

  const res = zkProveFip114L2({
    program: circuit.program,
    init_regs_hex: initRegs,
    digests_hex: digests,
    values,
    active_flag: activeFlag,
    merkle_paths: merklePaths,
    public_blocks_hex: publicBlocksHex,
    zk_blinding_seed_hex: witness.zkBlindingSeedHex,
    chainId: witness.chainId,
    contractAddress: contractRaw,
  });
  if (bytesToHex(res.verifierId) !== circuit.verifier_id_hex) {
    throw new Error(
      `compiled verifierId mismatch for ${circuit.function_name}: expected ${circuit.verifier_id_hex}, got ${bytesToHex(res.verifierId)}`
    );
  }
  return res;
}

// ================================================================================================
// Complete Calldata Encoders for ALL 5 Private FRC Standards (Init + All Shielded Actions)
// ================================================================================================

// --- FRC-34 ---
export function encodeFrc34Init(params: {
  name: string;
  symbol: string;
  decimals: number;
  iconUrl: string;
  minterCommitment: Uint8Array | string;
  maxSupply: bigint;
  chainId: bigint | number;
}): Uint8Array {
  return concatBytes(
    fip4Selector("init(string,string,u8,string,bytes32,uint128,u64)"),
    encodeFip4String(params.name),
    encodeFip4String(params.symbol),
    new Uint8Array([assertU8(params.decimals, "decimals")]),
    encodeFip4String(params.iconUrl),
    parseCanonicalDigest(params.minterCommitment, "minterCommitment"),
    u128le(assertU128(params.maxSupply, "maxSupply")),
    u64le(assertPositiveU64(params.chainId, "chainId"))
  );
}

export function encodeFrc34ShieldedMint(params: {
  domainSep: Uint8Array | string;
  amount: bigint;
  minterComm: Uint8Array | string;
  mintNf: Uint8Array | string;
  outCm0: Uint8Array | string;
  outCm1: Uint8Array | string;
  auxHash: Uint8Array | string;
  encryptedNotes: Uint8Array;
  zkProof: Uint8Array;
}): Uint8Array {
  return concatBytes(
    fip4Selector("shieldedMint(bytes32,uint128,bytes32,bytes32,bytes32,bytes32,bytes32,bytes,bytes)"),
    parseCanonicalDigest(params.domainSep, "domainSep"),
    u128le(assertU128(params.amount, "amount")),
    parseCanonicalDigest(params.minterComm, "minterComm"),
    parseCanonicalDigest(params.mintNf, "mintNf"),
    parseCanonicalDigest(params.outCm0, "outCm0"),
    parseCanonicalDigest(params.outCm1, "outCm1"),
    parseCanonicalDigest(params.auxHash, "auxHash"),
    encodeFip4Bytes(params.encryptedNotes),
    encodeL2Proof(params.zkProof)
  );
}

export function encodeFrc34ShieldedTransfer(params: {
  domainSep: Uint8Array | string;
  anchorRoot: Uint8Array | string;
  nf0: Uint8Array | string;
  nf1: Uint8Array | string;
  outCm0: Uint8Array | string;
  outCm1: Uint8Array | string;
  auxHash: Uint8Array | string;
  encryptedNotes: Uint8Array;
  zkProof: Uint8Array;
}): Uint8Array {
  return concatBytes(
    fip4Selector("shieldedTransfer(bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes,bytes)"),
    parseCanonicalDigest(params.domainSep, "domainSep"),
    parseCanonicalDigest(params.anchorRoot, "anchorRoot"),
    parseCanonicalDigest(params.nf0, "nf0"),
    parseCanonicalDigest(params.nf1, "nf1"),
    parseCanonicalDigest(params.outCm0, "outCm0"),
    parseCanonicalDigest(params.outCm1, "outCm1"),
    parseCanonicalDigest(params.auxHash, "auxHash"),
    encodeFip4Bytes(params.encryptedNotes),
    encodeL2Proof(params.zkProof)
  );
}

export function encodeFrc34ShieldedBurn(params: {
  domainSep: Uint8Array | string;
  anchorRoot: Uint8Array | string;
  nf0: Uint8Array | string;
  nf1: Uint8Array | string;
  changeCm: Uint8Array | string;
  burnAmount: bigint;
  auxHash: Uint8Array | string;
  encryptedNotes: Uint8Array;
  zkProof: Uint8Array;
}): Uint8Array {
  return concatBytes(
    fip4Selector("shieldedBurn(bytes32,bytes32,bytes32,bytes32,bytes32,uint128,bytes32,bytes,bytes)"),
    parseCanonicalDigest(params.domainSep, "domainSep"),
    parseCanonicalDigest(params.anchorRoot, "anchorRoot"),
    parseCanonicalDigest(params.nf0, "nf0"),
    parseCanonicalDigest(params.nf1, "nf1"),
    parseCanonicalDigest(params.changeCm, "changeCm"),
    u128le(assertU128(params.burnAmount, "burnAmount")),
    parseCanonicalDigest(params.auxHash, "auxHash"),
    encodeFip4Bytes(params.encryptedNotes),
    encodeL2Proof(params.zkProof)
  );
}

export function encodeFrc34ShieldedMapCreate(params: {
  domainSep: Uint8Array | string;
  initNf: Uint8Array | string;
  newCm: Uint8Array | string;
  auxHash: Uint8Array | string;
  encryptedEntry: Uint8Array;
  zkProof: Uint8Array;
}): Uint8Array {
  return concatBytes(
    fip4Selector("shieldedMapCreate(bytes32,bytes32,bytes32,bytes32,bytes,bytes)"),
    parseCanonicalDigest(params.domainSep, "domainSep"),
    parseCanonicalDigest(params.initNf, "initNf"),
    parseCanonicalDigest(params.newCm, "newCm"),
    parseCanonicalDigest(params.auxHash, "auxHash"),
    encodeFip4Bytes(params.encryptedEntry),
    encodeL2Proof(params.zkProof)
  );
}

export function encodeFrc34ShieldedMapUpdate(params: {
  domainSep: Uint8Array | string;
  anchorRoot: Uint8Array | string;
  prevNf: Uint8Array | string;
  newCm: Uint8Array | string;
  auxHash: Uint8Array | string;
  encryptedEntry: Uint8Array;
  zkProof: Uint8Array;
}): Uint8Array {
  return concatBytes(
    fip4Selector("shieldedMapUpdate(bytes32,bytes32,bytes32,bytes32,bytes32,bytes,bytes)"),
    parseCanonicalDigest(params.domainSep, "domainSep"),
    parseCanonicalDigest(params.anchorRoot, "anchorRoot"),
    parseCanonicalDigest(params.prevNf, "prevNf"),
    parseCanonicalDigest(params.newCm, "newCm"),
    parseCanonicalDigest(params.auxHash, "auxHash"),
    encodeFip4Bytes(params.encryptedEntry),
    encodeL2Proof(params.zkProof)
  );
}

// --- FRC-734 ---
export function encodeFrc734Init(params: {
  name: string;
  symbol: string;
  iconUrl: string;
  minterCommitment: Uint8Array | string;
  chainId: bigint | number;
}): Uint8Array {
  return concatBytes(
    fip4Selector("init(string,string,string,bytes32,u64)"),
    encodeFip4String(params.name),
    encodeFip4String(params.symbol),
    encodeFip4String(params.iconUrl),
    parseCanonicalDigest(params.minterCommitment, "minterCommitment"),
    u64le(assertPositiveU64(params.chainId, "chainId"))
  );
}

export function encodeFrc734ShieldedMintNFT(params: {
  domainSep: Uint8Array | string;
  minterComm: Uint8Array | string;
  tokenIdHash: Uint8Array | string;
  outCm: Uint8Array | string;
  uri: string;
  auxHash: Uint8Array | string;
  encryptedNote: Uint8Array;
  zkProof: Uint8Array;
}): Uint8Array {
  return concatBytes(
    fip4Selector("shieldedMintNFT(bytes32,bytes32,bytes32,bytes32,string,bytes32,bytes,bytes)"),
    parseCanonicalDigest(params.domainSep, "domainSep"),
    parseCanonicalDigest(params.minterComm, "minterComm"),
    parseCanonicalDigest(params.tokenIdHash, "tokenIdHash"),
    parseCanonicalDigest(params.outCm, "outCm"),
    encodeFip4String(params.uri),
    parseCanonicalDigest(params.auxHash, "auxHash"),
    encodeFip4Bytes(params.encryptedNote),
    encodeL2Proof(params.zkProof)
  );
}

export function encodeFrc734ShieldedTransferNFT(params: {
  domainSep: Uint8Array | string;
  anchorRoot: Uint8Array | string;
  nf: Uint8Array | string;
  outCm: Uint8Array | string;
  auxHash: Uint8Array | string;
  encryptedNote: Uint8Array;
  zkProof: Uint8Array;
}): Uint8Array {
  return concatBytes(
    fip4Selector("shieldedTransferNFT(bytes32,bytes32,bytes32,bytes32,bytes32,bytes,bytes)"),
    parseCanonicalDigest(params.domainSep, "domainSep"),
    parseCanonicalDigest(params.anchorRoot, "anchorRoot"),
    parseCanonicalDigest(params.nf, "nf"),
    parseCanonicalDigest(params.outCm, "outCm"),
    parseCanonicalDigest(params.auxHash, "auxHash"),
    encodeFip4Bytes(params.encryptedNote),
    encodeL2Proof(params.zkProof)
  );
}

export function encodeFrc734ShieldedBurnNFT(params: {
  domainSep: Uint8Array | string;
  anchorRoot: Uint8Array | string;
  nf: Uint8Array | string;
  auxHash: Uint8Array | string;
  zkProof: Uint8Array;
}): Uint8Array {
  return concatBytes(
    fip4Selector("shieldedBurnNFT(bytes32,bytes32,bytes32,bytes32,bytes)"),
    parseCanonicalDigest(params.domainSep, "domainSep"),
    parseCanonicalDigest(params.anchorRoot, "anchorRoot"),
    parseCanonicalDigest(params.nf, "nf"),
    parseCanonicalDigest(params.auxHash, "auxHash"),
    encodeL2Proof(params.zkProof)
  );
}

// --- FRC-3455 ---
export function encodeFrc3455Init(params: {
  name: string;
  symbol: string;
  iconUrl: string;
  minterCommitment: Uint8Array | string;
  chainId: bigint | number;
}): Uint8Array {
  return concatBytes(
    fip4Selector("init(string,string,string,bytes32,u64)"),
    encodeFip4String(params.name),
    encodeFip4String(params.symbol),
    encodeFip4String(params.iconUrl),
    parseCanonicalDigest(params.minterCommitment, "minterCommitment"),
    u64le(assertPositiveU64(params.chainId, "chainId"))
  );
}

export function encodeFrc3455ShieldedMintClass(params: {
  domainSep: Uint8Array | string;
  minterComm: Uint8Array | string;
  mintNf: Uint8Array | string;
  tokenClassHash: Uint8Array | string;
  amount: bigint;
  classUri: string;
  outCm0: Uint8Array | string;
  outCm1: Uint8Array | string;
  auxHash: Uint8Array | string;
  encryptedNotes: Uint8Array;
  zkProof: Uint8Array;
}): Uint8Array {
  return concatBytes(
    fip4Selector(
      "shieldedMintClass(bytes32,bytes32,bytes32,bytes32,uint128,string,bytes32,bytes32,bytes32,bytes,bytes)"
    ),
    parseCanonicalDigest(params.domainSep, "domainSep"),
    parseCanonicalDigest(params.minterComm, "minterComm"),
    parseCanonicalDigest(params.mintNf, "mintNf"),
    parseCanonicalDigest(params.tokenClassHash, "tokenClassHash"),
    u128le(assertU128(params.amount, "amount")),
    encodeFip4String(params.classUri),
    parseCanonicalDigest(params.outCm0, "outCm0"),
    parseCanonicalDigest(params.outCm1, "outCm1"),
    parseCanonicalDigest(params.auxHash, "auxHash"),
    encodeFip4Bytes(params.encryptedNotes),
    encodeL2Proof(params.zkProof)
  );
}

export function encodeFrc3455ShieldedTransferSingle(params: {
  domainSep: Uint8Array | string;
  anchorRoot: Uint8Array | string;
  nf0: Uint8Array | string;
  nf1: Uint8Array | string;
  outCm0: Uint8Array | string;
  outCm1: Uint8Array | string;
  auxHash: Uint8Array | string;
  encryptedNotes: Uint8Array;
  zkProof: Uint8Array;
}): Uint8Array {
  return concatBytes(
    fip4Selector("shieldedTransferSingle(bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes,bytes)"),
    parseCanonicalDigest(params.domainSep, "domainSep"),
    parseCanonicalDigest(params.anchorRoot, "anchorRoot"),
    parseCanonicalDigest(params.nf0, "nf0"),
    parseCanonicalDigest(params.nf1, "nf1"),
    parseCanonicalDigest(params.outCm0, "outCm0"),
    parseCanonicalDigest(params.outCm1, "outCm1"),
    parseCanonicalDigest(params.auxHash, "auxHash"),
    encodeFip4Bytes(params.encryptedNotes),
    encodeL2Proof(params.zkProof)
  );
}

export function encodeFrc3455ShieldedTransferBatch2(params: {
  domainSep: Uint8Array | string;
  anchorRoot: Uint8Array | string;
  nfA: Uint8Array | string;
  nfB: Uint8Array | string;
  outCmA0: Uint8Array | string;
  outCmA1: Uint8Array | string;
  outCmB0: Uint8Array | string;
  outCmB1: Uint8Array | string;
  auxHash: Uint8Array | string;
  encryptedNotes: Uint8Array;
  zkProof: Uint8Array;
}): Uint8Array {
  return concatBytes(
    fip4Selector(
      "shieldedTransferBatch2(bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes,bytes)"
    ),
    parseCanonicalDigest(params.domainSep, "domainSep"),
    parseCanonicalDigest(params.anchorRoot, "anchorRoot"),
    parseCanonicalDigest(params.nfA, "nfA"),
    parseCanonicalDigest(params.nfB, "nfB"),
    parseCanonicalDigest(params.outCmA0, "outCmA0"),
    parseCanonicalDigest(params.outCmA1, "outCmA1"),
    parseCanonicalDigest(params.outCmB0, "outCmB0"),
    parseCanonicalDigest(params.outCmB1, "outCmB1"),
    parseCanonicalDigest(params.auxHash, "auxHash"),
    encodeFip4Bytes(params.encryptedNotes),
    encodeL2Proof(params.zkProof)
  );
}

export function encodeFrc3455ShieldedBurnClass(params: {
  domainSep: Uint8Array | string;
  anchorRoot: Uint8Array | string;
  tokenClassHash: Uint8Array | string;
  nf0: Uint8Array | string;
  nf1: Uint8Array | string;
  changeCm: Uint8Array | string;
  burnAmount: bigint;
  auxHash: Uint8Array | string;
  encryptedNotes: Uint8Array;
  zkProof: Uint8Array;
}): Uint8Array {
  return concatBytes(
    fip4Selector(
      "shieldedBurnClass(bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,uint128,bytes32,bytes,bytes)"
    ),
    parseCanonicalDigest(params.domainSep, "domainSep"),
    parseCanonicalDigest(params.anchorRoot, "anchorRoot"),
    parseCanonicalDigest(params.tokenClassHash, "tokenClassHash"),
    parseCanonicalDigest(params.nf0, "nf0"),
    parseCanonicalDigest(params.nf1, "nf1"),
    parseCanonicalDigest(params.changeCm, "changeCm"),
    u128le(assertU128(params.burnAmount, "burnAmount")),
    parseCanonicalDigest(params.auxHash, "auxHash"),
    encodeFip4Bytes(params.encryptedNotes),
    encodeL2Proof(params.zkProof)
  );
}

// --- FRC-2634 ---
export function encodeFrc2634Init(chainId: bigint | number): Uint8Array {
  return concatBytes(fip4Selector("init(u64)"), u64le(assertPositiveU64(chainId, "chainId")));
}

export function encodeFrc2634ShieldedPermit(params: {
  domainSep: Uint8Array | string;
  ownerCommit: Uint8Array | string;
  permitNf: Uint8Array | string;
  permitCm: Uint8Array | string;
  deadlineHeight: bigint | number;
  auxHash: Uint8Array | string;
  encryptedPermit: Uint8Array;
  zkProof: Uint8Array;
}): Uint8Array {
  return concatBytes(
    fip4Selector("shieldedPermit(bytes32,bytes32,bytes32,bytes32,u64,bytes32,bytes,bytes)"),
    parseCanonicalDigest(params.domainSep, "domainSep"),
    parseCanonicalDigest(params.ownerCommit, "ownerCommit"),
    parseCanonicalDigest(params.permitNf, "permitNf"),
    parseCanonicalDigest(params.permitCm, "permitCm"),
    u64le(assertPositiveU64(params.deadlineHeight, "deadlineHeight")),
    parseCanonicalDigest(params.auxHash, "auxHash"),
    encodeFip4Bytes(params.encryptedPermit),
    encodeL2Proof(params.zkProof)
  );
}

export function encodeFrc2634ShieldedConsumePermit(params: {
  domainSep: Uint8Array | string;
  anchorRoot: Uint8Array | string;
  consumeNf: Uint8Array | string;
  spendCommit: Uint8Array | string;
  minBlock: bigint | number;
  auxHash: Uint8Array | string;
  encryptedReceipt: Uint8Array;
  zkProof: Uint8Array;
}): Uint8Array {
  return concatBytes(
    fip4Selector("shieldedConsumePermit(bytes32,bytes32,bytes32,bytes32,u64,bytes32,bytes,bytes)"),
    parseCanonicalDigest(params.domainSep, "domainSep"),
    parseCanonicalDigest(params.anchorRoot, "anchorRoot"),
    parseCanonicalDigest(params.consumeNf, "consumeNf"),
    parseCanonicalDigest(params.spendCommit, "spendCommit"),
    u64le(assertU64(params.minBlock, "minBlock")),
    parseCanonicalDigest(params.auxHash, "auxHash"),
    encodeFip4Bytes(params.encryptedReceipt),
    encodeL2Proof(params.zkProof)
  );
}

export function encodeFrc2634ShieldedRevokePermit(params: {
  domainSep: Uint8Array | string;
  anchorRoot: Uint8Array | string;
  revokeNf: Uint8Array | string;
  auxHash: Uint8Array | string;
  zkProof: Uint8Array;
}): Uint8Array {
  return concatBytes(
    fip4Selector("shieldedRevokePermit(bytes32,bytes32,bytes32,bytes32,bytes)"),
    parseCanonicalDigest(params.domainSep, "domainSep"),
    parseCanonicalDigest(params.anchorRoot, "anchorRoot"),
    parseCanonicalDigest(params.revokeNf, "revokeNf"),
    parseCanonicalDigest(params.auxHash, "auxHash"),
    encodeL2Proof(params.zkProof)
  );
}

/**
 * Encodes `IFRC2634ScopedPermit.consumeScopedPermitAndCall(bytes32,address,...)` (`0xc6d5e2bd`, `v0.9.4`, `FRC-001`, `PRIVACY-002`).
 */
export function encodeFrc2634ConsumeScopedPermitAndCall(params: {
  tokenOwnerTag: Uint8Array | string;
  spender: Uint8Array | string;
  spenderHash: Uint8Array | string;
  operationHash: Uint8Array | string;
  genesisDigest: Uint8Array | string;
  assetHash: Uint8Array | string;
  domainSep: Uint8Array | string;
  permitDigest: Uint8Array | string;
  permitNf: Uint8Array | string;
  maxAmount: bigint;
  amount: bigint;
  expiryMs: bigint | number;
  callbackData: Uint8Array;
  zkProof: Uint8Array;
}): Uint8Array {
  const maxAmt = assertU128(params.maxAmount, "maxAmount");
  const amt = assertU128(params.amount, "amount");
  if (amt <= 0n || amt > maxAmt) {
    throw new RangeError(`IFRC2634ScopedPermit amount (${amt}) must satisfy 0 < amount <= maxAmount (${maxAmt})`);
  }
  return concatBytes(
    fip4Selector(
      "consumeScopedPermitAndCall(bytes32,address,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,uint128,uint128,u64,bytes,bytes)"
    ),
    parseCanonicalDigest(params.tokenOwnerTag, "tokenOwnerTag"),
    parseAddressOrBytes32(params.spender, "spender"),
    parseCanonicalDigest(params.spenderHash, "spenderHash"),
    parseCanonicalDigest(params.operationHash, "operationHash"),
    parseCanonicalDigest(params.genesisDigest, "genesisDigest"),
    parseCanonicalDigest(params.assetHash, "assetHash"),
    parseCanonicalDigest(params.domainSep, "domainSep"),
    parseCanonicalDigest(params.permitDigest, "permitDigest"),
    parseCanonicalDigest(params.permitNf, "permitNf"),
    u128le(maxAmt),
    u128le(amt),
    u64le(assertPositiveU64(params.expiryMs, "expiryMs")),
    encodeFip4Bytes(params.callbackData),
    encodeL2Proof(params.zkProof)
  );
}

/**
 * End-to-end `IFRC2634ScopedPermit` witness builder, STARK prover, and calldata encoder (`FRC-001`, `PRIVACY-002`).
 */
export function proveFrc2634ScopedPermit(params: {
  circuit: CompiledForlicaCircuitJson;
  /** Raw 32-byte wallet `spendKey` (automatically hashed to KoalaBear `spendSk`). */
  walletSpendKey: Uint8Array | string;
  tokenAddress: string | Uint8Array;
  spenderAddress: string | Uint8Array;
  chainId: bigint | number;
  genesisHash: Uint8Array | string;
  maxAmount: bigint;
  amount: bigint;
  expiryMs: bigint | number;
  callbackData: Uint8Array;
  /** Optional private 32-byte KoalaBear tagSalt (`PRIVACY-002`; defaults to all-zero canonical salt). */
  tagSalt?: Uint8Array | string;
  /** Optional canonical 32-byte KoalaBear nonce; randomly generated if omitted. */
  permitNonce?: Uint8Array | string;
  zkBlindingSeedHex?: string;
}): {
  proveResult: Fip114L2ProveResult;
  calldata: Uint8Array;
  tokenOwnerTag: Uint8Array;
  spenderHash: Uint8Array;
  operationHash: Uint8Array;
  genesisDigest: Uint8Array;
  assetHash: Uint8Array;
  domainSep: Uint8Array;
  scopeHash: Uint8Array;
  permitDigest: Uint8Array;
  permitNf: Uint8Array;
  permitNonce: Uint8Array;
} {
  const maxAmt = assertU128(params.maxAmount, "maxAmount");
  const amt = assertU128(params.amount, "amount");
  if (amt <= 0n || amt > maxAmt) {
    throw new RangeError(`IFRC2634ScopedPermit amount (${amt}) must satisfy 0 < amount <= maxAmount (${maxAmt})`);
  }
  const remainingCap = maxAmt - amt;
  const expiry = assertPositiveU64(params.expiryMs, "expiryMs");
  const tagSalt = params.tagSalt ? parseCanonicalDigest(params.tagSalt, "tagSalt") : new Uint8Array(32);
  const spendSk = deriveFrcKoalaSpendSk(params.walletSpendKey);
  const nonceBytes = new Uint8Array(32);
  if (!params.permitNonce) {
    globalThis.crypto.getRandomValues(nonceBytes);
  }
  const permitNonce = params.permitNonce
    ? parseCanonicalDigest(params.permitNonce, "permitNonce")
    : zkPoseidon2HashBytes(nonceBytes);
  nonceBytes.fill(0);

  try {
    const tokenRaw = parseAddressOrBytes32(params.tokenAddress, "tokenAddress");
    const spenderRaw = parseAddressOrBytes32(params.spenderAddress, "spenderAddress");
    const assetHash = zkPoseidon2HashBytes(tokenRaw);
    const spenderHash = zkPoseidon2HashBytes(spenderRaw);
    const operationHash = zkPoseidon2HashBytes(params.callbackData);
    const genesisDigest = zkPoseidon2HashBytes(parseBytes32(params.genesisHash, "genesisHash"));
    const domainSep = computeFrc2634ScopedDomainSeparator(tokenRaw, params.chainId, params.genesisHash);
    const tagCtx = zkPoseidon2Sponge(DOM_TAG_CTX, [assetHash, tagSalt]);
    const tokenOwnerTag = zkPoseidon2Sponge(DOM_CALLER_TAG, [spendSk, tagCtx]);
    const scopeHash = deriveFrc2634ScopedScopeHash(
      domainSep,
      genesisDigest,
      assetHash,
      spenderHash,
      operationHash
    );
    const permitDigest = deriveFrc2634ScopedPermitDigest(
      scopeHash,
      tokenOwnerTag,
      maxAmt,
      expiry,
      permitNonce
    );
    const permitNf = deriveFrc2634ScopedPermitNullifier(domainSep, spendSk, permitDigest);

    const proveResult = proveForlicaCircuit(params.circuit, tokenRaw, {
      privateDigests: {
        spendSk,
        tagSalt,
        permitNonce,
      },
      privateU128s: {
        remainingCap,
      },
      publicBytes32: {
        assetHash,
        tokenOwnerTag,
        domainSep,
        genesisDigest,
        spender: spenderRaw,
        spenderHash,
        operationHash,
        permitDigest,
        permitNf,
      },
      publicU128s: {
        maxAmount: maxAmt,
        amount: amt,
      },
      publicU64s: {
        expiryMs: expiry,
      },
      chainId: params.chainId,
      zkBlindingSeedHex: params.zkBlindingSeedHex,
    });

    const calldata = encodeFrc2634ConsumeScopedPermitAndCall({
      tokenOwnerTag,
      spender: spenderRaw,
      spenderHash,
      operationHash,
      genesisDigest,
      assetHash,
      domainSep,
      permitDigest,
      permitNf,
      maxAmount: maxAmt,
      amount: amt,
      expiryMs: expiry,
      callbackData: params.callbackData,
      zkProof: proveResult.proof,
    });

    return {
      proveResult,
      calldata,
      tokenOwnerTag,
      spenderHash,
      operationHash,
      genesisDigest,
      assetHash,
      domainSep,
      scopeHash,
      permitDigest,
      permitNf,
      permitNonce,
    };
  } finally {
    spendSk.fill(0);
  }
}

// --- FRC-4634 ---
export function encodeFrc4634Init(params: {
  name: string;
  symbol: string;
  decimals: number;
  iconUrl: string;
  /** Underlying asset contract address (`fort1...` Bech32m, 64-char hex, or 32-byte `Uint8Array`). */
  asset: Uint8Array | string;
  stewardCommitment: Uint8Array | string;
  chainId: bigint | number;
}): Uint8Array {
  return concatBytes(
    fip4Selector("init(string,string,u8,string,bytes32,bytes32,u64)"),
    encodeFip4String(params.name),
    encodeFip4String(params.symbol),
    new Uint8Array([assertU8(params.decimals, "decimals")]),
    encodeFip4String(params.iconUrl),
    parseAddressOrBytes32(params.asset, "asset"),
    parseCanonicalDigest(params.stewardCommitment, "stewardCommitment"),
    u64le(assertPositiveU64(params.chainId, "chainId"))
  );
}

export function encodeFrc4634ShieldedDeposit(params: {
  domainSep: Uint8Array | string;
  stewardComm: Uint8Array | string;
  depositNf: Uint8Array | string;
  assets: bigint;
  sharesOut: bigint;
  minSharesOut: bigint;
  shareCm0: Uint8Array | string;
  shareCm1: Uint8Array | string;
  auxHash: Uint8Array | string;
  encryptedNotes: Uint8Array;
  zkProof: Uint8Array;
}): Uint8Array {
  return concatBytes(
    fip4Selector(
      "shieldedDeposit(bytes32,bytes32,bytes32,uint128,uint128,uint128,bytes32,bytes32,bytes32,bytes,bytes)"
    ),
    parseCanonicalDigest(params.domainSep, "domainSep"),
    parseCanonicalDigest(params.stewardComm, "stewardComm"),
    parseCanonicalDigest(params.depositNf, "depositNf"),
    u128le(assertU128(params.assets, "assets")),
    u128le(assertU128(params.sharesOut, "sharesOut")),
    u128le(assertU128(params.minSharesOut, "minSharesOut")),
    parseCanonicalDigest(params.shareCm0, "shareCm0"),
    parseCanonicalDigest(params.shareCm1, "shareCm1"),
    parseCanonicalDigest(params.auxHash, "auxHash"),
    encodeFip4Bytes(params.encryptedNotes),
    encodeL2Proof(params.zkProof)
  );
}

export function encodeFrc4634ShieldedTransferShares(params: {
  domainSep: Uint8Array | string;
  anchorRoot: Uint8Array | string;
  nf0: Uint8Array | string;
  nf1: Uint8Array | string;
  outCm0: Uint8Array | string;
  outCm1: Uint8Array | string;
  auxHash: Uint8Array | string;
  encryptedNotes: Uint8Array;
  zkProof: Uint8Array;
}): Uint8Array {
  return concatBytes(
    fip4Selector("shieldedTransferShares(bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes,bytes)"),
    parseCanonicalDigest(params.domainSep, "domainSep"),
    parseCanonicalDigest(params.anchorRoot, "anchorRoot"),
    parseCanonicalDigest(params.nf0, "nf0"),
    parseCanonicalDigest(params.nf1, "nf1"),
    parseCanonicalDigest(params.outCm0, "outCm0"),
    parseCanonicalDigest(params.outCm1, "outCm1"),
    parseCanonicalDigest(params.auxHash, "auxHash"),
    encodeFip4Bytes(params.encryptedNotes),
    encodeL2Proof(params.zkProof)
  );
}

export function encodeFrc4634ShieldedRedeem(params: {
  domainSep: Uint8Array | string;
  anchorRoot: Uint8Array | string;
  nf0: Uint8Array | string;
  nf1: Uint8Array | string;
  changeCm: Uint8Array | string;
  sharesToRedeem: bigint;
  minAssetsOut: bigint;
  claimCommitment: Uint8Array | string;
  auxHash: Uint8Array | string;
  encryptedNotes: Uint8Array;
  zkProof: Uint8Array;
}): Uint8Array {
  return concatBytes(
    fip4Selector(
      "shieldedRedeem(bytes32,bytes32,bytes32,bytes32,bytes32,uint128,uint128,bytes32,bytes32,bytes,bytes)"
    ),
    parseCanonicalDigest(params.domainSep, "domainSep"),
    parseCanonicalDigest(params.anchorRoot, "anchorRoot"),
    parseCanonicalDigest(params.nf0, "nf0"),
    parseCanonicalDigest(params.nf1, "nf1"),
    parseCanonicalDigest(params.changeCm, "changeCm"),
    u128le(assertU128(params.sharesToRedeem, "sharesToRedeem")),
    u128le(assertU128(params.minAssetsOut, "minAssetsOut")),
    parseCanonicalDigest(params.claimCommitment, "claimCommitment"),
    parseCanonicalDigest(params.auxHash, "auxHash"),
    encodeFip4Bytes(params.encryptedNotes),
    encodeL2Proof(params.zkProof)
  );
}

export function encodeFrc4634ShieldedClaimRedemption(params: {
  domainSep: Uint8Array | string;
  redeemNf0: Uint8Array | string;
  claimCommitment: Uint8Array | string;
  claimNf: Uint8Array | string;
  auxHash: Uint8Array | string;
  encryptedPayout: Uint8Array;
  zkProof: Uint8Array;
}): Uint8Array {
  return concatBytes(
    fip4Selector("shieldedClaimRedemption(bytes32,bytes32,bytes32,bytes32,bytes32,bytes,bytes)"),
    parseCanonicalDigest(params.domainSep, "domainSep"),
    parseCanonicalDigest(params.redeemNf0, "redeemNf0"),
    parseCanonicalDigest(params.claimCommitment, "claimCommitment"),
    parseCanonicalDigest(params.claimNf, "claimNf"),
    parseCanonicalDigest(params.auxHash, "auxHash"),
    encodeFip4Bytes(params.encryptedPayout),
    encodeL2Proof(params.zkProof)
  );
}

export function encodeFrc4634ShieldedAccrueYield(params: {
  domainSep: Uint8Array | string;
  stewardComm: Uint8Array | string;
  yieldNf: Uint8Array | string;
  yieldAssets: bigint;
  auxHash: Uint8Array | string;
  zkProof: Uint8Array;
}): Uint8Array {
  return concatBytes(
    fip4Selector("shieldedAccrueYield(bytes32,bytes32,bytes32,uint128,bytes32,bytes)"),
    parseCanonicalDigest(params.domainSep, "domainSep"),
    parseCanonicalDigest(params.stewardComm, "stewardComm"),
    parseCanonicalDigest(params.yieldNf, "yieldNf"),
    u128le(assertU128(params.yieldAssets, "yieldAssets")),
    parseCanonicalDigest(params.auxHash, "auxHash"),
    encodeL2Proof(params.zkProof)
  );
}
