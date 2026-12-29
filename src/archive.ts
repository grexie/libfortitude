import { sha3_256 } from "@noble/hashes/sha3";
import { bytesToHex } from "./crypto.js";
import {
  PROTOCOL_VERSION_V11_GENESIS_ECON,
  toCheckedBytes,
  verifyFinalityCertificate,
  type FinalityCertificateJson,
} from "./rpc.js";

const utf8 = (s: string): Uint8Array => new TextEncoder().encode(s);

function concat(...parts: Uint8Array[]): Uint8Array {
  const len = parts.reduce((a, p) => a + p.length, 0);
  const out = new Uint8Array(len);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

function readU16LE(b: Uint8Array, off: number): number {
  return b[off] | (b[off + 1] << 8);
}

function readU32LE(b: Uint8Array, off: number): number {
  return (
    (b[off] |
      (b[off + 1] << 8) |
      (b[off + 2] << 16) |
      (b[off + 3] << 24)) >>>
    0
  );
}

function readU64LE(b: Uint8Array, off: number): bigint {
  const lo = BigInt(readU32LE(b, off));
  const hi = BigInt(readU32LE(b, off + 4));
  return lo | (hi << 32n);
}

function eqBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

export interface SmtProofStep {
  /** `true` if `sibling` is the right child (current node is left child). */
  isRightSibling: boolean;
  siblingHash: Uint8Array;
}

export function smtKeyHash(rawKey: Uint8Array): Uint8Array {
  return sha3_256(concat(utf8("fort:smt:key:v2:"), rawKey));
}

export function smtValueHash(rawVal: Uint8Array): Uint8Array {
  return sha3_256(concat(utf8("fort:smt:val:v2:"), rawVal));
}

export function smtLeafHash(keyHash: Uint8Array, valHash: Uint8Array): Uint8Array {
  return sha3_256(concat(utf8("fort:smt:leaf:v2:"), keyHash, valHash));
}

export function smtNodeHash(left: Uint8Array, right: Uint8Array): Uint8Array {
  return sha3_256(concat(utf8("fort:smt:node:v2:"), left, right));
}

export function verifySmtProof(
  keyHash: Uint8Array,
  valHash: Uint8Array,
  steps: SmtProofStep[],
  expectedRoot: Uint8Array
): boolean {
  if (keyHash.length !== 32 || valHash.length !== 32 || expectedRoot.length !== 32) {
    return false;
  }
  // Canonical compressed SparseMerkleTrie depth is bounded by 256 bits (`fort-state/src/trie.rs`),
  // with bottom-up step `i` corresponding to trie depth `steps.length - 1 - i` and MSB-first bit
  // ordering `((keyHash[depth >> 3] >> (7 - (depth & 7))) & 1) !== 0` (`[LIB-03]`).
  if (!Array.isArray(steps) || steps.length > 256) {
    return false;
  }
  let cur = smtLeafHash(keyHash, valHash);
  for (let i = 0; i < steps.length; i++) {
    const s = steps[i];
    if (!s || !(s.siblingHash instanceof Uint8Array) || s.siblingHash.length !== 32) {
      return false;
    }
    const depth = steps.length - 1 - i;
    const bit = ((keyHash[depth >> 3] >> (7 - (depth & 7))) & 1) !== 0;
    const expectedIsRightSibling = !bit;
    if (s.isRightSibling !== expectedIsRightSibling) {
      return false;
    }
    cur = s.isRightSibling
      ? smtNodeHash(cur, s.siblingHash)
      : smtNodeHash(s.siblingHash, cur);
  }
  return eqBytes(cur, expectedRoot);
}

export function computeUnifiedStateRoot(
  accountsRoot: Uint8Array,
  noteRoot: Uint8Array,
  nullifierRoot: Uint8Array
): Uint8Array {
  return sha3_256(
    concat(utf8("fort:state-root:v1:"), accountsRoot, noteRoot, nullifierRoot)
  );
}

export interface ParsedFip108Manifest {
  chainId: bigint;
  genesisHash: Uint8Array;
  codecVersion: number;
  compressionId: number;
  startHeight: bigint;
  endHeight: bigint;
  firstBlockHash: Uint8Array;
  lastBlockHash: Uint8Array;
  stateRoot: Uint8Array;
  accountsRoot: Uint8Array;
  noteRoot: Uint8Array;
  nullifierRoot: Uint8Array;
  uncompressedLen: bigint;
  compressedLen: bigint;
  k: number;
  n: number;
  chunkBytes: number;
  certifiedCheckpointHeight: bigint;
  certifiedCheckpointHash: Uint8Array;
  segmentRoot: Uint8Array;
  shardRoots: Uint8Array[];
  providers: Uint8Array[];
  offsets: bigint[];
  manifestDigest: Uint8Array;
}

export function parseAndHashFip108Manifest(body: Uint8Array): ParsedFip108Manifest {
  if (body.length !== 1072) {
    throw new Error(`FIP-108 manifest body must be exactly 1,072 bytes, got ${body.length}`);
  }
  let o = 0;
  const take = (n: number) => {
    const s = body.slice(o, o + n);
    o += n;
    return s;
  };
  const chainId = readU64LE(body, o); o += 8;
  const genesisHash = take(32);
  const codecVersion = readU32LE(body, o); o += 4;
  const compressionId = readU32LE(body, o); o += 4;
  const startHeight = readU64LE(body, o); o += 8;
  const endHeight = readU64LE(body, o); o += 8;
  const firstBlockHash = take(32);
  const lastBlockHash = take(32);
  const stateRoot = take(32);
  const accountsRoot = take(32);
  const noteRoot = take(32);
  const nullifierRoot = take(32);
  const uncompressedLen = readU64LE(body, o); o += 8;
  const compressedLen = readU64LE(body, o); o += 8;
  const k = readU16LE(body, o); o += 2;
  const n = readU16LE(body, o); o += 2;
  const chunkBytes = readU32LE(body, o); o += 4;
  const certifiedCheckpointHeight = readU64LE(body, o); o += 8;
  const certifiedCheckpointHash = take(32);
  const segmentRoot = take(32);
  const shardRoots: Uint8Array[] = [];
  for (let i = 0; i < 10; i++) shardRoots.push(take(32));
  const providers: Uint8Array[] = [];
  for (let i = 0; i < 10; i++) providers.push(take(32));
  const offsets: bigint[] = [];
  for (let i = 0; i < 10; i++) {
    offsets.push(readU64LE(body, o));
    o += 8;
  }
  if (o !== 1072) {
    throw new Error(`internal manifest parse offset mismatch: ${o}`);
  }
  const manifestDigest = sha3_256(concat(utf8("fort:fip108:manifest:v2:"), body));
  return {
    chainId,
    genesisHash,
    codecVersion,
    compressionId,
    startHeight,
    endHeight,
    firstBlockHash,
    lastBlockHash,
    stateRoot,
    accountsRoot,
    noteRoot,
    nullifierRoot,
    uncompressedLen,
    compressedLen,
    k,
    n,
    chunkBytes,
    certifiedCheckpointHeight,
    certifiedCheckpointHash,
    segmentRoot,
    shardRoots,
    providers,
    offsets,
    manifestDigest,
  };
}

export interface ChunkProofStep {
  isRightSibling: boolean;
  siblingHash: Uint8Array;
}

export interface ArchiveChunkProof {
  chunkIndex: number;
  chunkBytes: Uint8Array;
  steps: ChunkProofStep[];
}

function merkleDepthForLeaves(leafCount: bigint): number {
  let n = leafCount;
  let depth = 0;
  while (n > 1n) {
    n = (n + 1n) / 2n;
    depth++;
  }
  return depth;
}

export function verifyFip113ChunkProof(
  chunkIndex: number,
  chunkBytes: Uint8Array,
  steps: ChunkProofStep[],
  expectedShardRoot: Uint8Array,
  expectedDepth?: number
): boolean {
  if (!Number.isSafeInteger(chunkIndex) || chunkIndex < 0) return false;
  if (expectedShardRoot.length !== 32) return false;
  if (expectedDepth !== undefined) {
    if (!Number.isSafeInteger(expectedDepth) || expectedDepth < 0 || steps.length !== expectedDepth) {
      return false;
    }
  }
  let cur = sha3_256(concat(utf8("fort:fip113:lf:"), chunkBytes));
  let idx = chunkIndex;
  for (let lvl = 0; lvl < steps.length; lvl++) {
    const st = steps[lvl];
    if (st.siblingHash.length !== 32) return false;
    const expectedIsRight = (idx % 2) === 0;
    if (st.isRightSibling !== expectedIsRight) return false;
    idx = Math.floor(idx / 2);
    cur = st.isRightSibling
      ? sha3_256(concat(utf8("fort:fip113:nd1:"), cur, st.siblingHash))
      : sha3_256(concat(utf8("fort:fip113:nd1:"), st.siblingHash, cur));
  }
  if (idx !== 0) return false;
  return eqBytes(cur, expectedShardRoot);
}

export interface ArchiveVerificationPins {
  /** Caller-pinned 32-byte ArchiveRegistry contract address (required for two-level verification). */
  expectedRegistryAddress?: Uint8Array;
  /** Caller-pinned non-empty expected manifest state/storage key (REQUIRED; fails closed if omitted — `SDK-007`). */
  expectedManifestStorageKey: Uint8Array;
  /** Optional explicit shard byte length when known externally. */
  expectedShardLength?: number;
}

export interface TwoLevelArchiveVerificationPins {
  /** Caller-pinned 32-byte ArchiveRegistry contract address (REQUIRED; fails closed if omitted). */
  expectedRegistryAddress: Uint8Array;
  /** Caller-pinned non-empty expected manifest storage key inside the ArchiveRegistry contract (REQUIRED; fails closed if omitted — `[LIB-03]`). */
  expectedManifestStorageKey: Uint8Array;
  /** Optional explicit shard byte length when known externally. */
  expectedShardLength?: number;
}

export interface CertifiedArchiveResponse {
  /** Certified archive manifest raw 1,072-byte body. */
  manifestBody: Uint8Array;
  /** Certified SMT key in `cert.roots.state_root` (derived from `archiveRegistryKey`). */
  manifestStateKey: Uint8Array;
  /** SMT inclusion proof binding `manifestDigest` directly into the trusted checkpoint's `state_root` (or certified `storage_root`). */
  manifestStateProof: SmtProofStep[];
  /** Optional raw account roots when certifying via `accounts_root` -> `state_root`. */
  noteRoot?: Uint8Array;
  nullifierRoot?: Uint8Array;
  /** Claimed assignment / placement fields. */
  provider: Uint8Array;
  shardIndex: number;
  sectorOffset: bigint;
  rangeOffset: number;
  rangeLength: number;
  requestedBytes: Uint8Array;
  chunks: ArchiveChunkProof[];
}

export interface VerifyCertifiedArchiveResult {
  ok: boolean;
  reason?: string;
  manifestDigestHex?: string;
}

/**
 * @deprecated Single-level archive verifier kept only for legacy fixtures (`SDK-007`).
 * Use `verifyCertifiedArchiveRangeTwoLevel()` for production contracts (which verifies both
 * contract `storage_root` AND `accounts_root` against a pinned `ArchiveRegistry` contract address).
 * Requires explicit caller-pinned `pins.expectedManifestStorageKey` and enforces exact `shardLen`
 * range and final-chunk bounds.
 */
export function verifyCertifiedArchiveRange(
  trustedRoster: string[],
  expectedChainId: number,
  expectedGenesisHash: Uint8Array,
  minQuorum: number,
  cert: FinalityCertificateJson,
  resp: CertifiedArchiveResponse,
  pins: ArchiveVerificationPins
): VerifyCertifiedArchiveResult {
  if (!(expectedGenesisHash instanceof Uint8Array) || expectedGenesisHash.length !== 32) {
    return { ok: false, reason: "expectedGenesisHash must be 32 bytes" };
  }
  if (!pins?.expectedManifestStorageKey || pins.expectedManifestStorageKey.length === 0) {
    return {
      ok: false,
      reason: "caller-pinned non-empty expectedManifestStorageKey is required (SDK-007)",
    };
  }
  if (!verifyFinalityCertificate(cert, expectedChainId, trustedRoster, minQuorum, expectedGenesisHash)) {
    return { ok: false, reason: "finality certificate failed roster/quorum/signature/genesis verification" };
  }
  const certStateRoot = toCheckedBytes(cert.roots.state_root, 32, "cert.roots.state_root");
  const certAccountsRoot = toCheckedBytes(cert.roots.accounts_root, 32, "cert.roots.accounts_root");
  const certNoteRoot = toCheckedBytes(cert.roots.note_root, 32, "cert.roots.note_root");
  const certNullifierRoot = toCheckedBytes(cert.roots.nullifier_root, 32, "cert.roots.nullifier_root");
  const certProto = cert.attestations[0]?.protocol_version ?? 0;
  if (certProto < PROTOCOL_VERSION_V11_GENESIS_ECON) {
    const recomputedStateRoot = computeUnifiedStateRoot(
      certAccountsRoot,
      certNoteRoot,
      certNullifierRoot
    );
    if (!eqBytes(recomputedStateRoot, certStateRoot)) {
      return { ok: false, reason: "checkpoint roots fail unified state_root recomputation" };
    }
  }

  let manifest: ParsedFip108Manifest;
  try {
    manifest = parseAndHashFip108Manifest(resp.manifestBody);
  } catch (e) {
    return { ok: false, reason: (e as Error).message };
  }

  if (manifest.chainId !== BigInt(expectedChainId)) {
    return { ok: false, reason: `manifest chain_id ${manifest.chainId} != expected ${expectedChainId}` };
  }
  if (!eqBytes(manifest.genesisHash, expectedGenesisHash)) {
    return { ok: false, reason: "manifest genesis_hash mismatch" };
  }
  if (manifest.startHeight > manifest.endHeight) {
    return {
      ok: false,
      reason: `manifest startHeight ${manifest.startHeight} exceeds endHeight ${manifest.endHeight}`,
    };
  }
  if (manifest.k <= 0 || manifest.k > manifest.n || manifest.n > 10) {
    return { ok: false, reason: `invalid erasure parameters k=${manifest.k}, n=${manifest.n}` };
  }
  if (manifest.chunkBytes <= 0) {
    return { ok: false, reason: "manifest chunkBytes must be positive" };
  }
  if (manifest.compressedLen <= 0n || manifest.uncompressedLen <= 0n) {
    return { ok: false, reason: "manifest compressedLen and uncompressedLen must be positive" };
  }
  const certBlockHash = toCheckedBytes(cert.block_hash, 32, "cert.block_hash");
  if (
    manifest.certifiedCheckpointHeight !== BigInt(cert.height) ||
    !eqBytes(manifest.certifiedCheckpointHash, certBlockHash)
  ) {
    return { ok: false, reason: "manifest does not bind the supplied certified checkpoint height/hash" };
  }

  if (!eqBytes(resp.manifestStateKey, pins.expectedManifestStorageKey)) {
    return { ok: false, reason: "manifestStateKey does not match caller-pinned expectedManifestStorageKey" };
  }

  // Bind manifestDigest directly into the certified checkpoint's accounts/registry SMT root!
  if (
    !verifySmtProof(
      smtKeyHash(resp.manifestStateKey),
      smtValueHash(manifest.manifestDigest),
      resp.manifestStateProof,
      certAccountsRoot
    )
  ) {
    return { ok: false, reason: "manifest digest failed SMT inclusion proof against certified accounts_root" };
  }

  if (!Number.isSafeInteger(resp.shardIndex) || resp.shardIndex < 0 || resp.shardIndex >= manifest.n) {
    return { ok: false, reason: `shardIndex ${resp.shardIndex} out of bounds (n=${manifest.n})` };
  }
  if (!eqBytes(manifest.providers[resp.shardIndex], resp.provider)) {
    return { ok: false, reason: "provider does not match certified manifest assignment" };
  }
  if (manifest.offsets[resp.shardIndex] !== resp.sectorOffset) {
    return { ok: false, reason: "sectorOffset does not match certified manifest placement" };
  }
  if (
    !Number.isSafeInteger(resp.rangeOffset) ||
    !Number.isSafeInteger(resp.rangeLength) ||
    resp.rangeOffset < 0 ||
    resp.rangeLength <= 0 ||
    !Number.isSafeInteger(resp.rangeOffset + resp.rangeLength) ||
    resp.rangeLength !== resp.requestedBytes.length
  ) {
    return { ok: false, reason: "invalid byte range interval or length mismatch" };
  }

  const expectedShardRoot = manifest.shardRoots[resp.shardIndex];
  const chunkSize = manifest.chunkBytes;
  if (
    pins?.expectedShardLength !== undefined &&
    (!Number.isSafeInteger(pins.expectedShardLength) || pins.expectedShardLength <= 0)
  ) {
    return { ok: false, reason: "expectedShardLength must be a positive safe integer" };
  }
  const shardLen =
    pins.expectedShardLength !== undefined
      ? BigInt(pins.expectedShardLength)
      : (manifest.compressedLen + BigInt(manifest.k) - 1n) / BigInt(manifest.k);
  if (BigInt(resp.rangeOffset) + BigInt(resp.rangeLength) > shardLen) {
    return {
      ok: false,
      reason: `requested range [${resp.rangeOffset}, ${resp.rangeOffset + resp.rangeLength}) exceeds shardLen (${shardLen})`,
    };
  }
  const totalChunks = (shardLen + BigInt(chunkSize) - 1n) / BigInt(chunkSize);
  const expectedDepth = merkleDepthForLeaves(totalChunks);
  const finalChunkRem = Number(shardLen % BigInt(chunkSize));
  const expectedFinalChunkLen = finalChunkRem === 0 ? chunkSize : finalChunkRem;

  const firstChunk = Math.floor(resp.rangeOffset / chunkSize);
  const lastChunk = Math.floor((resp.rangeOffset + resp.rangeLength - 1) / chunkSize);
  if (BigInt(lastChunk) >= totalChunks) {
    return { ok: false, reason: `requested range exceeds shard chunk count (${totalChunks})` };
  }
  const requiredChunks = lastChunk - firstChunk + 1;
  if (!Array.isArray(resp.chunks) || resp.chunks.length === 0 || resp.chunks.length > requiredChunks) {
    return {
      ok: false,
      reason: `unexpected chunk proof count ${resp.chunks?.length} (expected ${requiredChunks})`,
    };
  }
  const chunkMap = new Map<number, Uint8Array>();
  for (const ch of resp.chunks) {
    if (
      !Number.isSafeInteger(ch.chunkIndex) ||
      ch.chunkIndex < firstChunk ||
      ch.chunkIndex > lastChunk
    ) {
      return { ok: false, reason: `chunk ${ch.chunkIndex} outside requested range [${firstChunk}, ${lastChunk}]` };
    }
    if (chunkMap.has(ch.chunkIndex)) {
      return { ok: false, reason: `duplicate chunk index ${ch.chunkIndex}` };
    }
    if (ch.chunkBytes.length === 0 || ch.chunkBytes.length > chunkSize) {
      return { ok: false, reason: `chunk ${ch.chunkIndex} length ${ch.chunkBytes.length} out of bounds` };
    }
    if (!verifyFip113ChunkProof(ch.chunkIndex, ch.chunkBytes, ch.steps, expectedShardRoot, expectedDepth)) {
      return { ok: false, reason: `chunk ${ch.chunkIndex} failed FIP-113 Merkle proof` };
    }
    chunkMap.set(ch.chunkIndex, ch.chunkBytes);
  }
  if (chunkMap.size !== requiredChunks) {
    return { ok: false, reason: `missing required chunk proofs (got ${chunkMap.size}, expected ${requiredChunks})` };
  }

  const assembled = new Uint8Array(resp.rangeLength);
  let dst = 0;
  for (let ci = firstChunk; ci <= lastChunk; ci++) {
    const cBytes = chunkMap.get(ci);
    if (!cBytes) {
      return { ok: false, reason: `missing proof for required chunk ${ci}` };
    }
    const isFinalChunk = BigInt(ci) === totalChunks - 1n;
    const expectedLen = isFinalChunk ? expectedFinalChunkLen : chunkSize;
    if (cBytes.length !== expectedLen) {
      return {
        ok: false,
        reason: `${isFinalChunk ? "final" : "non-final"} chunk ${ci} length ${cBytes.length} != expected ${expectedLen}`,
      };
    }
    const cStart = ci * chunkSize;
    const sliceStart = Math.max(0, resp.rangeOffset - cStart);
    const sliceEnd = Math.min(cBytes.length, resp.rangeOffset + resp.rangeLength - cStart);
    if (sliceEnd <= sliceStart || sliceEnd > cBytes.length) {
      return { ok: false, reason: `chunk ${ci} slice out of bounds` };
    }
    assembled.set(cBytes.slice(sliceStart, sliceEnd), dst);
    dst += sliceEnd - sliceStart;
  }
  if (dst !== resp.rangeLength || !eqBytes(assembled, resp.requestedBytes)) {
    return { ok: false, reason: "reconstructed range bytes do not match returned requestedBytes" };
  }

  return { ok: true, manifestDigestHex: bytesToHex(manifest.manifestDigest) };
}

export interface TwoLevelCertifiedArchiveResponse {
  manifestBody: Uint8Array;
  registryAddress: Uint8Array;
  /** Encoded `Account.commitment()` inputs matching `fort_state::Account::commitment()`. */
  registryAccountNonce: bigint;
  registryAccountBalance: bigint;
  registryAccountCodeHash: Uint8Array | null;
  registryAccountStorageRoot: Uint8Array;
  manifestStorageKey: Uint8Array;
  storageProof: SmtProofStep[];
  accountProof: SmtProofStep[];
  provider: Uint8Array;
  shardIndex: number;
  sectorOffset: bigint;
  rangeOffset: number;
  rangeLength: number;
  requestedBytes: Uint8Array;
  chunks: ArchiveChunkProof[];
}

function u64leLocal(n: bigint): Uint8Array {
  if (n < 0n || n > 0xffffffffffffffffn) {
    throw new RangeError("u64 out of range");
  }
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, n, true);
  return b;
}

function u128leLocal(n: bigint): Uint8Array {
  if (n < 0n || n >= 1n << 128n) {
    throw new RangeError("u128 out of range");
  }
  const b = new Uint8Array(16);
  let v = n;
  for (let i = 0; i < 16; i++) {
    b[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return b;
}

export function computeAccountCommitment(
  nonce: bigint,
  balance: bigint,
  codeHash: Uint8Array | null,
  storageRoot: Uint8Array
): Uint8Array {
  if (codeHash !== null && (!(codeHash instanceof Uint8Array) || codeHash.length !== 32)) {
    throw new Error("account codeHash must be null or 32 bytes");
  }
  if (!(storageRoot instanceof Uint8Array) || storageRoot.length !== 32) {
    throw new Error("account storageRoot must be 32 bytes");
  }
  const codePart = codeHash
    ? concat(Uint8Array.of(1), codeHash)
    : Uint8Array.of(0);
  return sha3_256(concat(u64leLocal(nonce), u128leLocal(balance), codePart, storageRoot));
}

/**
 * Non-circular 2-level fresh-client verifier (`FIP-108` + `FIP-113`, `[A11]`, `[LIB-03]`):
 * Enforces `manifest.endHeight <= manifest.certifiedCheckpointHeight < certReg.height`,
 * verifies `certReg` against pinned roster and `expectedGenesisHash`, checks unified `state_root`,
 * verifies BOTH contract `storage_root` SMT inclusion (against caller-pinned `expectedManifestStorageKey`)
 * AND `accounts_root` SMT inclusion, and validates placement (`352/672/992`) plus chunk Merkle proofs
 * and exact range slice.
 */
export function verifyCertifiedArchiveRangeTwoLevel(
  trustedRoster: string[],
  expectedChainId: number,
  expectedGenesisHash: Uint8Array,
  minQuorum: number,
  certReg: FinalityCertificateJson,
  resp: TwoLevelCertifiedArchiveResponse,
  pins: TwoLevelArchiveVerificationPins
): VerifyCertifiedArchiveResult {
  if (!(expectedGenesisHash instanceof Uint8Array) || expectedGenesisHash.length !== 32) {
    return { ok: false, reason: "expectedGenesisHash must be 32 bytes" };
  }
  if (!pins?.expectedRegistryAddress || pins.expectedRegistryAddress.length !== 32) {
    return { ok: false, reason: "caller-pinned expectedRegistryAddress (32 bytes) is required" };
  }
  if (!pins.expectedManifestStorageKey || pins.expectedManifestStorageKey.length === 0) {
    return { ok: false, reason: "caller-pinned non-empty expectedManifestStorageKey is required" };
  }
  if (!eqBytes(resp.registryAddress, pins.expectedRegistryAddress)) {
    return { ok: false, reason: "registryAddress does not match caller-pinned expectedRegistryAddress" };
  }
  if (!eqBytes(resp.manifestStorageKey, pins.expectedManifestStorageKey)) {
    return { ok: false, reason: "manifestStorageKey does not match caller-pinned expectedManifestStorageKey" };
  }
  if (!verifyFinalityCertificate(certReg, expectedChainId, trustedRoster, minQuorum, expectedGenesisHash)) {
    return { ok: false, reason: "registry finality certificate failed roster/quorum/signature/genesis verification" };
  }
  const certStateRoot = toCheckedBytes(certReg.roots.state_root, 32, "certReg.roots.state_root");
  const certAccountsRoot = toCheckedBytes(certReg.roots.accounts_root, 32, "certReg.roots.accounts_root");
  const certNoteRoot = toCheckedBytes(certReg.roots.note_root, 32, "certReg.roots.note_root");
  const certNullifierRoot = toCheckedBytes(certReg.roots.nullifier_root, 32, "certReg.roots.nullifier_root");
  const certRegProto = certReg.attestations[0]?.protocol_version ?? 0;
  if (
    certRegProto < PROTOCOL_VERSION_V11_GENESIS_ECON &&
    !eqBytes(computeUnifiedStateRoot(certAccountsRoot, certNoteRoot, certNullifierRoot), certStateRoot)
  ) {
    return { ok: false, reason: "registry checkpoint roots fail unified state_root recomputation" };
  }

  let manifest: ParsedFip108Manifest;
  try {
    manifest = parseAndHashFip108Manifest(resp.manifestBody);
  } catch (e) {
    return { ok: false, reason: (e as Error).message };
  }

  if (manifest.chainId !== BigInt(expectedChainId)) {
    return { ok: false, reason: `manifest chain_id ${manifest.chainId} != expected ${expectedChainId}` };
  }
  if (!eqBytes(manifest.genesisHash, expectedGenesisHash)) {
    return { ok: false, reason: "manifest genesis_hash mismatch" };
  }
  if (manifest.startHeight > manifest.endHeight) {
    return {
      ok: false,
      reason: `manifest startHeight ${manifest.startHeight} exceeds endHeight ${manifest.endHeight}`,
    };
  }
  if (manifest.k <= 0 || manifest.k > manifest.n || manifest.n > 10) {
    return { ok: false, reason: `invalid erasure parameters k=${manifest.k}, n=${manifest.n}` };
  }
  if (manifest.chunkBytes <= 0) {
    return { ok: false, reason: "manifest chunkBytes must be positive" };
  }
  if (manifest.compressedLen <= 0n || manifest.uncompressedLen <= 0n) {
    return { ok: false, reason: "manifest compressedLen and uncompressedLen must be positive" };
  }
  if (
    manifest.endHeight > manifest.certifiedCheckpointHeight ||
    manifest.certifiedCheckpointHeight >= BigInt(certReg.height)
  ) {
    return { ok: false, reason: "manifest violates non-circular publication order (endHeight <= segCkpt < regHeight)" };
  }

  // Level 1: contract storage SMT -> registryAccountStorageRoot
  if (
    !verifySmtProof(
      smtKeyHash(resp.manifestStorageKey),
      smtValueHash(manifest.manifestDigest),
      resp.storageProof,
      resp.registryAccountStorageRoot
    )
  ) {
    return { ok: false, reason: "manifest digest failed contract storage SMT proof" };
  }

  // Level 2: accounts SMT -> certReg.roots.accounts_root
  let acctCommitment: Uint8Array;
  try {
    acctCommitment = computeAccountCommitment(
      resp.registryAccountNonce,
      resp.registryAccountBalance,
      resp.registryAccountCodeHash,
      resp.registryAccountStorageRoot
    );
  } catch (e) {
    return { ok: false, reason: (e as Error).message };
  }
  if (
    !verifySmtProof(
      smtKeyHash(resp.registryAddress),
      acctCommitment,
      resp.accountProof,
      certAccountsRoot
    )
  ) {
    return { ok: false, reason: "registry account failed accounts_root SMT proof" };
  }

  if (!Number.isSafeInteger(resp.shardIndex) || resp.shardIndex < 0 || resp.shardIndex >= manifest.n) {
    return { ok: false, reason: `shardIndex ${resp.shardIndex} out of bounds (n=${manifest.n})` };
  }
  if (!eqBytes(manifest.providers[resp.shardIndex], resp.provider)) {
    return { ok: false, reason: "provider does not match certified manifest assignment" };
  }
  if (manifest.offsets[resp.shardIndex] !== resp.sectorOffset) {
    return { ok: false, reason: "sectorOffset does not match certified manifest placement" };
  }
  if (
    !Number.isSafeInteger(resp.rangeOffset) ||
    !Number.isSafeInteger(resp.rangeLength) ||
    resp.rangeOffset < 0 ||
    resp.rangeLength <= 0 ||
    !Number.isSafeInteger(resp.rangeOffset + resp.rangeLength) ||
    resp.rangeLength !== resp.requestedBytes.length
  ) {
    return { ok: false, reason: "invalid byte range interval or length mismatch" };
  }

  const expectedShardRoot = manifest.shardRoots[resp.shardIndex];
  const chunkSize = manifest.chunkBytes;
  if (
    pins.expectedShardLength !== undefined &&
    (!Number.isSafeInteger(pins.expectedShardLength) || pins.expectedShardLength <= 0)
  ) {
    return { ok: false, reason: "expectedShardLength must be a positive safe integer" };
  }
  const shardLen =
    pins.expectedShardLength !== undefined
      ? BigInt(pins.expectedShardLength)
      : (manifest.compressedLen + BigInt(manifest.k) - 1n) / BigInt(manifest.k);
  if (BigInt(resp.rangeOffset) + BigInt(resp.rangeLength) > shardLen) {
    return {
      ok: false,
      reason: `requested range [${resp.rangeOffset}, ${resp.rangeOffset + resp.rangeLength}) exceeds shardLen (${shardLen})`,
    };
  }
  const totalChunks = (shardLen + BigInt(chunkSize) - 1n) / BigInt(chunkSize);
  const expectedDepth = merkleDepthForLeaves(totalChunks);
  const finalChunkRem = Number(shardLen % BigInt(chunkSize));
  const expectedFinalChunkLen = finalChunkRem === 0 ? chunkSize : finalChunkRem;

  const firstChunk = Math.floor(resp.rangeOffset / chunkSize);
  const lastChunk = Math.floor((resp.rangeOffset + resp.rangeLength - 1) / chunkSize);
  if (BigInt(lastChunk) >= totalChunks) {
    return { ok: false, reason: `requested range exceeds shard chunk count (${totalChunks})` };
  }
  const requiredChunks = lastChunk - firstChunk + 1;
  if (!Array.isArray(resp.chunks) || resp.chunks.length === 0 || resp.chunks.length > requiredChunks) {
    return {
      ok: false,
      reason: `unexpected chunk proof count ${resp.chunks?.length} (expected ${requiredChunks})`,
    };
  }
  const chunkMap = new Map<number, Uint8Array>();
  for (const ch of resp.chunks) {
    if (
      !Number.isSafeInteger(ch.chunkIndex) ||
      ch.chunkIndex < firstChunk ||
      ch.chunkIndex > lastChunk
    ) {
      return { ok: false, reason: `chunk ${ch.chunkIndex} outside requested range [${firstChunk}, ${lastChunk}]` };
    }
    if (chunkMap.has(ch.chunkIndex)) {
      return { ok: false, reason: `duplicate chunk index ${ch.chunkIndex}` };
    }
    if (ch.chunkBytes.length === 0 || ch.chunkBytes.length > chunkSize) {
      return { ok: false, reason: `chunk ${ch.chunkIndex} length ${ch.chunkBytes.length} out of bounds` };
    }
    if (!verifyFip113ChunkProof(ch.chunkIndex, ch.chunkBytes, ch.steps, expectedShardRoot, expectedDepth)) {
      return { ok: false, reason: `chunk ${ch.chunkIndex} failed FIP-113 Merkle proof` };
    }
    chunkMap.set(ch.chunkIndex, ch.chunkBytes);
  }
  if (chunkMap.size !== requiredChunks) {
    return { ok: false, reason: `missing required chunk proofs (got ${chunkMap.size}, expected ${requiredChunks})` };
  }

  const assembled = new Uint8Array(resp.rangeLength);
  let dst = 0;
  for (let ci = firstChunk; ci <= lastChunk; ci++) {
    const cBytes = chunkMap.get(ci);
    if (!cBytes) {
      return { ok: false, reason: `missing proof for required chunk ${ci}` };
    }
    const isFinalChunk = BigInt(ci) === totalChunks - 1n;
    const expectedLen = isFinalChunk ? expectedFinalChunkLen : chunkSize;
    if (cBytes.length !== expectedLen) {
      return {
        ok: false,
        reason: `${isFinalChunk ? "final" : "non-final"} chunk ${ci} length ${cBytes.length} != expected ${expectedLen}`,
      };
    }
    const cStart = ci * chunkSize;
    const sliceStart = Math.max(0, resp.rangeOffset - cStart);
    const sliceEnd = Math.min(cBytes.length, resp.rangeOffset + resp.rangeLength - cStart);
    if (sliceEnd <= sliceStart || sliceEnd > cBytes.length) {
      return { ok: false, reason: `chunk ${ci} slice out of bounds` };
    }
    assembled.set(cBytes.slice(sliceStart, sliceEnd), dst);
    dst += sliceEnd - sliceStart;
  }
  if (dst !== resp.rangeLength || !eqBytes(assembled, resp.requestedBytes)) {
    return { ok: false, reason: "reconstructed range bytes do not match returned requestedBytes" };
  }

  return { ok: true, manifestDigestHex: bytesToHex(manifest.manifestDigest) };
}
