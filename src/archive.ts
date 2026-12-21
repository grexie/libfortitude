import { sha3_256 } from "@noble/hashes/sha3.js";
import { bytesToHex } from "./crypto.js";
import { verifyFinalityCertificate, type FinalityCertificateJson } from "./rpc.js";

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
  let cur = smtLeafHash(keyHash, valHash);
  for (const s of steps) {
    if (s.siblingHash.length !== 32) return false;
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

export function verifyFip113ChunkProof(
  chunkBytes: Uint8Array,
  steps: ChunkProofStep[],
  expectedShardRoot: Uint8Array
): boolean {
  let cur = sha3_256(concat(utf8("fort:fip113:lf:"), chunkBytes));
  for (const st of steps) {
    if (st.siblingHash.length !== 32) return false;
    cur = st.isRightSibling
      ? sha3_256(concat(utf8("fort:fip113:nd1:"), cur, st.siblingHash))
      : sha3_256(concat(utf8("fort:fip113:nd1:"), st.siblingHash, cur));
  }
  return eqBytes(cur, expectedShardRoot);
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
 * Fresh-client end-to-end verifier (`FIP-108` + `FIP-113`, `[A11]`):
 * Accepts ONLY a pinned trusted validator roster, expected chain/genesis, a `FinalityCertificate`,
 * and an untrusted archive response. Verifies:
 * 1. Quorum certificate signatures against `trustedRoster` and `expectedChainId`.
 * 2. SMT inclusion proof binding `SHA3-256("fort:fip108:manifest:v2:" || manifestBody)` to `cert.roots.accounts_root` (and unified `state_root`).
 * 3. Certified manifest `chainId`, `genesisHash`, `certifiedCheckpointHeight`, `certifiedCheckpointHash`.
 * 4. Exact placement match for `(provider, shardIndex, sectorOffset)` in the manifest.
 * 5. Chunk Merkle proofs against `manifest.shardRoots[shardIndex]` and exact extracted byte interval `[rangeOffset, rangeOffset + rangeLength)`.
 */
export function verifyCertifiedArchiveRange(
  trustedRoster: string[],
  expectedChainId: number,
  expectedGenesisHash: Uint8Array,
  minQuorum: number,
  cert: FinalityCertificateJson,
  resp: CertifiedArchiveResponse
): VerifyCertifiedArchiveResult {
  if (!verifyFinalityCertificate(cert, expectedChainId, trustedRoster, minQuorum)) {
    return { ok: false, reason: "finality certificate failed roster/quorum/signature verification" };
  }
  const certStateRoot = Uint8Array.from(cert.roots.state_root);
  const certAccountsRoot = Uint8Array.from(cert.roots.accounts_root);
  const certNoteRoot = Uint8Array.from(cert.roots.note_root);
  const certNullifierRoot = Uint8Array.from(cert.roots.nullifier_root);
  const recomputedStateRoot = computeUnifiedStateRoot(
    certAccountsRoot,
    certNoteRoot,
    certNullifierRoot
  );
  if (!eqBytes(recomputedStateRoot, certStateRoot)) {
    return { ok: false, reason: "checkpoint roots fail unified state_root recomputation" };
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
  const certBlockHash = Uint8Array.from(cert.block_hash);
  if (
    manifest.certifiedCheckpointHeight !== BigInt(cert.height) ||
    !eqBytes(manifest.certifiedCheckpointHash, certBlockHash)
  ) {
    return { ok: false, reason: "manifest does not bind the supplied certified checkpoint height/hash" };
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

  if (resp.shardIndex < 0 || resp.shardIndex >= manifest.n) {
    return { ok: false, reason: `shardIndex ${resp.shardIndex} out of bounds (n=${manifest.n})` };
  }
  if (!eqBytes(manifest.providers[resp.shardIndex], resp.provider)) {
    return { ok: false, reason: "provider does not match certified manifest assignment" };
  }
  if (manifest.offsets[resp.shardIndex] !== resp.sectorOffset) {
    return { ok: false, reason: "sectorOffset does not match certified manifest placement" };
  }
  if (resp.rangeLength !== resp.requestedBytes.length || resp.rangeOffset < 0 || resp.rangeLength <= 0) {
    return { ok: false, reason: "invalid byte range interval or length mismatch" };
  }

  const expectedShardRoot = manifest.shardRoots[resp.shardIndex];
  const chunkSize = manifest.chunkBytes;
  const firstChunk = Math.floor(resp.rangeOffset / chunkSize);
  const lastChunk = Math.floor((resp.rangeOffset + resp.rangeLength - 1) / chunkSize);
  const chunkMap = new Map<number, Uint8Array>();
  for (const ch of resp.chunks) {
    if (!verifyFip113ChunkProof(ch.chunkBytes, ch.steps, expectedShardRoot)) {
      return { ok: false, reason: `chunk ${ch.chunkIndex} failed FIP-113 Merkle proof` };
    }
    chunkMap.set(ch.chunkIndex, ch.chunkBytes);
  }

  const assembled = new Uint8Array(resp.rangeLength);
  let dst = 0;
  for (let ci = firstChunk; ci <= lastChunk; ci++) {
    const cBytes = chunkMap.get(ci);
    if (!cBytes) {
      return { ok: false, reason: `missing proof for required chunk ${ci}` };
    }
    const cStart = ci * chunkSize;
    const sliceStart = Math.max(0, resp.rangeOffset - cStart);
    const sliceEnd = Math.min(cBytes.length, resp.rangeOffset + resp.rangeLength - cStart);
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
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, n, true);
  return b;
}

function u128leLocal(n: bigint): Uint8Array {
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
  const codePart = codeHash
    ? concat(Uint8Array.of(1), codeHash)
    : Uint8Array.of(0);
  return sha3_256(concat(u64leLocal(nonce), u128leLocal(balance), codePart, storageRoot));
}

/**
 * Non-circular 2-level fresh-client verifier (`FIP-108` + `FIP-113`, `[A11]`):
 * Enforces `manifest.endHeight <= manifest.certifiedCheckpointHeight < certReg.height`,
 * verifies `certReg` against pinned roster, checks unified `state_root`, verifies BOTH
 * contract `storage_root` SMT inclusion AND `accounts_root` SMT inclusion, and validates
 * placement (`352/672/992`) plus chunk Merkle proofs and exact range slice.
 */
export function verifyCertifiedArchiveRangeTwoLevel(
  trustedRoster: string[],
  expectedChainId: number,
  expectedGenesisHash: Uint8Array,
  minQuorum: number,
  certReg: FinalityCertificateJson,
  resp: TwoLevelCertifiedArchiveResponse
): VerifyCertifiedArchiveResult {
  if (!verifyFinalityCertificate(certReg, expectedChainId, trustedRoster, minQuorum)) {
    return { ok: false, reason: "registry finality certificate failed roster/quorum/signature verification" };
  }
  const certStateRoot = Uint8Array.from(certReg.roots.state_root);
  const certAccountsRoot = Uint8Array.from(certReg.roots.accounts_root);
  const certNoteRoot = Uint8Array.from(certReg.roots.note_root);
  const certNullifierRoot = Uint8Array.from(certReg.roots.nullifier_root);
  if (!eqBytes(computeUnifiedStateRoot(certAccountsRoot, certNoteRoot, certNullifierRoot), certStateRoot)) {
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
  const acctCommitment = computeAccountCommitment(
    resp.registryAccountNonce,
    resp.registryAccountBalance,
    resp.registryAccountCodeHash,
    resp.registryAccountStorageRoot
  );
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

  if (resp.shardIndex < 0 || resp.shardIndex >= manifest.n) {
    return { ok: false, reason: `shardIndex ${resp.shardIndex} out of bounds (n=${manifest.n})` };
  }
  if (!eqBytes(manifest.providers[resp.shardIndex], resp.provider)) {
    return { ok: false, reason: "provider does not match certified manifest assignment" };
  }
  if (manifest.offsets[resp.shardIndex] !== resp.sectorOffset) {
    return { ok: false, reason: "sectorOffset does not match certified manifest placement" };
  }
  if (resp.rangeLength !== resp.requestedBytes.length || resp.rangeOffset < 0 || resp.rangeLength <= 0) {
    return { ok: false, reason: "invalid byte range interval or length mismatch" };
  }

  const expectedShardRoot = manifest.shardRoots[resp.shardIndex];
  const chunkSize = manifest.chunkBytes;
  const firstChunk = Math.floor(resp.rangeOffset / chunkSize);
  const lastChunk = Math.floor((resp.rangeOffset + resp.rangeLength - 1) / chunkSize);
  const chunkMap = new Map<number, Uint8Array>();
  for (const ch of resp.chunks) {
    if (!verifyFip113ChunkProof(ch.chunkBytes, ch.steps, expectedShardRoot)) {
      return { ok: false, reason: `chunk ${ch.chunkIndex} failed FIP-113 Merkle proof` };
    }
    chunkMap.set(ch.chunkIndex, ch.chunkBytes);
  }

  const assembled = new Uint8Array(resp.rangeLength);
  let dst = 0;
  for (let ci = firstChunk; ci <= lastChunk; ci++) {
    const cBytes = chunkMap.get(ci);
    if (!cBytes) {
      return { ok: false, reason: `missing proof for required chunk ${ci}` };
    }
    const cStart = ci * chunkSize;
    const sliceStart = Math.max(0, resp.rangeOffset - cStart);
    const sliceEnd = Math.min(cBytes.length, resp.rangeOffset + resp.rangeLength - cStart);
    assembled.set(cBytes.slice(sliceStart, sliceEnd), dst);
    dst += sliceEnd - sliceStart;
  }
  if (dst !== resp.rangeLength || !eqBytes(assembled, resp.requestedBytes)) {
    return { ok: false, reason: "reconstructed range bytes do not match returned requestedBytes" };
  }

  return { ok: true, manifestDigestHex: bytesToHex(manifest.manifestDigest) };
}
