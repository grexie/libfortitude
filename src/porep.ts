import { shake256 } from "@noble/hashes/sha3";
import { bytesToHex, concatBytes, hexToBytes, sha3256, u32le, u64le, verifyMlDsa65 } from "./crypto.js";

const te = new TextEncoder();

export function porepHash(tag: string, payload: Uint8Array): Uint8Array {
  return sha3256(concatBytes(te.encode(`fort:porep:${tag}:v2:`), payload));
}

export function deriveProviderId(pubkey: Uint8Array): Uint8Array {
  return porepHash("provider", pubkey);
}

export interface Fip106SectorRecord {
  chainId: bigint;
  genesisHash: Uint8Array;
  profile: Uint8Array;
  providerPubkey: Uint8Array;
  sectorNumber: bigint;
  regEpoch: bigint;
  regAnchor: Uint8Array;
  regBeacon: Uint8Array;
  /** `0x00` = Reserved Capacity (RC), `0x01` = Archive Capacity (AC). */
  kind: 0 | 1;
  assignmentId: Uint8Array;
  commD: Uint8Array;
  commC: Uint8Array;
  commR: Uint8Array;
  replacesPcId: Uint8Array;
  precommitHeight: bigint;
  minChallengeDelay: bigint;
  proveWindow: bigint;
}

export const FIP106_MAX_INDEX_DRAWS = 256;

/**
 * FIP-106 §3.2 deterministic challenge index drawer (`SHAKE256("fort:porep:indices:v2:" || seed)`).
 * Keeps low 30 bits, discards index `0` and duplicates, preserves first-seen order.
 */
export function deriveFip106ChallengeIndices(seed: Uint8Array, count: number): number[] | null {
  const pre = concatBytes(te.encode("fort:porep:indices:v2:"), seed);
  const words = shake256(pre, { dkLen: FIP106_MAX_INDEX_DRAWS * 4 });
  const dv = new DataView(words.buffer, words.byteOffset, words.byteLength);
  const out: number[] = [];
  const seen = new Set<number>();
  for (let i = 0; i < FIP106_MAX_INDEX_DRAWS; i++) {
    const idx = dv.getUint32(i * 4, true) & 0x3fffffff;
    if (idx === 0 || seen.has(idx)) continue;
    seen.add(idx);
    out.push(idx);
    if (out.length === count) return out;
  }
  return null;
}

/** Canonical FIP-106 §3.3 `PreCommitSector` unsigned body. */
export function encodePreCommitUnsignedBody(
  context281: Uint8Array,
  pubkey1952: Uint8Array,
  commC: Uint8Array,
  commR: Uint8Array,
  proofBytes: Uint8Array
): Uint8Array {
  if (context281.length !== 281) throw new Error("context must be 281 bytes");
  if (pubkey1952.length !== 1952) throw new Error("pubkey must be 1952 bytes");
  return concatBytes(
    Uint8Array.of(0x01),
    context281,
    pubkey1952,
    commC,
    commR,
    u32le(proofBytes.length),
    proofBytes
  );
}

/** Canonical FIP-106 §3.3 `ProveCommitSector` unsigned body. */
export function encodeProveCommitUnsignedBody(
  chainId: bigint,
  genesisHash: Uint8Array,
  profile: Uint8Array,
  pcId: Uint8Array,
  proofBytes: Uint8Array
): Uint8Array {
  return concatBytes(
    Uint8Array.of(0x02),
    u64le(chainId),
    genesisHash,
    profile,
    pcId,
    u32le(proofBytes.length),
    proofBytes
  );
}

export interface Fip106DerivedIds {
  provider: Uint8Array;
  context281: Uint8Array;
  ticket: Uint8Array;
  precommitId: Uint8Array;
}

export function deriveFip106Ids(rec: Fip106SectorRecord): Fip106DerivedIds {
  const provider = deriveProviderId(rec.providerPubkey);
  const context281 = concatBytes(
    u64le(rec.chainId),
    rec.genesisHash,
    rec.profile,
    provider,
    u64le(rec.sectorNumber),
    u64le(rec.regEpoch),
    rec.regAnchor,
    rec.regBeacon,
    Uint8Array.of(rec.kind),
    rec.assignmentId,
    rec.commD,
    rec.replacesPcId
  );
  if (context281.length !== 281) {
    throw new Error(`FIP-106 registration context must be 281 bytes, got ${context281.length}`);
  }
  const ticket = porepHash("ticket", context281);
  const precommitId = porepHash("precommit", concatBytes(ticket, rec.commC, rec.commR));
  return { provider, context281, ticket, precommitId };
}

export interface Fip106ProveCommitSubmission {
  record: Fip106SectorRecord;
  challengeHeight: bigint;
  proveHeight: bigint;
  challengeSeed: Uint8Array;
  columnOpeningDigest: Uint8Array;
  /** Canonical ML-DSA-65 signature over `porepHash("prove", pc_id || challengeSeed || columnOpeningDigest)`. */
  signature: Uint8Array;
}

function eqBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

const ZERO32 = new Uint8Array(32);

export function isZero32(b: Uint8Array): boolean {
  return eqBytes(b, ZERO32);
}

export interface Fip106SerializedSector {
  record: {
    chainId: string;
    genesisHash: string;
    profile: string;
    providerPubkey: string;
    sectorNumber: string;
    regEpoch: string;
    regAnchor: string;
    regBeacon: string;
    kind: 0 | 1;
    assignmentId: string;
    commD: string;
    commC: string;
    commR: string;
    replacesPcId: string;
    precommitHeight: string;
    minChallengeDelay: string;
    proveWindow: string;
  };
  providerHex: string;
  pcIdHex: string;
  lineageHex: string;
  status: "Pending" | "Active" | "Retired" | "Expired";
}

export interface Fip106RegistrySnapshotJson {
  registeredProfiles: string[];
  authorizedAssignments: string[];
  reservedCommR: string[];
  highWaterSector: Record<string, string>;
  pendingReplacements: Record<string, string>;
  activeLineages: string[];
  sectors: Record<string, Fip106SerializedSector>;
}

/**
 * Full FIP-106 v2 sector admission state machine (`[A08]`):
 * - Validates registered proof profiles and authorized Archive Capacity (`AC`) assignments.
 * - Permanently reserves every `comm_r` upon precommit (even after expiry or retirement!).
 * - Enforces strictly increasing `sectorNumber` per provider (durable high-water mark).
 * - Enforces exact `precommitId` derivation from the submitted record (no stale ID reuse).
 * - Enforces at most one pending replacement successor per active RC sector.
 * - Enforces strict challenge timing `h_prove > h_challenge` and `h_prove <= h_expiry`.
 * - Verifies ML-DSA-65 signature over the prove-commit transcript (never accepts a bare boolean flag).
 * - Tracks strictly one credited lineage across atomic sector replacement.
 * - Supports durable JSON export/import (`exportStateJson` / `fromStateJson`) across fresh instances.
 */
export class Fip106SectorRegistry {
  private readonly registeredProfiles = new Set<string>();
  private readonly authorizedAssignments = new Set<string>();
  private readonly reservedCommR = new Set<string>();
  private readonly highWaterSector = new Map<string, bigint>();
  private readonly pendingReplacements = new Map<string, string>();
  private readonly precommits = new Map<
    string,
    {
      rec: Fip106SectorRecord;
      providerHex: string;
      pcId: Uint8Array;
      lineageHex: string;
      status: "Pending" | "Active" | "Retired" | "Expired";
    }
  >();
  private readonly activeLineages = new Set<string>();

  registerProfile(profile: Uint8Array): void {
    this.registeredProfiles.add(bytesToHex(profile));
  }

  authorizeAssignment(assignmentId: Uint8Array): void {
    this.authorizedAssignments.add(bytesToHex(assignmentId));
  }

  precommit(
    rec: Fip106SectorRecord,
    claimedPrecommitId: Uint8Array
  ): { ok: boolean; reason?: string; ticketHex?: string; pcIdHex?: string } {
    if (this.registeredProfiles.size > 0 && !this.registeredProfiles.has(bytesToHex(rec.profile))) {
      return { ok: false, reason: "unregistered FIP-106 proof profile" };
    }
    if (rec.kind === 1) {
      if (isZero32(rec.assignmentId) || !this.authorizedAssignments.has(bytesToHex(rec.assignmentId))) {
        return { ok: false, reason: "unauthorized archive assignment_id" };
      }
    } else if (!isZero32(rec.assignmentId)) {
      return { ok: false, reason: "reserved capacity (RC) must carry zero assignment_id" };
    }

    const { provider, ticket, precommitId } = deriveFip106Ids(rec);
    if (!eqBytes(claimedPrecommitId, precommitId)) {
      return { ok: false, reason: "pc_id mismatch for submitted sector record" };
    }

    const provHex = bytesToHex(provider);
    const prevHw = this.highWaterSector.get(provHex);
    if (prevHw !== undefined && rec.sectorNumber <= prevHw) {
      return { ok: false, reason: "sector_number not strictly increasing" };
    }

    const commRHex = bytesToHex(rec.commR);
    if (this.reservedCommR.has(commRHex)) {
      return { ok: false, reason: "comm_r is permanently reserved (including expired precommits)" };
    }

    const pcHex = bytesToHex(precommitId);
    let lineageHex = pcHex;
    if (!isZero32(rec.replacesPcId)) {
      const predHex = bytesToHex(rec.replacesPcId);
      const pred = this.precommits.get(predHex);
      if (!pred || pred.status !== "Active" || pred.providerHex !== provHex) {
        return { ok: false, reason: "replaces target is not an active sector owned by provider" };
      }
      if (this.pendingReplacements.has(predHex)) {
        return { ok: false, reason: "replacement target already has a pending successor" };
      }
      lineageHex = pred.lineageHex;
      this.pendingReplacements.set(predHex, pcHex);
    }

    this.highWaterSector.set(provHex, rec.sectorNumber);
    this.reservedCommR.add(commRHex);
    this.precommits.set(pcHex, {
      rec: { ...rec },
      providerHex: provHex,
      pcId: precommitId,
      lineageHex,
      status: "Pending",
    });
    return { ok: true, ticketHex: bytesToHex(ticket), pcIdHex: pcHex };
  }

  expirePending(pcId: Uint8Array, currentHeight: bigint): { ok: boolean; reason?: string } {
    const pcHex = bytesToHex(pcId);
    const entry = this.precommits.get(pcHex);
    if (!entry) return { ok: false, reason: "unknown precommit_id" };
    if (entry.status !== "Pending") return { ok: false, reason: "sector is not pending" };
    const hExpiry = entry.rec.precommitHeight + entry.rec.minChallengeDelay + entry.rec.proveWindow;
    if (currentHeight <= hExpiry) return { ok: false, reason: "precommit has not expired yet" };
    entry.status = "Expired";
    if (!isZero32(entry.rec.replacesPcId)) {
      this.pendingReplacements.delete(bytesToHex(entry.rec.replacesPcId));
    }
    return { ok: true };
  }

  proveCommit(
    sub: Fip106ProveCommitSubmission
  ): { ok: boolean; reason?: string; creditedLineages?: number } {
    const { precommitId } = deriveFip106Ids(sub.record);
    const pcHex = bytesToHex(precommitId);
    const entry = this.precommits.get(pcHex);
    if (!entry) {
      return { ok: false, reason: "unknown precommit_id" };
    }
    if (entry.status !== "Pending") {
      return { ok: false, reason: `precommit not pending (status=${entry.status})` };
    }

    const hChal = entry.rec.precommitHeight + entry.rec.minChallengeDelay;
    const hExpiry = hChal + entry.rec.proveWindow;
    if (sub.challengeHeight !== hChal) {
      return { ok: false, reason: "challenge_height does not match precommit + min_delay" };
    }
    if (sub.proveHeight <= hChal || sub.proveHeight > hExpiry) {
      return { ok: false, reason: "prove_height outside strict window (h_challenge, h_expiry]" };
    }

    const proofDigest = porepHash(
      "prove",
      concatBytes(entry.pcId, sub.challengeSeed, sub.columnOpeningDigest)
    );
    if (!verifyMlDsa65(entry.rec.providerPubkey, proofDigest, sub.signature)) {
      return { ok: false, reason: "invalid ML-DSA-65 prove-commit signature" };
    }

    entry.status = "Active";
    if (!isZero32(entry.rec.replacesPcId)) {
      const predHex = bytesToHex(entry.rec.replacesPcId);
      const pred = this.precommits.get(predHex);
      if (pred && pred.status === "Active") {
        pred.status = "Retired";
        this.activeLineages.delete(predHex);
      }
      this.pendingReplacements.delete(predHex);
    }
    this.activeLineages.add(pcHex);
    return { ok: true, creditedLineages: this.activeLineages.size };
  }

  creditedLineageCount(): number {
    return this.activeLineages.size;
  }

  isActive(pcIdHex: string): boolean {
    return this.precommits.get(pcIdHex)?.status === "Active";
  }

  isCommRReserved(commR: Uint8Array): boolean {
    return this.reservedCommR.has(bytesToHex(commR));
  }

  highWaterFor(provider: Uint8Array): bigint | undefined {
    return this.highWaterSector.get(bytesToHex(provider));
  }

  exportStateJson(): string {
    const sectors: Record<string, Fip106SerializedSector> = {};
    for (const [k, v] of this.precommits.entries()) {
      sectors[k] = {
        record: {
          chainId: v.rec.chainId.toString(),
          genesisHash: bytesToHex(v.rec.genesisHash),
          profile: bytesToHex(v.rec.profile),
          providerPubkey: bytesToHex(v.rec.providerPubkey),
          sectorNumber: v.rec.sectorNumber.toString(),
          regEpoch: v.rec.regEpoch.toString(),
          regAnchor: bytesToHex(v.rec.regAnchor),
          regBeacon: bytesToHex(v.rec.regBeacon),
          kind: v.rec.kind,
          assignmentId: bytesToHex(v.rec.assignmentId),
          commD: bytesToHex(v.rec.commD),
          commC: bytesToHex(v.rec.commC),
          commR: bytesToHex(v.rec.commR),
          replacesPcId: bytesToHex(v.rec.replacesPcId),
          precommitHeight: v.rec.precommitHeight.toString(),
          minChallengeDelay: v.rec.minChallengeDelay.toString(),
          proveWindow: v.rec.proveWindow.toString(),
        },
        providerHex: v.providerHex,
        pcIdHex: k,
        lineageHex: v.lineageHex,
        status: v.status,
      };
    }
    const snap: Fip106RegistrySnapshotJson = {
      registeredProfiles: Array.from(this.registeredProfiles),
      authorizedAssignments: Array.from(this.authorizedAssignments),
      reservedCommR: Array.from(this.reservedCommR),
      highWaterSector: Object.fromEntries(Array.from(this.highWaterSector.entries()).map(([k, v]) => [k, v.toString()])),
      pendingReplacements: Object.fromEntries(this.pendingReplacements.entries()),
      activeLineages: Array.from(this.activeLineages),
      sectors,
    };
    return JSON.stringify(snap);
  }

  static fromStateJson(raw: string): Fip106SectorRegistry {
    const snap = JSON.parse(raw) as Fip106RegistrySnapshotJson;
    const reg = new Fip106SectorRegistry();
    for (const p of snap.registeredProfiles) reg.registeredProfiles.add(p);
    for (const a of snap.authorizedAssignments) reg.authorizedAssignments.add(a);
    for (const r of snap.reservedCommR) reg.reservedCommR.add(r);
    for (const [k, v] of Object.entries(snap.highWaterSector)) reg.highWaterSector.set(k, BigInt(v));
    for (const [k, v] of Object.entries(snap.pendingReplacements)) reg.pendingReplacements.set(k, v);
    for (const l of snap.activeLineages) reg.activeLineages.add(l);
    for (const [k, s] of Object.entries(snap.sectors)) {
      reg.precommits.set(k, {
        rec: {
          chainId: BigInt(s.record.chainId),
          genesisHash: hexToBytes(s.record.genesisHash),
          profile: hexToBytes(s.record.profile),
          providerPubkey: hexToBytes(s.record.providerPubkey),
          sectorNumber: BigInt(s.record.sectorNumber),
          regEpoch: BigInt(s.record.regEpoch),
          regAnchor: hexToBytes(s.record.regAnchor),
          regBeacon: hexToBytes(s.record.regBeacon),
          kind: s.record.kind,
          assignmentId: hexToBytes(s.record.assignmentId),
          commD: hexToBytes(s.record.commD),
          commC: hexToBytes(s.record.commC),
          commR: hexToBytes(s.record.commR),
          replacesPcId: hexToBytes(s.record.replacesPcId),
          precommitHeight: BigInt(s.record.precommitHeight),
          minChallengeDelay: BigInt(s.record.minChallengeDelay),
          proveWindow: BigInt(s.record.proveWindow),
        },
        providerHex: s.providerHex,
        pcId: hexToBytes(s.pcIdHex),
        lineageHex: s.lineageHex,
        status: s.status,
      });
    }
    return reg;
  }
}
