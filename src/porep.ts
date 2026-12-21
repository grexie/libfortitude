import { bytesToHex, concatBytes, sha3256, u64le, verifyMlDsa65 } from "./crypto.js";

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

/**
 * Full FIP-106 v2 sector admission state machine (`[A08]`):
 * - Authorizes Archive Capacity (`AC`) assignments against an explicit allowlist.
 * - Permanently reserves every `comm_r` upon precommit (even after expiry!).
 * - Enforces strictly increasing `sectorNumber` per provider.
 * - Enforces exact `precommitId` derivation from the submitted record (no stale ID reuse).
 * - Enforces strict challenge timing `h_prove > h_challenge` and `h_prove <= h_expiry`.
 * - Verifies ML-DSA-65 signature over the prove-commit transcript binding `pc_id`, `challengeSeed`,
 *   and `columnOpeningDigest` (never accepts a bare boolean flag).
 * - Tracks strictly one credited lineage across atomic sector replacement.
 */
export class Fip106SectorRegistry {
  private readonly authorizedAssignments = new Set<string>();
  private readonly reservedCommR = new Set<string>();
  private readonly highWaterSector = new Map<string, bigint>();
  private readonly precommits = new Map<
    string,
    {
      rec: Fip106SectorRecord;
      providerHex: string;
      pcId: Uint8Array;
      consumed: boolean;
      active: boolean;
    }
  >();
  private readonly activeLineages = new Set<string>();

  authorizeAssignment(assignmentId: Uint8Array): void {
    this.authorizedAssignments.add(bytesToHex(assignmentId));
  }

  precommit(
    rec: Fip106SectorRecord,
    claimedPrecommitId: Uint8Array
  ): { ok: boolean; reason?: string; ticketHex?: string; pcIdHex?: string } {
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

    if (!isZero32(rec.replacesPcId)) {
      const predHex = bytesToHex(rec.replacesPcId);
      const pred = this.precommits.get(predHex);
      if (!pred || !pred.active || pred.providerHex !== provHex) {
        return { ok: false, reason: "replaces target is not an active sector owned by provider" };
      }
    }

    this.highWaterSector.set(provHex, rec.sectorNumber);
    this.reservedCommR.add(commRHex);
    const pcHex = bytesToHex(precommitId);
    this.precommits.set(pcHex, {
      rec: { ...rec },
      providerHex: provHex,
      pcId: precommitId,
      consumed: false,
      active: false,
    });
    return { ok: true, ticketHex: bytesToHex(ticket), pcIdHex: pcHex };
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
    if (entry.consumed) {
      return { ok: false, reason: "precommit already consumed" };
    }

    const hChal = entry.rec.precommitHeight + entry.rec.minChallengeDelay;
    const hExpiry = hChal + entry.rec.proveWindow;
    if (sub.challengeHeight !== hChal) {
      return { ok: false, reason: "challenge_height does not match precommit + min_delay" };
    }
    // Strict inequality: proof MUST be included strictly AFTER challenge height!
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

    entry.consumed = true;
    entry.active = true;
    if (!isZero32(entry.rec.replacesPcId)) {
      const predHex = bytesToHex(entry.rec.replacesPcId);
      const pred = this.precommits.get(predHex);
      if (pred && pred.active) {
        pred.active = false;
        this.activeLineages.delete(predHex);
      }
    }
    this.activeLineages.add(pcHex);
    return { ok: true, creditedLineages: this.activeLineages.size };
  }

  creditedLineageCount(): number {
    return this.activeLineages.size;
  }

  isActive(pcIdHex: string): boolean {
    return this.precommits.get(pcIdHex)?.active ?? false;
  }
}
