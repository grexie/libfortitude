import { sha256 } from "@noble/hashes/sha2";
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

// Only the reduced observation fixture has a verifier. It grants no network capacity.
export const FIP106_OBSERVATION_PROFILE = "e634014d438e15141ac6dafa6cdde0c453bd69d5d5e4d75e11a4bb4cad3306e8";

function validRecord(r: Fip106SectorRecord): boolean {
  const ints = [r.chainId, r.sectorNumber, r.regEpoch, r.precommitHeight, r.minChallengeDelay, r.proveWindow];
  const digests = [r.genesisHash, r.profile, r.regAnchor, r.regBeacon, r.assignmentId,
    r.commD, r.commC, r.commR, r.replacesPcId];
  return ints.every(v => typeof v === "bigint" && v >= 0n && v < 1n << 64n)
    && r.minChallengeDelay > 0n && r.proveWindow > 0n
    && r.precommitHeight + r.minChallengeDelay + r.proveWindow < 1n << 64n
    && r.providerPubkey.length === 1952 && (r.kind === 0 || r.kind === 1)
    && digests.every(d => d.length === 32);
}

/** Input to the reference graph only. This does not verify a storage proof. */
export function referenceReplicaId(provider: Uint8Array, sector: bigint, ticket: Uint8Array, commD: Uint8Array): Uint8Array {
  if ([provider, ticket, commD].some(d => d.length !== 32) || sector < 0n || sector >= 1n << 64n)
    throw new RangeError("invalid replica input");
  const seed = new Uint8Array(32);
  seed[0] = 8;
  const id = sha256(concatBytes(provider, u64le(sector).reverse(), ticket, commD, seed));
  id[31] &= 63;
  return id;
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
  if (proofBytes.length > 262144 || commC.length !== 32 || commR.length !== 32)
    throw new RangeError("invalid precommit fields");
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
  if (proofBytes.length > 262144 || [genesisHash, profile, pcId].some(d => d.length !== 32)
      || chainId < 0n || chainId >= 1n << 64n) throw new RangeError("invalid prove-commit fields");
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
    if (bytesToHex(profile) !== FIP106_OBSERVATION_PROFILE) throw new Error("unsupported observation profile");
    this.registeredProfiles.add(bytesToHex(profile));
  }

  authorizeAssignment(assignmentId: Uint8Array): void {
    this.authorizedAssignments.add(bytesToHex(assignmentId));
  }

  precommit(
    rec: Fip106SectorRecord,
    claimedPrecommitId: Uint8Array
  ): { ok: boolean; reason?: string; ticketHex?: string; pcIdHex?: string } {
    if (!validRecord(rec)) return { ok: false, reason: "invalid record or height overflow" };
    if (!this.registeredProfiles.has(bytesToHex(rec.profile))) {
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
      if (!pred || pred.status !== "Active" || pred.providerHex !== provHex || pred.rec.kind !== 0) {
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
      rec: structuredClone(rec),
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
    if (!validRecord(sub.record) || sub.challengeSeed.length !== 32 || sub.columnOpeningDigest.length !== 32)
      return { ok: false, reason: "invalid prove-commit record" };
    const { precommitId } = deriveFip106Ids(sub.record);
    const pcHex = bytesToHex(precommitId);
    const entry = this.precommits.get(pcHex);
    if (!entry) {
      return { ok: false, reason: "unknown precommit_id" };
    }
    if (entry.status !== "Pending") {
      return { ok: false, reason: `precommit not pending (status=${entry.status})` };
    }

    if (entry.rec.precommitHeight !== sub.record.precommitHeight ||
        entry.rec.minChallengeDelay !== sub.record.minChallengeDelay ||
        entry.rec.proveWindow !== sub.record.proveWindow)
      return { ok: false, reason: "changed challenge schedule" };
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

    // `[AUD-14]` Re-check predecessor is still Active at activation time (FIP-106 §4.2)!
    if (!isZero32(entry.rec.replacesPcId)) {
      const predHex = bytesToHex(entry.rec.replacesPcId);
      const pred = this.precommits.get(predHex);
      if (!pred || pred.status !== "Active") {
        return {
          ok: false,
          reason: "replacement cancelled: predecessor sector is no longer Active",
        };
      }
      pred.status = "Retired";
      this.activeLineages.delete(predHex);
      this.pendingReplacements.delete(predHex);
    }
    entry.status = "Active";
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
    for (const p of snap.registeredProfiles) reg.registerProfile(hexToBytes(p));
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
    // Rebuild all redundant indices from the sector records. This checks
    // consistency only. Snapshots must still come from a trusted local store.
    const high = new Map<string, bigint>();
    const reserved = new Set<string>();
    const pending = new Map<string, string>();
    const active = new Set<string>();
    const numbers = new Set<string>();
    const successors = new Set<string>();
    for (const [id, e] of reg.precommits) {
      const r = e.rec;
      if (!validRecord(r) || !reg.registeredProfiles.has(bytesToHex(r.profile))
          || !["Pending", "Active", "Retired", "Expired"].includes(e.status)
          || (r.kind === 0 ? !isZero32(r.assignmentId) :
              isZero32(r.assignmentId) || !reg.authorizedAssignments.has(bytesToHex(r.assignmentId))))
        throw new Error("invalid stored sector");
      const { provider, precommitId } = deriveFip106Ids(r);
      const root = bytesToHex(r.commR);
      const key = e.providerHex + "/" + r.sectorNumber;
      if (id !== bytesToHex(precommitId) || id !== bytesToHex(e.pcId)
          || e.providerHex !== bytesToHex(provider) || reserved.has(root) || numbers.has(key))
        throw new Error("inconsistent stored sector identity");
      numbers.add(key);
      reserved.add(root);
      if ((high.get(e.providerHex) ?? -1n) < r.sectorNumber) high.set(e.providerHex, r.sectorNumber);
      if (e.status === "Active") active.add(id);
      if (isZero32(r.replacesPcId)) {
        if (e.lineageHex !== id) throw new Error("invalid lineage");
      } else {
        const parent = bytesToHex(r.replacesPcId);
        const prev = reg.precommits.get(parent);
        if (!prev || prev.providerHex !== e.providerHex || prev.rec.kind !== 0
            || prev.rec.sectorNumber >= r.sectorNumber || e.lineageHex !== prev.lineageHex
            || !["Active", "Retired"].includes(prev.status))
          throw new Error("invalid replacement");
        if (e.status === "Pending") {
          if (pending.has(parent) || prev.status !== "Active") throw new Error("invalid pending replacement");
          pending.set(parent, id);
        } else if (e.status !== "Expired") {
          if (successors.has(parent) || prev.status !== "Retired") throw new Error("invalid retirement");
          successors.add(parent);
        }
      }
    }
    for (const [id, e] of reg.precommits)
      if (e.status === "Retired" && !successors.has(id)) throw new Error("missing successor");
    if (active.size !== reg.activeLineages.size || [...active].some(k => !reg.activeLineages.has(k))
        || high.size !== reg.highWaterSector.size || [...high].some(([k,v]) => reg.highWaterSector.get(k) !== v)
        || pending.size !== reg.pendingReplacements.size || [...pending].some(([k,v]) => reg.pendingReplacements.get(k) !== v)
        || reserved.size !== reg.reservedCommR.size || [...reserved].some(k => !reg.reservedCommR.has(k)))
      throw new Error("inconsistent FIP-106 registry indices");
    return reg;
  }
}

/**
 * FIP-107 §3.2. Supply the independently verified assignment and beacon.
 * This helper derives a draw only. It never verifies or awards capacity.
 */
export function deriveFip107Window(
  record: Fip106SectorRecord,
  epoch: bigint,
  cohort: number,
  openingAnchor: Uint8Array,
  challengeBeacon: Uint8Array
): { header: Uint8Array; seed: Uint8Array; indices: number[] } | null {
  if (
    !validRecord(record) ||
    typeof epoch !== "bigint" ||
    epoch <= record.regEpoch ||
    epoch >= 1n << 64n ||
    !Number.isInteger(cohort) ||
    cohort < 0 ||
    cohort >= 60 ||
    openingAnchor.length !== 32 ||
    challengeBeacon.length !== 32
  ) {
    throw new RangeError("ineligible FIP-107 observation");
  }
  const { context281, precommitId } = deriveFip106Ids(record);
  const prefix = concatBytes(context281.subarray(0, 72), precommitId);
  const time = concatBytes(u64le(epoch), u32le(cohort));
  const seed = sha3256(
    concatBytes(
      te.encode("fort:post:challenge:v2:"),
      prefix,
      context281.subarray(72, 112),
      record.commR,
      time,
      openingAnchor,
      challengeBeacon
    )
  );
  const header = concatBytes(Uint8Array.of(1), prefix, time, seed);
  const raw = shake256(concatBytes(te.encode("fort:post:indices:v2:"), seed), { dkLen: 1024 });
  const dv = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  const unique = new Set<number>();
  for (let off = 0; off < raw.length; off += 4) {
    unique.add(dv.getUint32(off, true) & 0x7fffff);
    if (unique.size === 32) return { header, seed, indices: [...unique] };
  }
  return null;
}
