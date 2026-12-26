import {
  bytesToHex,
  concatBytes,
  deriveAddressBytes,
  sha3256,
  u32le,
  u64le,
  verifyMlDsa65,
} from "./crypto.js";

const te = new TextEncoder();

export interface CommitteeSeat {
  provider: Uint8Array;
  pubkey: Uint8Array;
  weight: bigint;
}

export interface CommitteeSnapshot {
  epoch: bigint;
  denominator: bigint;
  seats: CommitteeSeat[];
  body: Uint8Array;
  root: Uint8Array;
}

/** Proportional churn rule per FIP-109 (`[A13]`): `max(1, floor(n / 10))`. */
export function maxChurnSeats(committeeSize: number): number {
  return Math.max(1, Math.floor(committeeSize / 10));
}

function cmpBytes(a: Uint8Array, b: Uint8Array): number {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return a.length - b.length;
}

function eqBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

/**
 * Exact FIP-109 canonical committee encoding (`[A13]`):
 * `U64_LE(epoch) || U64_LE(D) || U32_LE(count) || (provider[32] || U64_LE(weight)) * count`
 * For 12 seats: `8 + 8 + 4 + 12 * 40 = 500` bytes (excluding `"fort:committee:v1:"`).
 */
export function encodeFip109CommitteeBody(
  epoch: bigint,
  denominator: bigint,
  seats: CommitteeSeat[]
): Uint8Array {
  const sorted = [...seats].sort((a, b) => {
    if (a.weight !== b.weight) return a.weight > b.weight ? -1 : 1;
    return cmpBytes(a.provider, b.provider);
  });
  const parts: Uint8Array[] = [u64le(epoch), u64le(denominator), u32le(sorted.length)];
  for (const s of sorted) {
    if (s.provider.length !== 32) throw new Error("provider ID must be 32 bytes");
    parts.push(s.provider, u64le(s.weight));
  }
  return concatBytes(...parts);
}

export function computeFip109CommitteeRoot(body: Uint8Array): Uint8Array {
  return sha3256(concatBytes(te.encode("fort:committee:v1:"), body));
}

export function selectCappedCommittee(
  epoch: bigint,
  candidates: CommitteeSeat[],
  maxSeats = 100
): CommitteeSnapshot {
  if (!Number.isInteger(maxSeats) || maxSeats < 10) {
    throw new Error("FIP-109 committee maxSeats must be an integer >= 10");
  }
  let seats = candidates
    .filter((c) => c.weight > 0n)
    .map((c) => ({ provider: c.provider, pubkey: c.pubkey, weight: c.weight }));
  seats.sort((a, b) => {
    if (a.weight !== b.weight) return a.weight > b.weight ? -1 : 1;
    return cmpBytes(a.provider, b.provider);
  });
  // Deduplicate candidates by canonical 32-byte provider ID (retaining highest weight entry).
  const seenProviders = new Set<string>();
  seats = seats.filter((s) => {
    if (s.provider.length !== 32) {
      throw new Error("provider ID must be 32 bytes");
    }
    const hex = bytesToHex(s.provider);
    if (seenProviders.has(hex)) return false;
    seenProviders.add(hex);
    return true;
  });
  if (seats.length > maxSeats) seats = seats.slice(0, maxSeats);
  if (seats.length < 10) {
    throw new Error(
      `FIP-109 committee requires at least 10 positive-weight unique providers, got ${seats.length}`
    );
  }

  // Iterative fixed-point 10% cap: every seat satisfies weight * 10 <= denominator.
  while (seats.length > 0) {
    const denom = seats.reduce((acc, s) => acc + s.weight, 0n);
    const cap = denom / 10n;
    let changed = false;
    for (const s of seats) {
      if (s.weight > cap) {
        s.weight = cap;
        changed = true;
      }
    }
    if (!changed) break;
  }
  seats.sort((a, b) => {
    if (a.weight !== b.weight) return a.weight > b.weight ? -1 : 1;
    return cmpBytes(a.provider, b.provider);
  });
  const denominator = seats.reduce((acc, s) => acc + s.weight, 0n);
  if (denominator <= 0n || seats.some((s) => s.weight <= 0n)) {
    throw new Error("FIP-109 committee capping produced non-positive denominator or seat weight");
  }
  const body = encodeFip109CommitteeBody(epoch, denominator, seats);
  const root = computeFip109CommitteeRoot(body);
  return { epoch, denominator, seats, body, root };
}

export function computeHandoverDigest(
  prevRoot: Uint8Array,
  nextRoot: Uint8Array,
  nextDenominator: bigint,
  boundaryHeight: bigint,
  stateRoot: Uint8Array
): Uint8Array {
  if (prevRoot.length !== 32) throw new Error("prevRoot must be 32 bytes");
  if (nextRoot.length !== 32) throw new Error("nextRoot must be 32 bytes");
  if (stateRoot.length !== 32) throw new Error("stateRoot must be 32 bytes");
  return sha3256(
    concatBytes(
      te.encode("fort:committee:handover:v1:"),
      prevRoot,
      nextRoot,
      u64le(nextDenominator),
      u64le(boundaryHeight),
      stateRoot
    )
  );
}

/**
 * Chain-bound FIP-109 handover digest helper (`[LIB-02]`) for cross-chain replay protection
 * when both endpoints opt into explicit `(chainId, genesisHash)` binding.
 */
export function computeHandoverDigestChainBound(
  chainId: bigint | number,
  genesisHash: Uint8Array,
  prevRoot: Uint8Array,
  nextRoot: Uint8Array,
  nextDenominator: bigint,
  boundaryHeight: bigint,
  stateRoot: Uint8Array
): Uint8Array {
  if (genesisHash.length !== 32) throw new Error("genesisHash must be 32 bytes");
  if (prevRoot.length !== 32) throw new Error("prevRoot must be 32 bytes");
  if (nextRoot.length !== 32) throw new Error("nextRoot must be 32 bytes");
  if (stateRoot.length !== 32) throw new Error("stateRoot must be 32 bytes");
  return sha3256(
    concatBytes(
      te.encode("fort:committee:handover:v2:"),
      u64le(chainId),
      genesisHash,
      prevRoot,
      nextRoot,
      u64le(nextDenominator),
      u64le(boundaryHeight),
      stateRoot
    )
  );
}

/**
 * Symmetric committee churn between epochs: `Math.max(added, removed)` so neither rapid
 * additions nor mass removals can bypass the FIP-109 proportional churn cap (`[LIB-H08]`).
 */
export function countChurnChanges(prev: CommitteeSeat[], next: CommitteeSeat[]): number {
  const prevSet = new Set(prev.map((s) => bytesToHex(s.provider)));
  const nextSet = new Set(next.map((s) => bytesToHex(s.provider)));
  let added = 0;
  for (const hex of nextSet) {
    if (!prevSet.has(hex)) added++;
  }
  let removed = 0;
  for (const hex of prevSet) {
    if (!nextSet.has(hex)) removed++;
  }
  return Math.max(added, removed);
}

export interface CommitteeSignature {
  provider: Uint8Array;
  signature: Uint8Array;
}

export interface HandoverMessage {
  prevRoot: Uint8Array;
  nextCommittee: CommitteeSnapshot;
  boundaryHeight: bigint;
  stateRoot: Uint8Array;
  sigs: CommitteeSignature[];
}

export interface HandoverResult {
  ok: boolean;
  reason?: string;
}

function cloneCommitteeSnapshot(snap: CommitteeSnapshot): CommitteeSnapshot {
  return {
    epoch: snap.epoch,
    denominator: snap.denominator,
    seats: snap.seats.map((s) => ({
      provider: new Uint8Array(s.provider),
      pubkey: new Uint8Array(s.pubkey),
      weight: s.weight,
    })),
    body: new Uint8Array(snap.body),
    root: new Uint8Array(snap.root),
  };
}

export interface CommitteeChainContext {
  chainId: bigint;
  genesisHash: Uint8Array;
}

function validateCommitteeSnapshot(snap: CommitteeSnapshot): string | null {
  if (!snap) return "committee snapshot is required";
  if (snap.denominator <= 0n) {
    return "committee denominator must be positive";
  }
  if (!Array.isArray(snap.seats) || snap.seats.length < 10) {
    return "committee has fewer than 10 eligible seats";
  }
  if (snap.seats.length > 100) {
    return `committee exceeds FIP-109 maximum of 100 seats (got ${snap.seats.length})`;
  }
  if (!(snap.root instanceof Uint8Array) || snap.root.length !== 32) {
    return "committee root must be 32 bytes";
  }
  const seenProviders = new Set<string>();
  let weightSum = 0n;
  for (const seat of snap.seats) {
    if (!seat || !(seat.provider instanceof Uint8Array) || seat.provider.length !== 32) {
      return "seat provider ID must be 32 bytes";
    }
    const provHex = bytesToHex(seat.provider);
    if (seenProviders.has(provHex)) {
      return `duplicate provider ${provHex} in committee`;
    }
    seenProviders.add(provHex);
    if (seat.weight <= 0n) {
      return "seat weight must be positive";
    }
    if (seat.weight * 10n > snap.denominator) {
      return "seat weight exceeds 10% concentration ceiling";
    }
    if (!(seat.pubkey instanceof Uint8Array) || !eqBytes(deriveAddressBytes(seat.pubkey), seat.provider)) {
      return "seat pubkey does not derive declared provider ID";
    }
    weightSum += seat.weight;
  }
  if (weightSum !== snap.denominator) {
    return `seat weight sum ${weightSum} !== denominator ${snap.denominator}`;
  }
  let expectedBody: Uint8Array;
  try {
    expectedBody = encodeFip109CommitteeBody(snap.epoch, snap.denominator, snap.seats);
  } catch (e) {
    return (e as Error).message;
  }
  if (!(snap.body instanceof Uint8Array) || !eqBytes(expectedBody, snap.body)) {
    return "committee body does not match canonical re-encoding of seats/epoch/denominator";
  }
  const recomputedRoot = computeFip109CommitteeRoot(snap.body);
  if (!eqBytes(recomputedRoot, snap.root)) {
    return "committee root does not match encoded 500B+ body";
  }
  return null;
}

/**
 * Independent FIP-109 light client (`[A13]`, `[LIB-02]`):
 * Holds only a deep-cloned pinned active committee, validates all committee invariants
 * (`10 <= seats <= 100`, positive weights, 10% cap, pubkey binding, canonical body/root) on
 * construction, verifies strictly `> 2/3` weighted quorum against its immutable denominator `D`,
 * enforces proportional churn `max(1, floor(n/10))`, refuses to let unauthenticated/invalid
 * `applyHandover()` inputs poison `stalled` (reserving `stalled` for explicit timeout/missed-epoch
 * transitions via `markStalled()`), optionally binds handovers to `(chainId, genesisHash)` via
 * `computeHandoverDigestChainBound`, and verifies subsequent checkpoints under the promoted committee.
 */
export class Fip109LightClient {
  private active: CommitteeSnapshot;
  private readonly chainContext?: CommitteeChainContext;
  private stalled = false;

  constructor(initial: CommitteeSnapshot, chainContext?: CommitteeChainContext) {
    const err = validateCommitteeSnapshot(initial);
    if (err) {
      throw new Error(`Invalid initial FIP-109 committee snapshot: ${err}`);
    }
    if (chainContext !== undefined) {
      if (
        typeof chainContext.chainId !== "bigint" ||
        chainContext.chainId < 0n ||
        chainContext.chainId > 0xffffffffffffffffn
      ) {
        throw new Error("chainContext.chainId must be a valid u64 bigint");
      }
      if (!(chainContext.genesisHash instanceof Uint8Array) || chainContext.genesisHash.length !== 32) {
        throw new Error("chainContext.genesisHash must be 32 bytes");
      }
      this.chainContext = {
        chainId: chainContext.chainId,
        genesisHash: new Uint8Array(chainContext.genesisHash),
      };
    }
    this.active = cloneCommitteeSnapshot(initial);
  }

  activeCommittee(): CommitteeSnapshot {
    return cloneCommitteeSnapshot(this.active);
  }

  isStalled(): boolean {
    return this.stalled;
  }

  /**
   * Explicitly transitions the light client into the stalled/frozen epoch state upon an
   * observed epoch-boundary timeout or missed handover (`[LIB-02]`).
   */
  markStalled(): void {
    this.stalled = true;
  }

  verifyWeightedQuorum(digest: Uint8Array, sigs: CommitteeSignature[]): boolean {
    if (!(digest instanceof Uint8Array) || !Array.isArray(sigs)) {
      return false;
    }
    const byProv = new Map<string, CommitteeSeat>();
    for (const s of this.active.seats) byProv.set(bytesToHex(s.provider), s);
    const seen = new Set<string>();
    let weight = 0n;
    for (const sig of sigs) {
      if (
        !sig ||
        !(sig.provider instanceof Uint8Array) ||
        sig.provider.length !== 32 ||
        !(sig.signature instanceof Uint8Array)
      ) {
        continue;
      }
      const hex = bytesToHex(sig.provider);
      const seat = byProv.get(hex);
      if (!seat || seen.has(hex)) continue;
      if (verifyMlDsa65(seat.pubkey, digest, sig.signature)) {
        seen.add(hex);
        weight += seat.weight;
      }
    }
    return weight * 3n > this.active.denominator * 2n;
  }

  applyHandover(msg: HandoverMessage): HandoverResult {
    if (!msg || typeof msg !== "object") {
      return { ok: false, reason: "handover message is required" };
    }
    const next = msg.nextCommittee;
    if (!(msg.prevRoot instanceof Uint8Array) || msg.prevRoot.length !== 32) {
      return { ok: false, reason: "prevRoot must be 32 bytes" };
    }
    if (!(msg.stateRoot instanceof Uint8Array) || msg.stateRoot.length !== 32) {
      return { ok: false, reason: "stateRoot must be 32 bytes" };
    }
    if (!eqBytes(msg.prevRoot, this.active.root)) {
      return { ok: false, reason: "prevRoot mismatch; active committee unchanged" };
    }
    // `[AUD-07]` Enforce strictly sequential epoch handovers (`next.epoch === active.epoch + 1n`).
    if (!next || next.epoch !== this.active.epoch + 1n) {
      return {
        ok: false,
        reason: `next epoch ${next?.epoch} must equal active epoch + 1 (${this.active.epoch + 1n}); active committee unchanged`,
      };
    }
    const snapErr = validateCommitteeSnapshot(next);
    if (snapErr) {
      return { ok: false, reason: `${snapErr}; active committee unchanged` };
    }
    const maxChurn = maxChurnSeats(this.active.seats.length);
    const churn = countChurnChanges(this.active.seats, next.seats);
    if (churn > maxChurn) {
      return {
        ok: false,
        reason: `churn ${churn} exceeds proportional cap max(1, floor(${this.active.seats.length}/10)) = ${maxChurn}`,
      };
    }
    let hoDigest: Uint8Array;
    try {
      hoDigest = this.chainContext
        ? computeHandoverDigestChainBound(
            this.chainContext.chainId,
            this.chainContext.genesisHash,
            msg.prevRoot,
            next.root,
            next.denominator,
            msg.boundaryHeight,
            msg.stateRoot
          )
        : computeHandoverDigest(
            msg.prevRoot,
            next.root,
            next.denominator,
            msg.boundaryHeight,
            msg.stateRoot
          );
    } catch (e) {
      return { ok: false, reason: (e as Error).message };
    }
    if (!this.verifyWeightedQuorum(hoDigest, msg.sigs)) {
      return { ok: false, reason: "insufficient weighted quorum (<= 2/3); active committee unchanged" };
    }
    this.active = cloneCommitteeSnapshot(next);
    this.stalled = false;
    return { ok: true };
  }

  verifyCheckpoint(checkpointDigest: Uint8Array, sigs: CommitteeSignature[]): boolean {
    return this.verifyWeightedQuorum(checkpointDigest, sigs);
  }
}
