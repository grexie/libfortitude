import {
  bytesToHex,
  concatBytes,
  decodeFortAddress,
  decodeU128Le,
  deriveAddressBytes,
  ML_DSA_65_PUBLIC_KEY_BYTES,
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
  /** Optional 32-byte distinct operator identifier for V13 `fort:bft:wcomm:v2:` committee root parity (`SDK-005`). */
  operatorId?: Uint8Array;
}

/** Production V13 `fort-node/src/committee.rs::WeightedSeat` representation (`SDK-005`). */
export interface WeightedCommitteeSeat {
  /** Validator 32-byte address bytes or `fort1...` Bech32m address. */
  validator: Uint8Array | string;
  /** 32-byte operator identifier committed into `fort:bft:wcomm:v2:`. */
  operatorId: Uint8Array;
  /** Strictly positive integer voting weight (`u64 >= 1`). */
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

function normalizeValidatorBytes(v: Uint8Array | string): Uint8Array {
  const b = typeof v === "string" ? decodeFortAddress(v) : v;
  if (!(b instanceof Uint8Array) || b.length !== 32) {
    throw new Error("validator address must be 32 bytes");
  }
  return b;
}

/**
 * Production Protocol V13 weighted committee body matching `fort-node/src/committee.rs::compute_weighted_committee_root` (`SDK-005`):
 * sorted strictly by `validator` address ascending, encoding
 * `U32_LE(len) || (validator[32] || operator_id[32] || U64_LE(weight)) * len`.
 */
export function encodeWeightedCommitteeV2(seats: readonly WeightedCommitteeSeat[]): Uint8Array {
  const normalized = seats.map((s) => {
    const validator = normalizeValidatorBytes(s.validator);
    if (!(s.operatorId instanceof Uint8Array) || s.operatorId.length !== 32) {
      throw new Error("operatorId must be 32 bytes");
    }
    if (typeof s.weight !== "bigint" || s.weight <= 0n || s.weight > 0xffffffffffffffffn) {
      throw new RangeError("weighted committee seat weight must be a positive u64 bigint");
    }
    return { validator, operatorId: s.operatorId, weight: s.weight };
  });
  normalized.sort((a, b) => cmpBytes(a.validator, b.validator));
  const parts: Uint8Array[] = [u32le(normalized.length)];
  for (const s of normalized) {
    parts.push(s.validator, s.operatorId, u64le(s.weight));
  }
  return concatBytes(...parts);
}

/**
 * Production Protocol V13 canonical `BlockHeader.committee_root` matching
 * `fort-node/src/committee.rs::compute_weighted_committee_root` byte-for-byte (`SDK-005`):
 * `SHA3-256("fort:bft:wcomm:v2:" || U32_LE(len) || (validator[32] || operator_id[32] || U64_LE(weight))*)`
 * sorted by `validator` ascending.
 */
export function computeWeightedCommitteeRoot(seats: readonly WeightedCommitteeSeat[]): Uint8Array {
  return sha3256(concatBytes(te.encode("fort:bft:wcomm:v2:"), encodeWeightedCommitteeV2(seats)));
}

/** Exact integer `> 2/3` weighted supermajority check matching `fort-node::has_weighted_supermajority`. */
export function hasWeightedSupermajority(signedWeight: bigint, totalWeight: bigint): boolean {
  if (totalWeight <= 0n || signedWeight < 0n) return false;
  return signedWeight * 3n > totalWeight * 2n;
}

/**
 * Deterministic Protocol V13 weighted proposer selection matching
 * `fort-node/src/committee.rs::weighted_deterministic_proposer` byte-for-byte (`SDK-005`).
 */
export function weightedDeterministicProposer(
  seats: readonly WeightedCommitteeSeat[],
  height: bigint,
  round: number
): Uint8Array | null {
  if (seats.length === 0) return null;
  const positive = seats
    .filter((s) => s.weight > 0n)
    .map((s) => ({ validator: normalizeValidatorBytes(s.validator), weight: s.weight }));
  if (positive.length === 0) return null;
  positive.sort((a, b) => cmpBytes(a.validator, b.validator));
  const totalWeight = positive.reduce((acc, s) => acc + s.weight, 0n);
  if (totalWeight <= 0n) return null;
  const slotHash = sha3256(concatBytes(te.encode("fort:bft:wprop:v2:"), u64le(height), u32le(round)));
  const target = decodeU128Le(slotHash.subarray(0, 16)) % totalWeight;
  let acc = 0n;
  for (const s of positive) {
    acc += s.weight;
    if (target < acc) return s.validator.slice();
  }
  return positive[positive.length - 1].validator.slice();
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
    .map((c) => {
      if (c.operatorId !== undefined) {
        if (!(c.operatorId instanceof Uint8Array) || c.operatorId.length !== 32) {
          throw new Error("seat operatorId must be 32 bytes when provided");
        }
      }
      return {
        provider: new Uint8Array(c.provider),
        pubkey: new Uint8Array(c.pubkey),
        weight: c.weight,
        ...(c.operatorId ? { operatorId: new Uint8Array(c.operatorId) } : {}),
      };
    });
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

/**
 * @deprecated Legacy non-chain-bound v1 handover digest (cross-chain replayable — `SDK-005`).
 * Use `computeHandoverDigestChainBound` (`fort:committee:handover:v2:`) instead.
 */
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
 * Protocol V13+ weighted-committee handover digest helper (`SDK-005`) binding canonical
 * `fort:bft:wcomm:v2:` committee roots (`prevWeightedRoot`, `nextWeightedRoot`, which commit to
 * `(validator, operator_id, weight)` sorted by `validator` ASC) alongside `(chainId, genesisHash)`.
 */
export function computeWeightedHandoverDigestV3(
  chainId: bigint | number,
  genesisHash: Uint8Array,
  prevWeightedRoot: Uint8Array,
  nextWeightedRoot: Uint8Array,
  nextTotalWeight: bigint,
  boundaryHeight: bigint,
  stateRoot: Uint8Array
): Uint8Array {
  if (genesisHash.length !== 32) throw new Error("genesisHash must be 32 bytes");
  if (prevWeightedRoot.length !== 32) throw new Error("prevWeightedRoot must be 32 bytes");
  if (nextWeightedRoot.length !== 32) throw new Error("nextWeightedRoot must be 32 bytes");
  if (stateRoot.length !== 32) throw new Error("stateRoot must be 32 bytes");
  return sha3256(
    concatBytes(
      te.encode("fort:committee:handover:wcomm:v2:"),
      u64le(chainId),
      genesisHash,
      prevWeightedRoot,
      nextWeightedRoot,
      u64le(nextTotalWeight),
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
  /**
   * Optional V13+ `BlockHeader.committee_root` (`fort:bft:wcomm:v2:`) commitment (`SDK-005`).
   * When provided, `applyHandover()` verifies that `nextCommittee`'s `fort:bft:wcomm:v2:` root
   * matches `expectedNextWeightedRoot` AND verifies quorum signatures over
   * `computeWeightedHandoverDigestV3()` (committing both `prevWeightedRoot` and `nextWeightedRoot`)
   * when `useWeightedHandoverDigest` is `true` (or over `computeHandoverDigestChainBound()` otherwise).
   */
  expectedNextWeightedRoot?: Uint8Array;
  /** When `true` (default), verify quorum signatures over `computeWeightedHandoverDigestV3()` (`fort:committee:handover:wcomm:v2:`). Set `false` only for legacy v2 handovers. */
  useWeightedHandoverDigest?: boolean;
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
      ...(s.operatorId ? { operatorId: new Uint8Array(s.operatorId) } : {}),
    })),
    body: new Uint8Array(snap.body),
    root: new Uint8Array(snap.root),
  };
}

export interface CommitteeChainContext {
  chainId: bigint;
  genesisHash: Uint8Array;
  /** Optional initial checkpoint boundary height; subsequent handovers must have strictly higher `boundaryHeight` (`SDK-005`). */
  initialBoundaryHeight?: bigint;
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
    if (!(seat.pubkey instanceof Uint8Array) || seat.pubkey.length !== ML_DSA_65_PUBLIC_KEY_BYTES) {
      return `seat pubkey must be ${ML_DSA_65_PUBLIC_KEY_BYTES} bytes (ML-DSA-65)`;
    }
    if (!eqBytes(deriveAddressBytes(seat.pubkey), seat.provider)) {
      return "seat pubkey does not derive declared provider ID";
    }
    if (
      seat.operatorId !== undefined &&
      (!(seat.operatorId instanceof Uint8Array) || seat.operatorId.length !== 32)
    ) {
      return "seat operatorId must be 32 bytes when provided";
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
 * Independent FIP-109 light client (`[A13]`, `[LIB-02]`, `SDK-005`):
 * Holds only a deep-cloned pinned active committee, validates all committee invariants
 * (`10 <= seats <= 100`, positive weights, 10% cap, pubkey binding, canonical body/root) on
 * construction, REQUIRES explicit `(chainId, genesisHash)` `chainContext` (always signing/verifying
 * chain-bound `fort:committee:handover:v2:` digests to block cross-chain handover replay),
 * enforces strictly monotonic `boundaryHeight` across handovers, verifies strictly `> 2/3`
 * weighted quorum against its immutable denominator `D`, enforces proportional churn
 * `max(1, floor(n/10))`, refuses to let unauthenticated/invalid `applyHandover()` inputs poison
 * `stalled` (reserving `stalled` for explicit timeout/missed-epoch transitions via `markStalled()`),
 * and exposes `activeWeightedCommitteeRoot()` matching V13 `fort:bft:wcomm:v2:`.
 */
export class Fip109LightClient {
  private active: CommitteeSnapshot;
  private readonly chainContext: CommitteeChainContext;
  private lastBoundaryHeight: bigint | null;
  private stalled = false;

  constructor(initial: CommitteeSnapshot, chainContext: CommitteeChainContext) {
    const err = validateCommitteeSnapshot(initial);
    if (err) {
      throw new Error(`Invalid initial FIP-109 committee snapshot: ${err}`);
    }
    if (!chainContext || typeof chainContext !== "object") {
      throw new Error(
        "Fip109LightClient requires chainContext ({ chainId, genesisHash }) to prevent cross-chain handover replay (SDK-005)"
      );
    }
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
    let initBoundary: bigint | null = null;
    if (chainContext.initialBoundaryHeight !== undefined) {
      if (
        typeof chainContext.initialBoundaryHeight !== "bigint" ||
        chainContext.initialBoundaryHeight < 0n ||
        chainContext.initialBoundaryHeight > 0xffffffffffffffffn
      ) {
        throw new Error("chainContext.initialBoundaryHeight must be a valid u64 bigint");
      }
      initBoundary = chainContext.initialBoundaryHeight;
    }
    this.chainContext = {
      chainId: chainContext.chainId,
      genesisHash: new Uint8Array(chainContext.genesisHash),
      ...(initBoundary !== null ? { initialBoundaryHeight: initBoundary } : {}),
    };
    this.lastBoundaryHeight = initBoundary;
    this.active = cloneCommitteeSnapshot(initial);
  }

  activeCommittee(): CommitteeSnapshot {
    return cloneCommitteeSnapshot(this.active);
  }

  /** Returns the production V13 `fort:bft:wcomm:v2:` committee root for the active committee (`SDK-005`). */
  activeWeightedCommitteeRoot(): Uint8Array {
    return computeWeightedCommitteeRoot(
      this.active.seats.map((s) => ({
        validator: s.provider,
        operatorId: s.operatorId ?? s.provider,
        weight: s.weight,
      }))
    );
  }

  /** Returns the highest accepted handover `boundaryHeight`, or `null` before the first handover. */
  lastHandoverHeight(): bigint | null {
    return this.lastBoundaryHeight;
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
    // `SDK-005`: Enforce strictly increasing `boundaryHeight` (u64 > 0 and > previous handover height).
    if (
      typeof msg.boundaryHeight !== "bigint" ||
      msg.boundaryHeight <= 0n ||
      msg.boundaryHeight > 0xffffffffffffffffn
    ) {
      return { ok: false, reason: "boundaryHeight must be a positive u64 bigint" };
    }
    if (this.lastBoundaryHeight !== null && msg.boundaryHeight <= this.lastBoundaryHeight) {
      return {
        ok: false,
        reason: `boundaryHeight ${msg.boundaryHeight} must be strictly greater than previous boundaryHeight ${this.lastBoundaryHeight}`,
      };
    }
    const snapErr = validateCommitteeSnapshot(next);
    if (snapErr) {
      return { ok: false, reason: `${snapErr}; active committee unchanged` };
    }
    const nextWeightedRoot = computeWeightedCommitteeRoot(
      next.seats.map((s) => ({
        validator: s.provider,
        operatorId: s.operatorId ?? s.provider,
        weight: s.weight,
      }))
    );
    if (msg.expectedNextWeightedRoot !== undefined) {
      if (
        !(msg.expectedNextWeightedRoot instanceof Uint8Array) ||
        msg.expectedNextWeightedRoot.length !== 32
      ) {
        return { ok: false, reason: "expectedNextWeightedRoot must be 32 bytes" };
      }
      if (!eqBytes(nextWeightedRoot, msg.expectedNextWeightedRoot)) {
        return {
          ok: false,
          reason: "nextCommittee fort:bft:wcomm:v2: root does not match expectedNextWeightedRoot",
        };
      }
    }
    const maxChurn = maxChurnSeats(this.active.seats.length);
    const churn = countChurnChanges(this.active.seats, next.seats);
    if (churn > maxChurn) {
      return {
        ok: false,
        reason: `churn ${churn} exceeds proportional cap max(1, floor(${this.active.seats.length}/10)) = ${maxChurn}`,
      };
    }
    const useWeighted = msg.useWeightedHandoverDigest ?? true;
    let hoDigest: Uint8Array;
    try {
      hoDigest = useWeighted
        ? computeWeightedHandoverDigestV3(
            this.chainContext.chainId,
            this.chainContext.genesisHash,
            this.activeWeightedCommitteeRoot(),
            nextWeightedRoot,
            next.denominator,
            msg.boundaryHeight,
            msg.stateRoot
          )
        : computeHandoverDigestChainBound(
            this.chainContext.chainId,
            this.chainContext.genesisHash,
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
    this.lastBoundaryHeight = msg.boundaryHeight;
    this.stalled = false;
    return { ok: true };
  }

  verifyCheckpoint(checkpointDigest: Uint8Array, sigs: CommitteeSignature[]): boolean {
    return this.verifyWeightedQuorum(checkpointDigest, sigs);
  }
}
