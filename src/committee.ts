import { bytesToHex, concatBytes, sha3256, u32le, u64le, verifyMlDsa65 } from "./crypto.js";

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
  let seats = candidates
    .filter((c) => c.weight > 0n)
    .map((c) => ({ provider: c.provider, pubkey: c.pubkey, weight: c.weight }));
  seats.sort((a, b) => {
    if (a.weight !== b.weight) return a.weight > b.weight ? -1 : 1;
    return cmpBytes(a.provider, b.provider);
  });
  if (seats.length > maxSeats) seats = seats.slice(0, maxSeats);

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

export function countChurnChanges(prev: CommitteeSeat[], next: CommitteeSeat[]): number {
  const prevSet = new Set(prev.map((s) => bytesToHex(s.provider)));
  let added = 0;
  for (const s of next) {
    if (!prevSet.has(bytesToHex(s.provider))) added++;
  }
  return added;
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

/**
 * Independent FIP-109 light client (`[A13]`):
 * Holds only the pinned active committee, verifies strictly `> 2/3` weighted quorum against
 * its immutable denominator `D`, enforces proportional churn `max(1, floor(n/10))` and
 * minimum 10 eligible seats, freezes active committee on stall/insufficient quorum, and
 * verifies subsequent checkpoints under the newly promoted committee.
 */
export class Fip109LightClient {
  private active: CommitteeSnapshot;
  private stalled = false;

  constructor(initial: CommitteeSnapshot) {
    this.active = initial;
  }

  activeCommittee(): CommitteeSnapshot {
    return this.active;
  }

  isStalled(): boolean {
    return this.stalled;
  }

  verifyWeightedQuorum(digest: Uint8Array, sigs: CommitteeSignature[]): boolean {
    const byProv = new Map<string, CommitteeSeat>();
    for (const s of this.active.seats) byProv.set(bytesToHex(s.provider), s);
    const seen = new Set<string>();
    let weight = 0n;
    for (const sig of sigs) {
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
    if (!eqBytes(msg.prevRoot, this.active.root)) {
      this.stalled = true;
      return { ok: false, reason: "prevRoot mismatch; active committee frozen" };
    }
    if (msg.nextCommittee.seats.length < 10) {
      this.stalled = true;
      return { ok: false, reason: "next committee has fewer than 10 eligible seats; active committee frozen" };
    }
    const maxChurn = maxChurnSeats(this.active.seats.length);
    const churn = countChurnChanges(this.active.seats, msg.nextCommittee.seats);
    if (churn > maxChurn) {
      this.stalled = true;
      return {
        ok: false,
        reason: `churn ${churn} exceeds proportional cap max(1, floor(${this.active.seats.length}/10)) = ${maxChurn}`,
      };
    }
    const recomputedRoot = computeFip109CommitteeRoot(msg.nextCommittee.body);
    if (!eqBytes(recomputedRoot, msg.nextCommittee.root)) {
      this.stalled = true;
      return { ok: false, reason: "nextCommittee root does not match encoded 500B+ body" };
    }
    const hoDigest = computeHandoverDigest(
      msg.prevRoot,
      msg.nextCommittee.root,
      msg.nextCommittee.denominator,
      msg.boundaryHeight,
      msg.stateRoot
    );
    if (!this.verifyWeightedQuorum(hoDigest, msg.sigs)) {
      this.stalled = true;
      return { ok: false, reason: "insufficient weighted quorum (<= 2/3); active committee frozen" };
    }
    this.active = msg.nextCommittee;
    this.stalled = false;
    return { ok: true };
  }

  verifyCheckpoint(checkpointDigest: Uint8Array, sigs: CommitteeSignature[]): boolean {
    return this.verifyWeightedQuorum(checkpointDigest, sigs);
  }
}
