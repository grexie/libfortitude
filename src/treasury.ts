import { bytesToHex, sha3256 } from "./crypto.js";
import { decodeShieldedAddress, encodeShieldedAddress } from "./shielded.js";
import type { ShieldedPaymentAddress } from "./webauthn-prf.js";
import manifest from "./FIP-101-treasuries.json" with { type: "json" };

// Check the public manifest against independent pins, including equal-cap pools.
const pins = {
  grexie_treasury: [10_000_000, "715998e8ebe624aaecad8b9b139284ec7d588246fc2d8f9ec6261ff68f550f52"],
  ecosystem_grants: [15_000_000, "acad103abde6a10e6875d808b9e59f701e2e0306d0ccfbd3ad4d544363fd36ac"],
  community_adoption: [10_000_000, "0a8012098db56f39ce362f207a81aaa5fb6315c4c098b386b8d994073c88fbdf"],
  security_research: [5_000_000, "ea1fa26f0ccddecad2f9795cc7269459e11ad412e96f85c31d2f9c60e5b94647"],
} as const satisfies Record<keyof typeof manifest, readonly [number, string]>;

export type MainnetTreasury = keyof typeof pins;

/** FIP-101 draft mainnet recipient. This does not authorize a release or select a network. */
export function mainnetTreasuryRecipient(role: MainnetTreasury): ShieldedPaymentAddress {
  if (typeof role !== "string" || !Object.hasOwn(pins, role)) {
    throw new Error("unknown FIP-101 treasury");
  }
  const [cap, digest] = pins[role];
  const record = manifest[role];
  if (record.allocation_fort !== cap || record.address_sha3_256 !== digest ||
      bytesToHex(sha3256(new TextEncoder().encode(record.address))) !== digest) {
    throw new Error("wrong FIP-101 recipient or cap");
  }
  const recipient = decodeShieldedAddress(record.address);
  if (encodeShieldedAddress(recipient) !== record.address ||
      recipient.display_id !== record.display_id ||
      bytesToHex(Uint8Array.from(recipient.spend_pk)) !== record.spend_pk) {
    throw new Error("inconsistent FIP-101 public keys");
  }
  return recipient;
}

export const VESTING_TERM_MS = 315_360_000_000n;
const MAX_U64 = (1n << 64n) - 1n;

/** FIP-101 cumulative entitlement and claimable amount, in 18-decimal base units. */
export function treasuryVesting(role: MainnetTreasury, genesisMs: bigint, blockMs: bigint, released = 0n) {
  if (typeof role !== "string" || !Object.hasOwn(pins, role)) throw new Error("unknown treasury");
  if (typeof genesisMs !== "bigint" || typeof blockMs !== "bigint" || genesisMs < 0n ||
      genesisMs > MAX_U64 - VESTING_TERM_MS || blockMs < 0n || blockMs > MAX_U64) {
    throw new Error("invalid chain timestamp");
  }
  const cap = BigInt(pins[role][0]) * 10n ** 18n;
  const initial = cap / 10n;
  const elapsed = blockMs - genesisMs;
  const vested = elapsed < 0n ? 0n : elapsed >= VESTING_TERM_MS ? cap :
    initial + (cap - initial) * elapsed / VESTING_TERM_MS;
  if (typeof released !== "bigint" || released < 0n || released > vested) throw new Error("invalid release counter");
  return {cap, vested, claimable: vested - released, locked: cap - vested};
}

export const GREXIE_PRIVATE_SALE_CAP = 400_000n * 10n ** 18n;

/** Off-chain company inventory check only. Use finalized releases and a serialized ledger.
 * A delivery replaces its reservation. Later vesting cannot replenish the initial tranche.
 */
export function grexieSaleRemainingAfter(input: {
  chainId: number; source: MainnetTreasury; genesisMs: bigint; blockMs: bigint;
  released: bigint; otherCommitted: bigint; soldOrReserved: bigint; requested: bigint;
}): bigint {
  const {chainId, source, genesisMs, blockMs, released, otherCommitted, soldOrReserved, requested} = input;
  if (chainId !== 4134 || source !== "grexie_treasury" || blockMs < genesisMs)
    throw new Error("requires the production Grexie treasury after genesis");
  for (const n of [released, otherCommitted, soldOrReserved, requested]) {
    if (typeof n !== "bigint" || n < 0n || n >= (1n << 128n)) throw new RangeError("invalid inventory");
  }
  const initial = treasuryVesting(source, genesisMs, blockMs, released).cap / 10n;
  const inventory = (released < initial ? released : initial) - otherCommitted;
  const free = (inventory < GREXIE_PRIVATE_SALE_CAP ? inventory : GREXIE_PRIVATE_SALE_CAP) - soldOrReserved;
  if (free < requested) throw new Error("private sale exceeds remaining inventory");
  return free - requested;
}
