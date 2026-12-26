import { bytesToHex, sha3256 } from "./crypto.js";
import {
  decodeShieldedAddress,
  encodeShieldedAddressV2,
  isCanonicalKoalaSpendPk,
} from "./shielded.js";
import type { ShieldedPaymentAddress } from "./webauthn-prf.js";
import manifest from "./FIP-101-treasuries.json" with { type: "json" };

/**
 * Status of `FIP-101-treasuries.json` pins:
 * All four mainnet treasury recipients are canonical Protocol V8+ KoalaBear + Poseidon2-16
 * checksummed `forts2:` addresses generated and verified during the Grexie Vault custody ceremony.
 */
export const FIP101_TREASURY_KEY_FORMAT = "koalabear-forts2-v1" as const;

// Canonical KoalaBear forts2: mainnet treasury pins (matches fort-state/src/treasury.rs & specs/FIP-101-treasuries.json).
const pins = {
  grexie_treasury: [10_000_000, "fa6ac04af6b0615190926da2f476bcbbca01f23ff48c102518f0e58c3f1cd16b"],
  ecosystem_grants: [15_000_000, "0c48a1a1192295a5c9897cc01418d31d7eb572e889ba2bfddb9291f850cf3abd"],
  community_adoption: [10_000_000, "0cf276457395f9dde3a7df98efba7f473d393709bf481506aa3e1645dd516c50"],
  security_research: [5_000_000, "af11ae43bb0e5bbb4c0f785aa25f7b57e803c1ae3d119eb9b4f4623d6ffe3864"],
} as const satisfies Record<keyof typeof manifest, readonly [number, string]>;

export type MainnetTreasury = keyof typeof pins;

/**
 * FIP-101 mainnet treasury recipient (canonical KoalaBear `forts2:` address verified against
 * independent pins). This does not authorize a release or select a network.
 */
export function mainnetTreasuryRecipient(role: MainnetTreasury): ShieldedPaymentAddress {
  if (typeof role !== "string" || !Object.hasOwn(pins, role)) {
    throw new Error("unknown FIP-101 treasury");
  }
  const [cap, digest] = pins[role];
  const record = manifest[role];
  if (
    record.allocation_fort !== cap ||
    record.address_sha3_256 !== digest ||
    bytesToHex(sha3256(new TextEncoder().encode(record.address))) !== digest
  ) {
    throw new Error("wrong FIP-101 recipient or cap");
  }
  const recipient = decodeShieldedAddress(record.address);
  if (
    encodeShieldedAddressV2(recipient) !== record.address ||
    recipient.display_id !== record.display_id ||
    bytesToHex(Uint8Array.from(recipient.spend_pk)) !== record.spend_pk
  ) {
    throw new Error("inconsistent FIP-101 public keys");
  }
  return recipient;
}

/**
 * Fails closed unless the given treasury role or `ShieldedPaymentAddress` carries a canonical
 * Protocol V8 KoalaBear `spend_pk` (8 × u32 LE `< 2^31 - 2^24 + 1`), matching
 * `fort-state/src/treasury.rs` (`[LIB-C03]`).
 */
export function validateKoalaTreasuryRecipient(
  roleOrRecipient: MainnetTreasury | ShieldedPaymentAddress
): ShieldedPaymentAddress {
  const recipient =
    typeof roleOrRecipient === "string"
      ? mainnetTreasuryRecipient(roleOrRecipient)
      : roleOrRecipient;
  if (!recipient || !Array.isArray(recipient.spend_pk) || recipient.spend_pk.length !== 32) {
    throw new Error("invalid treasury recipient spend_pk");
  }
  const spk = Uint8Array.from(recipient.spend_pk);
  if (!isCanonicalKoalaSpendPk(spk)) {
    throw new Error(
      "treasury recipient spend_pk is not canonical Protocol V8 KoalaBear (legacy Goldilocks key requires custody re-derivation)"
    );
  }
  // Re-validate full canonical KoalaBear payment address (display_id + ML-KEM-768 ek + KoalaBear spend_pk)
  return decodeShieldedAddress(JSON.stringify(recipient));
}

export const VESTING_TERM_MS = 315_360_000_000n;
/** `FIP-101` minimum non-final release floor (10^12 base units = 0.000001 FORT, `[AUD-18]`). */
export const MIN_RELEASE_DUST = 1_000_000_000_000n;
const MAX_U64 = (1n << 64n) - 1n;

/** FIP-101 cumulative entitlement and claimable amount, in 18-decimal base units. */
export function treasuryVesting(
  role: MainnetTreasury,
  genesisMs: bigint,
  blockMs: bigint,
  released = 0n
) {
  if (typeof role !== "string" || !Object.hasOwn(pins, role)) throw new Error("unknown treasury");
  if (
    typeof genesisMs !== "bigint" ||
    typeof blockMs !== "bigint" ||
    genesisMs < 0n ||
    genesisMs > MAX_U64 - VESTING_TERM_MS ||
    blockMs < 0n ||
    blockMs > MAX_U64
  ) {
    throw new Error("invalid chain timestamp");
  }
  const cap = BigInt(pins[role][0]) * 10n ** 18n;
  const initial = cap / 10n;
  const elapsed = blockMs - genesisMs;
  const vested =
    elapsed < 0n
      ? 0n
      : elapsed >= VESTING_TERM_MS
        ? cap
        : initial + ((cap - initial) * elapsed) / VESTING_TERM_MS;
  if (typeof released !== "bigint" || released < 0n || released > vested) {
    throw new Error("invalid release counter");
  }
  const claimable = vested - released;
  const releasable = claimable > 0n && (vested === cap || claimable >= MIN_RELEASE_DUST);
  return { cap, vested, claimable, locked: cap - vested, releasable };
}

export const GREXIE_PRIVATE_SALE_CAP = 400_000n * 10n ** 18n;

/**
 * Off-chain company inventory check only. Use finalized releases and a serialized ledger.
 * A delivery replaces its reservation. Later vesting cannot replenish the initial tranche.
 */
export function grexieSaleRemainingAfter(input: {
  chainId: number;
  source: MainnetTreasury;
  genesisMs: bigint;
  blockMs: bigint;
  released: bigint;
  otherCommitted: bigint;
  soldOrReserved: bigint;
  requested: bigint;
}): bigint {
  const {
    chainId,
    source,
    genesisMs,
    blockMs,
    released,
    otherCommitted,
    soldOrReserved,
    requested,
  } = input;
  if (chainId !== 4134 || source !== "grexie_treasury" || blockMs < genesisMs) {
    throw new Error("requires the production Grexie treasury after genesis");
  }
  for (const n of [released, otherCommitted, soldOrReserved, requested]) {
    if (typeof n !== "bigint" || n < 0n || n >= 1n << 128n) throw new RangeError("invalid inventory");
  }
  const initial = treasuryVesting(source, genesisMs, blockMs, released).cap / 10n;
  const inventory = (released < initial ? released : initial) - otherCommitted;
  const free =
    (inventory < GREXIE_PRIVATE_SALE_CAP ? inventory : GREXIE_PRIVATE_SALE_CAP) - soldOrReserved;
  if (free < requested) throw new Error("private sale exceeds remaining inventory");
  return free - requested;
}
