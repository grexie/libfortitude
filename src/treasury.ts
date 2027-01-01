import {
  bytesToHex,
  concatBytes,
  encodeFortAddress,
  hexToBytes,
  KEM_ALG_ML_KEM_1024,
  KEM_ALG_ML_KEM_768,
  ML_KEM_1024_EK_BYTES,
  ML_KEM_768_EK_BYTES,
  sha3256,
} from "./crypto.js";
import {
  decodeShieldedAddress,
  encodeShieldedAddressV2,
  encodeShieldedAddressV3,
  isCanonicalKoalaSpendPk,
} from "./shielded.js";
import type { ShieldedPaymentAddress, ShieldedPaymentAddressWire } from "./webauthn-prf.js";
import manifest from "./FIP-101-treasuries.json" with { type: "json" };

const te = new TextEncoder();

/**
 * Status of `FIP-101-treasuries.json` pins:
 * Canonical FIP-101 / FIP-116 / FIP-118 5-pool multi-horizon schedule (`fip101-dao-v2`) with
 * FIP-118 `ML-KEM-1024` `forts3:` Grexie Development Treasury recipient (`index 0`, 10y) and 4
 * on-chain Fortitude Grants DAO pools (`indices 1..=4`, 20y).
 */
export const FIP101_TREASURY_KEY_FORMAT = "koalabear-forts3-mlkem1024-v1" as const;
export const FIP101_SCHEDULE_VERSION = "fip101-dao-v2" as const;

/** 10 nominal 365-day years in milliseconds (`grexie_treasury`, role `0`, matching `fort-state/src/vesting.rs::TERM_MS_10Y`). */
export const VESTING_TERM_MS_10Y = 315_360_000_000n;
/** 20 nominal 365-day years in milliseconds (Fortitude Grants DAO pools, roles `1..=4`, matching `TERM_MS_20Y`). */
export const VESTING_TERM_MS_20Y = 630_720_000_000n;
/** Alias for the 10-year Grexie Development Treasury vesting term (`VESTING_TERM_MS_10Y`). */
export const VESTING_TERM_MS = VESTING_TERM_MS_10Y;
/** `FIP-101` minimum non-final release floor (10^12 base units = 0.000001 FORT, `[AUD-18]`). */
export const MIN_RELEASE_DUST = 1_000_000_000_000n;
const MAX_U64 = (1n << 64n) - 1n;

// Independent compile-time pins matching `fort-state/src/vesting.rs::CAPS` & `specs/FIP-101.md` (`Codex SDK-001`, `MONETARY-012`).
const ACTIVE_POOL_PINS = {
  grexie_treasury: {
    roleIndex: 0,
    allocationFort: 8_500_000,
    termMs: VESTING_TERM_MS_10Y,
    beneficiaryKind: "shielded_wallet" as const,
    daoPoolId: null as null,
    addressSha3256: "535ab3f37381e9e7b6e9a9ebf19af5610c66eaae35eea4cc10617d578db6a99a",
  },
  ecosystem_grants: {
    roleIndex: 1,
    allocationFort: 15_000_000,
    termMs: VESTING_TERM_MS_20Y,
    beneficiaryKind: "grants_dao_pool" as const,
    daoPoolId: 1 as const,
  },
  community_adoption: {
    roleIndex: 2,
    allocationFort: 6_000_000,
    termMs: VESTING_TERM_MS_20Y,
    beneficiaryKind: "grants_dao_pool" as const,
    daoPoolId: 2 as const,
  },
  security_research: {
    roleIndex: 3,
    allocationFort: 7_000_000,
    termMs: VESTING_TERM_MS_20Y,
    beneficiaryKind: "grants_dao_pool" as const,
    daoPoolId: 3 as const,
  },
  sponsored_transactions: {
    roleIndex: 4,
    allocationFort: 2_000_000,
    termMs: VESTING_TERM_MS_20Y,
    beneficiaryKind: "grants_dao_pool" as const,
    daoPoolId: 4 as const,
  },
} as const;

const LEGACY_PRE_DAO_PINS = {
  grexie_treasury: [10_000_000, "fa6ac04af6b0615190926da2f476bcbbca01f23ff48c102518f0e58c3f1cd16b", true],
  ecosystem_grants: [15_000_000, "0c48a1a1192295a5c9897cc01418d31d7eb572e889ba2bfddb9291f850cf3abd", true],
  community_adoption: [10_000_000, "0cf276457395f9dde3a7df98efba7f473d393709bf481506aa3e1645dd516c50", true],
  security_research: [5_000_000, "af11ae43bb0e5bbb4c0f785aa25f7b57e803c1ae3d119eb9b4f4623d6ffe3864", true],
} as const;

/** Canonical 5-role FIP-101 / FIP-116 genesis vesting pools (`Codex SDK-001`, `MONETARY-012`). */
export const FIP101_GENESIS_POOLS = Object.freeze({
  grexie_treasury: Object.freeze({
    roleIndex: 0,
    allocationFort: ACTIVE_POOL_PINS.grexie_treasury.allocationFort,
    termMs: VESTING_TERM_MS_10Y,
    beneficiaryKind: "shielded_wallet" as const,
    daoPoolId: null,
  }),
  ecosystem_grants: Object.freeze({
    roleIndex: 1,
    allocationFort: ACTIVE_POOL_PINS.ecosystem_grants.allocationFort,
    termMs: VESTING_TERM_MS_20Y,
    beneficiaryKind: "grants_dao_pool" as const,
    daoPoolId: 1,
  }),
  community_adoption: Object.freeze({
    roleIndex: 2,
    allocationFort: ACTIVE_POOL_PINS.community_adoption.allocationFort,
    termMs: VESTING_TERM_MS_20Y,
    beneficiaryKind: "grants_dao_pool" as const,
    daoPoolId: 2,
  }),
  security_research: Object.freeze({
    roleIndex: 3,
    allocationFort: ACTIVE_POOL_PINS.security_research.allocationFort,
    termMs: VESTING_TERM_MS_20Y,
    beneficiaryKind: "grants_dao_pool" as const,
    daoPoolId: 3,
  }),
  sponsored_transactions: Object.freeze({
    roleIndex: 4,
    allocationFort: ACTIVE_POOL_PINS.sponsored_transactions.allocationFort,
    termMs: VESTING_TERM_MS_20Y,
    beneficiaryKind: "grants_dao_pool" as const,
    daoPoolId: 4,
  }),
});

export type MainnetTreasury = keyof typeof ACTIVE_POOL_PINS;
export type LegacyPreDaoTreasury = keyof typeof LEGACY_PRE_DAO_PINS;

const ROLE_ORDER: readonly MainnetTreasury[] = [
  "grexie_treasury",
  "ecosystem_grants",
  "community_adoption",
  "security_research",
  "sponsored_transactions",
];

function assertMonetaryPolicyChain(chainId: number): void {
  if (chainId !== 4134 && chainId !== 4314) {
    throw new Error(
      `FIP-101/FIP-116 multi-horizon vesting applies only to Mainnet (4134) and Maranaia Testnet (4314); got ${chainId}`
    );
  }
}

function verifyActiveManifestPool(role: MainnetTreasury): void {
  if (manifest.schedule_version !== FIP101_SCHEDULE_VERSION) {
    throw new Error(`unexpected FIP-101 manifest schedule_version: ${manifest.schedule_version}`);
  }
  if (manifest.total_allocation_fort !== 40_000_000) {
    throw new Error(`unexpected FIP-101 manifest total allocation: ${manifest.total_allocation_fort}`);
  }
  const pin = ACTIVE_POOL_PINS[role];
  const record = manifest.pools[role];
  if (
    !record ||
    record.role_index !== pin.roleIndex ||
    record.allocation_fort !== pin.allocationFort ||
    BigInt(record.term_ms) !== pin.termMs ||
    record.beneficiary_kind !== pin.beneficiaryKind ||
    record.dao_pool_id !== pin.daoPoolId
  ) {
    throw new Error(`inconsistent FIP-101 manifest entry for pool '${role}'`);
  }
}

function verifyWalletPinRecord(
  record: {
    address: string;
    address_sha3_256: string;
    display_id: string;
    spend_pk: string;
  },
  expectedDigest: string,
  legacyForts2 = false
): ShieldedPaymentAddress {
  if (
    record.address_sha3_256 !== expectedDigest ||
    bytesToHex(sha3256(te.encode(record.address))) !== expectedDigest
  ) {
    throw new Error("wrong FIP-101 recipient digest");
  }
  const recipient = decodeShieldedAddress(record.address, {
    allowLegacyMlKem768: legacyForts2,
  });
  const roundtrip = legacyForts2
    ? encodeShieldedAddressV2(recipient)
    : encodeShieldedAddressV3(recipient);
  if (
    roundtrip !== record.address ||
    recipient.display_id !== record.display_id ||
    bytesToHex(Uint8Array.from(recipient.spend_pk)) !== record.spend_pk
  ) {
    throw new Error("inconsistent FIP-101 public keys");
  }
  return recipient;
}

/**
 * Deterministic chain-scoped `FIP-101` immutable genesis vesting contract address for `roleOrIndex` (`0..=4`),
 * matching `fort-state/src/treasury.rs::vesting_contract_address_for_chain` byte-for-byte.
 */
export function vestingContractAddressForChain(
  chainId: number,
  roleOrIndex: MainnetTreasury | number
): string {
  assertMonetaryPolicyChain(chainId);
  let index: number;
  if (typeof roleOrIndex === "number") {
    if (!Number.isInteger(roleOrIndex) || roleOrIndex < 0 || roleOrIndex > 4) {
      throw new RangeError(`FIP-101 vesting role index must be an integer in 0..=4 (got ${roleOrIndex})`);
    }
    index = roleOrIndex;
  } else {
    if (typeof roleOrIndex !== "string" || !Object.hasOwn(ACTIVE_POOL_PINS, roleOrIndex)) {
      throw new Error("unknown FIP-101 treasury pool");
    }
    index = ACTIVE_POOL_PINS[roleOrIndex].roleIndex;
  }
  const prefix = te.encode(`fort:${chainId}:fip101:vesting:v1:`);
  return encodeFortAddress(sha3256(concatBytes(prefix, Uint8Array.of(index))));
}

/**
 * Deterministic chain-scoped `FIP-116` Fortitude Grants DAO contract address,
 * matching `fort-state/src/treasury.rs::dao_treasury_address_for_chain` byte-for-byte.
 */
export function daoTreasuryAddressForChain(chainId: number): string {
  assertMonetaryPolicyChain(chainId);
  return encodeFortAddress(sha3256(te.encode(`fort:${chainId}:fip116:dao:v1:`)));
}

/** Deterministic chain-scoped Grexie Advisory Pool (5% of Grexie = 500,000 FORT) contract address. */
export function advisoryPoolAddressForChain(chainId: number): string {
  assertMonetaryPolicyChain(chainId);
  return encodeFortAddress(sha3256(te.encode(`fort:${chainId}:fip101:advisory:v1:`)));
}

/** Deterministic chain-scoped Grexie Investor Pool (10% of Grexie = 1,000,000 FORT) contract address. */
export function investorPoolAddressForChain(chainId: number): string {
  assertMonetaryPolicyChain(chainId);
  return encodeFortAddress(sha3256(te.encode(`fort:${chainId}:fip101:investor:v1:`)));
}

export type TreasuryPoolDestination =
  | {
      scheduleVersion: typeof FIP101_SCHEDULE_VERSION;
      chainId: number;
      role: "grexie_treasury";
      roleIndex: 0;
      allocationFort: 8_500_000;
      termMs: typeof VESTING_TERM_MS_10Y;
      vestingContract: string;
      beneficiaryKind: "shielded_wallet";
      daoPoolId: null;
      recipient: ShieldedPaymentAddress;
    }
  | {
      scheduleVersion: typeof FIP101_SCHEDULE_VERSION;
      chainId: number;
      role: Exclude<MainnetTreasury, "grexie_treasury">;
      roleIndex: 1 | 2 | 3 | 4;
      allocationFort: 15_000_000 | 6_000_000 | 7_000_000 | 2_000_000;
      termMs: typeof VESTING_TERM_MS_20Y;
      vestingContract: string;
      beneficiaryKind: "grants_dao_pool";
      daoPoolId: 1 | 2 | 3 | 4;
      daoContract: string;
    };

/**
 * Resolves the active `FIP-101` / `FIP-116` (`fip101-dao-v2`) vesting destination for any of the 5
 * genesis pools on Mainnet (`4134`) or Maranaia Testnet (`4314`) (`Codex SDK-001`, `MONETARY-012`).
 * - Role `0` (`grexie_treasury`): pinned KoalaBear `forts3:` shielded wallet (8.5M, 10y; plus 500K Advisory & 1M Investor pools).
 * - Roles `1..=4` (`ecosystem_grants`, `community_adoption`, `security_research`,
 *   `sponsored_transactions`): deterministic on-chain Fortitude Grants DAO contract pool (20y).
 */
export function treasuryPoolDestination(
  chainId: number,
  role: MainnetTreasury
): TreasuryPoolDestination {
  assertMonetaryPolicyChain(chainId);
  if (typeof role !== "string" || !Object.hasOwn(ACTIVE_POOL_PINS, role)) {
    throw new Error("unknown FIP-101 treasury pool");
  }
  verifyActiveManifestPool(role);
  const vestingContract = vestingContractAddressForChain(chainId, role);
  if (role === "grexie_treasury") {
    const recipient = mainnetTreasuryRecipient("grexie_treasury");
    return {
      scheduleVersion: FIP101_SCHEDULE_VERSION,
      chainId,
      role: "grexie_treasury",
      roleIndex: 0,
      allocationFort: 8_500_000,
      termMs: VESTING_TERM_MS_10Y,
      vestingContract,
      beneficiaryKind: "shielded_wallet",
      daoPoolId: null,
      recipient,
    };
  }
  const pin = ACTIVE_POOL_PINS[role];
  return {
    scheduleVersion: FIP101_SCHEDULE_VERSION,
    chainId,
    role,
    roleIndex: pin.roleIndex,
    allocationFort: pin.allocationFort,
    termMs: VESTING_TERM_MS_20Y,
    vestingContract,
    beneficiaryKind: "grants_dao_pool",
    daoPoolId: pin.daoPoolId,
    daoContract: daoTreasuryAddressForChain(chainId),
  };
}

export interface LegacyPreDaoTreasuryRecord {
  historicalScope: "pre-dao-v0.7-ceremony-retired-for-mainnet-4134";
  role: LegacyPreDaoTreasury;
  retiredForMainnetGenesis: boolean;
  historicalAllocationFort: number;
  recipient: ShieldedPaymentAddress;
}

/**
 * Historical pre-DAO `v0.7.0` custody-ceremony wallet lookup (`Codex SDK-001`).
 * Explicitly identifies its historical scope (`pre-dao-v0.7-ceremony-retired-for-mainnet-4134`) and
 * whether the EOA entry was retired in favor of the `FIP-116` Fortitude Grants DAO contract.
 * For active Mainnet/Maranaia destinations, use `treasuryPoolDestination(chainId, role)`.
 */
export function legacyPreDaoTreasuryRecipient(
  role: LegacyPreDaoTreasury
): LegacyPreDaoTreasuryRecord {
  if (typeof role !== "string" || !Object.hasOwn(LEGACY_PRE_DAO_PINS, role)) {
    throw new Error("unknown historical pre-DAO FIP-101 treasury");
  }
  const [historicalCap, digest, retired] = LEGACY_PRE_DAO_PINS[role];
  const record = manifest.legacy_pre_dao_v07_recipients[role];
  if (
    !record ||
    record.historical_allocation_fort !== historicalCap ||
    record.retired_for_mainnet_genesis !== retired
  ) {
    throw new Error("wrong historical FIP-101 pre-DAO recipient or cap");
  }
  const recipient = verifyWalletPinRecord(record, digest, true);
  return {
    historicalScope: "pre-dao-v0.7-ceremony-retired-for-mainnet-4134",
    role,
    retiredForMainnetGenesis: retired,
    historicalAllocationFort: historicalCap,
    recipient,
  };
}

export interface MainnetTreasuryRecipientOptions {
  /**
   * Explicitly opt into inspecting retired pre-DAO v0.7 EOA wallet entries for historical test
   * fixtures (`ecosystem_grants`, `community_adoption`, `security_research`).
   * On active Mainnet `4134`, those pools vest into the on-chain Grants DAO (`treasuryPoolDestination`).
   */
  allowRetiredPreDaoFixture?: boolean;
}

/**
 * Returns the active pinned KoalaBear `forts3:` shielded wallet recipient for `grexie_treasury`.
 * Under `FIP-101` / `FIP-116` (`fip101-dao-v2`), roles `1..=4` vest directly into the on-chain
 * Fortitude Grants DAO contract rather than EOA wallets — calling this with a DAO role throws by
 * default (directing callers to `treasuryPoolDestination(chainId, role)` or
 * `legacyPreDaoTreasuryRecipient(role)`).
 */
export function mainnetTreasuryRecipient(
  role: MainnetTreasury,
  options?: MainnetTreasuryRecipientOptions
): ShieldedPaymentAddress {
  if (typeof role !== "string" || !Object.hasOwn(ACTIVE_POOL_PINS, role)) {
    throw new Error("unknown FIP-101 treasury");
  }
  verifyActiveManifestPool(role);
  if (role === "grexie_treasury") {
    const record = manifest.pools.grexie_treasury;
    return verifyWalletPinRecord(record, ACTIVE_POOL_PINS.grexie_treasury.addressSha3256);
  }
  if (role === "sponsored_transactions") {
    throw new Error(
      "sponsored_transactions has no EOA wallet recipient; it vests directly into Fortitude Grants DAO Pool 4 (use treasuryPoolDestination(chainId, 'sponsored_transactions'))"
    );
  }
  if (options?.allowRetiredPreDaoFixture === true) {
    return legacyPreDaoTreasuryRecipient(role).recipient;
  }
  throw new Error(
    `FIP-101 role '${role}' retired its pre-DAO EOA wallet for Mainnet 4134 (vests into Fortitude Grants DAO Pool ${ACTIVE_POOL_PINS[role].daoPoolId}); use treasuryPoolDestination(chainId, '${role}') or legacyPreDaoTreasuryRecipient('${role}')`
  );
}

function normalizeFixedKeyBytes(raw: unknown, expectedLen: number, label: string): Uint8Array {
  if (raw instanceof Uint8Array) {
    if (raw.length !== expectedLen) throw new Error(`invalid treasury recipient ${label}`);
    return new Uint8Array(raw);
  }
  if (typeof raw === "string") {
    const clean = raw.trim();
    const body = clean.startsWith("0x") || clean.startsWith("0X") ? clean.slice(2) : clean;
    if (body.length !== expectedLen * 2 || !/^[0-9a-fA-F]+$/.test(body)) {
      throw new Error(`invalid treasury recipient ${label}`);
    }
    return hexToBytes(clean);
  }
  if (Array.isArray(raw) && raw.length === expectedLen) {
    for (const b of raw) {
      if (!Number.isInteger(b) || b < 0 || b > 255) {
        throw new Error(`invalid treasury recipient ${label}`);
      }
    }
    return Uint8Array.from(raw);
  }
  throw new Error(`invalid treasury recipient ${label}`);
}

/**
 * Fails closed unless the given treasury role or `ShieldedPaymentAddress` (including canonical
 * Rust `fort-crypto` `"0x..."` hex JSON wire format — `SDK-004`) carries a canonical Protocol V8
 * KoalaBear `spend_pk` (8 × u32 LE `< 2^31 - 2^24 + 1`), matching `fort-state/src/treasury.rs` (`[LIB-C03]`).
 */
export function validateKoalaTreasuryRecipient(
  roleOrRecipient: MainnetTreasury | ShieldedPaymentAddress | ShieldedPaymentAddressWire,
  options?: MainnetTreasuryRecipientOptions
): ShieldedPaymentAddress {
  const recipient =
    typeof roleOrRecipient === "string"
      ? mainnetTreasuryRecipient(roleOrRecipient, options)
      : roleOrRecipient;
  if (!recipient || typeof recipient !== "object") {
    throw new Error("invalid treasury recipient spend_pk");
  }
  const spk = normalizeFixedKeyBytes(recipient.spend_pk, 32, "spend_pk");
  const allowLegacy = options?.allowRetiredPreDaoFixture === true;
  const rawKemAlg = (recipient as { kem_alg?: unknown }).kem_alg;
  let normalizedKemAlg: number | undefined;
  if (rawKemAlg !== undefined) {
    if (rawKemAlg === KEM_ALG_ML_KEM_1024 || rawKemAlg === "MlKem1024") {
      normalizedKemAlg = KEM_ALG_ML_KEM_1024;
    } else if (allowLegacy && (rawKemAlg === KEM_ALG_ML_KEM_768 || rawKemAlg === "MlKem768")) {
      normalizedKemAlg = KEM_ALG_ML_KEM_768;
    } else {
      throw new Error(`unsupported treasury recipient kem_alg: ${String(rawKemAlg)}`);
    }
  }
  const rawEkLen =
    recipient.viewing_ek instanceof Uint8Array
      ? recipient.viewing_ek.length
      : Array.isArray(recipient.viewing_ek)
        ? recipient.viewing_ek.length
        : typeof recipient.viewing_ek === "string"
          ? recipient.viewing_ek.trim().replace(/^0x/i, "").length / 2
          : -1;
  const expectedEkLen =
    allowLegacy && rawEkLen === ML_KEM_768_EK_BYTES ? ML_KEM_768_EK_BYTES : ML_KEM_1024_EK_BYTES;
  const ek = normalizeFixedKeyBytes(recipient.viewing_ek, expectedEkLen, "viewing_ek");
  if (!isCanonicalKoalaSpendPk(spk)) {
    throw new Error(
      "treasury recipient spend_pk is not canonical Protocol V8 KoalaBear (legacy Goldilocks key requires custody re-derivation)"
    );
  }
  const normalizedPayload: Record<string, unknown> = {
    spend_pk: Array.from(spk),
    viewing_ek: Array.from(ek),
  };
  if (normalizedKemAlg !== undefined) {
    normalizedPayload.kem_alg = normalizedKemAlg;
  }
  if (recipient.display_id !== undefined) {
    normalizedPayload.display_id = recipient.display_id;
  }
  // Re-validate full canonical KoalaBear payment address (display_id + ML-KEM-1024 ek + KoalaBear spend_pk)
  return decodeShieldedAddress(JSON.stringify(normalizedPayload), {
    allowLegacyMlKem768: allowLegacy,
  });
}

/**
 * Canonical `FIP-101` / `FIP-116` (`fip101-dao-v2`) cumulative entitlement and claimable amount,
 * in 18-decimal base units (`Codex SDK-001`, `MONETARY-012`), matching `fort-state/src/vesting.rs::vested`:
 * - `grexie_treasury` (role 0): 8.5M FORT, 10-year linear (`VESTING_TERM_MS_10Y`), 850K initial (+ 500K Advisory & 1M Investor pools = 10M Grexie).
 * - `ecosystem_grants` (role 1): 15M FORT, 20-year linear (`VESTING_TERM_MS_20Y`), 1.5M initial -> DAO Pool 1.
 * - `community_adoption` (role 2): 6M FORT, 20-year linear (`VESTING_TERM_MS_20Y`), 0.6M initial -> DAO Pool 2.
 * - `security_research` (role 3): 7M FORT, 20-year linear (`VESTING_TERM_MS_20Y`), 0.7M initial -> DAO Pool 3.
 * - `sponsored_transactions` (role 4): 2M FORT, 20-year linear (`VESTING_TERM_MS_20Y`), 0.2M initial -> DAO Pool 4.
 */
export function treasuryVesting(
  role: MainnetTreasury,
  genesisMs: bigint,
  blockMs: bigint,
  released = 0n
) {
  if (typeof role !== "string" || !Object.hasOwn(ACTIVE_POOL_PINS, role)) {
    throw new Error("unknown treasury");
  }
  verifyActiveManifestPool(role);
  const pool = ACTIVE_POOL_PINS[role];
  const termMs = pool.termMs;
  if (
    typeof genesisMs !== "bigint" ||
    typeof blockMs !== "bigint" ||
    genesisMs < 0n ||
    genesisMs > MAX_U64 - termMs ||
    blockMs < 0n ||
    blockMs > MAX_U64
  ) {
    throw new Error("invalid chain timestamp");
  }
  const cap = BigInt(pool.allocationFort) * 10n ** 18n;
  const initial = cap / 10n;
  const elapsed = blockMs - genesisMs;
  const vested =
    elapsed < 0n
      ? 0n
      : elapsed >= termMs
        ? cap
        : initial + ((cap - initial) * elapsed) / termMs;
  if (typeof released !== "bigint" || released < 0n || released > vested) {
    throw new Error("invalid release counter");
  }
  const claimable = vested - released;
  const releasable = claimable > 0n && (vested === cap || claimable >= MIN_RELEASE_DUST);
  return {
    scheduleVersion: FIP101_SCHEDULE_VERSION,
    roleIndex: pool.roleIndex,
    beneficiaryKind: pool.beneficiaryKind,
    daoPoolId: pool.daoPoolId,
    termMs,
    cap,
    vested,
    claimable,
    locked: cap - vested,
    releasable,
  };
}

/** Returns the ordered list of all 5 canonical FIP-101 / FIP-116 genesis vesting pool role names. */
export function listFip101TreasuryRoles(): readonly MainnetTreasury[] {
  return ROLE_ORDER;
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
