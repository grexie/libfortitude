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
import { deriveTag40, encodeTag40Base36 } from "./tag40.js";
import type { ShieldedPaymentAddress, ShieldedPaymentAddressWire } from "./webauthn-prf.js";
import manifest from "./FIP-101-treasuries.json" with { type: "json" };

const te = new TextEncoder();

/**
 * Status of `FIP-101-treasuries.json` pins:
 * Canonical FIP-101 / FIP-116 / FIP-118 / FIP-119 / FIP-120 multi-horizon schedule (`fip101-dao-v2`)
 * totaling `40,000,000 FORT`:
 * - 5 linear vesting contracts (`roles 0..=4`, `38,000,000 FORT`):
 *   - Role `0` (`grexie_treasury`, `8,000,000 FORT`, 10y, explicit `350,000 FORT` genesis unlock +
 *     `7,650,000 FORT` linear over 10y) paid to Grexie's pinned FIP-118 `ML-KEM-1024` `forts3:` wallet.
 *   - Roles `1..=4` (`30,000,000 FORT`, 20y, 10% initial = `3,000,000 FORT`), with Protocol V18
 *     `FIP-120` host-enforced `70% / 30%` split on Role `3` (`security_research`):
 *     - Grants DAO (`27,900,000 FORT` total; `2,790,000 FORT` genesis): `15M` Ecosystem + `6M`
 *       Community + `4.9M` (`70%` of Role 3) Audits (`490K` genesis, `220.5K/yr`) + `2M` Sponsored.
 *     - `FortitudeBugBountyProxy` (`2,100,000 FORT` total = `30%` of Role 3; `210K` genesis split
 *       `105K` pre-mainnet + `105K` post-mainnet; `94.5K/yr`).
 * - 3 immutable Block-0 `FIP-115` Grexie custody pools (`2,000,000 FORT`):
 *   - `grexie_liquidity_pool` (`500,000 FORT`, `FIP-119` immutable `FortitudeLiquidityPool`,
 *     available at genesis with mandatory 4-field on-chain public disclosure; no hardcoded venues).
 *   - `grexie_advisory_pool` (`500,000 FORT`, 4y linear, 30d Mainnet / 0d Maranaia cliff, revocable unvested).
 *   - `grexie_investor_pool` (`1,000,000 FORT`, 180d linear, 30d Mainnet / 0d Maranaia cliff, irrevocable).
 */
export const FIP101_TREASURY_KEY_FORMAT = "koalabear-forts3-mlkem1024-v1" as const;
export const FIP101_SCHEDULE_VERSION = "fip101-dao-v2" as const;

const FORT_UNIT = 10n ** 18n;

/** 30 nominal days in milliseconds (Mainnet `4134` cliff for Grexie Advisory & Investor pools, matching `POOL_CLIFF_MS_30D`). */
export const POOL_CLIFF_MS_30D = 2_592_000_000n;
/** 180 nominal days in milliseconds (Grexie Investor Pool linear vesting term, matching `TERM_MS_180D`). */
export const VESTING_TERM_MS_180D = 15_552_000_000n;
/** 4 nominal 365-day years in milliseconds (Grexie Advisory Pool linear vesting term, matching `TERM_MS_4Y`). */
export const VESTING_TERM_MS_4Y = 126_144_000_000n;
/** 10 nominal 365-day years in milliseconds (`grexie_treasury`, role `0`, matching `fort-state/src/vesting.rs::TERM_MS_10Y`). */
export const VESTING_TERM_MS_10Y = 315_360_000_000n;
/** 20 nominal 365-day years in milliseconds (Fortitude Grants DAO pools, roles `1..=4`, matching `TERM_MS_20Y`). */
export const VESTING_TERM_MS_20Y = 630_720_000_000n;
/** Alias for the 10-year Grexie Development Treasury vesting term (`VESTING_TERM_MS_10Y`). */
export const VESTING_TERM_MS = VESTING_TERM_MS_10Y;
/** `FIP-101` minimum non-final release floor (10^12 base units = 0.000001 FORT, `[AUD-18]`). */
export const MIN_RELEASE_DUST = 1_000_000_000_000n;
const MAX_U64 = (1n << 64n) - 1n;

/**
 * Explicit initial genesis release of Role `0` Grexie Development Treasury (`350,000 FORT`, NOT `cap / 10`),
 * matching `fort-state/src/vesting.rs::ROLE0_INITIAL_RELEASE_FORT`.
 * The remaining `500,000 FORT` of the historical `850,000 FORT` tranche is ring-fenced inside the
 * immutable `FIP-119` `FortitudeLiquidityPool`.
 */
export const ROLE0_INITIAL_RELEASE_FORT = 350_000n * FORT_UNIT;
/** Grexie Genesis Liquidity Pool principal (`5%` of 10M Grexie share = `500,000 FORT`, `FIP-119`). */
export const LIQUIDITY_POOL_CAP = 500_000n * FORT_UNIT;
/** Grexie Advisory Pool principal (`5%` of 10M Grexie share = `500,000 FORT`). */
export const ADVISORY_POOL_CAP = 500_000n * FORT_UNIT;
/** Grexie Investor Pool principal (`10%` of 10M Grexie share = `1,000,000 FORT`). */
export const INVESTOR_POOL_CAP = 1_000_000n * FORT_UNIT;
/** Combined Grexie Block-0 custody pools principal (`500K Liquidity + 500K Advisory + 1M Investor = 2,000,000 FORT`). */
export const GREXIE_POOLS_TOTAL_CAP =
  LIQUIDITY_POOL_CAP + ADVISORY_POOL_CAP + INVESTOR_POOL_CAP;
/** Block-0 `SupplyState.grexie_treasury_emitted` (`350K` Role `0` + `500K` Liquidity + `500K` Advisory + `1M` Investor = `2,350,000 FORT`). */
export const GREXIE_GENESIS_EMITTED_FORT =
  ROLE0_INITIAL_RELEASE_FORT + GREXIE_POOLS_TOTAL_CAP;
/** Total FIP-101 / FIP-116 / FIP-119 / FIP-120 genesis allocation across all genesis pools (`40,000,000 FORT`). */
export const TOTAL_GENESIS_ALLOCATION_FORT = 40_000_000n * FORT_UNIT;
/** Total genesis float immediately available at Block 0 (`350K` Grexie Dev + `500K` Liquidity Pool + `2.79M` Grants DAO + `210K` Bug Bounty = `3,850,000 FORT`). */
export const TOTAL_GENESIS_FLOAT_FORT = 3_850_000n * FORT_UNIT;

/** Initial 10% releasable slice of Role `3` (`security_research`, `700,000 FORT`), split 70/30 at Block 0 on Protocol V18+ (`FIP-120`). */
export const ROLE3_INITIAL_RELEASE_FORT = 700_000n * FORT_UNIT;
/** `FIP-120` Protocol V18+ Grants DAO Pool 3 Community Audits share in basis points (`7000` = 70%). */
export const POOL3_DAO_AUDITS_SPLIT_BPS = 7_000;
/** `FIP-120` Protocol V18+ `FortitudeBugBountyProxy` share in basis points (`3000` = 30%). */
export const POOL3_BUG_BOUNTY_SPLIT_BPS = 3_000;
/** `FIP-120` Protocol V18+ Grants DAO Pool 3 Community Audits lifetime cap (`70%` of 7M = `4,900,000 FORT`). */
export const DAO_POOL3_AUDITS_LIFETIME_CAP = 4_900_000n * FORT_UNIT;
/** `FIP-120` Protocol V18+ `FortitudeBugBountyProxy` lifetime cap (`30%` of 7M = `2,100,000 FORT`). */
export const BUG_BOUNTY_LIFETIME_CAP = 2_100_000n * FORT_UNIT;
/** `FIP-120` Block-0 Grants DAO Pool 3 Community Audits custody (`70%` of 700K = `490,000 FORT`). */
export const DAO_POOL3_AUDITS_GENESIS_FORT = 490_000n * FORT_UNIT;
/** `FIP-120` Block-0 Bug Bounty total custody (`30%` of 700K = `210,000 FORT`). */
export const BUG_BOUNTY_GENESIS_FORT = 210_000n * FORT_UNIT;
/** `FIP-120` Block-0 Bug Bounty pre-mainnet bucket (`50%` of 210K = `105,000 FORT`). */
export const BUG_BOUNTY_GENESIS_PRE_MAINNET_FORT = 105_000n * FORT_UNIT;
/** `FIP-120` Block-0 Bug Bounty post-mainnet bucket (`50%` of 210K = `105,000 FORT`). */
export const BUG_BOUNTY_GENESIS_POST_MAINNET_FORT = 105_000n * FORT_UNIT;
/** `FIP-120` Grants DAO Pool 3 Community Audits annual subsequent linear vesting (`220,500 FORT/yr`). */
export const DAO_POOL3_AUDITS_ANNUAL_FORT = 220_500n * FORT_UNIT;
/** `FIP-120` Bug Bounty annual subsequent linear vesting (`94,500 FORT/yr`). */
export const BUG_BOUNTY_ANNUAL_FORT = 94_500n * FORT_UNIT;
/** Total Grants DAO lifetime allocation across Pools 1–4 under `FIP-120` (`15M + 6M + 4.9M + 2M = 27,900,000 FORT`). */
export const GRANTS_DAO_TOTAL_CAP_FORT = 27_900_000n * FORT_UNIT;
/** Total Grants DAO genesis unlock across Pools 1–4 under `FIP-120` (`1.5M + 600K + 490K + 200K = 2,790,000 FORT`). */
export const GRANTS_DAO_GENESIS_FORT = 2_790_000n * FORT_UNIT;

/** Canonical `FIP-120` Protocol V18+ host-enforced `70% / 30%` Pool 3 (`security_research`) split specification. */
export const FIP120_POOL3_HOST_SPLIT = Object.freeze({
  daoAuditsSplitBps: POOL3_DAO_AUDITS_SPLIT_BPS,
  bugBountySplitBps: POOL3_BUG_BOUNTY_SPLIT_BPS,
  daoAuditsAllocationFort: 4_900_000,
  bugBountyAllocationFort: 2_100_000,
  genesisDaoAuditsFort: 490_000,
  genesisBugBountyFort: 210_000,
  genesisBugBountyPreMainnetFort: 105_000,
  genesisBugBountyPostMainnetFort: 105_000,
  annualDaoAuditsFort: 220_500,
  annualBugBountyFort: 94_500,
});

/**
 * Exact overflow-safe `FIP-120` Pool 3 (`security_research`) host-enforced `70% / 30%` split
 * matching `fort-state/src/vesting.rs::split_pool3_release` bit-for-bit:
 * - `bountyShare = floor(due * 3 / 10)` (**30%** -> `FortitudeBugBountyProxy`)
 * - `auditsShare = due - bountyShare` (**70%** -> Grants DAO Pool 3 Community Audits)
 * Exact conservation invariant: `bountyShare + auditsShare === due` for every `u128`.
 */
export function splitPool3Release(due: bigint): {
  bountyShare: bigint;
  auditsShare: bigint;
} {
  if (typeof due !== "bigint" || due < 0n || due >= 1n << 128n) {
    throw new RangeError("due must be a valid u128 bigint");
  }
  const bountyShare = (due / 10n) * 3n + ((due % 10n) * 3n) / 10n;
  const auditsShare = due - bountyShare;
  return { bountyShare, auditsShare };
}

/** Canonical `FRC-165` interface ID for `FIP-119` `IFortitudeLiquidityPool` (`0x6f8e3f01`). */
export const IFORTITUDE_LIQUIDITY_POOL_INTERFACE_ID = "0x6f8e3f01" as const;

/**
 * Pinned raw `tag32` hex of the Grexie Treasury issuer for Mainnet (`4134`) `FortitudeLiquidityPool`
 * (`fort1tmu5mxja8grslgllewr44qfrep3jqdjmyzx64q7y4cpvrua24jtq4yvspe`), matching
 * `fort-state/src/treasury.rs::DEFAULT_MAINNET_LIQUIDITY_POOL_ADMIN_TAG`.
 */
export const DEFAULT_MAINNET_LIQUIDITY_POOL_ISSUER_TAG_HEX =
  "32faa023c0b5c879834ccb397402be00e643a4733155231d908b2e1d6559603f" as const;
/**
 * Pinned raw `tag32` hex of the Grexie Treasury issuer for Maranaia (`4314`) `FortitudeLiquidityPool`
 * (`fort1dna0l5eg33frxtcvzlmwfxhju9qlwz55rj25a78pd4fseq9mwlmqtxfjgh`), matching
 * `fort-state/src/treasury.rs::DEFAULT_MARANAIA_LIQUIDITY_POOL_ADMIN_TAG`.
 */
export const DEFAULT_MARANAIA_LIQUIDITY_POOL_ISSUER_TAG_HEX =
  "2ca6906989cba724f9c85a0ff5cd555d02e2bb12fbc0a957c286632a1b29d82a" as const;
/** Pinned `ft1...` `tag40` of the Grexie Treasury issuer for Mainnet (`4134`) `FortitudeLiquidityPool`. */
export const DEFAULT_MAINNET_LIQUIDITY_POOL_ISSUER_TAG40 =
  "ft14y2nm15gv4mzs959juyrus1k0bx5zqghc2mvjdn6odrx50a91pcd0qmc7s2ern" as const;
/** Pinned `ft1...` `tag40` of the Grexie Treasury issuer for Maranaia (`4314`) `FortitudeLiquidityPool`. */
export const DEFAULT_MARANAIA_LIQUIDITY_POOL_ISSUER_TAG40 =
  "ft14byuwcpn8011ul4hgp8ri52iy5pujfy2z1ls9mkge3t14n8hp5sw28619uaoqf" as const;

/** Pinned raw `tag32` hex of the Grexie Treasury operational key for Mainnet (`4134`) `GrexieAuthorityRegistryProxy`. */
export const DEFAULT_MAINNET_REGISTRY_OP_TAG_HEX =
  "ef0bc75b695131307485651725d75c5f505c29494da62e07763e547c12867434" as const;
/** Pinned raw `tag32` hex of the Grexie Treasury operational key for Maranaia (`4314`) `GrexieAuthorityRegistryProxy`. */
export const DEFAULT_MARANAIA_REGISTRY_OP_TAG_HEX =
  "5ae2ff79da29912cb11872782f0caa197726b96d83d0976ed0f99e3144a2801d" as const;
/** Pinned `ft1...` `tag40` of the Grexie Treasury operational key for Mainnet (`4134`) `GrexieAuthorityRegistryProxy`. */
export const DEFAULT_MAINNET_REGISTRY_OP_TAG40 =
  "ft1n70919q2snfmds9anlcsc33a8h27b1qd9yt9tbgi0za0wl0z01daygx82nb0qv" as const;
/** Pinned `ft1...` `tag40` of the Grexie Treasury operational key for Maranaia (`4314`) `GrexieAuthorityRegistryProxy`. */
export const DEFAULT_MARANAIA_REGISTRY_OP_TAG40 =
  "ft18th3315iq8tqro4u1bzxyt9jholc4qrvxt1zvtstivvzdwu4ygzvu1rkah5aee" as const;

/** Pinned raw `tag32` hex of the Grexie Treasury operational key for Mainnet (`4134`) `FortitudeBugBountyProxy`. */
export const DEFAULT_MAINNET_BOUNTY_OP_TAG_HEX =
  "af48ce4473ad06239c6b02006091ed5952c7f843c5db0b165bc9f8696e222241" as const;
/** Pinned raw `tag32` hex of the Grexie Treasury operational key for Maranaia (`4314`) `FortitudeBugBountyProxy`. */
export const DEFAULT_MARANAIA_BOUNTY_OP_TAG_HEX =
  "025d8f53ca7740736be7c87d340a80382ad8187e0359595fd365e47c2f5b273d" as const;
/** Pinned `ft1...` `tag40` of the Grexie Treasury operational key for Mainnet (`4134`) `FortitudeBugBountyProxy`. */
export const DEFAULT_MAINNET_BOUNTY_OP_TAG40 =
  "ft1h0a659928no772m1z9c7wyo37emfcm9wk6v7ccvu5suk8erqw6175hins6cgzy" as const;
/** Pinned `ft1...` `tag40` of the Grexie Treasury operational key for Maranaia (`4314`) `FortitudeBugBountyProxy`. */
export const DEFAULT_MARANAIA_BOUNTY_OP_TAG40 =
  "ft1089gjumo4scg6wt80kjdsog6k2kragsfyefj4p784b9y0tn20b450arjrntbnr" as const;

// Independent compile-time pins matching `fort-state/src/vesting.rs::CAPS` & `specs/FIP-101.md` (`Codex SDK-001`, `MONETARY-012`, `FIP-119`).
const ACTIVE_POOL_PINS = {
  grexie_treasury: {
    roleIndex: 0,
    allocationFort: 8_000_000,
    initialReleaseFort: 350_000,
    termMs: VESTING_TERM_MS_10Y,
    beneficiaryKind: "shielded_wallet" as const,
    daoPoolId: null as null,
    addressSha3256: "535ab3f37381e9e7b6e9a9ebf19af5610c66eaae35eea4cc10617d578db6a99a",
  },
  ecosystem_grants: {
    roleIndex: 1,
    allocationFort: 15_000_000,
    initialReleaseFort: 1_500_000,
    termMs: VESTING_TERM_MS_20Y,
    beneficiaryKind: "grants_dao_pool" as const,
    daoPoolId: 1 as const,
  },
  community_adoption: {
    roleIndex: 2,
    allocationFort: 6_000_000,
    initialReleaseFort: 600_000,
    termMs: VESTING_TERM_MS_20Y,
    beneficiaryKind: "grants_dao_pool" as const,
    daoPoolId: 2 as const,
  },
  security_research: {
    roleIndex: 3,
    allocationFort: 7_000_000,
    initialReleaseFort: 700_000,
    termMs: VESTING_TERM_MS_20Y,
    beneficiaryKind: "grants_dao_pool" as const,
    daoPoolId: 3 as const,
  },
  sponsored_transactions: {
    roleIndex: 4,
    allocationFort: 2_000_000,
    initialReleaseFort: 200_000,
    termMs: VESTING_TERM_MS_20Y,
    beneficiaryKind: "grants_dao_pool" as const,
    daoPoolId: 4 as const,
  },
} as const;

// Independent compile-time pins for the 3 immutable Block-0 FIP-115 Grexie custody pools (2,000,000 FORT combined).
// Note: Target liquidity venues and counterparties are intentionally NOT fixed or hardcoded (`FIP-119`).
const GREXIE_CUSTODY_POOL_PINS = {
  grexie_liquidity_pool: {
    allocationFort: 500_000,
    immediateGenesisUnlock: true as const,
    publicDisclosureRequired: true as const,
    immutable: true as const,
    beneficiaryKind: "grexie_liquidity_pool" as const,
  },
  grexie_advisory_pool: {
    allocationFort: 500_000,
    cliffDaysMainnet: 30,
    cliffMsMainnet: POOL_CLIFF_MS_30D,
    termDays: 1460,
    termMs: VESTING_TERM_MS_4Y,
    revocableUnvested: true as const,
    beneficiaryKind: "grexie_advisory_pool" as const,
  },
  grexie_investor_pool: {
    allocationFort: 1_000_000,
    cliffDaysMainnet: 30,
    cliffMsMainnet: POOL_CLIFF_MS_30D,
    termDays: 180,
    termMs: VESTING_TERM_MS_180D,
    revocableUnvested: false as const,
    beneficiaryKind: "grexie_investor_pool" as const,
  },
} as const;

const LEGACY_PRE_DAO_PINS = {
  grexie_treasury: [10_000_000, "fa6ac04af6b0615190926da2f476bcbbca01f23ff48c102518f0e58c3f1cd16b", true],
  ecosystem_grants: [15_000_000, "0c48a1a1192295a5c9897cc01418d31d7eb572e889ba2bfddb9291f850cf3abd", true],
  community_adoption: [10_000_000, "0cf276457395f9dde3a7df98efba7f473d393709bf481506aa3e1645dd516c50", true],
  security_research: [5_000_000, "af11ae43bb0e5bbb4c0f785aa25f7b57e803c1ae3d119eb9b4f4623d6ffe3864", true],
} as const;

/** Canonical 5-role FIP-101 / FIP-116 genesis linear vesting pools (`38,000,000 FORT`, `Codex SDK-001`, `MONETARY-012`). */
export const FIP101_GENESIS_POOLS = Object.freeze({
  grexie_treasury: Object.freeze({
    roleIndex: 0,
    allocationFort: ACTIVE_POOL_PINS.grexie_treasury.allocationFort,
    initialReleaseFort: ACTIVE_POOL_PINS.grexie_treasury.initialReleaseFort,
    termMs: VESTING_TERM_MS_10Y,
    beneficiaryKind: "shielded_wallet" as const,
    daoPoolId: null,
  }),
  ecosystem_grants: Object.freeze({
    roleIndex: 1,
    allocationFort: ACTIVE_POOL_PINS.ecosystem_grants.allocationFort,
    initialReleaseFort: ACTIVE_POOL_PINS.ecosystem_grants.initialReleaseFort,
    termMs: VESTING_TERM_MS_20Y,
    beneficiaryKind: "grants_dao_pool" as const,
    daoPoolId: 1,
  }),
  community_adoption: Object.freeze({
    roleIndex: 2,
    allocationFort: ACTIVE_POOL_PINS.community_adoption.allocationFort,
    initialReleaseFort: ACTIVE_POOL_PINS.community_adoption.initialReleaseFort,
    termMs: VESTING_TERM_MS_20Y,
    beneficiaryKind: "grants_dao_pool" as const,
    daoPoolId: 2,
  }),
  security_research: Object.freeze({
    roleIndex: 3,
    allocationFort: ACTIVE_POOL_PINS.security_research.allocationFort,
    initialReleaseFort: ACTIVE_POOL_PINS.security_research.initialReleaseFort,
    termMs: VESTING_TERM_MS_20Y,
    beneficiaryKind: "grants_dao_pool" as const,
    daoPoolId: 3,
    fip120HostSplit: FIP120_POOL3_HOST_SPLIT,
  }),
  sponsored_transactions: Object.freeze({
    roleIndex: 4,
    allocationFort: ACTIVE_POOL_PINS.sponsored_transactions.allocationFort,
    initialReleaseFort: ACTIVE_POOL_PINS.sponsored_transactions.initialReleaseFort,
    termMs: VESTING_TERM_MS_20Y,
    beneficiaryKind: "grants_dao_pool" as const,
    daoPoolId: 4,
  }),
});

/**
 * Canonical 3 immutable Block-0 `FIP-115` Grexie custody pools (`2,000,000 FORT` combined:
 * `500K` `FIP-119` Genesis Liquidity Pool + `500K` Advisory Pool + `1M` Investor Pool).
 * Together with `FIP101_GENESIS_POOLS` (`38,000,000 FORT`), all 8 pools sum to `40,000,000 FORT`.
 */
export const FIP101_GREXIE_CUSTODY_POOLS = Object.freeze({
  grexie_liquidity_pool: Object.freeze({
    allocationFort: GREXIE_CUSTODY_POOL_PINS.grexie_liquidity_pool.allocationFort,
    immediateGenesisUnlock: GREXIE_CUSTODY_POOL_PINS.grexie_liquidity_pool.immediateGenesisUnlock,
    publicDisclosureRequired: GREXIE_CUSTODY_POOL_PINS.grexie_liquidity_pool.publicDisclosureRequired,
    immutable: GREXIE_CUSTODY_POOL_PINS.grexie_liquidity_pool.immutable,
    beneficiaryKind: GREXIE_CUSTODY_POOL_PINS.grexie_liquidity_pool.beneficiaryKind,
  }),
  grexie_advisory_pool: Object.freeze({
    allocationFort: GREXIE_CUSTODY_POOL_PINS.grexie_advisory_pool.allocationFort,
    cliffDaysMainnet: GREXIE_CUSTODY_POOL_PINS.grexie_advisory_pool.cliffDaysMainnet,
    cliffMsMainnet: GREXIE_CUSTODY_POOL_PINS.grexie_advisory_pool.cliffMsMainnet,
    termDays: GREXIE_CUSTODY_POOL_PINS.grexie_advisory_pool.termDays,
    termMs: GREXIE_CUSTODY_POOL_PINS.grexie_advisory_pool.termMs,
    revocableUnvested: GREXIE_CUSTODY_POOL_PINS.grexie_advisory_pool.revocableUnvested,
    beneficiaryKind: GREXIE_CUSTODY_POOL_PINS.grexie_advisory_pool.beneficiaryKind,
  }),
  grexie_investor_pool: Object.freeze({
    allocationFort: GREXIE_CUSTODY_POOL_PINS.grexie_investor_pool.allocationFort,
    cliffDaysMainnet: GREXIE_CUSTODY_POOL_PINS.grexie_investor_pool.cliffDaysMainnet,
    cliffMsMainnet: GREXIE_CUSTODY_POOL_PINS.grexie_investor_pool.cliffMsMainnet,
    termDays: GREXIE_CUSTODY_POOL_PINS.grexie_investor_pool.termDays,
    termMs: GREXIE_CUSTODY_POOL_PINS.grexie_investor_pool.termMs,
    revocableUnvested: GREXIE_CUSTODY_POOL_PINS.grexie_investor_pool.revocableUnvested,
    beneficiaryKind: GREXIE_CUSTODY_POOL_PINS.grexie_investor_pool.beneficiaryKind,
  }),
});

/** Direct alias for the `FIP-119` Genesis Liquidity Pool specification (`500,000 FORT`, immutable, no hardcoded venues). */
export const FIP119_LIQUIDITY_POOL = FIP101_GREXIE_CUSTODY_POOLS.grexie_liquidity_pool;

export type MainnetTreasury = keyof typeof ACTIVE_POOL_PINS;
export type GrexieCustodyPool = keyof typeof GREXIE_CUSTODY_POOL_PINS;
export type Fip101GenesisPool = MainnetTreasury | GrexieCustodyPool;
export type LegacyPreDaoTreasury = keyof typeof LEGACY_PRE_DAO_PINS;

const ROLE_ORDER: readonly MainnetTreasury[] = [
  "grexie_treasury",
  "ecosystem_grants",
  "community_adoption",
  "security_research",
  "sponsored_transactions",
];

const GREXIE_CUSTODY_POOL_ORDER: readonly GrexieCustodyPool[] = [
  "grexie_liquidity_pool",
  "grexie_advisory_pool",
  "grexie_investor_pool",
];

function assertMonetaryPolicyChain(chainId: number): void {
  if (chainId !== 4134 && chainId !== 4314) {
    throw new Error(
      `FIP-101/FIP-116/FIP-119 multi-horizon vesting applies only to Mainnet (4134) and Maranaia Testnet (4314); got ${chainId}`
    );
  }
}

function verifyManifestHeader(): void {
  if (manifest.schedule_version !== FIP101_SCHEDULE_VERSION) {
    throw new Error(`unexpected FIP-101 manifest schedule_version: ${manifest.schedule_version}`);
  }
  if (manifest.total_allocation_fort !== 40_000_000) {
    throw new Error(`unexpected FIP-101 manifest total allocation: ${manifest.total_allocation_fort}`);
  }
}

function verifyActiveManifestPool(role: MainnetTreasury): void {
  verifyManifestHeader();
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
  if (role === "grexie_treasury") {
    const g = manifest.pools.grexie_treasury;
    if (g.initial_release_fort !== ACTIVE_POOL_PINS.grexie_treasury.initialReleaseFort) {
      throw new Error(
        `inconsistent FIP-101 manifest initial_release_fort for 'grexie_treasury': ${g.initial_release_fort}`
      );
    }
  }
  if (role === "security_research") {
    const split = manifest.pools.security_research.fip120_host_split;
    if (
      !split ||
      split.dao_audits_split_bps !== FIP120_POOL3_HOST_SPLIT.daoAuditsSplitBps ||
      split.bug_bounty_split_bps !== FIP120_POOL3_HOST_SPLIT.bugBountySplitBps ||
      split.dao_audits_allocation_fort !== FIP120_POOL3_HOST_SPLIT.daoAuditsAllocationFort ||
      split.bug_bounty_allocation_fort !== FIP120_POOL3_HOST_SPLIT.bugBountyAllocationFort ||
      split.genesis_dao_audits_fort !== FIP120_POOL3_HOST_SPLIT.genesisDaoAuditsFort ||
      split.genesis_bug_bounty_fort !== FIP120_POOL3_HOST_SPLIT.genesisBugBountyFort ||
      split.genesis_bug_bounty_pre_mainnet_fort !==
        FIP120_POOL3_HOST_SPLIT.genesisBugBountyPreMainnetFort ||
      split.genesis_bug_bounty_post_mainnet_fort !==
        FIP120_POOL3_HOST_SPLIT.genesisBugBountyPostMainnetFort
    ) {
      throw new Error("inconsistent FIP-120 manifest Pool 3 70/30 host split parameters");
    }
  }
}

function verifyManifestCustodyPool(pool: GrexieCustodyPool): void {
  verifyManifestHeader();
  if (pool === "grexie_liquidity_pool") {
    const pin = GREXIE_CUSTODY_POOL_PINS.grexie_liquidity_pool;
    const rec = manifest.pools.grexie_liquidity_pool;
    if (
      !rec ||
      rec.allocation_fort !== pin.allocationFort ||
      rec.immediate_genesis_unlock !== pin.immediateGenesisUnlock ||
      rec.public_disclosure_required !== pin.publicDisclosureRequired ||
      rec.immutable !== pin.immutable ||
      rec.beneficiary_kind !== pin.beneficiaryKind
    ) {
      throw new Error("inconsistent FIP-119 manifest entry for 'grexie_liquidity_pool'");
    }
    return;
  }
  if (pool === "grexie_advisory_pool") {
    const pin = GREXIE_CUSTODY_POOL_PINS.grexie_advisory_pool;
    const rec = manifest.pools.grexie_advisory_pool;
    if (
      !rec ||
      rec.allocation_fort !== pin.allocationFort ||
      rec.cliff_days_mainnet !== pin.cliffDaysMainnet ||
      BigInt(rec.cliff_ms_mainnet) !== pin.cliffMsMainnet ||
      rec.term_days !== pin.termDays ||
      BigInt(rec.term_ms) !== pin.termMs ||
      rec.revocable_unvested !== pin.revocableUnvested ||
      rec.beneficiary_kind !== pin.beneficiaryKind
    ) {
      throw new Error("inconsistent FIP-101 manifest entry for 'grexie_advisory_pool'");
    }
    return;
  }
  const pin = GREXIE_CUSTODY_POOL_PINS.grexie_investor_pool;
  const rec = manifest.pools.grexie_investor_pool;
  if (
    !rec ||
    rec.allocation_fort !== pin.allocationFort ||
    rec.cliff_days_mainnet !== pin.cliffDaysMainnet ||
    BigInt(rec.cliff_ms_mainnet) !== pin.cliffMsMainnet ||
    rec.term_days !== pin.termDays ||
    BigInt(rec.term_ms) !== pin.termMs ||
    rec.revocable_unvested !== pin.revocableUnvested ||
    rec.beneficiary_kind !== pin.beneficiaryKind
  ) {
    throw new Error("inconsistent FIP-101 manifest entry for 'grexie_investor_pool'");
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

/**
 * Deterministic chain-scoped Block-0 `FIP-116` `FortitudeGrantsDAO` implementation address
 * delegated to by `DaoUpgradeProxy` at `daoTreasuryAddressForChain(chainId)`,
 * matching `fort-state/src/treasury.rs::dao_implementation_address_for_chain` byte-for-byte.
 */
export function daoImplementationAddressForChain(chainId: number): string {
  assertMonetaryPolicyChain(chainId);
  return encodeFortAddress(sha3256(te.encode(`fort:${chainId}:fip116:dao-impl:v1:`)));
}

/**
 * Deterministic chain-scoped Block-0 `FIP-120` `GrexieAuthorityRegistryProxy` contract address
 * (`SHA3-256("fort:" + chainId + ":grexie:authority:v1:")`),
 * matching `fort-state/src/treasury.rs::grexie_authority_registry_address_for_chain` byte-for-byte.
 *
 * - Mainnet `4134`: `fort12wvfpwlpfy7xt8cq4444jwk3y0xj4k5s208mrdm4hyl5a6rj7qqsdjjz5c`
 * - Maranaia `4314`: `fort19x42eyx3wuur2sk8p5a32h8dzxva76k5nstjylprpz8jlnam8fwsqm2jm8`
 */
export function grexieAuthorityRegistryAddressForChain(chainId: number): string {
  assertMonetaryPolicyChain(chainId);
  return encodeFortAddress(sha3256(te.encode(`fort:${chainId}:grexie:authority:v1:`)));
}

/**
 * Deterministic chain-scoped Block-0 `GrexieAuthorityRegistry` implementation address
 * (`SHA3-256("fort:" + chainId + ":grexie:authority-impl:v1:")`),
 * matching `fort-state/src/treasury.rs::grexie_authority_registry_impl_address_for_chain` byte-for-byte.
 */
export function grexieAuthorityRegistryImplAddressForChain(chainId: number): string {
  assertMonetaryPolicyChain(chainId);
  return encodeFortAddress(sha3256(te.encode(`fort:${chainId}:grexie:authority-impl:v1:`)));
}

/**
 * Deterministic chain-scoped Block-0 `FIP-120` `FortitudeBugBountyProxy` contract address
 * (`SHA3-256("fort:" + chainId + ":fip120:bounty:v1:")`),
 * matching `fort-state/src/treasury.rs::bug_bounty_proxy_address_for_chain` byte-for-byte.
 *
 * - Mainnet `4134`: `fort1ja9y5gvgepeukplu5p9s2lwfag47m57u9erugzt69tzsswwcjtjq5a5g96`
 * - Maranaia `4314`: `fort14u9kp22prsuqd2q6vrau5dpfpvd4du896ypn5rccmsuq9dezds5seykwre`
 */
export function bugBountyProxyAddressForChain(chainId: number): string {
  assertMonetaryPolicyChain(chainId);
  return encodeFortAddress(sha3256(te.encode(`fort:${chainId}:fip120:bounty:v1:`)));
}

/**
 * Deterministic chain-scoped Block-0 `FIP-120` `FortitudeBugBountyPayout` implementation address
 * (`SHA3-256("fort:" + chainId + ":fip120:bounty-impl:v1:")`),
 * matching `fort-state/src/treasury.rs::bug_bounty_impl_address_for_chain` byte-for-byte.
 */
export function bugBountyImplAddressForChain(chainId: number): string {
  assertMonetaryPolicyChain(chainId);
  return encodeFortAddress(sha3256(te.encode(`fort:${chainId}:fip120:bounty-impl:v1:`)));
}

/**
 * Returns the pinned Grexie Treasury operational `tag32` & contract-and-chain-bound `tag40`
 * (`ft1...`) for `GrexieAuthorityRegistryProxy` on Mainnet (`4134`) or Maranaia (`4314`).
 */
export function defaultRegistryOpTagForChain(chainId: number): LiquidityPoolIssuerTag {
  assertMonetaryPolicyChain(chainId);
  const contract = grexieAuthorityRegistryAddressForChain(chainId);
  const rawHex =
    chainId === 4134
      ? DEFAULT_MAINNET_REGISTRY_OP_TAG_HEX
      : DEFAULT_MARANAIA_REGISTRY_OP_TAG_HEX;
  const expectedTag40 =
    chainId === 4134
      ? DEFAULT_MAINNET_REGISTRY_OP_TAG40
      : DEFAULT_MARANAIA_REGISTRY_OP_TAG40;
  const raw = hexToBytes(rawHex);
  const tag40Bytes = deriveTag40(raw, chainId, contract);
  const tag40 = encodeTag40Base36(tag40Bytes);
  if (tag40 !== expectedTag40) {
    throw new Error(`FIP-120 registry op tag40 pin mismatch on chain ${chainId}`);
  }
  return { chainId, contract, raw, rawHex, tag40Bytes, tag40 };
}

/**
 * Returns the pinned Grexie Treasury operational `tag32` & contract-and-chain-bound `tag40`
 * (`ft1...`) for `FortitudeBugBountyProxy` on Mainnet (`4134`) or Maranaia (`4314`).
 */
export function defaultBugBountyOpTagForChain(chainId: number): LiquidityPoolIssuerTag {
  assertMonetaryPolicyChain(chainId);
  const contract = bugBountyProxyAddressForChain(chainId);
  const rawHex =
    chainId === 4134
      ? DEFAULT_MAINNET_BOUNTY_OP_TAG_HEX
      : DEFAULT_MARANAIA_BOUNTY_OP_TAG_HEX;
  const expectedTag40 =
    chainId === 4134
      ? DEFAULT_MAINNET_BOUNTY_OP_TAG40
      : DEFAULT_MARANAIA_BOUNTY_OP_TAG40;
  const raw = hexToBytes(rawHex);
  const tag40Bytes = deriveTag40(raw, chainId, contract);
  const tag40 = encodeTag40Base36(tag40Bytes);
  if (tag40 !== expectedTag40) {
    throw new Error(`FIP-120 bug bounty op tag40 pin mismatch on chain ${chainId}`);
  }
  return { chainId, contract, raw, rawHex, tag40Bytes, tag40 };
}

/**
 * Deterministic chain-scoped `FIP-119` Grexie Genesis Liquidity Pool (`5%` of Grexie = `500,000 FORT`)
 * immutable `FortitudeLiquidityPool` contract address (`SHA3-256("fort:" + chainId + ":fip119:liquidity:v1:")`),
 * matching `fort-state/src/treasury.rs::liquidity_pool_address_for_chain` byte-for-byte.
 *
 * - Mainnet `4134`: `fort1tmu5mxja8grslgllewr44qfrep3jqdjmyzx64q7y4cpvrua24jtq4yvspe`
 * - Maranaia `4314`: `fort1dna0l5eg33frxtcvzlmwfxhju9qlwz55rj25a78pd4fseq9mwlmqtxfjgh`
 */
export function liquidityPoolAddressForChain(chainId: number): string {
  assertMonetaryPolicyChain(chainId);
  return encodeFortAddress(sha3256(te.encode(`fort:${chainId}:fip119:liquidity:v1:`)));
}

export interface LiquidityPoolIssuerTag {
  chainId: number;
  contract: string;
  raw: Uint8Array;
  rawHex: string;
  tag40Bytes: Uint8Array;
  tag40: string;
}

/**
 * Returns the pinned Grexie Treasury issuer `tag32` & contract-and-chain-bound `tag40` (`ft1...`)
 * for the `FIP-119` `FortitudeLiquidityPool` on Mainnet (`4134`) or Maranaia (`4314`), matching
 * `fort-state/src/treasury.rs::default_liquidity_pool_admin_tag_for_chain` byte-for-byte.
 */
export function defaultLiquidityPoolIssuerTagForChain(chainId: number): LiquidityPoolIssuerTag {
  assertMonetaryPolicyChain(chainId);
  const contract = liquidityPoolAddressForChain(chainId);
  const rawHex =
    chainId === 4134
      ? DEFAULT_MAINNET_LIQUIDITY_POOL_ISSUER_TAG_HEX
      : DEFAULT_MARANAIA_LIQUIDITY_POOL_ISSUER_TAG_HEX;
  const expectedTag40 =
    chainId === 4134
      ? DEFAULT_MAINNET_LIQUIDITY_POOL_ISSUER_TAG40
      : DEFAULT_MARANAIA_LIQUIDITY_POOL_ISSUER_TAG40;
  const raw = hexToBytes(rawHex);
  const tag40Bytes = deriveTag40(raw, chainId, contract);
  const tag40 = encodeTag40Base36(tag40Bytes);
  if (tag40 !== expectedTag40) {
    throw new Error(`FIP-119 liquidity pool issuer tag40 pin mismatch on chain ${chainId}`);
  }
  return { chainId, contract, raw, rawHex, tag40Bytes, tag40 };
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
      allocationFort: 8_000_000;
      initialReleaseFort: 350_000;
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
      initialReleaseFort: 1_500_000 | 600_000 | 700_000 | 200_000;
      termMs: typeof VESTING_TERM_MS_20Y;
      vestingContract: string;
      beneficiaryKind: "grants_dao_pool";
      daoPoolId: 1 | 2 | 3 | 4;
      daoContract: string;
      fip120HostSplit?: typeof FIP120_POOL3_HOST_SPLIT;
      bugBountyProxy?: string;
    };

export interface LiquidityPoolDestination {
  scheduleVersion: typeof FIP101_SCHEDULE_VERSION;
  chainId: number;
  role: "grexie_liquidity_pool";
  allocationFort: 500_000;
  immediateGenesisUnlock: true;
  publicDisclosureRequired: true;
  immutable: true;
  beneficiaryKind: "grexie_liquidity_pool";
  poolContract: string;
  issuerTagRawHex: string;
  issuerTag40: string;
}

export interface AdvisoryPoolDestination {
  scheduleVersion: typeof FIP101_SCHEDULE_VERSION;
  chainId: number;
  role: "grexie_advisory_pool";
  allocationFort: 500_000;
  cliffMs: bigint;
  termMs: typeof VESTING_TERM_MS_4Y;
  revocableUnvested: true;
  beneficiaryKind: "grexie_advisory_pool";
  poolContract: string;
}

export interface InvestorPoolDestination {
  scheduleVersion: typeof FIP101_SCHEDULE_VERSION;
  chainId: number;
  role: "grexie_investor_pool";
  allocationFort: 1_000_000;
  cliffMs: bigint;
  termMs: typeof VESTING_TERM_MS_180D;
  revocableUnvested: false;
  beneficiaryKind: "grexie_investor_pool";
  poolContract: string;
}

export type GrexieCustodyPoolDestination =
  | LiquidityPoolDestination
  | AdvisoryPoolDestination
  | InvestorPoolDestination;

/**
 * Resolves the active `FIP-101` / `FIP-116` / `FIP-119` (`fip101-dao-v2`) destination for any of
 * the 5 genesis linear vesting contracts or 3 immutable Block-0 `FIP-115` Grexie custody pools on
 * Mainnet (`4134`) or Maranaia Testnet (`4314`) (`Codex SDK-001`, `MONETARY-012`, `FIP-119`).
 * - Role `0` (`grexie_treasury`): pinned KoalaBear `forts3:` shielded wallet (`8M`, 10y, explicit `350K` genesis unlock).
 * - Roles `1..=4` (`ecosystem_grants`, `community_adoption`, `security_research`,
 *   `sponsored_transactions`): deterministic on-chain Fortitude Grants DAO contract pool (`30M`, 20y).
 * - `grexie_liquidity_pool` (`FIP-119`): immutable `FortitudeLiquidityPool` (`500K`, available at genesis, mandatory 4-field public disclosure, no hardcoded venue list).
 * - `grexie_advisory_pool`: immutable `GrexieVestingPool` (`500K`, 4y linear, 30d Mainnet / 0d Maranaia cliff, revocable unvested).
 * - `grexie_investor_pool`: immutable `GrexieVestingPool` (`1M`, 180d linear, 30d Mainnet / 0d Maranaia cliff, irrevocable).
 */
export function treasuryPoolDestination(
  chainId: number,
  role: MainnetTreasury
): TreasuryPoolDestination;
export function treasuryPoolDestination(
  chainId: number,
  role: "grexie_liquidity_pool"
): LiquidityPoolDestination;
export function treasuryPoolDestination(
  chainId: number,
  role: GrexieCustodyPool
): GrexieCustodyPoolDestination;
export function treasuryPoolDestination(
  chainId: number,
  role: Fip101GenesisPool
): TreasuryPoolDestination | GrexieCustodyPoolDestination;
export function treasuryPoolDestination(
  chainId: number,
  role: Fip101GenesisPool
): TreasuryPoolDestination | GrexieCustodyPoolDestination {
  assertMonetaryPolicyChain(chainId);
  if (typeof role === "string" && Object.hasOwn(GREXIE_CUSTODY_POOL_PINS, role)) {
    const custodyRole = role as GrexieCustodyPool;
    verifyManifestCustodyPool(custodyRole);
    if (custodyRole === "grexie_liquidity_pool") {
      const issuer = defaultLiquidityPoolIssuerTagForChain(chainId);
      return {
        scheduleVersion: FIP101_SCHEDULE_VERSION,
        chainId,
        role: "grexie_liquidity_pool",
        allocationFort: 500_000,
        immediateGenesisUnlock: true,
        publicDisclosureRequired: true,
        immutable: true,
        beneficiaryKind: "grexie_liquidity_pool",
        poolContract: issuer.contract,
        issuerTagRawHex: issuer.rawHex,
        issuerTag40: issuer.tag40,
      };
    }
    const cliffMs = chainId === 4134 ? POOL_CLIFF_MS_30D : 0n;
    if (custodyRole === "grexie_advisory_pool") {
      return {
        scheduleVersion: FIP101_SCHEDULE_VERSION,
        chainId,
        role: "grexie_advisory_pool",
        allocationFort: 500_000,
        cliffMs,
        termMs: VESTING_TERM_MS_4Y,
        revocableUnvested: true,
        beneficiaryKind: "grexie_advisory_pool",
        poolContract: advisoryPoolAddressForChain(chainId),
      };
    }
    return {
      scheduleVersion: FIP101_SCHEDULE_VERSION,
      chainId,
      role: "grexie_investor_pool",
      allocationFort: 1_000_000,
      cliffMs,
      termMs: VESTING_TERM_MS_180D,
      revocableUnvested: false,
      beneficiaryKind: "grexie_investor_pool",
      poolContract: investorPoolAddressForChain(chainId),
    };
  }
  if (typeof role !== "string" || !Object.hasOwn(ACTIVE_POOL_PINS, role)) {
    throw new Error("unknown FIP-101 treasury pool");
  }
  const vestingRole = role as MainnetTreasury;
  verifyActiveManifestPool(vestingRole);
  const vestingContract = vestingContractAddressForChain(chainId, vestingRole);
  if (vestingRole === "grexie_treasury") {
    const recipient = mainnetTreasuryRecipient("grexie_treasury");
    return {
      scheduleVersion: FIP101_SCHEDULE_VERSION,
      chainId,
      role: "grexie_treasury",
      roleIndex: 0,
      allocationFort: 8_000_000,
      initialReleaseFort: 350_000,
      termMs: VESTING_TERM_MS_10Y,
      vestingContract,
      beneficiaryKind: "shielded_wallet",
      daoPoolId: null,
      recipient,
    };
  }
  const pin = ACTIVE_POOL_PINS[vestingRole];
  return {
    scheduleVersion: FIP101_SCHEDULE_VERSION,
    chainId,
    role: vestingRole,
    roleIndex: pin.roleIndex,
    allocationFort: pin.allocationFort,
    initialReleaseFort: pin.initialReleaseFort,
    termMs: VESTING_TERM_MS_20Y,
    vestingContract,
    beneficiaryKind: "grants_dao_pool",
    daoPoolId: pin.daoPoolId,
    daoContract: daoTreasuryAddressForChain(chainId),
    ...(vestingRole === "security_research"
      ? {
          fip120HostSplit: FIP120_POOL3_HOST_SPLIT,
          bugBountyProxy: bugBountyProxyAddressForChain(chainId),
        }
      : {}),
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
 * Canonical `FIP-101` / `FIP-116` / `FIP-119` (`fip101-dao-v2`) cumulative entitlement and
 * claimable amount, in 18-decimal base units (`Codex SDK-001`, `MONETARY-012`), matching
 * `fort-state/src/vesting.rs::vested`:
 * - `grexie_treasury` (role 0): 8.0M FORT, 10-year linear (`VESTING_TERM_MS_10Y`), explicit
 *   `ROLE0_INITIAL_RELEASE_FORT` (`350K` at genesis, `4.175M` at 5y, `8.0M` at 10y; paired with
 *   `500K` `FIP-119` Liquidity Pool + `500K` Advisory Pool + `1M` Investor Pool = `10M` Grexie).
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
  const cap = BigInt(pool.allocationFort) * FORT_UNIT;
  const initial =
    role === "grexie_treasury"
      ? ROLE0_INITIAL_RELEASE_FORT
      : cap / 10n;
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
    initialRelease: initial,
    vested,
    claimable,
    locked: cap - vested,
    releasable,
  };
}

/**
 * `FIP-120` Protocol V18+ host-enforced `70% / 30%` Pool 3 (`security_research`) cumulative
 * vesting breakdown in 18-decimal base units:
 * - **70% Grants DAO Pool 3 (Community Audits):** `4,900,000 FORT` lifetime (`490,000 FORT` genesis, `220,500 FORT/yr`).
 * - **30% `FortitudeBugBountyProxy`:** `2,100,000 FORT` lifetime (`210,000 FORT` genesis split `105,000` pre-mainnet + `105,000` post-mainnet, `94,500 FORT/yr`).
 */
export function treasuryPool3SplitVesting(
  genesisMs: bigint,
  blockMs: bigint,
  released = 0n
) {
  const total = treasuryVesting("security_research", genesisMs, blockMs, released);
  const capSplit = splitPool3Release(total.cap);
  const initialSplit = splitPool3Release(total.initialRelease);
  const vestedSplit = splitPool3Release(total.vested);
  const claimableSplit = splitPool3Release(total.claimable);
  return {
    ...total,
    daoAudits: {
      splitBps: POOL3_DAO_AUDITS_SPLIT_BPS,
      cap: capSplit.auditsShare,
      initialRelease: initialSplit.auditsShare,
      vested: vestedSplit.auditsShare,
      claimable: claimableSplit.auditsShare,
      locked: capSplit.auditsShare - vestedSplit.auditsShare,
      annualLinear: DAO_POOL3_AUDITS_ANNUAL_FORT,
    },
    bugBounty: {
      splitBps: POOL3_BUG_BOUNTY_SPLIT_BPS,
      cap: capSplit.bountyShare,
      initialRelease: initialSplit.bountyShare,
      genesisPreMainnet: BUG_BOUNTY_GENESIS_PRE_MAINNET_FORT,
      genesisPostMainnet: BUG_BOUNTY_GENESIS_POST_MAINNET_FORT,
      vested: vestedSplit.bountyShare,
      claimable: claimableSplit.bountyShare,
      locked: capSplit.bountyShare - vestedSplit.bountyShare,
      annualLinear: BUG_BOUNTY_ANNUAL_FORT,
    },
  };
}

/** Returns the ordered list of all 5 canonical FIP-101 / FIP-116 genesis linear vesting pool role names. */
export function listFip101TreasuryRoles(): readonly MainnetTreasury[] {
  return ROLE_ORDER;
}

/** Returns the ordered list of all 3 immutable Block-0 `FIP-115` Grexie custody pools (`Liquidity`, `Advisory`, `Investor`). */
export function listFip101GrexieCustodyPools(): readonly GrexieCustodyPool[] {
  return GREXIE_CUSTODY_POOL_ORDER;
}

/**
 * Founding Strategic Round ceiling (`400,000 FORT`) drawn strictly from the `1,000,000 FORT`
 * immutable Block-0 Grexie Investor Pool (`grexie_investor_pool`, leaving `600,000 FORT`
 * unallocated inside the Investor Pool at full round size; aligned with `FIP-101` & investor deck).
 */
export const GREXIE_PRIVATE_SALE_CAP = 400_000n * FORT_UNIT;

/**
 * Off-chain company inventory check for Grexie's Founding Strategic Round (`400,000 FORT` cap),
 * drawn strictly from the `1,000,000 FORT` immutable Block-0 Grexie Investor Pool
 * (`grexie_investor_pool`) on Mainnet `4134` (aligned with `FIP-101` & investor deck).
 *
 * None of the four Fortitude Grants DAO pools (`30M`), Permissionless Network Rewards (`60M`),
 * `FIP-119` Genesis Liquidity Pool (`500K`), Grexie Advisory Pool (`500K`), or Grexie Development
 * Treasury (`8M` 10-year vesting) can fund the Founding Strategic Round.
 *
 * Use finalized on-chain `GrexieInvestorPool` custody/principal balances (`<= 1,000,000 FORT`) and
 * a serialized off-chain ledger. A delivery replaces its reservation. Later vesting in other pools
 * cannot replenish the `1,000,000 FORT` Grexie Investor Pool cap.
 */
export function grexieSaleRemainingAfter(input: {
  chainId: number;
  source: Fip101GenesisPool;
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
  if (chainId !== 4134 || source !== "grexie_investor_pool") {
    throw new Error(
      "requires the production Grexie Investor Pool (grexie_investor_pool) on Mainnet 4134"
    );
  }
  if (
    typeof genesisMs !== "bigint" ||
    typeof blockMs !== "bigint" ||
    genesisMs < 0n ||
    genesisMs > MAX_U64 - VESTING_TERM_MS_180D ||
    blockMs < genesisMs ||
    blockMs > MAX_U64
  ) {
    throw new Error("requires the production Grexie Investor Pool after genesis");
  }
  for (const n of [released, otherCommitted, soldOrReserved, requested]) {
    if (typeof n !== "bigint" || n < 0n || n >= 1n << 128n) throw new RangeError("invalid inventory");
  }
  verifyManifestCustodyPool("grexie_investor_pool");
  if (released > INVESTOR_POOL_CAP) {
    throw new Error("released balance exceeds 1,000,000 FORT Grexie Investor Pool cap");
  }
  if (otherCommitted > released) {
    throw new Error("private sale exceeds remaining inventory");
  }
  const investorPoolAvailable = released - otherCommitted;
  const roundCap =
    investorPoolAvailable < GREXIE_PRIVATE_SALE_CAP
      ? investorPoolAvailable
      : GREXIE_PRIVATE_SALE_CAP;
  if (soldOrReserved > roundCap) {
    throw new Error("private sale exceeds remaining inventory");
  }
  const free = roundCap - soldOrReserved;
  if (free < requested) throw new Error("private sale exceeds remaining inventory");
  return free - requested;
}
