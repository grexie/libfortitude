import {
  bytesToHex,
  concatBytes,
  decodeFortAddress,
  decodeU128Le,
  decodeU256Le,
  DEFAULT_CHAIN_ID,
  deriveFortAddress,
  hexToBytes,
  MAINNET_CHAIN_ID,
  MAINNET_GENESIS_HASH,
  MARANAIA_GENESIS_HASH,
  sha3256,
  stringifyJsonWithBigInt,
  TxEnvelope,
  u128le,
  u32le,
  u64le,
  verifyMlDsa65,
} from "./crypto.js";
import {
  defaultGenesisHash,
  NoteMerklePath,
  SHIELDED_TREE_DEPTH,
  ShieldedNoteRecord,
  ShieldedTxEnvelope,
  verifyNoteMerklePath,
} from "./shielded.js";
import { decodeFip4String } from "./abi.js";
import {
  encodeFrc20BalanceOf,
  encodeFrc20Decimals,
  encodeFrc20IconUrl,
  encodeFrc20Name,
  encodeFrc20Symbol,
  encodeFrc20TotalSupply,
  frc20BalanceStorageKeyHex,
  Frc20Metadata,
  frc20MetaStorageKeyHex,
} from "./frc20.js";
import { deriveTag40, parseTag40Input, parseTag40Unchecked, TAG40_BYTE_LEN } from "./tag40.js";
import { ShieldedPaymentAddress } from "./webauthn-prf.js";

export const DEFAULT_TESTNET_RPC_URL = "https://rpc.testnet-maranaia.fortitude.grexie.com";
export const DEFAULT_MAINNET_RPC_URL = "https://rpc.mainnet.fortitude.grexie.com";

export { MAINNET_GENESIS_HASH, MARANAIA_ALLOCATIONS_ROOT, MARANAIA_GENESIS_HASH } from "./crypto.js";

/**
 * Separately distributed pinned Fortitude v0.6.0 Testnet (Chain 4314, Protocol V10 Multi-Operator BFT
 * KoalaBear Shielded-Only, 4 validators across multi-AZ, strict 3-of-4 quorum) validator roster (`[P1-06]`).
 * Clients MUST verify quorum certificates against a pinned roster and an explicit `expectedChainId`
 * rather than trusting a single RPC provider's self-reported state.
 */
export const FORTITUDE_TESTNET_ROSTER: readonly string[] = [
  "fort1gx2thk34x9a55pddp5j4jqs38knz4wd2n48me3lapwax39t9wz8s4gnkd3",
  "fort12h3t87w2c8rp8e65rcfjdp7c4r422d684wulc9d7ss6r4lwlhy2s7slhwa",
  "fort1h3wsw3jddwd2wu9n8mld4ynr4em46nuux5cj7avarxz3l0tgy7tqx4amkk",
  "fort13s4qh7843n59ajpxtl86uujcplmw7u2qzfrky7rtqr6dmf7fvzws06kmzd",
];

export interface NodeStatus {
  /** Lowercase 32-byte hex. Older servers omit it. Check against a trusted pin. */
  genesis_hash?: string;
  version?: string;
  chain_id: number;
  protocol_version?: number;
  consensus_mode?: string;
  quorum_threshold?: number;
  shielded_only?: boolean;
  height: number;
  finalized_height?: number;
  certificates_complete?: boolean;
  history_complete?: boolean;
  history_synced_floor?: number;
  slot_ms: number;
  mempool_len: number;
  validator: string;
  trusted_validators?: string[];
  active_validators?: string[];
  excluded_validators?: string[];
  shielded_verifier?: string;
  state_root: string;
  accounts_root: string;
  note_root: string;
  nullifier_root: string;
}

export type BytesLikeJson = string | number[] | Uint8Array;

export interface StateCheckpointJson {
  chain_id: number;
  genesis_hash: BytesLikeJson;
  protocol_version: number;
  height: number;
  timestamp_ms: number;
  block_hash: BytesLikeJson;
  roots: {
    state_root: BytesLikeJson;
    accounts_root: BytesLikeJson;
    note_root: BytesLikeJson;
    nullifier_root: BytesLikeJson;
    /** Optional FIP-115 Mode A custody root when provided by V11+ proofs/snapshots. */
    custody_root?: BytesLikeJson | null;
    /** Optional FIP-115 Mode B custody notes root when provided by V13+ proofs/snapshots (`SDK-002`). */
    custody_notes_root?: BytesLikeJson | null;
    /** Optional FIP-103 gas sponsorship root when provided by V13+ proofs/snapshots. */
    sponsor_root?: BytesLikeJson | null;
    /** Optional FIP-117 deferred execution queue root when provided by V15+ proofs/snapshots. */
    deferred_root?: BytesLikeJson | null;
    /** Optional ChainMeta execution parameters root when provided by V15+ proofs/snapshots. */
    chain_meta_root?: BytesLikeJson | null;
  };
  manifest_hash: BytesLikeJson;
  validator: string;
  sig_alg: string;
  pubkey: BytesLikeJson;
  signature: BytesLikeJson;
}

export interface FinalityCertificateJson {
  chain_id: number;
  genesis_hash: BytesLikeJson;
  height: number;
  block_hash: BytesLikeJson;
  roots: {
    state_root: BytesLikeJson;
    accounts_root: BytesLikeJson;
    note_root: BytesLikeJson;
    nullifier_root: BytesLikeJson;
    /** Optional FIP-115 Mode A custody root when provided by V11+ proofs/snapshots. */
    custody_root?: BytesLikeJson | null;
    /** Optional FIP-115 Mode B custody notes root when provided by V13+ proofs/snapshots (`SDK-002`). */
    custody_notes_root?: BytesLikeJson | null;
    /** Optional FIP-103 gas sponsorship root when provided by V13+ proofs/snapshots. */
    sponsor_root?: BytesLikeJson | null;
    /** Optional FIP-117 deferred execution queue root when provided by V15+ proofs/snapshots. */
    deferred_root?: BytesLikeJson | null;
    /** Optional ChainMeta execution parameters root when provided by V15+ proofs/snapshots. */
    chain_meta_root?: BytesLikeJson | null;
  };
  manifest_hash: BytesLikeJson;
  attestations: StateCheckpointJson[];
}

/** Protocol V10 (`v0.6.0`) multi-operator BFT consensus activation version. */
export const PROTOCOL_VERSION_V10_BFT = 10;

/** Protocol V11 (`v0.7.0`) genesis economics & FIP-104 `BlockHeader.supply_root` activation version. */
export const PROTOCOL_VERSION_V11_GENESIS_ECON = 11;

/** Protocol V12 (`v0.7.1`) creator/copier-only `0x00000000` init & contract code-copying activation version. */
export const PROTOCOL_VERSION_V12_CLONE_INIT = 12;

/** Protocol V13 (`v0.8.0`) Feature Freeze (`FIP-114` L3, `FIP-115` Mode B, Proof Network, PoS, Archive, Weighted BFT). */
export const PROTOCOL_VERSION_V13_080 = 13;

/** Protocol V14 (`v0.8.3`) High-Throughput Multi-Batch Proof Network (4x `Batch1024`, 500M block gas). */
export const PROTOCOL_VERSION_V14_083 = 14;

/** Protocol V15 (`v0.8.8`) `FIP-117` Native Deferred Execution (reserved consensus slots, upfront escrow, defer-only opcodes). */
export const PROTOCOL_VERSION_V15_088 = 15;

/** Protocol V16 (`v0.8.9`) Audit Hardening (`CONSENSUS-003`/`004`/`010`/`011`, `MONETARY-008`, `FORT101V` Grants DAO auto-vesting, `FIP-117` `timer` / `.cancel()` / `is-deferred-pending`). */
export const PROTOCOL_VERSION_V16_089 = 16;

/** Protocol V17 (`v0.9.0`) Hardening (`DEFERRED-001` Option 1 custody burn, `Batch1024` LogUp soundness, `FIP-106`/`107` Poseidon2 PoSt, `V17` `q=54` leaf proofs). */
export const PROTOCOL_VERSION_V17_090 = 17;

/** Protocol V18 (`v0.9.5`) Hardening (`FIP-119` Genesis Liquidity Pool, `FIP-120` 70/30 Pool 3 Bug Bounty split & `GrexieAuthorityRegistry`, `8M/500K/500K/1M` Grexie split, `128 KiB` deploy code cap, `P2-5` Pool 4 sponsor isolation, host DAO proxy immutability guard). */
export const PROTOCOL_VERSION_V18_095 = 18;

/** Strict BFT supermajority quorum threshold `floor(2N / 3) + 1` matching `fort-node::strict_bft_quorum`. */
export function strictBftQuorum(n: number): number {
  if (!Number.isInteger(n) || n <= 0) return 1;
  return Math.floor((2 * n) / 3) + 1;
}

const CKPT_DOMAIN = new TextEncoder().encode("fort:ckpt:v2:");
const RCPT_DOMAIN = new TextEncoder().encode("fort:rcpt:v2:");
const RCPT_V3_DOMAIN = new TextEncoder().encode("fort:rcpt:v3:");
const HDR_DOMAIN = new TextEncoder().encode("fort:blk:hdr:v3:");
const HDR_V4_DOMAIN = new TextEncoder().encode("fort:blk:hdr:v4:");
const HDR_V5_DOMAIN = new TextEncoder().encode("fort:blk:hdr:v5:");
const HDR_V6_DOMAIN = new TextEncoder().encode("fort:blk:hdr:v6:");
const HDR_V7_DOMAIN = new TextEncoder().encode("fort:blk:hdr:v7:");
const SUPPLY_DOMAIN = new TextEncoder().encode("fort:supply:v1:");
const SUPPLY_V2_DOMAIN = new TextEncoder().encode("fort:supply:v2:");
const SUPPLY_V3_DOMAIN = new TextEncoder().encode("fort:supply:v3:");
const SUPPLY_V4_DOMAIN = new TextEncoder().encode("fort:supply:v4:");
const LIST_DOMAIN = new TextEncoder().encode("fort:list:v1:");
const STATE_ROOT_DOMAIN = new TextEncoder().encode("fort:state-root:v1:");
const CUSTODY_STATE_FOLD_DOMAIN = new TextEncoder().encode("fort:state:v2:custody:");
/** Exact consensus Mode B state-root fold domain (`fort-state/src/custody.rs:99`, `SDK-002`). */
const CUSTODY_NOTES_STATE_FOLD_DOMAIN = new TextEncoder().encode("fort:state:v3:modeb:");
/** Exact consensus FIP-103 sponsor state-root fold domain (`fort-state/src/provider.rs::fold_sponsor_into_state_root`). */
const SPONSOR_STATE_FOLD_DOMAIN = new TextEncoder().encode("fort:state:v4:sponsor:");
/** Exact consensus FIP-117 deferred queue state-root fold domain (`fort-state/src/deferred.rs::fold_deferred_into_state_root`). */
const DEFERRED_STATE_FOLD_DOMAIN = new TextEncoder().encode("fort:state:v4:deferred:");
/** Exact consensus V15 ChainMeta state-root fold domain (`fort-state/src/provider.rs::fold_chain_meta_into_state_root`). */
const CHAIN_META_STATE_FOLD_DOMAIN = new TextEncoder().encode("fort:state:v5:meta:");
const teRpc = new TextEncoder();

/**
 * Folds an optional FIP-115 custody root into the 3-root base `state_root`
 * (`fort-state/src/custody.rs::fold_custody_into_state_root`).
 */
export function foldCustodyIntoStateRoot(
  baseStateRoot: Uint8Array,
  custodyRoot: Uint8Array | null | undefined
): Uint8Array {
  const base = toCheckedBytes(baseStateRoot, 32, "baseStateRoot");
  if (custodyRoot == null) return base;
  const cust = toCheckedBytes(custodyRoot, 32, "custodyRoot");
  return sha3256(concatBytes(CUSTODY_STATE_FOLD_DOMAIN, base, cust));
}

/**
 * Folds an optional Protocol V13 FIP-115 Mode B `custody_notes_root` into `state_root`
 * (`fort-state/src/custody.rs::fold_custody_notes_into_state_root`).
 */
export function foldCustodyNotesIntoStateRoot(
  stateRoot: Uint8Array,
  custodyNotesRoot: Uint8Array | null | undefined
): Uint8Array {
  const base = toCheckedBytes(stateRoot, 32, "stateRoot");
  if (custodyNotesRoot == null) return base;
  const cn = toCheckedBytes(custodyNotesRoot, 32, "custodyNotesRoot");
  return sha3256(concatBytes(CUSTODY_NOTES_STATE_FOLD_DOMAIN, base, cn));
}

/**
 * Folds an optional `FIP-103` sponsorship root into `state_root`
 * (`fort-state/src/provider.rs::fold_sponsor_into_state_root`).
 */
export function foldSponsorIntoStateRoot(
  stateRoot: Uint8Array,
  sponsorRoot: Uint8Array | null | undefined
): Uint8Array {
  const base = toCheckedBytes(stateRoot, 32, "stateRoot");
  if (sponsorRoot == null) return base;
  const sr = toCheckedBytes(sponsorRoot, 32, "sponsorRoot");
  return sha3256(concatBytes(SPONSOR_STATE_FOLD_DOMAIN, base, sr));
}

/**
 * Folds an optional Protocol V15 `FIP-117` deferred execution queue root into `state_root`
 * (`fort-state/src/deferred.rs::fold_deferred_into_state_root`).
 */
export function foldDeferredIntoStateRoot(
  stateRoot: Uint8Array,
  deferredRoot: Uint8Array | null | undefined
): Uint8Array {
  const base = toCheckedBytes(stateRoot, 32, "stateRoot");
  if (deferredRoot == null) return base;
  const dr = toCheckedBytes(deferredRoot, 32, "deferredRoot");
  return sha3256(concatBytes(DEFERRED_STATE_FOLD_DOMAIN, base, dr));
}

/**
 * Folds an optional Protocol V15 `ChainMeta` commitment into `state_root`
 * (`fort-state/src/provider.rs::fold_chain_meta_into_state_root`).
 */
export function foldChainMetaIntoStateRoot(
  stateRoot: Uint8Array,
  chainMetaRoot: Uint8Array | null | undefined
): Uint8Array {
  const base = toCheckedBytes(stateRoot, 32, "stateRoot");
  if (chainMetaRoot == null) return base;
  const mr = toCheckedBytes(chainMetaRoot, 32, "chainMetaRoot");
  return sha3256(concatBytes(CHAIN_META_STATE_FOLD_DOMAIN, base, mr));
}

const ALWAYS_QUOTE_INT_KEYS: ReadonlySet<string> = new Set([
  "balance",
  "gas_paid",
  "base_fee_burned",
  "priority_tip",
  "priority_tips",
  "gas_price",
  "fee",
  "value",
  "disclosed_value",
  "prepaid_fort",
  "escrow_total",
  "deferred_escrow_total",
  "unspent_sponsor_budgets",
  "testnet_genesis_liquid",
  "remaining_budget",
  "max_fee_per_tx",
  "max_spend_per_epoch",
  "epoch_spent",
]);

function isSafeJsonInteger(digits: string): boolean {
  const neg = digits.startsWith("-");
  const len = neg ? digits.length - 1 : digits.length;
  if (len <= 15) return true;
  const v = BigInt(digits);
  return v >= -9007199254740991n && v <= 9007199254740991n;
}

/**
 * Parses JSON text safely without losing precision on `u128` / large `u64` integer fields (`[LIB-C05]`).
 * Tokenizes JSON string literals verbatim so string contents are NEVER corrupted, quoting only
 * unquoted integer values for `u128` fields or integers outside JS `Number.MAX_SAFE_INTEGER`.
 */
export function parseJsonSafeBigInt<T = any>(text: string): T {
  const out: string[] = [];
  const n = text.length;
  let i = 0;
  let pendingKey: string | null = null;

  while (i < n) {
    const ch = text[i];
    if (ch === '"') {
      const start = i;
      i++;
      let hasEscape = false;
      while (i < n) {
        const c = text[i];
        if (c === "\\") {
          hasEscape = true;
          i += 2;
          continue;
        }
        if (c === '"') {
          i++;
          break;
        }
        i++;
      }
      const token = text.slice(start, i);
      out.push(token);
      // Peek ahead past whitespace to see if this string is an object property key.
      let j = i;
      while (j < n && (text[j] === " " || text[j] === "\t" || text[j] === "\r" || text[j] === "\n")) {
        j++;
      }
      if (j < n && text[j] === ":") {
        pendingKey = hasEscape ? (JSON.parse(token) as string) : token.slice(1, -1);
      } else {
        pendingKey = null;
      }
      continue;
    }

    if (ch === "-" || (ch >= "0" && ch <= "9")) {
      const start = i;
      if (ch === "-") i++;
      while (i < n && text[i] >= "0" && text[i] <= "9") i++;
      let isFloat = false;
      if (i < n && text[i] === ".") {
        isFloat = true;
        i++;
        while (i < n && text[i] >= "0" && text[i] <= "9") i++;
      }
      if (i < n && (text[i] === "e" || text[i] === "E")) {
        isFloat = true;
        i++;
        if (i < n && (text[i] === "+" || text[i] === "-")) i++;
        while (i < n && text[i] >= "0" && text[i] <= "9") i++;
      }
      const numToken = text.slice(start, i);
      const key = pendingKey;
      pendingKey = null;
      if (
        !isFloat &&
        /^-?(?:0|[1-9]\d*)$/.test(numToken) &&
        ((key !== null && ALWAYS_QUOTE_INT_KEYS.has(key)) || !isSafeJsonInteger(numToken))
      ) {
        out.push(`"${numToken}"`);
      } else {
        out.push(numToken);
      }
      continue;
    }

    if (ch === ":" || ch === " " || ch === "\t" || ch === "\r" || ch === "\n") {
      out.push(ch);
      i++;
      continue;
    }

    if (ch === "{" || ch === "[" || ch === "," || ch === "}" || ch === "]") {
      pendingKey = null;
      out.push(ch);
      i++;
      continue;
    }

    // Bare literals (true, false, null)
    const start = i;
    while (i < n && text[i] >= "a" && text[i] <= "z") i++;
    if (i > start) {
      pendingKey = null;
      out.push(text.slice(start, i));
    } else {
      out.push(ch);
      i++;
    }
  }

  return JSON.parse(out.join("")) as T;
}

function eqBytes(a: number[] | Uint8Array, b: Uint8Array | number[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

function sigAlgTag(alg: string): number {
  if (alg === "MlDsa65") return 1;
  if (alg === "MlDsa87") return 2;
  if (alg === "SlhDsaShake128f") return 3;
  throw new Error(`unknown sig_alg: ${alg}`);
}

export function toCheckedBytes(input: unknown, expectedLen?: number, label = "bytes"): Uint8Array {
  if (input instanceof Uint8Array) {
    if (expectedLen !== undefined && input.length !== expectedLen) {
      throw new Error(`${label} must be ${expectedLen} bytes, got ${input.length}`);
    }
    return input;
  }
  if (typeof input === "string") {
    const clean = input.startsWith("0x") || input.startsWith("0X") ? input.slice(2) : input;
    if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
      throw new Error(`${label} is not a valid hex string`);
    }
    const byteLen = clean.length / 2;
    if (expectedLen !== undefined && byteLen !== expectedLen) {
      throw new Error(`${label} must be ${expectedLen} bytes, got ${byteLen}`);
    }
    const out = new Uint8Array(byteLen);
    for (let i = 0; i < byteLen; i++) {
      out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }
  if (!Array.isArray(input)) {
    throw new Error(`${label} must be a 0x hex string or byte array`);
  }
  if (expectedLen !== undefined && input.length !== expectedLen) {
    throw new Error(`${label} must be ${expectedLen} bytes, got ${input.length}`);
  }
  const out = new Uint8Array(input.length);
  for (let i = 0; i < input.length; i++) {
    const b = input[i];
    if (!Number.isInteger(b) || b < 0 || b > 255) {
      throw new Error(`${label}[${i}] is not a valid byte (0..255)`);
    }
    out[i] = b;
  }
  return out;
}

function toSafeUint128(v: unknown, label: string): bigint {
  if (typeof v === "bigint") {
    if (v < 0n || v >= 1n << 128n) throw new RangeError(`${label} u128 out of range`);
    return v;
  }
  if (typeof v === "number") {
    if (!Number.isSafeInteger(v) || v < 0) {
      throw new RangeError(`${label} must be a non-negative safe integer`);
    }
    return BigInt(v);
  }
  if (typeof v === "string") {
    const trimmed = v.trim();
    if (!/^(?:0|[1-9]\d*)$/.test(trimmed)) {
      throw new RangeError(`${label} must be a canonical non-negative decimal integer string`);
    }
    const parsed = BigInt(trimmed);
    if (parsed < 0n || parsed >= 1n << 128n) throw new RangeError(`${label} u128 out of range`);
    return parsed;
  }
  throw new TypeError(`${label} must be a bigint, safe integer, or decimal string`);
}

/**
 * Computes canonical SHA3-256 receipt digest matching `fort-node::TxReceipt::digest()` (`[LIB-C04]`, `[LIB-07]`):
 * uses `fort:rcpt:v2:` when `events` is empty/absent, and `fort:rcpt:v3:` with appended
 * `u32le(events.length) || (u32le(ev.length) || ev)*` when `events.length > 0`.
 */
export function computeReceiptDigest(r: TxReceipt): Uint8Array {
  if (!r || typeof r !== "object") {
    throw new TypeError("receipt must be an object");
  }
  if (typeof r.status !== "string") {
    throw new TypeError("receipt.status must be a string");
  }
  if (typeof r.success !== "boolean") {
    throw new TypeError("receipt.success must be a boolean");
  }
  const txHashBytes = toCheckedBytes(r.tx_hash, 32, "receipt.tx_hash");
  const statusBytes = teRpc.encode(r.status);
  const outBytes = toCheckedBytes(r.output, undefined, "receipt.output");
  const dep = r.deployed_contract
    ? concatBytes(new Uint8Array([1]), decodeFortAddress(r.deployed_contract))
    : new Uint8Array([0]);
  const hasEvents = Array.isArray(r.events) && r.events.length > 0;
  if (r.events !== undefined && !Array.isArray(r.events)) {
    throw new TypeError("receipt.events must be an array");
  }
  if (hasEvents) {
    if (r.events!.length > 64 || !r.success) {
      throw new Error("invalid receipt events");
    }
    let remaining = 4096;
    for (let i = 0; i < r.events!.length; i++) {
      const evBytes = toCheckedBytes(r.events![i], undefined, `receipt.events[${i}]`);
      if (evBytes.length === 0 || evBytes.length > remaining) {
        throw new Error("invalid receipt event");
      }
      remaining -= evBytes.length;
    }
  }
  const parts: Uint8Array[] = [
    hasEvents ? RCPT_V3_DOMAIN : RCPT_DOMAIN,
    txHashBytes,
    u64le(r.block_height),
    u32le(r.tx_index),
    new Uint8Array([r.success ? 1 : 0]),
    u32le(statusBytes.length),
    statusBytes,
    u64le(r.fuel_consumed),
    u128le(toSafeUint128(r.gas_paid, "receipt.gas_paid")),
    u128le(toSafeUint128(r.base_fee_burned, "receipt.base_fee_burned")),
    u128le(toSafeUint128(r.priority_tip, "receipt.priority_tip")),
    dep,
    u32le(outBytes.length),
    outBytes,
  ];
  if (hasEvents) {
    parts.push(u32le(r.events!.length));
    for (let i = 0; i < r.events!.length; i++) {
      const evBytes = toCheckedBytes(r.events![i], undefined, `receipt.events[${i}]`);
      parts.push(u32le(evBytes.length), evBytes);
    }
  }
  return sha3256(concatBytes(...parts));
}

/** Computes canonical `fort:list:v1:` SHA3-256 root matching `fort-node::compute_list_root()`. */
export function computeListRoot(hashes: Uint8Array[]): Uint8Array {
  if (hashes.length === 0) return new Uint8Array(32);
  return sha3256(concatBytes(LIST_DOMAIN, ...hashes));
}

const SUPPLY_V1_FIELDS = [
  "genesis_initial_minted",
  "validator_rewards_emitted",
  "validator_pending_liabilities",
  "ecosystem_grants_emitted",
  "community_adoption_emitted",
  "grexie_treasury_emitted",
  "security_research_emitted",
  "total_base_fee_burned",
  "total_contract_burned",
  "total_contract_custody",
  "total_priority_tips_paid",
  "legacy_v5_frozen_public_tips",
  "total_emitted",
  "issued_net_of_burns",
] as const;

const SUPPLY_V2_FIELDS = [
  "genesis_initial_minted",
  "validator_rewards_emitted",
  "validator_pending_liabilities",
  "ecosystem_grants_emitted",
  "community_adoption_emitted",
  "grexie_treasury_emitted",
  "security_research_emitted",
  "sponsored_transactions_emitted",
  "total_base_fee_burned",
  "total_contract_burned",
  "total_contract_custody",
  "total_priority_tips_paid",
  "legacy_v5_frozen_public_tips",
  "total_emitted",
  "issued_net_of_burns",
] as const;

export interface SupplyStateExtInput {
  unspent_sponsor_budgets?: string | number | bigint;
  testnet_genesis_liquid?: string | number | bigint;
  deferred_escrow_total?: string | number | bigint;
}

/**
 * Explicit `FIP-104` v2 `supply_root = SHA3-256("fort:supply:v2:" || 15 x u128_le)`
 * matching `fort_state::SupplyState::supply_root_v2()` (`SDK-003`).
 */
export function computeSupplyRootV2(snap: Record<string, string | number | bigint>): Uint8Array {
  return sha3256(
    concatBytes(
      SUPPLY_V2_DOMAIN,
      ...SUPPLY_V2_FIELDS.map((k) => u128le(toSafeUint128(snap[k] ?? 0n, `supply.${k}`)))
    )
  );
}

/**
 * Explicit `FIP-104` v3 `supply_root = SHA3-256("fort:supply:v3:" || 15 x u128_le || unspent_sponsor_budgets || testnet_genesis_liquid)`
 * matching `fort_state::SupplyState::supply_root_v3()`.
 */
export function computeSupplyRootV3(
  snap: Record<string, string | number | bigint>,
  ext?: SupplyStateExtInput
): Uint8Array {
  const unspentSponsor = toSafeUint128(
    ext?.unspent_sponsor_budgets ?? snap.unspent_sponsor_budgets ?? 0n,
    "supply.unspent_sponsor_budgets"
  );
  const testnetLiquid = toSafeUint128(
    ext?.testnet_genesis_liquid ?? snap.testnet_genesis_liquid ?? 0n,
    "supply.testnet_genesis_liquid"
  );
  return sha3256(
    concatBytes(
      SUPPLY_V3_DOMAIN,
      ...SUPPLY_V2_FIELDS.map((k) => u128le(toSafeUint128(snap[k] ?? 0n, `supply.${k}`))),
      u128le(unspentSponsor),
      u128le(testnetLiquid)
    )
  );
}

/**
 * Explicit `FIP-104` v4 `supply_root = SHA3-256("fort:supply:v4:" || 17 v3 u128_le || deferred_escrow_total)`
 * matching `fort_state::SupplyState::supply_root_v4()` (`FIP-117`, Protocol V15).
 */
export function computeSupplyRootV4(
  snap: Record<string, string | number | bigint>,
  ext?: SupplyStateExtInput
): Uint8Array {
  const unspentSponsor = toSafeUint128(
    ext?.unspent_sponsor_budgets ?? snap.unspent_sponsor_budgets ?? 0n,
    "supply.unspent_sponsor_budgets"
  );
  const testnetLiquid = toSafeUint128(
    ext?.testnet_genesis_liquid ?? snap.testnet_genesis_liquid ?? 0n,
    "supply.testnet_genesis_liquid"
  );
  const deferredEscrow = toSafeUint128(
    ext?.deferred_escrow_total ?? snap.deferred_escrow_total ?? 0n,
    "supply.deferred_escrow_total"
  );
  return sha3256(
    concatBytes(
      SUPPLY_V4_DOMAIN,
      ...SUPPLY_V2_FIELDS.map((k) => u128le(toSafeUint128(snap[k] ?? 0n, `supply.${k}`))),
      u128le(unspentSponsor),
      u128le(testnetLiquid),
      u128le(deferredEscrow)
    )
  );
}

/**
 * Computes canonical `FIP-104` `supply_root` matching `fort_state::SupplyState::supply_root_with_ext()` (`SDK-003`):
 * - Uses 18-field `"fort:supply:v4:"` when `deferred_escrow_total > 0` (`FIP-117`).
 * - Else uses 17-field `"fort:supply:v3:"` when `unspent_sponsor_budgets > 0` or `testnet_genesis_liquid > 0`.
 * - Else uses 15-field `"fort:supply:v2:"` when `sponsored_transactions_emitted > 0`.
 * - Else preserves 14-field `"fort:supply:v1:"` bit-for-bit.
 */
export function computeSupplyRoot(
  snap: Record<string, string | number | bigint>,
  ext?: SupplyStateExtInput
): Uint8Array {
  const deferredEscrow = toSafeUint128(
    ext?.deferred_escrow_total ?? snap.deferred_escrow_total ?? 0n,
    "supply.deferred_escrow_total"
  );
  if (deferredEscrow > 0n) {
    return computeSupplyRootV4(snap, ext);
  }
  const unspentSponsor = toSafeUint128(
    ext?.unspent_sponsor_budgets ?? snap.unspent_sponsor_budgets ?? 0n,
    "supply.unspent_sponsor_budgets"
  );
  const testnetLiquid = toSafeUint128(
    ext?.testnet_genesis_liquid ?? snap.testnet_genesis_liquid ?? 0n,
    "supply.testnet_genesis_liquid"
  );
  if (unspentSponsor > 0n || testnetLiquid > 0n) {
    return computeSupplyRootV3(snap, ext);
  }
  const sponsored = toSafeUint128(
    snap.sponsored_transactions_emitted ?? 0n,
    "supply.sponsored_transactions_emitted"
  );
  if (sponsored > 0n) {
    return computeSupplyRootV2(snap);
  }
  return sha3256(
    concatBytes(
      SUPPLY_DOMAIN,
      ...SUPPLY_V1_FIELDS.map((k) => u128le(toSafeUint128(snap[k] ?? 0n, `supply.${k}`)))
    )
  );
}

/**
 * Computes canonical SHA3-256 block hash matching `fort-node::BlockHeader::block_hash()`:
 * - When `h.genesis_hash` is present (`v0.8.7+`, `CONSENSUS-010`): uses `fort:blk:hdr:v7:` binding
 *   `genesis_hash` directly after `chain_id`, plus `round` and all 8 optional V4..V6 root hashes.
 * - Otherwise preserves exact historical preimages:
 *   - Protocol `V1..=V9`: `fort:blk:hdr:v3:`
 *   - Protocol `V10` (`v0.6.0` BFT): `fort:blk:hdr:v4:`
 *   - Protocol `V11..=V12` (`v0.7.0` Genesis Economics): `fort:blk:hdr:v5:`
 *   - Protocol `V13+` (`v0.8.0+`): `fort:blk:hdr:v6:`
 */
export function computeBlockHeaderHash(h: any): Uint8Array {
  const hasGenesisHash = h.genesis_hash !== null && h.genesis_hash !== undefined;
  const isV6 =
    hasGenesisHash ||
    (Number.isInteger(h.protocol_version) && h.protocol_version >= PROTOCOL_VERSION_V13_080);
  const isV5 =
    hasGenesisHash ||
    (Number.isInteger(h.protocol_version) && h.protocol_version >= PROTOCOL_VERSION_V11_GENESIS_ECON);
  const isV4 =
    hasGenesisHash ||
    (Number.isInteger(h.protocol_version) && h.protocol_version >= PROTOCOL_VERSION_V10_BFT);
  const upg =
    h.upgrade_signal !== null && h.upgrade_signal !== undefined
      ? concatBytes(new Uint8Array([1]), u32le(h.upgrade_signal))
      : new Uint8Array([0]);
  const pk = toCheckedBytes(h.proposer_pubkey, undefined, "header.proposer_pubkey");
  const parts: Uint8Array[] = [
    hasGenesisHash
      ? HDR_V7_DOMAIN
      : isV6
        ? HDR_V6_DOMAIN
        : isV5
          ? HDR_V5_DOMAIN
          : isV4
            ? HDR_V4_DOMAIN
            : HDR_DOMAIN,
    u64le(h.chain_id),
  ];
  if (hasGenesisHash) {
    parts.push(toCheckedBytes(h.genesis_hash, 32, "header.genesis_hash"));
  }
  parts.push(
    u32le(h.protocol_version),
    upg,
    u64le(h.height),
    u64le(h.timestamp_ms),
    toCheckedBytes(h.parent_hash, 32, "header.parent_hash"),
    toCheckedBytes(h.state_root, 32, "header.state_root"),
    toCheckedBytes(h.accounts_root, 32, "header.accounts_root"),
    toCheckedBytes(h.note_root, 32, "header.note_root"),
    toCheckedBytes(h.nullifier_root, 32, "header.nullifier_root"),
    toCheckedBytes(h.txs_root, 32, "header.txs_root"),
    toCheckedBytes(h.witness_root, 32, "header.witness_root"),
    toCheckedBytes(h.receipts_root, 32, "header.receipts_root"),
    u128le(toSafeUint128(h.base_fee_burned, "header.base_fee_burned")),
    u128le(toSafeUint128(h.priority_tips, "header.priority_tips")),
    decodeFortAddress(h.proposer),
    new Uint8Array([sigAlgTag(h.proposer_sig_alg)]),
    u32le(pk.length),
    pk
  );
  const optHash = (val: unknown, label: string): Uint8Array =>
    val !== null && val !== undefined
      ? concatBytes(new Uint8Array([1]), toCheckedBytes(val, 32, label))
      : new Uint8Array([0]);
  if (isV4) {
    const round = h.round ?? 0;
    if (!Number.isInteger(round) || round < 0 || round > 0xffffffff) {
      throw new RangeError("header.round must be a u32 integer");
    }
    parts.push(
      u32le(round),
      optHash(h.parent_qc_hash, "header.parent_qc_hash"),
      optHash(h.evidence_root, "header.evidence_root"),
      optHash(h.committee_root, "header.committee_root")
    );
  }
  if (isV5) {
    parts.push(optHash(h.supply_root, "header.supply_root"));
  }
  if (isV6) {
    parts.push(
      optHash(h.batch_seal_root, "header.batch_seal_root"),
      optHash(h.beacon_root, "header.beacon_root"),
      optHash(h.storage_root, "header.storage_root"),
      optHash(h.archive_manifest_root, "header.archive_manifest_root")
    );
  }
  return sha3256(concatBytes(...parts));
}

export interface ReceiptVerificationResult {
  status: "verified" | "out_of_range" | "chain_mismatch" | "tx_hash_mismatch" | "invalid";
  certHeight?: number;
  reason?: string;
}

export interface VerifyReceiptOptions {
  expectedChainId?: number;
  expectedGenesisHash?: Uint8Array | string;
  /**
   * Required 32-byte hex transaction hash binding the verified receipt to the locally submitted
   * transaction (`Grok SDK-002`). Fails closed with `"tx_hash_mismatch"` if omitted or malformed.
   */
  expectedTxHashHex: string;
  pinnedRoster?: readonly string[];
  minQuorum?: number;
  maxHops?: number;
}

/**
 * Independently verifies a transaction receipt against a quorum-signed `FinalityCertificate`
 * using a separately distributed pinned validator roster AND mandatory network/tx-ID binding (`[P1-06]`, `Grok SDK-002`):
 * 1. Enforces `expectedChainId` (default `DEFAULT_CHAIN_ID = 4314`) so certificates from retired chains fail!
 * 2. Requires `expectedTxHashHex` (32-byte hex) and verifies `receipt.tx_hash` matches the submitted tx ID.
 * 3. If `cert.height - receipt.block_height > maxHops` (default 64), automatically queries
 *    `GET /finality/at/:height` for a nearer persisted checkpoint so historical receipts verify cleanly!
 * 4. Clearly distinguishes `"out_of_range"`, `"chain_mismatch"`, `"tx_hash_mismatch"`, and `"invalid"`.
 */
export async function verifyReceiptDetailed(
  rpc: FortitudeRpcClient,
  receipt: TxReceipt,
  cert: FinalityCertificateJson,
  opts: VerifyReceiptOptions
): Promise<ReceiptVerificationResult> {
  const expectedChainId = opts?.expectedChainId ?? DEFAULT_CHAIN_ID;
  const pinnedRoster = opts?.pinnedRoster ?? FORTITUDE_TESTNET_ROSTER;
  const minQuorum = opts?.minQuorum;
  const maxHops = opts?.maxHops ?? 64;

  if (!receipt || !Number.isSafeInteger(receipt.block_height) || receipt.block_height < 0) {
    return { status: "invalid", reason: "receipt block_height must be a non-negative safe integer" };
  }

  let receiptTxHash: Uint8Array;
  try {
    receiptTxHash = toCheckedBytes(receipt.tx_hash, 32, "receipt.tx_hash");
  } catch (e) {
    return { status: "invalid", reason: (e as Error).message };
  }

  if (typeof opts?.expectedTxHashHex !== "string" || opts.expectedTxHashHex.trim().length === 0) {
    return {
      status: "tx_hash_mismatch",
      reason: "expectedTxHashHex is required to bind receipt verification to the submitted transaction",
    };
  }
  let expectedTxHash: Uint8Array;
  try {
    expectedTxHash = toCheckedBytes(opts.expectedTxHashHex.trim(), 32, "expectedTxHashHex");
  } catch {
    return {
      status: "tx_hash_mismatch",
      reason: "expectedTxHashHex must be a valid 32-byte hex transaction hash",
    };
  }
  if (!eqBytes(receiptTxHash, expectedTxHash)) {
    return {
      status: "tx_hash_mismatch",
      reason: `receipt tx_hash ${bytesToHex(receiptTxHash)} != expected ${bytesToHex(expectedTxHash)}`,
    };
  }

  let activeCert = cert;
  if (!activeCert || activeCert.chain_id !== expectedChainId) {
    return {
      status: "chain_mismatch",
      reason: `certificate chain_id ${activeCert?.chain_id} != expected ${expectedChainId}`,
    };
  }
  if (!Number.isSafeInteger(activeCert.height) || activeCert.height < 0) {
    return { status: "invalid", reason: "certificate height must be a non-negative safe integer" };
  }
  if (receipt.block_height > activeCert.height) {
    return { status: "invalid", reason: "receipt height exceeds certificate height" };
  }

  // If receipt is further than `maxHops` behind `activeCert`, try fetching a nearer persisted checkpoint!
  if (activeCert.height - receipt.block_height > maxHops) {
    try {
      const nearer = await rpc.getNearestFinalityCertificate(receipt.block_height);
      if (
        nearer &&
        nearer.chain_id === expectedChainId &&
        Number.isSafeInteger(nearer.height) &&
        nearer.height >= receipt.block_height
      ) {
        activeCert = nearer;
      }
    } catch {
      // fall through to explicit out_of_range check below
    }
  }

  let parsedGenesis: Uint8Array | undefined;
  if (opts?.expectedGenesisHash !== undefined) {
    try {
      parsedGenesis = toCheckedBytes(opts.expectedGenesisHash, 32, "expectedGenesisHash");
    } catch (e) {
      return { status: "invalid", reason: (e as Error).message };
    }
  } else if (expectedChainId === MAINNET_CHAIN_ID && MAINNET_GENESIS_HASH === null) {
    return { status: "invalid", reason: "expectedGenesisHash is required for Mainnet (chainId 4134)" };
  }

  if (
    !verifyFinalityCertificate(
      activeCert,
      expectedChainId,
      Array.from(pinnedRoster),
      minQuorum,
      parsedGenesis
    )
  ) {
    return { status: "invalid", reason: "quorum FinalityCertificate failed ML-DSA-65 verification" };
  }
  if (activeCert.height - receipt.block_height > maxHops) {
    return {
      status: "out_of_range",
      certHeight: activeCert.height,
      reason: `receipt at height ${receipt.block_height} is ${activeCert.height - receipt.block_height} blocks behind nearest checkpoint #${activeCert.height} (maxHops=${maxHops})`,
    };
  }

  let expectedHash = toCheckedBytes(activeCert.block_hash, 32, "cert.block_hash");
  for (let h = activeCert.height; h >= receipt.block_height; h--) {
    if (h === receipt.block_height) {
      const blk = await rpc.getBlock(h, { witnesses: false });
      const hdrHash = computeBlockHeaderHash(blk.header);
      if (!eqBytes(hdrHash, expectedHash)) {
        return { status: "invalid", reason: `block #${h} header hash does not match certified parent chain` };
      }
      const digests = (blk.receipts as TxReceipt[]).map(computeReceiptDigest);
      const rcptRoot = computeListRoot(digests);
      if (!eqBytes(rcptRoot, toCheckedBytes(blk.header.receipts_root, 32, "header.receipts_root"))) {
        return { status: "invalid", reason: `block #${h} receipts_root mismatch` };
      }
      const targetDigest = computeReceiptDigest(receipt);
      if (!digests.some((d) => eqBytes(d, targetDigest))) {
        return { status: "invalid", reason: `receipt digest not found in block #${h} receipts_root` };
      }
      return { status: "verified", certHeight: activeCert.height };
    }
    const hdr = await rpc.getBlockHeader(h);
    const hdrHash = computeBlockHeaderHash(hdr);
    if (!eqBytes(hdrHash, expectedHash)) {
      return { status: "invalid", reason: `header #${h} hash does not match certified chain` };
    }
    expectedHash = toCheckedBytes(hdr.parent_hash, 32, "header.parent_hash");
  }
  return { status: "invalid", reason: "header walk terminated without matching receipt height" };
}

/**
 * Boolean convenience wrapper around `verifyReceiptDetailed` (`[P1-06]`, `Grok SDK-002`).
 * Requires `expectedTxHashHex` so callers cannot accidentally accept an unrelated transaction's receipt.
 */
export async function verifyReceiptAgainstCertificate(
  rpc: FortitudeRpcClient,
  receipt: TxReceipt,
  cert: FinalityCertificateJson,
  expectedTxHashHex: string,
  pinnedRoster: readonly string[] = FORTITUDE_TESTNET_ROSTER,
  minQuorum?: number,
  expectedChainId = DEFAULT_CHAIN_ID,
  expectedGenesisHash?: Uint8Array | string
): Promise<boolean> {
  const res = await verifyReceiptDetailed(rpc, receipt, cert, {
    expectedChainId,
    expectedTxHashHex,
    pinnedRoster,
    minQuorum,
    expectedGenesisHash,
  });
  return res.status === "verified";
}

export type FinalityRejection =
  | "chain"
  | "genesis"
  | "threshold"
  | "statement"
  | "encoding"
  | "attestation_network"
  | "roster"
  | "identity"
  | "signature"
  | "duplicate_signer"
  | "insufficient_distinct_votes";

const MAX_FINALITY_ATTESTATIONS = 256;

/**
 * Returns a bounded diagnostic reason if a `FinalityCertificate` is rejected, or `null` when
 * cryptographically valid against `trustedValidators` and `expectedChainId`.
 */
export function finalityRejection(
  cert: FinalityCertificateJson,
  expectedChainId: number,
  trustedValidators: readonly string[],
  minQuorum?: number,
  expectedGenesisHash?: Uint8Array | string
): FinalityRejection | null {
  if (!cert || typeof cert !== "object") return "encoding";
  if (cert.chain_id !== expectedChainId) return "chain";
  if (!Array.isArray(trustedValidators) || trustedValidators.length === 0) return "roster";
  const trustedSet = new Set(trustedValidators);
  // `[AUD-01]`, `SDK-006`, `Grok SDK-002`: NEVER derive `effectiveMinQuorum` from untrusted
  // certificate metadata, and enforce the strict BFT supermajority quorum floor `floor(2N/3) + 1`
  // unconditionally across ALL networks and ALL validator rosters (Mainnet 4134, Testnet 4314,
  // and custom rosters alike).
  const strictFloor = strictBftQuorum(trustedSet.size);
  const effectiveMinQuorum = minQuorum ?? strictFloor;
  if (!Number.isInteger(effectiveMinQuorum) || effectiveMinQuorum <= 0) return "threshold";
  let parsedExpectedGenesis: Uint8Array | undefined;
  if (expectedGenesisHash !== undefined) {
    try {
      parsedExpectedGenesis = toCheckedBytes(expectedGenesisHash, 32, "expectedGenesisHash");
    } catch {
      return "encoding";
    }
  } else if (expectedChainId === MAINNET_CHAIN_ID) {
    if (MAINNET_GENESIS_HASH === null) {
      return "genesis";
    }
    parsedExpectedGenesis = hexToBytes(MAINNET_GENESIS_HASH);
  }
  if (trustedSet.size < effectiveMinQuorum) return "threshold";
  if (effectiveMinQuorum < strictFloor) {
    return "threshold";
  }
  if (
    !cert.roots ||
    !Number.isSafeInteger(cert.height) ||
    cert.height < 0 ||
    !Array.isArray(cert.attestations) ||
    cert.attestations.length > MAX_FINALITY_ATTESTATIONS
  ) {
    return "encoding";
  }

  let certGenesisHash: Uint8Array;
  let certBlockHash: Uint8Array;
  let certManifestHash: Uint8Array;
  let certStateRoot: Uint8Array;
  let certAccountsRoot: Uint8Array;
  let certNoteRoot: Uint8Array;
  let certNullifierRoot: Uint8Array;
  try {
    certGenesisHash = toCheckedBytes(cert.genesis_hash, 32, "cert.genesis_hash");
    certBlockHash = toCheckedBytes(cert.block_hash, 32, "cert.block_hash");
    certManifestHash = toCheckedBytes(cert.manifest_hash, 32, "cert.manifest_hash");
    certStateRoot = toCheckedBytes(cert.roots.state_root, 32, "cert.roots.state_root");
    certAccountsRoot = toCheckedBytes(cert.roots.accounts_root, 32, "cert.roots.accounts_root");
    certNoteRoot = toCheckedBytes(cert.roots.note_root, 32, "cert.roots.note_root");
    certNullifierRoot = toCheckedBytes(cert.roots.nullifier_root, 32, "cert.roots.nullifier_root");
  } catch {
    return "encoding";
  }

  const expectedGenesis = parsedExpectedGenesis ?? defaultGenesisHash(expectedChainId);
  if (!eqBytes(certGenesisHash, expectedGenesis)) return "genesis";

  const expectedBaseStateRoot = sha3256(
    concatBytes(STATE_ROOT_DOMAIN, certAccountsRoot, certNoteRoot, certNullifierRoot)
  );
  let certCustodyRoot: Uint8Array | null = null;
  if (cert.roots.custody_root != null) {
    try {
      certCustodyRoot = toCheckedBytes(cert.roots.custody_root, 32, "cert.roots.custody_root");
    } catch {
      return "encoding";
    }
  }
  let certCustodyNotesRoot: Uint8Array | null = null;
  if (cert.roots.custody_notes_root != null) {
    try {
      certCustodyNotesRoot = toCheckedBytes(
        cert.roots.custody_notes_root,
        32,
        "cert.roots.custody_notes_root"
      );
    } catch {
      return "encoding";
    }
  }
  let certSponsorRoot: Uint8Array | null = null;
  if (cert.roots.sponsor_root != null) {
    try {
      certSponsorRoot = toCheckedBytes(cert.roots.sponsor_root, 32, "cert.roots.sponsor_root");
    } catch {
      return "encoding";
    }
  }
  let certDeferredRoot: Uint8Array | null = null;
  if (cert.roots.deferred_root != null) {
    try {
      certDeferredRoot = toCheckedBytes(cert.roots.deferred_root, 32, "cert.roots.deferred_root");
    } catch {
      return "encoding";
    }
  }
  let certChainMetaRoot: Uint8Array | null = null;
  if (cert.roots.chain_meta_root != null) {
    try {
      certChainMetaRoot = toCheckedBytes(
        cert.roots.chain_meta_root,
        32,
        "cert.roots.chain_meta_root"
      );
    } catch {
      return "encoding";
    }
  }

  const distinct = new Set<string>();
  let expectedProtocolVersion: number | null = null;
  for (const att of cert.attestations) {
    if (!att || !att.roots) return "encoding";
    if (
      !Number.isSafeInteger(att.timestamp_ms) ||
      att.timestamp_ms < 0 ||
      !Number.isInteger(att.protocol_version) ||
      att.protocol_version <= 0 ||
      att.protocol_version > 0xffffffff ||
      att.sig_alg !== "MlDsa65"
    ) {
      return "encoding";
    }
    let attGenesis: Uint8Array;
    let attBlock: Uint8Array;
    let attManifest: Uint8Array;
    let attState: Uint8Array;
    let attAccounts: Uint8Array;
    let attNote: Uint8Array;
    let attNullifier: Uint8Array;
    let pk: Uint8Array;
    let sig: Uint8Array;
    try {
      attGenesis = toCheckedBytes(att.genesis_hash, 32, "att.genesis_hash");
      attBlock = toCheckedBytes(att.block_hash, 32, "att.block_hash");
      attManifest = toCheckedBytes(att.manifest_hash, 32, "att.manifest_hash");
      attState = toCheckedBytes(att.roots.state_root, 32, "att.roots.state_root");
      attAccounts = toCheckedBytes(att.roots.accounts_root, 32, "att.roots.accounts_root");
      attNote = toCheckedBytes(att.roots.note_root, 32, "att.roots.note_root");
      attNullifier = toCheckedBytes(att.roots.nullifier_root, 32, "att.roots.nullifier_root");
      pk = toCheckedBytes(att.pubkey, undefined, "att.pubkey");
      sig = toCheckedBytes(att.signature, undefined, "att.signature");
    } catch {
      return "encoding";
    }
    if (att.chain_id !== expectedChainId || !eqBytes(attGenesis, expectedGenesis)) {
      return "attestation_network";
    }
    if (
      att.height !== cert.height ||
      !eqBytes(attBlock, certBlockHash) ||
      !eqBytes(attManifest, certManifestHash) ||
      !eqBytes(attState, certStateRoot) ||
      !eqBytes(attAccounts, certAccountsRoot) ||
      !eqBytes(attNote, certNoteRoot) ||
      !eqBytes(attNullifier, certNullifierRoot)
    ) {
      return "statement";
    }
    if (att.roots.custody_root != null) {
      let attCustody: Uint8Array;
      try {
        attCustody = toCheckedBytes(att.roots.custody_root, 32, "att.roots.custody_root");
      } catch {
        return "encoding";
      }
      if (certCustodyRoot === null || !eqBytes(attCustody, certCustodyRoot)) {
        return "statement";
      }
    }
    if (att.roots.custody_notes_root != null) {
      let attCustodyNotes: Uint8Array;
      try {
        attCustodyNotes = toCheckedBytes(
          att.roots.custody_notes_root,
          32,
          "att.roots.custody_notes_root"
        );
      } catch {
        return "encoding";
      }
      if (certCustodyNotesRoot === null || !eqBytes(attCustodyNotes, certCustodyNotesRoot)) {
        return "statement";
      }
    }
    if (att.roots.sponsor_root != null) {
      let attSponsor: Uint8Array;
      try {
        attSponsor = toCheckedBytes(att.roots.sponsor_root, 32, "att.roots.sponsor_root");
      } catch {
        return "encoding";
      }
      if (certSponsorRoot === null || !eqBytes(attSponsor, certSponsorRoot)) {
        return "statement";
      }
    }
    if (att.roots.deferred_root != null) {
      let attDeferred: Uint8Array;
      try {
        attDeferred = toCheckedBytes(att.roots.deferred_root, 32, "att.roots.deferred_root");
      } catch {
        return "encoding";
      }
      if (certDeferredRoot === null || !eqBytes(attDeferred, certDeferredRoot)) {
        return "statement";
      }
    }
    if (att.roots.chain_meta_root != null) {
      let attMeta: Uint8Array;
      try {
        attMeta = toCheckedBytes(att.roots.chain_meta_root, 32, "att.roots.chain_meta_root");
      } catch {
        return "encoding";
      }
      if (certChainMetaRoot === null || !eqBytes(attMeta, certChainMetaRoot)) {
        return "statement";
      }
    }
    if (expectedProtocolVersion === null) {
      expectedProtocolVersion = att.protocol_version;
    } else if (att.protocol_version !== expectedProtocolVersion) {
      return "statement";
    }
    // `[AUD-01]` Prevent V10+ BFT chain (4314 / 4134) downgrade to pre-V10 protocol versions.
    if (
      (expectedChainId === DEFAULT_CHAIN_ID || expectedChainId === 4134) &&
      att.protocol_version < PROTOCOL_VERSION_V10_BFT
    ) {
      return "statement";
    }
    if (!trustedSet.has(att.validator)) return "roster";
    // `[AUD-12]` Reject duplicate signers explicitly (matching Rust `sync.rs:230-235`).
    if (distinct.has(att.validator)) return "duplicate_signer";
    try {
      if (deriveFortAddress(pk) !== att.validator) return "identity";
      const digest = sha3256(
        concatBytes(
          CKPT_DOMAIN,
          u64le(att.chain_id),
          attGenesis,
          u32le(att.protocol_version),
          u64le(att.height),
          u64le(att.timestamp_ms),
          attBlock,
          attState,
          attAccounts,
          attNote,
          attNullifier,
          attManifest,
          decodeFortAddress(att.validator)
        )
      );
      if (!verifyMlDsa65(pk, digest, sig)) return "signature";
    } catch {
      return "signature";
    }
    distinct.add(att.validator);
  }
  if (distinct.size < effectiveMinQuorum) {
    return "insufficient_distinct_votes";
  }
  // Protocol V1..=V10 certificates strictly commit `state_root = SHA3-256("fort:state-root:v1:" || accounts || note || nullifier)`.
  // Protocol V11..=V12 (`FIP-115` Mode A) folds non-empty `custody_root` under `"fort:state:v2:custody:"`.
  // Protocol V13..=V14 folds optional `custody_notes_root` (`v3:modeb`) and `sponsor_root` (`v4:sponsor`).
  // Protocol V15+ (`FIP-117`) additionally folds optional `deferred_root` (`v4:deferred`) and `chain_meta_root` (`v5:meta`).
  if (expectedProtocolVersion === null || expectedProtocolVersion < PROTOCOL_VERSION_V11_GENESIS_ECON) {
    if (
      certCustodyRoot !== null ||
      certCustodyNotesRoot !== null ||
      certSponsorRoot !== null ||
      certDeferredRoot !== null ||
      certChainMetaRoot !== null
    ) {
      return "statement";
    }
    if (!eqBytes(certStateRoot, expectedBaseStateRoot)) return "statement";
  } else if (expectedProtocolVersion < PROTOCOL_VERSION_V13_080) {
    if (
      certCustodyNotesRoot !== null ||
      certSponsorRoot !== null ||
      certDeferredRoot !== null ||
      certChainMetaRoot !== null
    ) {
      return "statement";
    }
    if (certCustodyRoot !== null) {
      const folded = foldCustodyIntoStateRoot(expectedBaseStateRoot, certCustodyRoot);
      if (!eqBytes(certStateRoot, folded)) return "statement";
    } else if (certStateRoot.every((b) => b === 0)) {
      return "statement";
    }
  } else {
    if (expectedProtocolVersion < PROTOCOL_VERSION_V15_088 && certDeferredRoot !== null) {
      return "statement";
    }
    if (
      certCustodyRoot !== null ||
      certCustodyNotesRoot !== null ||
      certSponsorRoot !== null ||
      certDeferredRoot !== null ||
      certChainMetaRoot !== null
    ) {
      const folded = foldChainMetaIntoStateRoot(
        foldDeferredIntoStateRoot(
          foldSponsorIntoStateRoot(
            foldCustodyNotesIntoStateRoot(
              foldCustodyIntoStateRoot(expectedBaseStateRoot, certCustodyRoot),
              certCustodyNotesRoot
            ),
            certSponsorRoot
          ),
          certDeferredRoot
        ),
        certChainMetaRoot
      );
      if (!eqBytes(certStateRoot, folded)) return "statement";
    } else if (certStateRoot.every((b) => b === 0)) {
      return "statement";
    }
  }
  return null;
}

/**
 * Cryptographically verifies a multi-validator `FinalityCertificate` client-side (`[P0-02]`, `[P1-06]`, `[LIB-H09]`, `SDK-006`, `Grok SDK-002`):
 * requires non-empty `trustedValidators` (`trustedSet.size >= minQuorum && minQuorum >= strictBftQuorum(N)`),
 * enforces unified / custody-folded `state_root` recomputation, verifies `att.sig_alg === "MlDsa65"`,
 * consistent `protocol_version`, `deriveFortAddress(pubkey) === validator`, membership in `trustedValidators`,
 * and ML-DSA-65 signatures over `fort:ckpt:v2:` for `>= minQuorum` distinct agreeing signers.
 * When `minQuorum` is omitted, defaults unconditionally to `strictBftQuorum(trustedValidators.length)`
 * (`floor(2N/3) + 1`), and any explicit `minQuorum` below that strict BFT supermajority floor is rejected
 * across all networks and rosters.
 */
export function verifyFinalityCertificate(
  cert: FinalityCertificateJson,
  expectedChainId: number,
  trustedValidators: readonly string[],
  minQuorum?: number,
  expectedGenesisHash?: Uint8Array | string
): boolean {
  return finalityRejection(cert, expectedChainId, trustedValidators, minQuorum, expectedGenesisHash) === null;
}

export interface AccountState {
  nonce: number;
  balance: bigint | string | number;
  code_hash: number[] | null;
  storage_root: number[];
}

export interface TxReceipt {
  tx_hash: number[];
  block_height: number;
  tx_index: number;
  success: boolean;
  status: string;
  fuel_consumed: number;
  gas_paid: bigint | string | number;
  base_fee_burned: bigint | string | number;
  priority_tip: bigint | string | number;
  deployed_contract: string | null;
  output: number[];
  events?: number[][];
}

export type FaucetTarget =
  | { asset: "FRC20" | "TFRC20" | "FIR1" | "TFIR1"; owner_tag_hex: string }
  | { asset: "FRC20" | "TFRC20" | "FIR1" | "TFIR1"; owner_tag40: string }
  | { asset: "FRC20" | "TFRC20" | "FIR1" | "TFIR1"; tag40: string }
  | { asset: "FORT" | "FORT_SHIELDED"; address: string }
  | { asset: "FORT" | "FORT_SHIELDED"; shielded_address: ShieldedPaymentAddress };

export interface FaucetChallenge {
  /** Put only the code in `fortitude.txt` or GitHub's default `gistfile1.txt`. Never publish `claim_token`. */
  code: string;
  claim_token: string;
  expires_in: number;
}

export interface FaucetInfo {
  verification?: "github-gist-v1";
  code_ttl_seconds?: number;
  github_account_cooldown_seconds?: number;
  enabled: boolean;
  network?: string;
  chain_id?: number;
  faucet_address?: string;
  /** Per-account rolling allowance, as an integer string in 18-decimal base units. */
  fort_drip_amount?: string;
  /** Null if no test token is configured. Older writers may omit this field. */
  frc20_drip_amount?: string | null;
  frc20_contract?: string | null;
  fir1_contract?: string | null;
  cooldown_seconds?: number;
}

export interface FaucetDripResponse {
  ok: boolean;
  asset: string;
  amount: string;
  tx_hash?: string | null;
  note_leaf_index?: number | null;
  fir1_contract?: string | null;
  message: string;
}

export interface BlockEvent {
  event: "head" | "block";
  chain_id: number;
  height: number;
  state_root: string;
  accounts_root: string;
  note_root: string;
  nullifier_root: string;
  tx_count: number;
}

export interface Fip117Params {
  enabled: boolean;
  slot_interval_ms: number;
  min_gas_limit: number;
  default_gas_limit: number;
  max_gas_limit: number;
  max_per_slot: number;
  max_gas_per_slot: number;
  max_per_block: number;
  max_gas_per_block: number;
  max_horizon_slots: number;
  max_total_pending: number;
  max_pending_per_contract: number;
}

export interface ProtocolParamsResponse {
  chain_id: number;
  genesis_hash: string;
  height: number;
  finalized_height: number;
  slot_ms: number;
  active_base_fee: string;
  max_deploy_code_bytes?: number;
  shielded_verifier: string;
  params: {
    protocol_version: number;
    max_tx_gas: number;
    max_block_gas: number;
    max_txs_per_block: number;
    min_base_fee: number;
    require_stark_proofs: boolean;
    shielded_only: boolean;
    shielded_proposer_tips: boolean;
    allow_fee_sponsorship: boolean;
    fixed_resource_fees: boolean;
    allow_fip115_custody: boolean;
    allow_clone_and_creator_init: boolean;
    allow_cross_contract_calls: boolean;
    allow_fip115_mode_b: boolean;
    allow_storage_consensus: boolean;
    allow_weighted_bft_committee: boolean;
    allow_multi_batch_seal: boolean;
    allow_deferred_execution?: boolean;
  };
  fip114?: Record<string, unknown>;
  fip117?: Fip117Params;
  fip1967_slots?: Record<string, string>;
}

export interface SupplySnapshot {
  genesis_initial_minted: string;
  validator_rewards_emitted: string;
  validator_pending_liabilities: string;
  ecosystem_grants_emitted: string;
  community_adoption_emitted: string;
  grexie_treasury_emitted: string;
  security_research_emitted: string;
  sponsored_transactions_emitted: string;
  total_base_fee_burned: string;
  total_contract_burned: string;
  total_contract_custody: string;
  total_priority_tips_paid: string;
  legacy_v5_frozen_public_tips: string;
  total_emitted: string;
  issued_net_of_burns: string;
}

export interface SupplyResponse {
  active: boolean;
  certified: boolean;
  status: string;
  chain_id: number;
  height: number;
  finalized_height: number;
  protocol_version: number;
  supply_root: string;
  header_supply_root: string | null;
  invariants_ok: boolean;
  snapshot: SupplySnapshot;
  liquidity_pool_custody?: string;
  advisory_pool_custody?: string;
  investor_pool_custody?: string;
  bug_bounty_custody?: string;
  pre_mainnet_bounty_custody?: string;
  post_mainnet_bounty_custody?: string;
  unspent_sponsor_budgets?: string;
  testnet_genesis_liquid?: string;
  deferred_escrow_total?: string;
  finality_certificate?: FinalityCertificateJson | null;
}

export interface DeferredExecutionEntry {
  defer_id: string;
  target_slot: number;
  seq: number;
  scheduled_timestamp_ms: number;
  effective_contract: string;
  has_guard: boolean;
  gas_limit: number;
  prepaid_fort: string;
  scheduled_height: number;
}

export interface DeferredQueueResponse {
  next_seq: number;
  pending_count: number;
  escrow_total: string;
  entries: DeferredExecutionEntry[];
}

export interface SponsorBudgetResponse {
  sponsor_id: string;
  remaining_budget: string;
  max_fee_per_tx: string;
  max_spend_per_epoch: string;
  epoch_spent: string;
  current_epoch: number;
  last_epoch: number;
}

/** HTTP problems remain typed even when the edge returns a non-JSON error page. */
export class FortitudeHttpError extends Error {
  constructor(public readonly status: number, message: string, public readonly retryAfterMs?: number) {
    super(message);
    this.name = "FortitudeHttpError";
  }
}

function requiresBackoff(error: unknown): error is FortitudeHttpError {
  return error instanceof FortitudeHttpError && (error.status === 429 || error.retryAfterMs !== undefined);
}

async function checkResponse(res: Response, path: string): Promise<void> {
  if (res.ok) return;
  const hint = res.headers.get("retry-after")?.trim();
  let delay: number | undefined;
  if (hint) {
    if (/^[0-9]+$/.test(hint)) delay = Number(hint) * 1000;
    else {
      const when = Date.parse(hint);
      if (Number.isFinite(when)) delay = Math.max(0, when - Date.now());
    }
  }
  let message = `HTTP ${res.status} on ${path}`;
  try {
    const body = await res.json();
    if (typeof body?.error === "string") message = body.error;
  } catch { /* Non-JSON error pages carry no additional RPC information. */ }
  throw new FortitudeHttpError(res.status, message, delay);
}

export interface FortitudeRpcClientOptions {
  apiKey?: string;
  /**
   * Maximum automatic retries on transient HTTP `503` responses without a `Retry-After` header
   * (such as `"waiting for current quorum and complete history"`). Defaults to `3`; set `0` to disable.
   * Rate-limit (`429`), explicit `Retry-After` backoffs, and non-idempotent `/faucet` writes are never retried.
   */
  retry503Attempts?: number;
  /** Base delay in milliseconds for transient `503` exponential backoff (default `200`, capped at `2000`). */
  retry503DelayMs?: number;
}

function sleepAbortable(ms: number, signal?: AbortSignal): Promise<void> {
  if (ms <= 0) return Promise.resolve();
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(signal.reason ?? new Error("Aborted"));
      return;
    }
    const onAbort = () => {
      clearTimeout(timer);
      reject(signal?.reason ?? new Error("Aborted"));
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

export class FortitudeRpcClient {
  public readonly rpcUrl: string;
  private readonly apiKey?: string;
  private readonly retry503Attempts: number;
  private readonly retry503DelayMs: number;

  constructor(rpcUrl = DEFAULT_TESTNET_RPC_URL, options: FortitudeRpcClientOptions = {}) {
    this.rpcUrl = rpcUrl.replace(/\/+$/, "");
    this.apiKey = options.apiKey;
    const attempts = options.retry503Attempts ?? 3;
    if (!Number.isInteger(attempts) || attempts < 0 || attempts > 20) {
      throw new RangeError("retry503Attempts must be an integer in 0..=20");
    }
    const delayMs = options.retry503DelayMs ?? 200;
    if (!Number.isSafeInteger(delayMs) || delayMs < 0 || delayMs > 60_000) {
      throw new RangeError("retry503DelayMs must be an integer in 0..=60000");
    }
    this.retry503Attempts = attempts;
    this.retry503DelayMs = delayMs;
  }

  private headers(json = false, closeConn = false): Record<string, string> {
    const h: Record<string, string> = {};
    if (json) h["content-type"] = "application/json";
    if (this.apiKey) h["x-api-key"] = this.apiKey;
    if (closeConn && typeof globalThis.window === "undefined") {
      // Force fresh TCP socket in Node/undici after stale keep-alive reset (e.g. post-proving).
      h["connection"] = "close";
    }
    return h;
  }

  private static isTransientSocketReset(err: unknown): boolean {
    if (!err || typeof err !== "object") return false;
    const e = err as { name?: string; message?: string; code?: string; cause?: { code?: string; message?: string } };
    const code = String(e.cause?.code ?? e.code ?? "");
    const msg = `${e.message ?? ""} ${e.cause?.message ?? ""}`.toLowerCase();
    return (
      code === "UND_ERR_SOCKET" ||
      code === "ECONNRESET" ||
      code === "EPIPE" ||
      code === "UND_ERR_CONNECT_TIMEOUT" ||
      msg.includes("other side closed") ||
      msg.includes("socket hang up") ||
      msg.includes("und_err_socket") ||
      msg.includes("econnreset")
    );
  }

  private async get<T>(
    path: string,
    signal?: AbortSignal,
    opts?: { retry503?: boolean }
  ): Promise<T> {
    const maxRetries = opts?.retry503 === false ? 0 : this.retry503Attempts;
    let forceClose = false;
    for (let attempt = 0; ; attempt++) {
      try {
        const res = await fetch(`${this.rpcUrl}${path}`, {
          headers: this.headers(false, forceClose),
          signal,
        });
        await checkResponse(res, path);
        return parseJsonSafeBigInt<T>(await res.text());
      } catch (err) {
        const isSock = FortitudeRpcClient.isTransientSocketReset(err);
        if (isSock) forceClose = true;
        const canRetry =
          attempt < Math.max(maxRetries, isSock ? 2 : 0) &&
          !signal?.aborted &&
          (isSock ||
            (err instanceof FortitudeHttpError &&
              err.status === 503 &&
              err.retryAfterMs === undefined));
        if (!canRetry) throw err;
        const delay = isSock ? 100 : Math.min(this.retry503DelayMs * (1 << attempt), 2_000);
        await sleepAbortable(delay, signal);
      }
    }
  }

  private async post<T>(
    path: string,
    body: unknown,
    opts?: { retry503?: "read" | "quorum_only" | "never"; signal?: AbortSignal }
  ): Promise<T> {
    const mode = opts?.retry503 ?? "never";
    const maxRetries = mode === "never" ? 0 : this.retry503Attempts;
    const serialized = stringifyJsonWithBigInt(body);
    let forceClose = false;
    for (let attempt = 0; ; attempt++) {
      try {
        const res = await fetch(`${this.rpcUrl}${path}`, {
          method: "POST",
          headers: this.headers(true, forceClose),
          body: serialized,
          signal: opts?.signal,
        });
        await checkResponse(res, path);
        return parseJsonSafeBigInt<T>(await res.text());
      } catch (err) {
        const isSock = FortitudeRpcClient.isTransientSocketReset(err);
        if (isSock) forceClose = true;
        const isTransient503 =
          err instanceof FortitudeHttpError &&
          err.status === 503 &&
          err.retryAfterMs === undefined &&
          (mode === "read" ||
            (mode === "quorum_only" &&
              err.message.toLowerCase().includes("waiting for current quorum")));
        // Idempotent retries: GET/read POSTs and deterministic tx submissions (`quorum_only` on `/tx`)
        // safely retry once on stale keep-alive socket close (`UND_ERR_SOCKET` after long local proving).
        const canRetrySocket = isSock && mode !== "never" && attempt < Math.max(maxRetries, 2);
        const canRetry503 = isTransient503 && attempt < maxRetries;
        if (opts?.signal?.aborted || (!canRetrySocket && !canRetry503)) {
          throw err;
        }
        const delay = isSock ? 100 : Math.min(this.retry503DelayMs * (1 << attempt), 2_000);
        await sleepAbortable(delay, opts?.signal);
      }
    }
  }

  private static validateNonNegInt(value: number, name: string): string {
    if (!Number.isSafeInteger(value) || value < 0) {
      throw new RangeError(`${name} must be a non-negative safe integer`);
    }
    return encodeURIComponent(String(value));
  }

  private static validateHexPathParam(hex: string, name: string): string {
    const clean = hex.trim().replace(/^0x/i, "");
    if (!clean || !/^[0-9a-fA-F]+$/.test(clean) || clean.length % 2 !== 0) {
      throw new Error(`invalid hex parameter for ${name}`);
    }
    return encodeURIComponent(clean);
  }

  private static validateAddressPathParam(address: string, name = "address"): string {
    if (typeof address !== "string") {
      throw new TypeError(`${name} must be a string`);
    }
    const trimmed = address.trim();
    if (!trimmed || trimmed === "." || trimmed === ".." || /[/\\]/.test(trimmed)) {
      throw new Error(`invalid ${name}`);
    }
    decodeFortAddress(trimmed);
    return encodeURIComponent(trimmed);
  }

  getHealth(): Promise<{ ok: boolean; service: string; version?: string }> {
    return this.get("/healthz");
  }

  getStatus(): Promise<NodeStatus> {
    return this.get("/status");
  }

  /** Fetches active consensus protocol parameters, including `FIP-114`, `FIP-117`, and `FIP-1967` metadata (`GET /protocol-params`). */
  getProtocolParams(): Promise<ProtocolParamsResponse> {
    return this.get("/protocol-params");
  }

  /** Fetches certified `FIP-104` / `FIP-117` aggregate monetary supply telemetry (`GET /supply`). */
  getSupply(): Promise<SupplyResponse> {
    return this.get("/supply");
  }

  /**
   * Lists pending `FIP-117` deferred executions (`GET /deferred`), optionally filtered by
   * `contract` (Bech32m `fort1...` or 64-hex) and capped by `limit` (`1..=256`, default `64`).
   */
  getDeferred(opts: { contract?: string; limit?: number } = {}): Promise<DeferredQueueResponse> {
    const params: string[] = [];
    if (opts.contract !== undefined) {
      const c = opts.contract.trim();
      if (!c) throw new RangeError("contract filter must be non-empty");
      params.push(`contract=${FortitudeRpcClient.validateAddressPathParam(c, "contract")}`);
    }
    if (opts.limit !== undefined) {
      if (!Number.isSafeInteger(opts.limit) || opts.limit < 1 || opts.limit > 256) {
        throw new RangeError("limit must be an integer in 1..=256");
      }
      params.push(`limit=${opts.limit}`);
    }
    const qs = params.length > 0 ? `?${params.join("&")}` : "";
    return this.get(`/deferred${qs}`);
  }

  /** Fetches a single pending `FIP-117` deferred execution by its 32-byte `defer_id` (`GET /deferred/{id}`). */
  getDeferredById(deferIdHex: string): Promise<DeferredExecutionEntry> {
    const id = FortitudeRpcClient.validateHexPathParam(deferIdHex, "deferIdHex");
    if (id.length !== 64) {
      throw new RangeError("deferIdHex must be exactly 32 bytes (64 hex chars)");
    }
    return this.get(`/deferred/${id}`);
  }

  /** Fetches a `FIP-103` L1 gas sponsor budget by its 32-byte `sponsor_id` (`GET /sponsor/{id}`). */
  getSponsorBudget(sponsorIdHex: string): Promise<SponsorBudgetResponse> {
    const id = FortitudeRpcClient.validateHexPathParam(sponsorIdHex, "sponsorIdHex");
    if (id.length !== 64) {
      throw new RangeError("sponsorIdHex must be exactly 32 bytes (64 hex chars)");
    }
    return this.get(`/sponsor/${id}`);
  }

  getAccount(address: string): Promise<AccountState> {
    const addr = FortitudeRpcClient.validateAddressPathParam(address, "address");
    return this.get(`/account/${addr}`);
  }

  getBlock(height: number, opts: { witnesses?: boolean } = {}): Promise<any> {
    const h = FortitudeRpcClient.validateNonNegInt(height, "height");
    const qs = opts.witnesses === false ? "?witnesses=false" : "";
    return this.get(`/block/${h}${qs}`);
  }

  getBlockHeader(height: number): Promise<any> {
    const h = FortitudeRpcClient.validateNonNegInt(height, "height");
    return this.get(`/block-header/${h}`);
  }

  getReceipt(txHashHex: string, signal?: AbortSignal): Promise<TxReceipt> {
    const h = FortitudeRpcClient.validateHexPathParam(txHashHex, "txHashHex");
    return this.get(`/receipt/${h}`, signal);
  }

  getTxStatus(txHashHex: string): Promise<{ status: "finalized" | "included" | "failed" | "pending" | "history_syncing" | "unknown"; receipt?: TxReceipt; history_synced_floor?: number }> {
    const h = FortitudeRpcClient.validateHexPathParam(txHashHex, "txHashHex");
    return this.get(`/tx-status/${h}`);
  }

  /** Polls until a submitted transaction has an included/finalized/failed receipt (`[P1-06]`). */
  async waitForReceipt(txHashHex: string, timeoutMs = 15_000, pollMs = 500): Promise<TxReceipt> {
    if (![timeoutMs, pollMs].every(n => Number.isSafeInteger(n) && n > 0 && n <= 2147483647)) {
      throw new RangeError("Expected positive timer intervals in milliseconds");
    }
    const deadline = Date.now() + timeoutMs;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      while (Date.now() < deadline && !controller.signal.aborted) {
        let delay = pollMs;
        try {
          const h = FortitudeRpcClient.validateHexPathParam(txHashHex, "txHashHex");
          return await this.get<TxReceipt>(`/receipt/${h}`, controller.signal, { retry503: false });
        } catch (err) {
          if (controller.signal.aborted) break;
          if (err instanceof FortitudeHttpError) {
            if (![404, 408, 429, 502, 503, 504].includes(err.status)) throw err;
            delay = Math.max(delay, err.retryAfterMs ?? (err.status === 429 ? 1000 : 0));
          } else if (!(err instanceof TypeError)) throw err;
        }
        // Stop instead of retrying before the server permits another read.
        if (delay >= deadline - Date.now()) break;
        await new Promise(resolve => setTimeout(resolve, delay));
      }
    } finally {
      clearTimeout(timer);
    }
    throw new Error(`Timed out waiting for receipt of tx ${txHashHex}`);
  }

  /** Executes a deterministic read-only view call via `POST /call` (`[P1-07]`). */
  async callContract(
    contractAddress: string,
    calldata: Uint8Array,
    callerTagHex?: string
  ): Promise<Uint8Array> {
    const res = await this.post<{ output_hex: string }>(
      "/call",
      {
        to: contractAddress,
        data_hex: bytesToHex(calldata),
        caller_tag_hex: callerTagHex,
      },
      { retry503: "read" }
    );
    return hexToBytes(res.output_hex);
  }

  async getStorage(contractAddress: string, keyHex: string): Promise<Uint8Array | null> {
    const addr = FortitudeRpcClient.validateAddressPathParam(contractAddress, "contractAddress");
    const k = FortitudeRpcClient.validateHexPathParam(keyHex, "keyHex");
    const res = await this.get<{ value_hex: string | null }>(
      `/storage/${addr}/${k}`
    );
    return res.value_hex ? hexToBytes(res.value_hex) : null;
  }

  /**
   * Reads a holder's FRC-20 balance via deterministic read-only `balanceOf(tag40)` call first
   * (guaranteed identical across Forlica & Rust contracts — `[P1-07]`), falling back to canonical
   * `b:<raw_tag32>` storage lookup if `/call` fails without a backoff signal. Throws explicitly if both paths fail or
   * return an unrecognized byte width so unavailable/unsupported contracts are never masked as `0n`.
   *
   * Accepts a 40-byte `tag40` (`ft1...` Base36, 80-char hex, or `Uint8Array(40)`) directly, or a raw
   * 32-byte contract-scoped caller tag (auto-wrapped via `deriveTag40(raw, chainId ?? DEFAULT_CHAIN_ID, contractAddress)`).
   * When `chainId` is provided alongside a `tag40`, verifies its checksum before querying.
   */
  async getFrc20Balance(
    contractAddress: string,
    ownerTag: Uint8Array | string,
    chainId?: bigint | number
  ): Promise<bigint> {
    let ownerTag40: Uint8Array;
    if (ownerTag instanceof Uint8Array) {
      if (ownerTag.length === TAG40_BYTE_LEN) {
        ownerTag40 =
          chainId !== undefined
            ? parseTag40Input(ownerTag, chainId, contractAddress)
            : parseTag40Unchecked(ownerTag);
      } else if (ownerTag.length === 32) {
        ownerTag40 = deriveTag40(ownerTag, chainId ?? DEFAULT_CHAIN_ID, contractAddress);
      } else {
        throw new Error(
          `getFrc20Balance ownerTag must be 40 bytes (tag40) or 32 bytes (raw tag), got ${ownerTag.length}`
        );
      }
    } else if (typeof ownerTag === "string") {
      const trimmed = ownerTag.trim();
      const lower = trimmed.toLowerCase();
      if (lower.startsWith("fort1")) {
        throw new Error(
          "getFrc20Balance rejects raw fort1... addresses; pass a contract-scoped tag40 (ft1...) or 32-byte raw tag"
        );
      }
      if (trimmed.startsWith("ft1") || trimmed.startsWith("FT1")) {
        ownerTag40 =
          chainId !== undefined
            ? parseTag40Input(trimmed, chainId, contractAddress)
            : parseTag40Unchecked(trimmed);
      } else {
        const b = hexToBytes(trimmed);
        if (b.length === TAG40_BYTE_LEN) {
          ownerTag40 =
            chainId !== undefined
              ? parseTag40Input(b, chainId, contractAddress)
              : parseTag40Unchecked(b);
        } else if (b.length === 32) {
          ownerTag40 = deriveTag40(b, chainId ?? DEFAULT_CHAIN_ID, contractAddress);
        } else {
          throw new Error(
            `getFrc20Balance ownerTag hex must be 40 bytes (tag40) or 32 bytes (raw tag), got ${b.length}`
          );
        }
      }
    } else {
      throw new TypeError("getFrc20Balance ownerTag must be a Uint8Array or string");
    }

    let callErr: unknown = null;
    try {
      const out = await this.callContract(contractAddress, encodeFrc20BalanceOf(ownerTag40));
      if (out.length === 32) return decodeU256Le(out);
      if (out.length === 16) return decodeU128Le(out);
      callErr = new Error(`unsupported FRC-20 balanceOf return length: ${out.length}`);
    } catch (e) {
      if (requiresBackoff(e)) throw e;
      callErr = e;
    }
    const keyHex = frc20BalanceStorageKeyHex(ownerTag40);
    const val = await this.getStorage(contractAddress, keyHex);
    if (val === null) {
      const nameVal = await this.getStorage(contractAddress, frc20MetaStorageKeyHex("m:name"));
      if (nameVal !== null) return 0n;
      throw new Error(
        `FRC-20 balance unavailable for ${contractAddress}: ${callErr instanceof Error ? callErr.message : String(callErr)}`
      );
    }
    if (val.length === 32) return decodeU256Le(val);
    if (val.length === 16) return decodeU128Le(val);
    throw new Error(`unsupported FRC-20 storage balance width: ${val.length}`);
  }

  /**
   * Reads canonical FRC-20 metadata via deterministic read-only `POST /call` getters first
   * (works identically on Forlica & Rust contracts — `[P1-07]`), falling back to canonical `m:*` keys.
   */
  async getFrc20Metadata(contractAddress: string): Promise<Frc20Metadata> {
    try {
      // A fast unsupported getter must not hide a slower rate-limit response.
      const results = await Promise.allSettled([
        this.callContract(contractAddress, encodeFrc20Name()),
        this.callContract(contractAddress, encodeFrc20Symbol()),
        this.callContract(contractAddress, encodeFrc20Decimals()),
        this.callContract(contractAddress, encodeFrc20IconUrl()),
        this.callContract(contractAddress, encodeFrc20TotalSupply()),
      ]);
      let backoff: FortitudeHttpError | undefined;
      for (const result of results) {
        if (result.status === "rejected" && requiresBackoff(result.reason) &&
            (!backoff || (result.reason.retryAfterMs ?? 0) > (backoff.retryAfterMs ?? 0))) {
          backoff = result.reason;
        }
      }
      if (backoff) throw backoff;
      const [nameB, symB, decB, iconB, supB] = results.map(result => {
        if (result.status === "rejected") throw result.reason;
        return result.value;
      });
      let totalSupply: bigint;
      if (supB.length === 32) {
        totalSupply = decodeU256Le(supB);
      } else if (supB.length === 16) {
        totalSupply = decodeU128Le(supB);
      } else {
        throw new Error(`unsupported FRC-20 totalSupply return length: ${supB.length}`);
      }
      return {
        name: decodeFip4String(nameB).value,
        symbol: decodeFip4String(symB).value,
        decimals: decB.length > 0 ? decB[0] : 18,
        iconUrl: decodeFip4String(iconB).value,
        totalSupply,
      };
    } catch (e) {
      if (requiresBackoff(e)) throw e;
      const td = new TextDecoder();
      const [nameB, symB, decB, iconB, supB] = await Promise.all([
        this.getStorage(contractAddress, frc20MetaStorageKeyHex("m:name")),
        this.getStorage(contractAddress, frc20MetaStorageKeyHex("m:sym")),
        this.getStorage(contractAddress, frc20MetaStorageKeyHex("m:dec")),
        this.getStorage(contractAddress, frc20MetaStorageKeyHex("m:icon")),
        this.getStorage(contractAddress, frc20MetaStorageKeyHex("m:supply")),
      ]);
      let totalSupply: bigint;
      if (supB === null) {
        totalSupply = 0n;
      } else if (supB.length === 32) {
        totalSupply = decodeU256Le(supB);
      } else if (supB.length === 16) {
        totalSupply = decodeU128Le(supB);
      } else {
        throw new Error(`unsupported FRC-20 storage totalSupply width: ${supB.length}`);
      }
      return {
        name: nameB ? td.decode(nameB) : "",
        symbol: symB ? td.decode(symB) : "",
        decimals: decB && decB.length > 0 ? decB[0] : 18,
        iconUrl: iconB ? td.decode(iconB) : "",
        totalSupply,
      };
    }
  }

  /** @deprecated Use `getFrc20Balance`. */
  getFir1Balance(contractAddress: string, ownerTag: Uint8Array | string): Promise<bigint> {
    return this.getFrc20Balance(contractAddress, ownerTag);
  }

  listNotes(opts: { from?: number; limit?: number; compact?: boolean } = {}): Promise<ShieldedNoteRecord[]> {
    const from = FortitudeRpcClient.validateNonNegInt(opts.from ?? 0, "from");
    const limit = FortitudeRpcClient.validateNonNegInt(opts.limit ?? 100, "limit");
    const compact = opts.compact ? "&compact=1" : "";
    return this.get(`/notes?from=${from}&limit=${limit}${compact}`);
  }

  /**
   * Fetches a shielded note's depth-20 Merkle path from the RPC.
   * When `opts.expectedNoteRoot` is supplied, verifies `res.note_root` matches it (and when
   * `opts.commitment` is also supplied, cryptographically verifies the full KoalaBear Poseidon2
   * Merkle path against `expectedNoteRoot`) (`[LIB-H09]`).
   */
  async getNoteMerklePath(
    leafIndex: number,
    opts?: {
      expectedNoteRoot?: Uint8Array | string;
      commitment?: Uint8Array | string;
    }
  ): Promise<{ note_root: string; path: NoteMerklePath }> {
    const idx = FortitudeRpcClient.validateNonNegInt(leafIndex, "leafIndex");
    const res = await this.get<{ note_root: string; path: NoteMerklePath }>(`/note-path/${idx}`);
    if (!res?.path || res.path.leaf_index !== leafIndex || res.path.siblings?.length !== SHIELDED_TREE_DEPTH) {
      throw new Error(`malformed note Merkle path for leafIndex ${leafIndex}`);
    }
    for (let lvl = 0; lvl < SHIELDED_TREE_DEPTH; lvl++) {
      const [isRight, sibRaw] = res.path.siblings[lvl];
      const sib = toCheckedBytes(sibRaw as Uint8Array | number[] | string, 32, `siblings[${lvl}]`);
      if (isRight !== (((leafIndex >>> lvl) & 1) === 0) || sib.length !== 32) {
        throw new Error(`invalid Merkle path step at level ${lvl} for leafIndex ${leafIndex}`);
      }
      res.path.siblings[lvl] = [isRight, Array.from(sib)];
    }
    if (opts?.expectedNoteRoot !== undefined) {
      const expectedRootBytes =
        typeof opts.expectedNoteRoot === "string"
          ? hexToBytes(opts.expectedNoteRoot)
          : opts.expectedNoteRoot;
      if (expectedRootBytes.length !== 32) {
        throw new Error("expectedNoteRoot must be 32 bytes");
      }
      const actualRootBytes = hexToBytes(res.note_root);
      if (!eqBytes(actualRootBytes, expectedRootBytes)) {
        throw new Error(
          `RPC note_root ${res.note_root} does not match certified note_root ${bytesToHex(expectedRootBytes)}`
        );
      }
      if (opts.commitment !== undefined) {
        const cmBytes =
          typeof opts.commitment === "string" ? hexToBytes(opts.commitment) : opts.commitment;
        if (!verifyNoteMerklePath(cmBytes, res.path, expectedRootBytes)) {
          throw new Error(`RPC note Merkle path for leaf ${leafIndex} failed KoalaBear Poseidon2 verification against certified note_root`);
        }
      }
    }
    return res;
  }

  /**
   * Queries `GET /nullifier/:nf` for a single note nullifier.
   *
   * **PRIVACY WARNING (`PRIVACY-001`, `Grok SDK-002`):** Issuing per-note `/nullifier/:nf`
   * lookups against an untrusted third-party RPC node reveals to the RPC operator which exact
   * shielded notes belong to the caller's IP address *before* they are spent. Prefer bulk
   * block/note scanning against a self-hosted node or a privacy-preserving proxy/Tor transport.
   */
  isNullifierSpent(nullifierHex: string): Promise<{ nullifier: string; spent: boolean }> {
    const nf = FortitudeRpcClient.validateHexPathParam(nullifierHex, "nullifierHex");
    return this.get(`/nullifier/${nf}`);
  }

  getFinalityCertificate(height?: number): Promise<FinalityCertificateJson> {
    if (height === undefined) return this.get("/finality/latest");
    const h = FortitudeRpcClient.validateNonNegInt(height, "height");
    return this.get(`/finality/${h}`);
  }

  /** Fetches the nearest persisted `FinalityCertificate` at or above `minHeight` (`[P1-06]`). */
  getNearestFinalityCertificate(minHeight: number): Promise<FinalityCertificateJson> {
    const h = FortitudeRpcClient.validateNonNegInt(minHeight, "minHeight");
    return this.get(`/finality/at/${h}`);
  }

  submitTx(
    envelope: TxEnvelope | ShieldedTxEnvelope
  ): Promise<{ tx_hash: string; relayed?: boolean }> {
    return this.post("/tx", envelope, { retry503: "quorum_only" });
  }

  getFaucetInfo(): Promise<FaucetInfo> {
    return this.get("/faucet/info");
  }

  requestFaucetCode(target: FaucetTarget): Promise<FaucetChallenge> {
    return this.post("/faucet", { ...target, issue_code: true });
  }

  requestFaucet(req: {
    asset?: "FORT" | "FORT_SHIELDED" | "FRC20" | "TFRC20" | "FIR1" | "TFIR1";
    address?: string;
    owner_tag_hex?: string;
    owner_tag40?: string;
    tag40?: string;
    shielded_address?: ShieldedPaymentAddress;
    issue_code?: boolean;
    claim_token?: string;
    gist_url?: string;
  }): Promise<FaucetDripResponse> {
    return this.post("/faucet", req);
  }

  /** Fetches host-owned `FIP-115` aggregate custody state for a deployed contract (`GET /custody/{address}`). */
  getCustodyInfo(contractAddress: string): Promise<{
    contract: string;
    custody_balance: string;
    reserved_total: string;
    free_balance: string;
    active_bucket_count: number;
    immutable_vesting: boolean;
    fip115_active: boolean;
    height: number;
  }> {
    const addr = FortitudeRpcClient.validateAddressPathParam(contractAddress, "contractAddress");
    return this.get(`/custody/${addr}`);
  }

  /** Fetches a single host-owned `FIP-115` `ReservedBucket` (`GET /custody/{address}/bucket/{bucketIdHex}`). */
  getBucket(
    contractAddress: string,
    bucketIdHex: string
  ): Promise<{
    contract: string;
    bucket_id: string;
    exists: boolean;
    epoch?: number;
    owner_id?: string;
    beneficiary_id?: string;
    balance?: string;
    encumbered_balance?: string;
    unencumbered_balance?: string;
    acceptance_expiry?: number;
    final_reclaim_height?: number;
    state?: string;
    effective_state?: string;
    height: number;
  }> {
    const addr = FortitudeRpcClient.validateAddressPathParam(contractAddress, "contractAddress");
    const clean = FortitudeRpcClient.validateHexPathParam(bucketIdHex, "bucketIdHex");
    return this.get(
      `/custody/${addr}/bucket/${clean}`
    );
  }

  /** Returns the WebSocket URL on the exact same path as the HTTP RPC endpoint. */
  get wsUrl(): string {
    if (this.rpcUrl.startsWith("https://")) {
      return "wss://" + this.rpcUrl.slice("https://".length);
    }
    if (this.rpcUrl.startsWith("http://")) {
      return "ws://" + this.rpcUrl.slice("http://".length);
    }
    return this.rpcUrl;
  }

  /**
   * Subscribes to real-time `head` and `block` events over WebSocket on the same path
   * as the HTTP RPC endpoint, with automatic reconnect. Returns an `unsubscribe()` callback.
   */
  subscribeBlocks(
    onEvent: (ev: BlockEvent) => void,
    options: {
      onStateChange?: (state: "connecting" | "open" | "closed") => void;
      reconnect?: boolean;
      reconnectDelayMs?: number;
      /**
       * WebSocket authentication transport when `apiKey` is configured (`SDK-004`):
       * - `"header"` (default in Node.js): passes `{ headers: { "x-api-key": apiKey } }`
       * - `"subprotocol"` (default in browsers): passes `["fortitude-ws-v1", "fortitude-api-key.<base64url>"]`
       * - `"query"`: legacy `?api_key=` query string (opt-in only; avoid due to proxy/CDN log exposure)
       */
      wsAuthMode?: "header" | "subprotocol" | "query";
    } = {}
  ): () => void {
    const WsCtor = (globalThis as any).WebSocket;
    if (typeof WsCtor !== "function") {
      throw new Error("WebSocket is not available in this runtime");
    }
    const autoReconnect = options.reconnect !== false;
    const authMode =
      options.wsAuthMode ??
      (typeof globalThis.window === "undefined" ? "header" : "subprotocol");
    let delay = Math.max(500, options.reconnectDelayMs ?? 1500);
    let stopped = false;
    let ws: any = null;
    let timer: any = null;

    const toBase64UrlUtf8 = (s: string): string => {
      const bytes = teRpc.encode(s);
      let bin = "";
      for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
      return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    };

    const connect = () => {
      if (stopped) return;
      options.onStateChange?.("connecting");
      let url = this.wsUrl;
      if (this.apiKey && authMode === "query") {
        const sep = url.includes("?") ? "&" : "?";
        url = `${url}${sep}api_key=${encodeURIComponent(this.apiKey)}`;
        ws = new WsCtor(url);
      } else if (this.apiKey && authMode === "header") {
        ws = new WsCtor(url, { headers: { "x-api-key": this.apiKey } });
      } else if (this.apiKey && authMode === "subprotocol") {
        ws = new WsCtor(url, ["fortitude-ws-v1", `fortitude-api-key.${toBase64UrlUtf8(this.apiKey)}`]);
      } else {
        ws = new WsCtor(url);
      }
      ws.onopen = () => {
        delay = Math.max(500, options.reconnectDelayMs ?? 1500);
        options.onStateChange?.("open");
      };
      ws.onmessage = (msg: { data: unknown }) => {
        try {
          const ev = parseJsonSafeBigInt<BlockEvent>(String(msg.data));
          if (ev && typeof ev.height === "number") {
            onEvent(ev);
          }
        } catch {
          // ignore malformed frames
        }
      };
      ws.onerror = () => {
        try {
          ws?.close();
        } catch {}
      };
      ws.onclose = () => {
        options.onStateChange?.("closed");
        if (!stopped && autoReconnect) {
          timer = setTimeout(connect, delay);
          delay = Math.min(delay * 2, 15000);
        }
      };
    };

    connect();
    return () => {
      stopped = true;
      if (timer) clearTimeout(timer);
      try {
        ws?.close();
      } catch {}
    };
  }
}
