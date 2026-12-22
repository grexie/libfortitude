import {
  bytesToHex,
  concatBytes,
  decodeFortAddress,
  decodeU128Le,
  decodeU256Le,
  DEFAULT_CHAIN_ID,
  deriveFortAddress,
  hexToBytes,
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
  ShieldedNoteRecord,
  ShieldedTxEnvelope,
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
import { ShieldedPaymentAddress } from "./webauthn-prf.js";

export const DEFAULT_TESTNET_RPC_URL = "https://rpc-testnet-v0.1.2.fortitude.grexie.com";

/**
 * Separately distributed pinned Fortitude v0.4.0 Testnet (Chain 4080, Protocol V5 Shielded-Only)
 * validator roster (`[P1-06]`). Clients MUST verify quorum certificates against a pinned roster
 * and an explicit `expectedChainId` rather than trusting a single RPC provider's self-reported state.
 */
export const FORTITUDE_TESTNET_ROSTER: readonly string[] = [
  "fort1gx2thk34x9a55pddp5j4jqs38knz4wd2n48me3lapwax39t9wz8s4gnkd3",
  "fort12h3t87w2c8rp8e65rcfjdp7c4r422d684wulc9d7ss6r4lwlhy2s7slhwa",
  "fort1h3wsw3jddwd2wu9n8mld4ynr4em46nuux5cj7avarxz3l0tgy7tqx4amkk",
];

export interface NodeStatus {
  /** Lowercase 32-byte hex. Older servers omit it. Check against a trusted pin. */
  genesis_hash?: string;
  version?: string;
  chain_id: number;
  protocol_version?: number;
  shielded_only?: boolean;
  height: number;
  finalized_height?: number;
  history_complete?: boolean;
  history_synced_floor?: number;
  slot_ms: number;
  mempool_len: number;
  validator: string;
  trusted_validators?: string[];
  shielded_verifier?: string;
  state_root: string;
  accounts_root: string;
  note_root: string;
  nullifier_root: string;
}

export interface StateCheckpointJson {
  chain_id: number;
  genesis_hash: number[];
  protocol_version: number;
  height: number;
  timestamp_ms: number;
  block_hash: number[];
  roots: {
    state_root: number[];
    accounts_root: number[];
    note_root: number[];
    nullifier_root: number[];
  };
  manifest_hash: number[];
  validator: string;
  sig_alg: string;
  pubkey: number[];
  signature: number[];
}

export interface FinalityCertificateJson {
  chain_id: number;
  genesis_hash: number[];
  height: number;
  block_hash: number[];
  roots: {
    state_root: number[];
    accounts_root: number[];
    note_root: number[];
    nullifier_root: number[];
  };
  manifest_hash: number[];
  attestations: StateCheckpointJson[];
}

const CKPT_DOMAIN = new TextEncoder().encode("fort:ckpt:v2:");
const RCPT_DOMAIN = new TextEncoder().encode("fort:rcpt:v2:");
const HDR_DOMAIN = new TextEncoder().encode("fort:blk:hdr:v3:");
const LIST_DOMAIN = new TextEncoder().encode("fort:list:v1:");
const teRpc = new TextEncoder();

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

/** Match Rust v2 for eventless receipts and v3 for V7 receipt events. */
export function computeReceiptDigest(r: TxReceipt): Uint8Array {
  const events = r.events === undefined ? [] : r.events;
  if (!Array.isArray(events) || events.length > 64 || (events.length && !r.success)) {
    throw new Error("invalid receipt events");
  }
  let remaining = 4096;
  const records = events.map((record) => {
    if (!Array.isArray(record) || !record.length || record.length > remaining ||
        record.some((x) => !Number.isInteger(x) || x < 0 || x > 255)) {
      throw new Error("invalid receipt event");
    }
    remaining -= record.length;
    return concatBytes(u32le(record.length), new Uint8Array(record));
  });
  const statusBytes = teRpc.encode(r.status);
  const outBytes = new Uint8Array(r.output);
  const dep = r.deployed_contract
    ? concatBytes(new Uint8Array([1]), decodeFortAddress(r.deployed_contract))
    : new Uint8Array([0]);
  return sha3256(
    concatBytes(
      events.length ? teRpc.encode("fort:rcpt:v3:") : RCPT_DOMAIN,
      new Uint8Array(r.tx_hash),
      u64le(r.block_height),
      u32le(r.tx_index),
      new Uint8Array([r.success ? 1 : 0]),
      u32le(statusBytes.length),
      statusBytes,
      u64le(r.fuel_consumed),
      u128le(BigInt(r.gas_paid)),
      u128le(BigInt(r.base_fee_burned)),
      u128le(BigInt(r.priority_tip)),
      dep,
      u32le(outBytes.length),
      outBytes,
      ...(events.length ? [u32le(events.length), ...records] : [])
    )
  );
}

/** Computes canonical `fort:list:v1:` SHA3-256 root matching `fort-node::compute_list_root()`. */
export function computeListRoot(hashes: Uint8Array[]): Uint8Array {
  if (hashes.length === 0) return new Uint8Array(32);
  return sha3256(concatBytes(LIST_DOMAIN, ...hashes));
}

/** Computes canonical `fort:blk:hdr:v3:` SHA3-256 block hash matching `fort-node::BlockHeader::block_hash()`. */
export function computeBlockHeaderHash(h: any): Uint8Array {
  const upg =
    h.upgrade_signal !== null && h.upgrade_signal !== undefined
      ? concatBytes(new Uint8Array([1]), u32le(h.upgrade_signal))
      : new Uint8Array([0]);
  const pk = new Uint8Array(h.proposer_pubkey);
  return sha3256(
    concatBytes(
      HDR_DOMAIN,
      u64le(h.chain_id),
      u32le(h.protocol_version),
      upg,
      u64le(h.height),
      u64le(h.timestamp_ms),
      new Uint8Array(h.parent_hash),
      new Uint8Array(h.state_root),
      new Uint8Array(h.accounts_root),
      new Uint8Array(h.note_root),
      new Uint8Array(h.nullifier_root),
      new Uint8Array(h.txs_root),
      new Uint8Array(h.witness_root),
      new Uint8Array(h.receipts_root),
      u128le(BigInt(h.base_fee_burned)),
      u128le(BigInt(h.priority_tips)),
      decodeFortAddress(h.proposer),
      new Uint8Array([sigAlgTag(h.proposer_sig_alg)]),
      u32le(pk.length),
      pk
    )
  );
}

export interface ReceiptVerificationResult {
  status: "verified" | "out_of_range" | "chain_mismatch" | "tx_hash_mismatch" | "invalid";
  certHeight?: number;
  reason?: string;
}

export interface VerifyReceiptOptions {
  expectedChainId?: number;
  expectedTxHashHex?: string;
  pinnedRoster?: readonly string[];
  minQuorum?: number;
  maxHops?: number;
}

/**
 * Independently verifies a transaction receipt against a quorum-signed `FinalityCertificate`
 * using a separately distributed pinned validator roster AND explicit network/tx-ID binding (`[P1-06]`):
 * 1. Enforces `expectedChainId` (default `DEFAULT_CHAIN_ID = 4080`) so certificates from retired chains fail!
 * 2. When `expectedTxHashHex` is supplied, verifies `receipt.tx_hash` matches the locally submitted tx ID.
 * 3. If `cert.height - receipt.block_height > maxHops` (default 64), automatically queries
 *    `GET /finality/at/:height` for a nearer persisted checkpoint so historical receipts verify cleanly!
 * 4. Clearly distinguishes `"out_of_range"`, `"chain_mismatch"`, `"tx_hash_mismatch"`, and `"invalid"`.
 */
export async function verifyReceiptDetailed(
  rpc: FortitudeRpcClient,
  receipt: TxReceipt,
  cert: FinalityCertificateJson,
  opts: VerifyReceiptOptions = {}
): Promise<ReceiptVerificationResult> {
  const expectedChainId = opts.expectedChainId ?? DEFAULT_CHAIN_ID;
  const pinnedRoster = opts.pinnedRoster ?? FORTITUDE_TESTNET_ROSTER;
  const minQuorum = opts.minQuorum ?? 2;
  const maxHops = opts.maxHops ?? 64;

  if (opts.expectedTxHashHex) {
    const expectedClean = opts.expectedTxHashHex.replace(/^0x/i, "").toLowerCase();
    const actualClean = bytesToHex(new Uint8Array(receipt.tx_hash)).toLowerCase();
    if (actualClean !== expectedClean) {
      return {
        status: "tx_hash_mismatch",
        reason: `receipt tx_hash ${actualClean} != expected ${expectedClean}`,
      };
    }
  }

  let activeCert = cert;
  if (!activeCert || activeCert.chain_id !== expectedChainId) {
    return {
      status: "chain_mismatch",
      reason: `certificate chain_id ${activeCert?.chain_id} != expected ${expectedChainId}`,
    };
  }
  if (receipt.block_height > activeCert.height) {
    return { status: "invalid", reason: "receipt height exceeds certificate height" };
  }

  // If receipt is further than `maxHops` behind `activeCert`, try fetching a nearer persisted checkpoint!
  if (activeCert.height - receipt.block_height > maxHops) {
    try {
      const nearer = await rpc.getNearestFinalityCertificate(receipt.block_height);
      if (nearer && nearer.chain_id === expectedChainId && nearer.height >= receipt.block_height) {
        activeCert = nearer;
      }
    } catch {
      // fall through to explicit out_of_range check below
    }
  }

  const rejection = finalityRejection(activeCert, expectedChainId, pinnedRoster, minQuorum);
  if (rejection) {
    return { status: "invalid", reason: `FinalityCertificate rejected (${rejection})` };
  }
  if (activeCert.height - receipt.block_height > maxHops) {
    return {
      status: "out_of_range",
      certHeight: activeCert.height,
      reason: `receipt at height ${receipt.block_height} is ${activeCert.height - receipt.block_height} blocks behind nearest checkpoint #${activeCert.height} (maxHops=${maxHops})`,
    };
  }

  let expectedHash = new Uint8Array(activeCert.block_hash);
  for (let h = activeCert.height; h >= receipt.block_height; h--) {
    if (h === receipt.block_height) {
      const blk = await rpc.getBlock(h, { witnesses: false });
      const hdrHash = computeBlockHeaderHash(blk.header);
      if (!eqBytes(hdrHash, expectedHash)) {
        return { status: "invalid", reason: `block #${h} header hash does not match certified parent chain` };
      }
      const digests = (blk.receipts as TxReceipt[]).map(computeReceiptDigest);
      const rcptRoot = computeListRoot(digests);
      if (!eqBytes(rcptRoot, blk.header.receipts_root)) {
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
    expectedHash = new Uint8Array(hdr.parent_hash);
  }
  return { status: "invalid", reason: "header walk terminated without matching receipt height" };
}

/**
 * Boolean convenience wrapper around `verifyReceiptDetailed` (`[P1-06]`).
 */
export async function verifyReceiptAgainstCertificate(
  rpc: FortitudeRpcClient,
  receipt: TxReceipt,
  cert: FinalityCertificateJson,
  pinnedRoster: readonly string[] = FORTITUDE_TESTNET_ROSTER,
  minQuorum = 2,
  expectedChainId = DEFAULT_CHAIN_ID,
  expectedTxHashHex?: string
): Promise<boolean> {
  const res = await verifyReceiptDetailed(rpc, receipt, cert, {
    expectedChainId,
    expectedTxHashHex,
    pinnedRoster,
    minQuorum,
  });
  return res.status === "verified";
}

/**
 * Cryptographically verifies a multi-validator `FinalityCertificate` client-side (`[P0-02]`, `[P1-06]`):
 * verifies each ML-DSA-65 attestation over `fort:ckpt:v2:`, checks `deriveFortAddress(pubkey) === validator`,
 * checks membership in `trustedValidators`, and requires `>= minQuorum` distinct agreeing signers.
 */
export function verifyFinalityCertificate(
  cert: FinalityCertificateJson,
  expectedChainId: number,
  trustedValidators: string[],
  minQuorum = 2
): boolean {
  return finalityRejection(cert, expectedChainId, trustedValidators, minQuorum) === null;
}

export type FinalityRejection = "chain" | "genesis" | "threshold" | "statement" | "encoding"
  | "attestation_network" | "roster" | "identity" | "signature" | "insufficient_distinct_votes";

/** Return a bounded diagnostic for untrusted JSON. A null result still requires
 * the application to check the certificate against canonical local history. */
export function finalityRejection(
  cert: FinalityCertificateJson, expectedChainId: number, trustedValidators: readonly string[], minQuorum = 2
): FinalityRejection | null {
  try {
    return inspectCertificate(cert, expectedChainId, trustedValidators, minQuorum);
  } catch {
    return "encoding";
  }
}

function inspectCertificate(
  cert: FinalityCertificateJson, expectedChainId: number, trustedValidators: readonly string[], minQuorum: number
): FinalityRejection | null {
  if (!cert || cert.chain_id !== expectedChainId) return "chain";
  if (!Number.isSafeInteger(minQuorum) || minQuorum <= 0) return "threshold";
  if (!Array.isArray(trustedValidators) || trustedValidators.length === 0) return "roster";
  const bytes = (a: number[], n: number) => Array.isArray(a) && a.length === n
    && a.every(v => Number.isInteger(v) && v >= 0 && v <= 255);
  if (!Number.isSafeInteger(cert.height) || cert.height < 0 || !Array.isArray(cert.attestations)
      || ![cert.block_hash, cert.manifest_hash, cert.genesis_hash, cert.roots.state_root,
            cert.roots.accounts_root, cert.roots.note_root, cert.roots.nullifier_root].every(a => bytes(a,32))) {
    return "encoding";
  }
  const expectedGenesis = defaultGenesisHash(expectedChainId);
  if (!eqBytes(cert.genesis_hash, expectedGenesis)) return "genesis";
  const trustedSet = new Set(trustedValidators);
  const distinct = new Set<string>();
  // The public roster cannot opt down to state-transfer quorum.
  if (expectedChainId === 4080 && FORTITUDE_TESTNET_ROSTER.every(v => trustedSet.has(v))
      && minQuorum < 2) return "threshold";
  for (const att of cert.attestations || []) {
    if (!Number.isSafeInteger(att.timestamp_ms) || att.timestamp_ms < 0
        || !Number.isInteger(att.protocol_version) || att.protocol_version < 0 || att.protocol_version > 0xffffffff
        || att.sig_alg !== "MlDsa65" || !bytes(att.pubkey, 1952) || !bytes(att.signature, 3309)) return "encoding";
    if (att.chain_id !== expectedChainId || !eqBytes(att.genesis_hash, expectedGenesis)) return "attestation_network";
    if (
      att.height !== cert.height ||
      !eqBytes(att.block_hash, cert.block_hash) ||
      !eqBytes(att.manifest_hash, cert.manifest_hash) ||
      !eqBytes(att.roots.state_root, cert.roots.state_root) ||
      !eqBytes(att.roots.accounts_root, cert.roots.accounts_root) ||
      !eqBytes(att.roots.note_root, cert.roots.note_root) ||
      !eqBytes(att.roots.nullifier_root, cert.roots.nullifier_root)
    ) {
      return "statement";
    }
    if (!trustedSet.has(att.validator)) return "roster";
    const pk = new Uint8Array(att.pubkey);
    const sig = new Uint8Array(att.signature);
    if (deriveFortAddress(pk) !== att.validator) return "identity";
    const digest = sha3256(
      concatBytes(
        CKPT_DOMAIN,
        u64le(att.chain_id),
        new Uint8Array(att.genesis_hash),
        u32le(att.protocol_version),
        u64le(att.height),
        u64le(att.timestamp_ms),
        new Uint8Array(att.block_hash),
        new Uint8Array(att.roots.state_root),
        new Uint8Array(att.roots.accounts_root),
        new Uint8Array(att.roots.note_root),
        new Uint8Array(att.roots.nullifier_root),
        new Uint8Array(att.manifest_hash),
        decodeFortAddress(att.validator)
      )
    );
    if (!verifyMlDsa65(pk, digest, sig)) return "signature";
    distinct.add(att.validator);
  }
  return distinct.size >= minQuorum ? null : "insufficient_distinct_votes";
}

export interface AccountState {
  nonce: number;
  balance: number | string;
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
  gas_paid: number;
  base_fee_burned: number;
  priority_tip: number;
  deployed_contract: string | null;
  output: number[];
  /** Successful V7 events, omitted for legacy and eventless receipts. */
  events?: number[][];
}

export type FaucetTarget =
  | { asset: "FRC20" | "TFRC20" | "FIR1" | "TFIR1"; owner_tag_hex: string }
  | { asset: "FORT" | "FORT_SHIELDED"; address: string }
  | { asset: "FORT" | "FORT_SHIELDED"; shielded_address: ShieldedPaymentAddress };
export interface FaucetChallenge {
  /** Put only the code in fortitude.txt or GitHub’s default gistfile1.txt. Never publish claim_token. */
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

export class FortitudeRpcClient {
  public readonly rpcUrl: string;
  private readonly apiKey?: string;

  constructor(rpcUrl = DEFAULT_TESTNET_RPC_URL, options: { apiKey?: string } = {}) {
    this.rpcUrl = rpcUrl.replace(/\/+$/, "");
    this.apiKey = options.apiKey;
  }

  private headers(json = false): Record<string, string> {
    const h: Record<string, string> = {};
    if (json) h["content-type"] = "application/json";
    if (this.apiKey) h["x-api-key"] = this.apiKey;
    return h;
  }

  private async get<T>(path: string, signal?: AbortSignal): Promise<T> {
    const res = await fetch(`${this.rpcUrl}${path}`, { headers: this.headers(), signal });
    await checkResponse(res, path);
    return await res.json() as T;
  }

  private async post<T>(path: string, body: unknown): Promise<T> {
    const res = await fetch(`${this.rpcUrl}${path}`, {
      method: "POST",
      headers: this.headers(true),
      body: stringifyJsonWithBigInt(body),
    });
    await checkResponse(res, path);
    return await res.json() as T;
  }

  getHealth(): Promise<{ ok: boolean; service: string; version?: string }> {
    return this.get("/healthz");
  }

  getStatus(): Promise<NodeStatus> {
    return this.get("/status");
  }

  async getAccount(address: string): Promise<AccountState> {
    const path = `/account/${encodeURIComponent(address)}`;
    const res = await fetch(`${this.rpcUrl}${path}`, { headers: this.headers() });
    await checkResponse(res, path);
    const text = await res.text();
    // Quote large u128 `balance` integers before JSON.parse so 18-decimal FORT balances never lose precision!
    const safeText = text.replace(/"balance"\s*:\s*(\d+)/g, '"balance":"$1"');
    const data = JSON.parse(safeText);
    return data as AccountState;
  }

  getBlock(height: number, opts: { witnesses?: boolean } = {}): Promise<any> {
    const qs = opts.witnesses === false ? "?witnesses=false" : "";
    return this.get(`/block/${height}${qs}`);
  }

  getBlockHeader(height: number): Promise<any> {
    return this.get(`/block-header/${height}`);
  }

  getReceipt(txHashHex: string, signal?: AbortSignal): Promise<TxReceipt> {
    return this.get(`/receipt/${txHashHex.replace(/^0x/, "")}`, signal);
  }

  getTxStatus(txHashHex: string): Promise<{ status: "finalized" | "included" | "failed" | "pending" | "history_syncing" | "unknown"; receipt?: TxReceipt; history_synced_floor?: number }> {
    return this.get(`/tx-status/${txHashHex.replace(/^0x/, "")}`);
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
          return await this.getReceipt(txHashHex, controller.signal);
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
    const res = await this.post<{ output_hex: string }>("/call", {
      to: contractAddress,
      data_hex: bytesToHex(calldata),
      caller_tag_hex: callerTagHex,
    });
    return hexToBytes(res.output_hex);
  }

  async getStorage(contractAddress: string, keyHex: string): Promise<Uint8Array | null> {
    const res = await this.get<{ value_hex: string | null }>(
      `/storage/${encodeURIComponent(contractAddress)}/${keyHex.replace(/^0x/, "")}`
    );
    return res.value_hex ? hexToBytes(res.value_hex) : null;
  }

  /**
   * Reads a holder's FRC-20 balance via deterministic read-only `balanceOf(tag32)` call first
   * (guaranteed identical across Forlica & Rust contracts — `[P1-07]`), falling back to canonical
   * `b:<tag32>` storage lookup if `/call` fails without a backoff signal. Throws explicitly if both paths fail or
   * return an unrecognized byte width so unavailable/unsupported contracts are never masked as `0n`.
   */
  async getFrc20Balance(contractAddress: string, ownerTag: Uint8Array | string): Promise<bigint> {
    let callErr: unknown = null;
    try {
      const out = await this.callContract(contractAddress, encodeFrc20BalanceOf(ownerTag));
      if (out.length === 32) return decodeU256Le(out);
      if (out.length === 16) return decodeU128Le(out);
      callErr = new Error(`unsupported FRC-20 balanceOf return length: ${out.length}`);
    } catch (e) {
      if (requiresBackoff(e)) throw e;
      callErr = e;
    }
    const keyHex = frc20BalanceStorageKeyHex(ownerTag);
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
      return {
        name: decodeFip4String(nameB).value,
        symbol: decodeFip4String(symB).value,
        decimals: decB.length > 0 ? decB[0] : 18,
        iconUrl: decodeFip4String(iconB).value,
        totalSupply:
          supB.length === 32 ? decodeU256Le(supB) : supB.length === 16 ? decodeU128Le(supB) : 0n,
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
      return {
        name: nameB ? td.decode(nameB) : "",
        symbol: symB ? td.decode(symB) : "",
        decimals: decB && decB.length > 0 ? decB[0] : 18,
        iconUrl: iconB ? td.decode(iconB) : "",
        totalSupply:
          supB && supB.length === 32
            ? decodeU256Le(supB)
            : supB && supB.length === 16
            ? decodeU128Le(supB)
            : 0n,
      };
    }
  }

  /** @deprecated Use `getFrc20Balance`. */
  getFir1Balance(contractAddress: string, ownerTag: Uint8Array | string): Promise<bigint> {
    return this.getFrc20Balance(contractAddress, ownerTag);
  }

  listNotes(opts: { from?: number; limit?: number; compact?: boolean } = {}): Promise<ShieldedNoteRecord[]> {
    const from = opts.from ?? 0;
    const limit = opts.limit ?? 100;
    const compact = opts.compact ? "&compact=1" : "";
    return this.get(`/notes?from=${from}&limit=${limit}${compact}`);
  }

  getNoteMerklePath(leafIndex: number): Promise<{ note_root: string; path: NoteMerklePath }> {
    return this.get(`/note-path/${leafIndex}`);
  }

  isNullifierSpent(nullifierHex: string): Promise<{ nullifier: string; spent: boolean }> {
    return this.get(`/nullifier/${encodeURIComponent(nullifierHex.replace(/^0x/, ""))}`);
  }

  getFinalityCertificate(height?: number): Promise<FinalityCertificateJson> {
    return height === undefined ? this.get("/finality/latest") : this.get(`/finality/${height}`);
  }

  /** Fetches the nearest persisted `FinalityCertificate` at or above `minHeight` (`[P1-06]`). */
  getNearestFinalityCertificate(minHeight: number): Promise<FinalityCertificateJson> {
    return this.get(`/finality/at/${minHeight}`);
  }

  submitTx(
    envelope: TxEnvelope | ShieldedTxEnvelope
  ): Promise<{ tx_hash: string; relayed?: boolean }> {
    return this.post("/tx", envelope);
  }

  getFaucetInfo(): Promise<FaucetInfo> {
    return this.get("/faucet/info");
  }

  requestFaucetCode(target: FaucetTarget): Promise<FaucetChallenge> {
    return this.post("/faucet", { ...target, issue_code: true });
  }

  requestFaucet(req: FaucetTarget & { claim_token: string; gist_url: string }): Promise<FaucetDripResponse> {
    return this.post("/faucet", req);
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
    } = {}
  ): () => void {
    const WsCtor = (globalThis as any).WebSocket;
    if (typeof WsCtor !== "function") {
      throw new Error("WebSocket is not available in this runtime");
    }
    const autoReconnect = options.reconnect !== false;
    let delay = Math.max(500, options.reconnectDelayMs ?? 1500);
    let stopped = false;
    let ws: any = null;
    let timer: any = null;

    const connect = () => {
      if (stopped) return;
      options.onStateChange?.("connecting");
      ws = new WsCtor(this.wsUrl);
      ws.onopen = () => {
        delay = Math.max(500, options.reconnectDelayMs ?? 1500);
        options.onStateChange?.("open");
      };
      ws.onmessage = (msg: { data: unknown }) => {
        try {
          const ev = JSON.parse(String(msg.data)) as BlockEvent;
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
