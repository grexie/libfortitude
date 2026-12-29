import { concatBytes, decodeFortAddress, sha3256, u128le, u64le } from "./crypto.js";
import { fip4Selector, frc165InterfaceId } from "./abi.js";

const enc = new TextEncoder();

function u16le(n: number): Uint8Array {
  if (!Number.isInteger(n) || n < 0 || n > 0xffff) {
    throw new RangeError(`u16 out of range: ${n}`);
  }
  const out = new Uint8Array(2);
  out[0] = n & 0xff;
  out[1] = (n >>> 8) & 0xff;
  return out;
}

function assertBytes32(v: Uint8Array, name: string): Uint8Array {
  if (!(v instanceof Uint8Array) || v.length !== 32) {
    throw new Error(`${name} must be 32 bytes (got ${v?.length ?? "invalid"})`);
  }
  return v;
}

/** `FIP-115` §3.3 canonical `FIP-2930` access-list key for a contract's host custody record. */
export function computeFip115CustodyStateKey(contractAddress: string): Uint8Array {
  const addrBytes = decodeFortAddress(contractAddress);
  return sha3256(concatBytes(enc.encode("fort:fip115:custody:v1:"), addrBytes));
}

/** `FIP-115` §3.3 canonical `FIP-2930` access-list key for a contract's `ReservedBucket`. */
export function computeFip115BucketStateKey(
  contractAddress: string,
  bucketId: Uint8Array
): Uint8Array {
  const addrBytes = decodeFortAddress(contractAddress);
  return sha3256(
    concatBytes(enc.encode("fort:fip115:bucket:v1:"), addrBytes, assertBytes32(bucketId, "bucketId"))
  );
}

/** `FRC-134` §2 five typed assurance classes. */
export const FRC134_ASSURANCE = Object.freeze({
  Unreserved: 0,
  Bonded: 1,
  TrustedRouter: 2,
  Reserved: 3,
  GuaranteedRouter: 4,
} as const);
export type Frc134Assurance = (typeof FRC134_ASSURANCE)[keyof typeof FRC134_ASSURANCE];

/** `FRC-134` §3.2 veto disposition modes. */
export const FRC134_VETO_MODE = Object.freeze({
  Burn: 0,
  Refund: 1,
  Split: 2,
} as const);
export type Frc134VetoMode = (typeof FRC134_VETO_MODE)[keyof typeof FRC134_VETO_MODE];

/** `FRC-134` §3.2 satisfaction window timeout policies. */
export const FRC134_TIMEOUT_POLICY = Object.freeze({
  AutoRelease: 0,
  ExplicitAccept: 1,
} as const);
export type Frc134TimeoutPolicy =
  (typeof FRC134_TIMEOUT_POLICY)[keyof typeof FRC134_TIMEOUT_POLICY];

/** Canonical 16-method `IFRC134Settlement` FIP-4 method signatures matching `examples/frc134-settlement/src/lib.rs` (`FRC-005`). */
export const FRC134_SIGNATURES = [
  "registerKey(bytes)",
  "createVault(bytes32,bytes32,bytes32,u64,uint128)",
  "depositVault(bytes32)",
  "requestWithdraw(bytes32)",
  "finalizeWithdraw(bytes32,bytes)",
  "openBucket(bytes32,bytes32,bytes32,uint128,u64,u64)",
  "resizeBucketCoSigned(bytes32,u64,uint128,u64,u64,bytes,bytes)",
  "rebalanceBuckets(bytes,bytes)",
  "registerClaim(bytes32,u64,u64,uint128,u64,bytes)",
  "submitCompletionClaim(bytes32,u64,u8,bytes,bytes)",
  "vetoTicket(bytes32,bytes,bytes,bytes32,bytes32)",
  "settleBatchTier1(bytes32,bytes,bytes,bytes)",
  "settleCheckpointTier2(bytes32,u64,u64,uint128,u64,bytes,bytes,bytes)",
  "reclaimExpired(bytes32,bytes)",
  "slashEquivocation(bytes,bytes)",
  "claimInsolvencyProRata(bytes32,bytes,bytes,bytes)",
] as const;

/** `FRC-134` §3.3 canonical 16-method `FIP-4` 4-byte SHA3-256 selectors for `IFRC134Settlement` (`FRC-005`). */
export const FRC134_SELECTORS = Object.freeze({
  registerKey: fip4Selector("registerKey(bytes)"),
  createVault: fip4Selector("createVault(bytes32,bytes32,bytes32,u64,uint128)"),
  depositVault: fip4Selector("depositVault(bytes32)"),
  requestWithdraw: fip4Selector("requestWithdraw(bytes32)"),
  finalizeWithdraw: fip4Selector("finalizeWithdraw(bytes32,bytes)"),
  openBucket: fip4Selector("openBucket(bytes32,bytes32,bytes32,uint128,u64,u64)"),
  resizeBucketCoSigned: fip4Selector("resizeBucketCoSigned(bytes32,u64,uint128,u64,u64,bytes,bytes)"),
  rebalanceBuckets: fip4Selector("rebalanceBuckets(bytes,bytes)"),
  registerClaim: fip4Selector("registerClaim(bytes32,u64,u64,uint128,u64,bytes)"),
  submitCompletionClaim: fip4Selector("submitCompletionClaim(bytes32,u64,u8,bytes,bytes)"),
  vetoTicket: fip4Selector("vetoTicket(bytes32,bytes,bytes,bytes32,bytes32)"),
  settleBatchTier1: fip4Selector("settleBatchTier1(bytes32,bytes,bytes,bytes)"),
  settleCheckpointTier2: fip4Selector("settleCheckpointTier2(bytes32,u64,u64,uint128,u64,bytes,bytes,bytes)"),
  reclaimExpired: fip4Selector("reclaimExpired(bytes32,bytes)"),
  slashEquivocation: fip4Selector("slashEquivocation(bytes,bytes)"),
  claimInsolvencyProRata: fip4Selector("claimInsolvencyProRata(bytes32,bytes,bytes,bytes)"),
});

/** `FRC-165` interface ID for full 16-method `IFRC134Settlement` (`0xb198c790`, computed dynamically as XOR of all 16 `FRC134_SELECTORS`). */
export const FRC134_INTERFACE_ID = frc165InterfaceId(FRC134_SIGNATURES);

/** `FRC-134` §3.1 canonical `ML-DSA-65` public key commitment (`SHA3-256("fort:frc134:pk:v1:" || pk)`). */
export function computeFrc134PkHash(mlDsa65Pubkey: Uint8Array): Uint8Array {
  if (!(mlDsa65Pubkey instanceof Uint8Array) || mlDsa65Pubkey.length !== 1952) {
    throw new Error(`ML-DSA-65 public key must be 1952 bytes (got ${mlDsa65Pubkey?.length ?? "invalid"})`);
  }
  return sha3256(concatBytes(enc.encode("fort:frc134:pk:v1:"), mlDsa65Pubkey));
}

export interface Frc134TicketParams {
  chainId: bigint | number;
  genesisHash: Uint8Array;
  contractAddress: string;
  assuranceClass: Frc134Assurance;
  sourceId: Uint8Array;
  epoch: bigint;
  seq: bigint;
  payerPkHash: Uint8Array;
  beneficiaryPkHash: Uint8Array;
  consumerVetoPkHash: Uint8Array;
  grossAmount: bigint;
  routingFee?: bigint;
  deliveryDeadline: bigint;
  satisfactionBlocks: bigint;
  deltaRelayBlocks?: bigint;
  deltaFinalityBlocks: bigint;
  vetoMode: Frc134VetoMode;
  splitBps?: number;
  timeoutPolicy: Frc134TimeoutPolicy;
  routingFeeOnVeto?: 0 | 1;
}

/** `FRC-134` §3.2 canonical `ticket_id` derivation (`SHA3-256("fort:frc134:ticket:v1:" || ...)`). */
export function computeFrc134TicketId(params: Frc134TicketParams): Uint8Array {
  const splitBps = params.splitBps ?? 0;
  if (splitBps < 0 || splitBps > 10_000) {
    throw new RangeError(`splitBps must be in 0..=10000 (got ${splitBps})`);
  }
  if (params.vetoMode !== FRC134_VETO_MODE.Split && splitBps !== 0) {
    throw new RangeError("splitBps must be 0 when vetoMode is not Split");
  }
  const contractBytes = decodeFortAddress(params.contractAddress);
  return sha3256(
    concatBytes(
      enc.encode("fort:frc134:ticket:v1:"),
      u64le(BigInt(params.chainId)),
      assertBytes32(params.genesisHash, "genesisHash"),
      contractBytes,
      Uint8Array.of(params.assuranceClass),
      assertBytes32(params.sourceId, "sourceId"),
      u64le(params.epoch),
      u64le(params.seq),
      assertBytes32(params.payerPkHash, "payerPkHash"),
      assertBytes32(params.beneficiaryPkHash, "beneficiaryPkHash"),
      assertBytes32(params.consumerVetoPkHash, "consumerVetoPkHash"),
      u128le(params.grossAmount),
      u128le(params.routingFee ?? 0n),
      u64le(params.deliveryDeadline),
      u64le(params.satisfactionBlocks),
      u64le(params.deltaRelayBlocks ?? 0n),
      u64le(params.deltaFinalityBlocks),
      Uint8Array.of(params.vetoMode),
      u16le(splitBps),
      Uint8Array.of(params.timeoutPolicy),
      Uint8Array.of(params.routingFeeOnVeto ?? 0)
    )
  );
}

/** `FRC-134` §3.2 `HeldTicket` payer signing digest. */
export function computeFrc134TicketSigningDigest(
  ticketId: Uint8Array,
  cumulativePromised: bigint = 0n
): Uint8Array {
  return sha3256(
    concatBytes(
      enc.encode("fort:frc134:sig:ticket:v1:"),
      assertBytes32(ticketId, "ticketId"),
      u128le(cumulativePromised)
    )
  );
}

/** `FRC-134` §3.2 `DeliveryAck` consumer signing digest. */
export function computeFrc134DeliveryAckSigningDigest(
  ticketId: Uint8Array,
  outputHash: Uint8Array,
  deliveredHeight: bigint
): Uint8Array {
  return sha3256(
    concatBytes(
      enc.encode("fort:frc134:sig:dack:v1:"),
      assertBytes32(ticketId, "ticketId"),
      assertBytes32(outputHash, "outputHash"),
      u64le(deliveredHeight)
    )
  );
}

/** `FRC-134` §3.2 `AcceptAck` consumer signing digest. */
export function computeFrc134AcceptAckSigningDigest(ticketId: Uint8Array): Uint8Array {
  return sha3256(
    concatBytes(enc.encode("fort:frc134:sig:accept:v1:"), assertBytes32(ticketId, "ticketId"))
  );
}

/** `FRC-134` §3.2 `Veto` consumer signing digest (v1, ticket-only). */
export function computeFrc134VetoSigningDigest(ticketId: Uint8Array): Uint8Array {
  return sha3256(
    concatBytes(enc.encode("fort:frc134:sig:veto:v1:"), assertBytes32(ticketId, "ticketId"))
  );
}

export interface Frc134VetoV2Params {
  chainId: bigint | number;
  /** Canonical 32-byte network genesis hash (`examples/frc134-settlement/src/lib.rs:1084`). */
  genesisHash: Uint8Array;
  contractAddress: string;
  ticketId: Uint8Array;
  upstreamBucketId: Uint8Array;
  downstreamBucketId: Uint8Array;
}

/**
 * `FRC-134` v2 domain- and bucket-bound `Veto` consumer signing digest (`FRC-005`), matching
 * `examples/frc134-settlement/src/lib.rs:1084` byte-for-byte:
 * `SHA3-256("fort:frc134:sig:veto:v2:" || chain_id_le || genesis_hash || contract_addr || ticket_id || upstream_bucket_id || downstream_bucket_id)`.
 */
export function computeFrc134VetoSigningDigestV2(params: Frc134VetoV2Params): Uint8Array {
  const contractBytes = decodeFortAddress(params.contractAddress);
  return sha3256(
    concatBytes(
      enc.encode("fort:frc134:sig:veto:v2:"),
      u64le(BigInt(params.chainId)),
      assertBytes32(params.genesisHash, "genesisHash"),
      contractBytes,
      assertBytes32(params.ticketId, "ticketId"),
      assertBytes32(params.upstreamBucketId, "upstreamBucketId"),
      assertBytes32(params.downstreamBucketId, "downstreamBucketId")
    )
  );
}

/** `FRC-134` §3.2 `TicketWaiver` beneficiary signing digest. */
export function computeFrc134WaiverSigningDigest(ticketId: Uint8Array): Uint8Array {
  return sha3256(
    concatBytes(enc.encode("fort:frc134:sig:waiver:v1:"), assertBytes32(ticketId, "ticketId"))
  );
}

export interface Frc134ResizeCoSigParams {
  chainId: bigint | number;
  /** Canonical 32-byte network genesis hash mandated by `FRC-134.md` §3.2 (`FRC-005`). */
  genesisHash: Uint8Array;
  contractAddress: string;
  bucketId: Uint8Array;
  epoch: bigint;
  newBalance: bigint;
  newAcceptanceExpiry: bigint;
  seqWatermark: bigint;
}

/**
 * `FRC-134` §3.2 `ResizeCoSig` beneficiary signing digest (`FRC-005`):
 * `SHA3-256("fort:frc134:sig:resize:v1:" || chain_id_le || genesis_hash || contract_addr || bucket_id || epoch_le || new_balance_le || new_acceptance_expiry_le || seq_watermark_le)`.
 */
export function computeFrc134ResizeCoSigDigest(params: Frc134ResizeCoSigParams): Uint8Array {
  const contractBytes = decodeFortAddress(params.contractAddress);
  return sha3256(
    concatBytes(
      enc.encode("fort:frc134:sig:resize:v1:"),
      u64le(BigInt(params.chainId)),
      assertBytes32(params.genesisHash, "genesisHash"),
      contractBytes,
      assertBytes32(params.bucketId, "bucketId"),
      u64le(params.epoch),
      u128le(params.newBalance),
      u64le(params.newAcceptanceExpiry),
      u64le(params.seqWatermark)
    )
  );
}
