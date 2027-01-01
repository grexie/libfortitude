// FIP-100 fixed-fort-v1 (Active on Protocol V11+ Chain 4314 Testnet and Chain 4134 Mainnet).
// Protocol V18 (v0.9.5) raises the inclusive contract deploy bytecode cap from 64 KiB (65,536 B) to 128 KiB (131,072 B).
const U128 = (1n << 128n) - 1n;
function uint(n: bigint, max = U128, min = 0n): bigint {
  if (typeof n !== "bigint" || n < min || n > max) throw new RangeError("invalid amount or overflow");
  return n;
}

/** Inclusive Protocol V7–V17 historical contract deployment cap (64 KiB = `65_536` bytes). */
export const MAX_DEPLOY_CODE_BYTES_V17 = 65_536;
/** Inclusive Protocol V18+ (`v0.9.5`) contract deployment cap (128 KiB = `131_072` bytes). */
export const MAX_DEPLOY_CODE_BYTES_V18 = 131_072;
/** Active Protocol V18+ inclusive contract deployment cap (`131_072` bytes = `128 KiB`), matching `fort_vm::MAX_DEPLOY_CODE_BYTES`. */
export const MAX_DEPLOY_CODE_BYTES = MAX_DEPLOY_CODE_BYTES_V18;

/**
 * Deterministic consensus contract deployment bytecode ceiling for `protocolVersion`,
 * matching `fort_vm::max_deploy_code_bytes_for_protocol` bit-for-bit:
 * - Protocol `V18+` (`>= 18`): `131_072` bytes (`128 KiB`)
 * - Protocol `V7..=V17` (`< 18`): `65_536` bytes (`64 KiB`, preserving exact historical replay)
 */
export function maxDeployCodeBytesForProtocol(protocolVersion: number): number {
  if (!Number.isInteger(protocolVersion) || protocolVersion < 0) {
    throw new RangeError(`invalid protocolVersion: ${protocolVersion}`);
  }
  return protocolVersion >= 18 ? MAX_DEPLOY_CODE_BYTES_V18 : MAX_DEPLOY_CODE_BYTES_V17;
}

/** Integer base units per resource. One FORT is 10^18 base units. */
export const FIXED_FORT_FEES = Object.freeze({
  model: "fixed-fort-v1",
  transfer: 50_000_000_000n,
  simpleCall: 100_000_000_000n,
  simpleCallFuel: 100_000n,
  deploy: 250_000_000_000n,
  perByte: 1_000_000n,
  maxCodeBytesV17: BigInt(MAX_DEPLOY_CODE_BYTES_V17),
  maxCodeBytesV18: BigInt(MAX_DEPLOY_CODE_BYTES_V18),
  maxCodeBytes: BigInt(MAX_DEPLOY_CODE_BYTES),
  proverFeePerWeight: 10_000_000_000n,
});

export const PROVER_FEE_PER_WEIGHT = FIXED_FORT_FEES.proverFeePerWeight;

export type ResourceOperation =
  | { kind: "transfer" }
  | { kind: "deploy"; codeBytes: bigint }
  | { kind: "call"; fuelLimit: bigint };

/**
 * Deterministic `FIP-100` `fixed-fort-v1` base resource fee in base units (Protocol V11+, active on Chain 4314 & 4134).
 * Defaults to the active Protocol V18 `131_072`-byte (`128 KiB`) deploy ceiling when `protocolVersion` is omitted,
 * or applies the protocol-specific deploy cap (`65_536` B for V11–V17, `131_072` B for V18+) when supplied.
 * Matches `fort_node::economics::fixed_base_fee` / `fixed_base_fee_for_protocol` bit-for-bit.
 */
export function fixedResourceBaseFee(op: ResourceOperation, protocolVersion?: number): bigint {
  const s = FIXED_FORT_FEES;
  const maxCodeBytes =
    protocolVersion === undefined
      ? s.maxCodeBytes
      : BigInt(maxDeployCodeBytesForProtocol(protocolVersion));
  switch (op.kind) {
    case "transfer":
      return s.transfer;
    case "deploy":
      return uint(s.deploy + s.perByte * uint(op.codeBytes, maxCodeBytes, 1n));
    case "call": {
      const fuel = uint(op.fuelLimit, 10_000_000n, 1n);
      const work = uint(s.simpleCall * (fuel < s.simpleCallFuel ? s.simpleCallFuel : fuel));
      return (work + s.simpleCallFuel - 1n) / s.simpleCallFuel;
    }
    default:
      throw new Error("unknown operation");
  }
}

/**
 * Protocol-aware `FIP-100` `fixed-fort-v1` base resource fee preserving the `65_536`-byte deploy
 * cap for V11–V17 historical replay and raising it to `131_072` bytes (`128 KiB`) on V18+.
 * Matches `fort_node::economics::fixed_base_fee_for_protocol` bit-for-bit.
 */
export function fixedResourceBaseFeeForProtocol(
  protocolVersion: number,
  op: ResourceOperation
): bigint {
  return fixedResourceBaseFee(op, protocolVersion);
}

/** The tip counts against the explicit FORT maximum. No unused allowance is charged. */
export function quoteResourceFee(request: {
  chainId: number;
  operation: ResourceOperation;
  tip: bigint;
  maxTotal: bigint;
  protocolVersion?: number;
}) {
  if (request.chainId !== 4134 && request.chainId !== 4314) {
    throw new Error("fixed-fort-v1 targets chain 4314 (testnet) or 4134 (mainnet)");
  }
  const s = FIXED_FORT_FEES;
  const base = fixedResourceBaseFee(request.operation, request.protocolVersion);
  const total = uint(base + uint(request.tip));
  if (total > uint(request.maxTotal)) throw new Error("fee exceeds user maximum");
  return {
    active: request.chainId === 4314 || request.chainId === 4134,
    model: s.model,
    base,
    tip: request.tip,
    total,
  };
}
