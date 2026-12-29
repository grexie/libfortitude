// FIP-100 fixed-fort-v1 (Active on Protocol V11+ Chain 4314 Testnet and Chain 4134 Mainnet).
const U128 = (1n << 128n) - 1n;
function uint(n: bigint, max = U128, min = 0n): bigint {
  if (typeof n !== "bigint" || n < min || n > max) throw new RangeError("invalid amount or overflow");
  return n;
}

/** Integer base units per resource. One FORT is 10^18 base units. */
export const FIXED_FORT_FEES = Object.freeze({
  model: "fixed-fort-v1",
  transfer: 50_000_000_000n,
  simpleCall: 100_000_000_000n,
  simpleCallFuel: 100_000n,
  deploy: 250_000_000_000n,
  perByte: 1_000_000n,
  maxCodeBytes: 65_536n,
  proverFeePerWeight: 10_000_000_000n,
});

export const PROVER_FEE_PER_WEIGHT = FIXED_FORT_FEES.proverFeePerWeight;

export type ResourceOperation =
  | { kind: "transfer" }
  | { kind: "deploy"; codeBytes: bigint }
  | { kind: "call"; fuelLimit: bigint };

/**
 * Deterministic `FIP-100` `fixed-fort-v1` base resource fee in base units (Protocol V11+, active on Chain 4314 & 4134).
 * Matches `fort_node::economics::fixed_base_fee` bit-for-bit.
 */
export function fixedResourceBaseFee(op: ResourceOperation): bigint {
  const s = FIXED_FORT_FEES;
  switch (op.kind) {
    case "transfer":
      return s.transfer;
    case "deploy":
      return uint(s.deploy + s.perByte * uint(op.codeBytes, s.maxCodeBytes, 1n));
    case "call": {
      const fuel = uint(op.fuelLimit, 10_000_000n, 1n);
      const work = uint(s.simpleCall * (fuel < s.simpleCallFuel ? s.simpleCallFuel : fuel));
      return (work + s.simpleCallFuel - 1n) / s.simpleCallFuel;
    }
    default:
      throw new Error("unknown operation");
  }
}

/** The tip counts against the explicit FORT maximum. No unused allowance is charged. */
export function quoteResourceFee(request: {
  chainId: number;
  operation: ResourceOperation;
  tip: bigint;
  maxTotal: bigint;
}) {
  if (request.chainId !== 4134 && request.chainId !== 4314) {
    throw new Error("fixed-fort-v1 targets chain 4314 (testnet) or 4134 (mainnet)");
  }
  const s = FIXED_FORT_FEES;
  const base = fixedResourceBaseFee(request.operation);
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
