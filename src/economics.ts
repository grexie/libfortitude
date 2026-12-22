// FIP-100 resource-v1. Offline modelling only. No active chain accepts this as a fee authorization.
const U64 = (1n << 64n) - 1n;
const U128 = (1n << 128n) - 1n;

function uint(n: bigint, max = U128, min = 0n): bigint {
  if (typeof n !== "bigint" || n < min || n > max) throw new RangeError("invalid amount or overflow");
  return n;
}

function scaled(amount: bigint, factor: bigint, divisor: bigint): bigint {
  const n = uint(amount * factor);
  return n / divisor + (n % divisor === 0n ? 0n : 1n);
}

export interface ResourceSchedule {
  readonly model: "resource-v1";
  readonly revision: bigint;
  readonly validFrom: bigint;
  readonly validUntil: bigint;
  readonly transfer: bigint;
  readonly simpleCall: bigint;
  readonly deploy: bigint;
  readonly perByte: bigint;
}

export type ResourceOperation =
  | { kind: "transfer" }
  | { kind: "deploy"; codeBytes: bigint }
  | { kind: "call"; fuelLimit: bigint; targetBaseFee: bigint; minBaseFee: bigint };

function validateWindow(s: Pick<ResourceSchedule,"revision" | "validFrom" | "validUntil">) {
  uint(s.revision, U64, 1n);
  uint(s.validUntil, U64, uint(s.validFrom, U64));
}

/** Client limit in base units. Budget is in ten-millionths of USD. Use a fresh, independent
 * estimate in microdollars per FORT. Round down. Do not use this value for consensus. */
export function feeBudgetCap(budget: bigint, observedMicros: bigint): bigint {
  return uint(budget, U64) * 10n ** 17n / uint(observedMicros, U64, 1n);
}

/** Scenario price is in millionths of USD per FORT. Never use an exchange feed during validation. */
export function calibrateResourceFees(usdMicrosPerFort: bigint, revision: bigint, validFrom: bigint,
                                      validUntil: bigint): ResourceSchedule {
  validateWindow({revision, validFrom, validUntil});
  uint(usdMicrosPerFort, U64, 1n);
  const rate = (n: bigint) => scaled(n, 10n ** 17n, usdMicrosPerFort);
  return Object.freeze({model: "resource-v1", revision, validFrom, validUntil,
    transfer: rate(5n), simpleCall: rate(10n), deploy: rate(25000n), perByte: rate(1n)});
}

/** Supply the call target's rate and minimum from the same trusted pre-block snapshot. */
export function quoteResourceFee(s: ResourceSchedule, request: {
  chainId: number; height: bigint; revision: bigint; operation: ResourceOperation; tip: bigint; maxTotal: bigint;
}) {
  validateWindow(s);
  if (s.model !== "resource-v1" || request.chainId !== 4134 || request.revision !== s.revision)
    throw new Error("wrong model, chain or schedule revision");
  uint(request.height, s.validUntil, s.validFrom);
  for (const n of [s.transfer,s.simpleCall,s.deploy,s.perByte]) uint(n, U128, 1n);
  const op = request.operation;
  let base: bigint;
  switch (op.kind) {
    case "transfer": base = s.transfer; break;
    case "deploy":
      base = uint(s.deploy + uint(s.perByte * uint(op.codeBytes, 524288n, 1n)));
      break;
    case "call": {
      const fuel = uint(op.fuelLimit, 10000000n, 1n);
      const metered = scaled(s.simpleCall, fuel < 100000n ? 100000n : fuel, 100000n);
      const min = uint(op.minBaseFee, U128, 1n);
      base = scaled(metered, uint(op.targetBaseFee, U128, min), min);
      break;
    }
    default: throw new Error("unknown operation");
  }
  const total = uint(base + uint(request.tip));
  if (total > uint(request.maxTotal)) throw new Error("fee exceeds user maximum");
  return {active: false as const, base, tip: request.tip, total};
}
