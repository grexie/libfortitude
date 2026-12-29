/**
 * FIP-4: Fortitude Deterministic Binary ABI & 4-Byte SHA3-256 Method Selectors.
 *
 * Every contract method selector is 1-for-1 reproducible across Rust, TypeScript, Go, and Python:
 *   selector(signature) = SHA3-256(UTF8(signature))[0..4]
 *
 * Every FRC-165 interface ID is the bitwise XOR of all core method selectors in that interface.
 */

import {
  bytesToHex,
  concatBytes,
  decodeFortAddress,
  decodeI128Le,
  decodeI16Le,
  decodeI256Le,
  decodeI32Le,
  decodeI64Le,
  decodeI8,
  decodeU128Le,
  decodeU16Le,
  decodeU256Le,
  decodeU32Le,
  decodeU64Le,
  decodeU8,
  hexToBytes,
  i128le,
  i16le,
  i256le,
  i32le,
  i64le,
  i8le,
  sha3256,
  u128le,
  u16le,
  u256le,
  u32le,
  u64le,
  u8le,
} from "./crypto.js";

const te = new TextEncoder();
const td = new TextDecoder();

/**
 * Canonical reserved 4-byte constructor / `init` opcode selector (`0x00000000`, never SHA3-hashed).
 * Enables universal host-level creator/copier enforcement on `init` across all contracts (`Protocol V12`).
 */
export const INIT_SELECTOR: Uint8Array = new Uint8Array([0x00, 0x00, 0x00, 0x00]);

/**
 * Computes the canonical 4-byte FIP-4 method selector:
 * - Special-cased opcode `0x00000000` for `init` / `init(...)` (never SHA3-hashed).
 * - `SHA3-256(sig)[0..4]` for all other methods.
 */
export function fip4Selector(signature: string): Uint8Array {
  if (signature === "init" || signature.startsWith("init(")) {
    return INIT_SELECTOR.slice();
  }
  return sha3256(te.encode(signature)).slice(0, 4);
}

/** Computes the canonical 4-byte FIP-4 selector as `0x`-prefixed lowercase hex. */
export function fip4SelectorHex(signature: string): string {
  return "0x" + bytesToHex(fip4Selector(signature));
}

/** Computes the canonical 4-byte FRC-165 interface ID (XOR of member FIP-4 selectors). */
export function frc165InterfaceId(signatures: readonly string[]): Uint8Array {
  const id = new Uint8Array(4);
  for (const sig of signatures) {
    const sel = fip4Selector(sig);
    for (let i = 0; i < 4; i++) id[i] ^= sel[i];
  }
  return id;
}

export function encodeFip4String(value: string): Uint8Array {
  const bytes = te.encode(value);
  if (bytes.length > 0xffff) throw new Error("FIP-4 string exceeds u16 length");
  const len = new Uint8Array(2);
  new DataView(len.buffer).setUint16(0, bytes.length, true);
  return concatBytes(len, bytes);
}

export function decodeFip4String(bytes: Uint8Array, offset = 0): { value: string; nextOffset: number } {
  if (!Number.isSafeInteger(offset) || offset < 0) {
    throw new Error("FIP-4 string offset must be a non-negative safe integer");
  }
  if (offset + 2 > bytes.length) throw new Error("truncated FIP-4 string length");
  const len = new DataView(bytes.buffer, bytes.byteOffset + offset, 2).getUint16(0, true);
  const start = offset + 2;
  const end = start + len;
  if (end > bytes.length) throw new Error("truncated FIP-4 string body");
  return { value: td.decode(bytes.slice(start, end)), nextOffset: end };
}

/** Encodes a standard FIP-4 `bytes` buffer (`u16 LE` length prefix + raw bytes). */
export function encodeFip4Bytes(value: Uint8Array | string): Uint8Array {
  const bytes = typeof value === "string" ? hexToBytes(value) : value;
  if (bytes.length > 0xffff) {
    throw new Error("FIP-4 bytes exceeds u16 length (use encodeFip4ZkProof for trailing >64 KiB L2 STARK proofs)");
  }
  return concatBytes(u16le(bytes.length), bytes);
}

/** Decodes a standard FIP-4 `bytes` buffer (`u16 LE` length prefix + raw bytes). */
export function decodeFip4Bytes(bytes: Uint8Array, offset = 0): { value: Uint8Array; nextOffset: number } {
  if (!Number.isSafeInteger(offset) || offset < 0) {
    throw new Error("FIP-4 bytes offset must be a non-negative safe integer");
  }
  if (offset + 2 > bytes.length) throw new Error("truncated FIP-4 bytes length");
  const len = new DataView(bytes.buffer, bytes.byteOffset + offset, 2).getUint16(0, true);
  const start = offset + 2;
  const end = start + len;
  if (end > bytes.length) throw new Error("truncated FIP-4 bytes body");
  return { value: bytes.slice(start, end), nextOffset: end };
}

/**
 * Encodes a trailing FIP-114 Level 2 `zkProof` parameter using its canonical 4-byte `u32 LE` length prefix
 * (supports KoalaBear STARK proofs up to 262,400 bytes without overflowing `u16`).
 */
export function encodeFip4ZkProof(value: Uint8Array | string): Uint8Array {
  const bytes = typeof value === "string" ? hexToBytes(value) : value;
  if (bytes.length > 262_400) {
    throw new Error(`FIP-114 L2 zkProof exceeds 262,400 byte cap (got ${bytes.length})`);
  }
  return concatBytes(u32le(bytes.length), bytes);
}

/** Decodes a trailing FIP-114 Level 2 `zkProof` parameter (`u32 LE` length prefix + raw bytes). */
export function decodeFip4ZkProof(bytes: Uint8Array, offset = 0): { value: Uint8Array; nextOffset: number } {
  if (!Number.isSafeInteger(offset) || offset < 0) {
    throw new Error("FIP-4 zkProof offset must be a non-negative safe integer");
  }
  if (offset + 4 > bytes.length) throw new Error("truncated FIP-4 zkProof length");
  const len = new DataView(bytes.buffer, bytes.byteOffset + offset, 4).getUint32(0, true);
  const start = offset + 4;
  const end = start + len;
  if (end > bytes.length) throw new Error("truncated FIP-4 zkProof body");
  return { value: bytes.slice(start, end), nextOffset: end };
}

export interface Fip4AbiParam {
  name: string;
  type: string;
}

export interface Fip4AbiEntry {
  kind?: string;
  name: string;
  signature?: string;
  selector?: string;
  inputs?: readonly Fip4AbiParam[];
  outputs?: readonly Fip4AbiParam[];
  mutability?: string;
}

export interface Fip4ContractAbi {
  compiler?: string;
  contract?: string;
  interface_ids?: readonly [string, string][] | Record<string, string>;
  entries: readonly Fip4AbiEntry[];
  circuits?: readonly { function_name?: string; signature?: string; selector?: string }[];
}

function normalizeAbiType(raw: string): string {
  const t = raw.trim();
  if (t === "uint") return "uint256";
  if (t === "int") return "int256";
  if (t === "u8") return "uint8";
  if (t === "u16") return "uint16";
  if (t === "u32") return "uint32";
  if (t === "u64") return "uint64";
  if (t === "u128") return "uint128";
  if (t === "u256") return "uint256";
  if (t === "i8") return "int8";
  if (t === "i16") return "int16";
  if (t === "i32") return "int32";
  if (t === "i64") return "int64";
  if (t === "i128") return "int128";
  if (t === "i256") return "int256";
  return t;
}

function coerceBigIntArg(value: unknown, typeName: string): bigint {
  if (typeof value === "bigint") return value;
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) {
      throw new RangeError(`${typeName} numeric argument must be a safe integer (pass bigint or decimal string for >2^53)`);
    }
    return BigInt(value);
  }
  if (typeof value === "string") {
    const s = value.trim();
    if (/^-?(0x[0-9a-fA-F]+|\d+)$/.test(s)) return BigInt(s);
  }
  throw new TypeError(`Invalid ${typeName} argument: ${String(value)}`);
}

function coerceFixedBytesArg(value: unknown, width: number, typeName: string): Uint8Array {
  if (value instanceof Uint8Array) {
    if (value.length !== width) throw new Error(`${typeName} must be exactly ${width} bytes (got ${value.length})`);
    return value;
  }
  if (typeof value === "string") {
    const s = value.trim();
    if (typeName === "address" && s.toLowerCase().startsWith("fort1")) {
      return decodeFortAddress(s);
    }
    if (typeName === "tag32" && s.toLowerCase().startsWith("fort1")) {
      throw new Error("tag32 rejects raw fort1... addresses; pass a 32-byte scoped caller tag or use resolveFrc20RecipientTag()");
    }
    const b = hexToBytes(s);
    if (b.length !== width) throw new Error(`${typeName} must be exactly ${width} bytes (got ${b.length})`);
    return b;
  }
  if (typeName === "bytes4" && typeof value === "number" && Number.isInteger(value) && value >= 0 && value <= 0xffffffff) {
    const b = new Uint8Array(4);
    new DataView(b.buffer).setUint32(0, value, false);
    return b;
  }
  throw new TypeError(`Invalid ${typeName} argument`);
}

/** Encodes a single FIP-4 ABI parameter value according to its canonical Forlica/FIP-4 type. */
export function encodeAbiParam(
  rawType: string,
  value: unknown,
  opts?: { isZkProof?: boolean }
): Uint8Array {
  const t = normalizeAbiType(rawType);
  if (t.endsWith("[]")) {
    const inner = t.slice(0, -2);
    if (!Array.isArray(value)) throw new TypeError(`Expected array for ${rawType}`);
    if (value.length > 0xffff) throw new RangeError(`FIP-4 array exceeds u16 length (${value.length})`);
    return concatBytes(u16le(value.length), ...value.map((el) => encodeAbiParam(inner, el)));
  }
  switch (t) {
    case "bool":
      if (typeof value === "boolean") return new Uint8Array([value ? 1 : 0]);
      if (value === 0 || value === 1 || value === 0n || value === 1n) return new Uint8Array([Number(value)]);
      throw new TypeError(`Invalid bool argument: ${String(value)}`);
    case "uint8":
      return u8le(coerceBigIntArg(value, t));
    case "int8":
      return i8le(coerceBigIntArg(value, t));
    case "uint16":
      return u16le(coerceBigIntArg(value, t));
    case "int16":
      return i16le(coerceBigIntArg(value, t));
    case "uint32":
      return u32le(coerceBigIntArg(value, t));
    case "int32":
      return i32le(coerceBigIntArg(value, t));
    case "uint64":
      return u64le(coerceBigIntArg(value, t));
    case "int64":
      return i64le(coerceBigIntArg(value, t));
    case "uint128":
      return u128le(coerceBigIntArg(value, t));
    case "int128":
      return i128le(coerceBigIntArg(value, t));
    case "uint256":
      return u256le(coerceBigIntArg(value, t));
    case "int256":
      return i256le(coerceBigIntArg(value, t));
    case "tag32":
    case "address":
      return coerceFixedBytesArg(value, 32, t);
    case "string":
      if (typeof value !== "string") throw new TypeError("Expected string argument");
      return encodeFip4String(value);
    case "bytes":
      if (!(value instanceof Uint8Array) && typeof value !== "string") {
        throw new TypeError("Expected Uint8Array or hex string for bytes argument");
      }
      return opts?.isZkProof ? encodeFip4ZkProof(value) : encodeFip4Bytes(value);
    default: {
      const m = /^bytes(\d+)$/.exec(t);
      if (m) {
        const width = Number(m[1]);
        if (width >= 1 && width <= 32) {
          return coerceFixedBytesArg(value, width, t);
        }
      }
      throw new Error(`Unsupported FIP-4 ABI parameter type: ${rawType}`);
    }
  }
}

/** Decodes a single FIP-4 ABI return/parameter value starting at `offset`. */
export function decodeAbiParam(
  rawType: string,
  bytes: Uint8Array,
  offset = 0
): { value: unknown; nextOffset: number } {
  const t = normalizeAbiType(rawType);
  if (t.endsWith("[]")) {
    const inner = t.slice(0, -2);
    if (offset + 2 > bytes.length) throw new Error(`truncated FIP-4 ${rawType} length`);
    const count = decodeU16Le(bytes.subarray(offset, offset + 2));
    let cur = offset + 2;
    const out: unknown[] = [];
    for (let i = 0; i < count; i++) {
      const item = decodeAbiParam(inner, bytes, cur);
      out.push(item.value);
      cur = item.nextOffset;
    }
    return { value: out, nextOffset: cur };
  }
  const need = (n: number) => {
    if (offset + n > bytes.length) throw new Error(`truncated FIP-4 ${rawType} at offset ${offset}`);
    return bytes.subarray(offset, offset + n);
  };
  switch (t) {
    case "bool": {
      const b = need(1)[0];
      if (b > 1) throw new Error(`invalid FIP-4 bool byte: ${b}`);
      return { value: b === 1, nextOffset: offset + 1 };
    }
    case "uint8":
      return { value: decodeU8(need(1)), nextOffset: offset + 1 };
    case "int8":
      return { value: decodeI8(need(1)), nextOffset: offset + 1 };
    case "uint16":
      return { value: decodeU16Le(need(2)), nextOffset: offset + 2 };
    case "int16":
      return { value: decodeI16Le(need(2)), nextOffset: offset + 2 };
    case "uint32":
      return { value: decodeU32Le(need(4)), nextOffset: offset + 4 };
    case "int32":
      return { value: decodeI32Le(need(4)), nextOffset: offset + 4 };
    case "uint64":
      return { value: decodeU64Le(need(8)), nextOffset: offset + 8 };
    case "int64":
      return { value: decodeI64Le(need(8)), nextOffset: offset + 8 };
    case "uint128":
      return { value: decodeU128Le(need(16)), nextOffset: offset + 16 };
    case "int128":
      return { value: decodeI128Le(need(16)), nextOffset: offset + 16 };
    case "uint256":
      return { value: decodeU256Le(need(32)), nextOffset: offset + 32 };
    case "int256":
      return { value: decodeI256Le(need(32)), nextOffset: offset + 32 };
    case "tag32":
    case "address":
      return { value: "0x" + bytesToHex(need(32)), nextOffset: offset + 32 };
    case "string":
      return decodeFip4String(bytes, offset);
    case "bytes":
      return decodeFip4Bytes(bytes, offset);
    default: {
      const m = /^bytes(\d+)$/.exec(t);
      if (m) {
        const width = Number(m[1]);
        if (width >= 1 && width <= 32) {
          return { value: "0x" + bytesToHex(need(width)), nextOffset: offset + width };
        }
      }
      throw new Error(`Unsupported FIP-4 ABI return type: ${rawType}`);
    }
  }
}

function resolveAbiEntry(
  abi: Fip4ContractAbi | readonly Fip4AbiEntry[],
  methodNameOrSig: string,
  argCount?: number
): { entry: Fip4AbiEntry; isShieldedCircuit: boolean } {
  const entries: readonly Fip4AbiEntry[] = Array.isArray(abi)
    ? abi
    : (abi as Fip4ContractAbi).entries;
  const circuits: readonly { function_name?: string; signature?: string; selector?: string }[] =
    Array.isArray(abi) ? [] : ((abi as Fip4ContractAbi).circuits ?? []);
  const needle = methodNameOrSig.trim();

  let matched = entries.find((e) => e.signature === needle);
  if (!matched) {
    const byName = entries.filter(
      (e) => e.name === needle || (needle === "init" && e.kind === "constructor")
    );
    if (byName.length === 1) {
      matched = byName[0];
    } else if (byName.length > 1 && argCount !== undefined) {
      matched = byName.find((e) => (e.inputs?.length ?? 0) === argCount);
    }
  }
  if (!matched) {
    throw new Error(`ABI method not found: ${methodNameOrSig}`);
  }
  const isShieldedCircuit = circuits.some(
    (c) =>
      (matched!.signature && c.signature === matched!.signature) ||
      (matched!.selector && c.selector === matched!.selector) ||
      c.function_name === matched!.name
  );
  return { entry: matched, isShieldedCircuit };
}

/**
 * Generic FIP-4 calldata encoder for any `forc` JSON ABI.
 * Automatically applies canonical 4-byte `u32 LE` framing to trailing `zkProof` parameters
 * on FIP-114 Level 2 shielded functions (and `0x00000000` for `init` / constructors).
 */
export function encodeCall(
  abi: Fip4ContractAbi | readonly Fip4AbiEntry[],
  methodNameOrSignature: string,
  args: readonly unknown[] = []
): Uint8Array {
  const { entry, isShieldedCircuit } = resolveAbiEntry(abi, methodNameOrSignature, args.length);
  const inputs = entry.inputs ?? [];
  if (args.length !== inputs.length) {
    throw new Error(
      `Method ${entry.signature ?? entry.name} expects ${inputs.length} argument(s), got ${args.length}`
    );
  }
  let selector: Uint8Array;
  if (entry.kind === "constructor" || entry.name === "init") {
    selector = INIT_SELECTOR.slice();
  } else if (entry.selector) {
    const selBytes = hexToBytes(entry.selector);
    if (selBytes.length !== 4) throw new Error(`Invalid ABI selector: ${entry.selector}`);
    selector = selBytes;
  } else {
    const sig = entry.signature ?? `${entry.name}(${inputs.map((p) => p.type).join(",")})`;
    selector = fip4Selector(sig);
  }

  const encodedArgs = inputs.map((param, idx) => {
    const isTrailingZkProof =
      idx === inputs.length - 1 &&
      normalizeAbiType(param.type) === "bytes" &&
      (param.name === "zkProof" || isShieldedCircuit);
    return encodeAbiParam(param.type, args[idx], { isZkProof: isTrailingZkProof });
  });
  return concatBytes(selector, ...encodedArgs);
}

/**
 * Generic FIP-4 return-value decoder for any `forc` JSON ABI.
 * Returns `undefined` for void outputs, the single decoded value for 1 output, or a tuple array for multi-outputs.
 */
export function decodeResult<T = unknown>(
  abi: Fip4ContractAbi | readonly Fip4AbiEntry[],
  methodNameOrSignature: string,
  rawReturnData: Uint8Array | string
): T {
  const { entry } = resolveAbiEntry(abi, methodNameOrSignature);
  const outputs = entry.outputs ?? [];
  const bytes = typeof rawReturnData === "string" ? hexToBytes(rawReturnData) : rawReturnData;
  if (outputs.length === 0) return undefined as T;
  if (outputs.length === 1) {
    return decodeAbiParam(outputs[0].type, bytes, 0).value as T;
  }
  const tuple: unknown[] = [];
  let offset = 0;
  for (const out of outputs) {
    const dec = decodeAbiParam(out.type, bytes, offset);
    tuple.push(dec.value);
    offset = dec.nextOffset;
  }
  return tuple as T;
}

export const FRC165_INTERFACE_ID = frc165InterfaceId(["supportsInterface(bytes4)"]);

export function encodeSupportsInterface(interfaceId: Uint8Array): Uint8Array {
  if (interfaceId.length !== 4) throw new Error("FRC-165 interfaceId must be 4 bytes");
  return concatBytes(fip4Selector("supportsInterface(bytes4)"), interfaceId);
}

export interface FormatUnitsOptions {
  maxFrac?: number;
  /** Insert thousands commas (default `false` so output is directly usable in form inputs and round-trips via `parseUnits`). */
  grouping?: boolean;
}

/** Formats an integer base-unit `bigint` as a decimal string (e.g. 18 decimals for FORT & tFRC20). */
export function formatUnits(
  raw: bigint,
  decimals = 18,
  maxFracOrOptions: number | FormatUnitsOptions = 6
): string {
  if (!Number.isInteger(decimals) || decimals < 0 || decimals > 255) {
    throw new RangeError("decimals must be an integer in 0..=255");
  }
  const maxFrac = typeof maxFracOrOptions === "number" ? maxFracOrOptions : (maxFracOrOptions.maxFrac ?? 6);
  const grouping = typeof maxFracOrOptions === "number" ? false : Boolean(maxFracOrOptions.grouping);
  if (!Number.isInteger(maxFrac) || maxFrac < 0) {
    throw new RangeError("maxFrac must be a non-negative integer");
  }
  const neg = raw < 0n;
  const abs = neg ? -raw : raw;
  const base = 10n ** BigInt(decimals);
  const whole = abs / base;
  const frac = abs % base;
  const wholeStr = grouping
    ? whole.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ",")
    : whole.toString();
  const prefix = neg ? "-" : "";
  if (decimals === 0 || frac === 0n) return `${prefix}${wholeStr}`;
  const fracStr = frac
    .toString()
    .padStart(decimals, "0")
    .slice(0, maxFrac)
    .replace(/0+$/, "");
  return fracStr ? `${prefix}${wholeStr}.${fracStr}` : `${prefix}${wholeStr}`;
}

export interface ParseUnitsOptions {
  /** Allow US-style thousands separators (`1,234.5`) when explicitly opted in (default `false` per `[P1-09]`). */
  allowGrouping?: boolean;
}

/**
 * Parses a human-readable decimal string (e.g. `"1.5"`, `".5"`, `"5."`) into exact base-unit `bigint`.
 * Strictly rejects commas by default (`[P1-09]`) to prevent locale separator ambiguity unless `allowGrouping: true`.
 */
export function parseUnits(input: string, decimals = 18, options: ParseUnitsOptions = {}): bigint {
  if (!Number.isInteger(decimals) || decimals < 0 || decimals > 255) {
    throw new RangeError("decimals must be an integer in 0..=255");
  }
  let clean = String(input || "").trim();
  if (clean.startsWith("+")) clean = clean.slice(1).trim();
  if (clean.includes(",")) {
    if (!options.allowGrouping || !/^\d{1,3}(,\d{3})+(\.\d*)?$/.test(clean)) {
      throw new Error(
        "Commas are not allowed in amounts (ambiguous decimal/thousands separator); use digits and optional '.' (e.g. 1.5)"
      );
    }
    clean = clean.replace(/,/g, "");
  }
  if (!/^(\d+(\.\d*)?|\.\d+)$/.test(clean)) {
    throw new Error("Enter a valid positive decimal number using digits and optional '.'");
  }
  const [rawWhole, fracPart = ""] = clean.split(".");
  const wholePart = rawWhole || "0";
  if (fracPart.length > decimals) {
    throw new Error(`At most ${decimals} decimal places allowed`);
  }
  const paddedFrac = fracPart.padEnd(decimals, "0");
  return BigInt(wholePart) * 10n ** BigInt(decimals) + BigInt(paddedFrac || "0");
}
