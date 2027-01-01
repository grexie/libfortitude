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
  encodeFortAddress,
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
import { encodeTag40Base36, parseTag40Input, parseTag40Unchecked } from "./tag40.js";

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

const ABI_IDENT_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;

/**
 * Splits a comma-separated FIP-4 ABI parameter list while tracking nested parentheses so
 * tuple types like `(uint64,address),(uint8,(address,bytes32))` are preserved intact.
 */
function splitTopLevelParams(rawParams: string): string[] {
  const trimmed = rawParams.trim();
  if (!trimmed) return [];
  const out: string[] = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < trimmed.length; i++) {
    const ch = trimmed[i];
    if (ch === "(") {
      depth++;
    } else if (ch === ")") {
      depth--;
      if (depth < 0) {
        throw new Error(`Unbalanced parentheses in FIP-4 ABI parameter list: ${rawParams}`);
      }
    } else if (ch === "," && depth === 0) {
      const part = trimmed.slice(start, i).trim();
      if (!part) {
        throw new Error(`Empty parameter in FIP-4 ABI parameter list: ${rawParams}`);
      }
      out.push(part);
      start = i + 1;
    }
  }
  if (depth !== 0) {
    throw new Error(`Unbalanced parentheses in FIP-4 ABI parameter list: ${rawParams}`);
  }
  const last = trimmed.slice(start).trim();
  if (!last) {
    throw new Error(`Trailing comma in FIP-4 ABI parameter list: ${rawParams}`);
  }
  out.push(last);
  return out;
}

/**
 * Canonicalizes a Forlica / Solidity ABI type name into its exact `FIP-4` selector type string
 * matching `forc/src/ast.rs::Type::canonical_fip4()` (`v0.9.4`, `SDK-011`, `Grok SDK-001`):
 *   - `uint8..uint64` -> `u8..u64`, `uint` / `u256` -> `uint256`, `u128` -> `uint128`
 *   - `int8..int64` -> `i8..i64`, `int` / `i256` -> `int256`, `i128` -> `int128`
 *   - `address` -> `address` (32B contract/account address), `tag40` -> `tag40` (40B checksummed caller tag),
 *     `bytes40` -> `bytes40` (40B unverified pass-through), `tag32` -> `tag32` (legacy pre-v0.9.4)
 *   - Tuples `(T1,T2,...)`, nested tuples, and arrays `(T1,T2)[]` / `T[N]` are canonicalized recursively.
 */
export function canonicalizeFip4Type(raw: string): string {
  const t = raw.trim();
  if (!t) {
    throw new Error("Empty FIP-4 ABI type");
  }
  if (t.endsWith("[]")) {
    return `${canonicalizeFip4Type(t.slice(0, -2))}[]`;
  }
  const fixedArr = /^(.*)\[(\d+)\]$/.exec(t);
  if (fixedArr) {
    return `${canonicalizeFip4Type(fixedArr[1])}[${fixedArr[2]}]`;
  }
  if (t.startsWith("(") && t.endsWith(")")) {
    let depth = 0;
    for (let i = 0; i < t.length; i++) {
      if (t[i] === "(") depth++;
      else if (t[i] === ")") {
        depth--;
        if (depth < 0) {
          throw new Error(`Unbalanced parentheses in FIP-4 ABI tuple type: ${raw}`);
        }
        if (depth === 0 && i !== t.length - 1) {
          throw new Error(`Malformed FIP-4 ABI tuple type: ${raw}`);
        }
      }
    }
    if (depth !== 0) {
      throw new Error(`Unbalanced parentheses in FIP-4 ABI tuple type: ${raw}`);
    }
    const inner = splitTopLevelParams(t.slice(1, -1)).map((p) => canonicalizeFip4Type(p));
    return `(${inner.join(",")})`;
  }
  switch (t) {
    case "uint8":
    case "u8":
      return "u8";
    case "uint16":
    case "u16":
      return "u16";
    case "uint32":
    case "u32":
      return "u32";
    case "uint64":
    case "u64":
      return "u64";
    case "uint128":
    case "u128":
      return "uint128";
    case "uint":
    case "uint256":
    case "u256":
      return "uint256";
    case "int8":
    case "i8":
      return "i8";
    case "int16":
    case "i16":
      return "i16";
    case "int32":
    case "i32":
      return "i32";
    case "int64":
    case "i64":
      return "i64";
    case "int128":
    case "i128":
      return "int128";
    case "int":
    case "int256":
    case "i256":
      return "int256";
    case "address":
      return "address";
    case "tag40":
      return "tag40";
    case "bytes40":
      return "bytes40";
    case "tag32":
      return "tag32";
    default:
      if (t.includes("(") || t.includes(")") || t.includes(",")) {
        throw new Error(`Malformed FIP-4 ABI type: ${raw}`);
      }
      return t;
  }
}

function canonicalizeFip4Signature(signature: string): string {
  const s = signature.trim();
  const openIdx = s.indexOf("(");
  if (openIdx <= 0 || !s.endsWith(")")) {
    throw new Error(`Invalid FIP-4 ABI signature: ${signature}`);
  }
  const name = s.slice(0, openIdx).trim();
  if (!ABI_IDENT_RE.test(name)) {
    throw new Error(`Invalid FIP-4 ABI method name in signature: ${signature}`);
  }
  const rawParams = s.slice(openIdx + 1, -1);
  const params = splitTopLevelParams(rawParams).map((p) => canonicalizeFip4Type(p));
  return `${name}(${params.join(",")})`;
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

function coerceFixedBytesArg(
  value: unknown,
  width: number,
  typeName: string,
  opts?: { chainId?: bigint | number; contractAddress?: string | Uint8Array }
): Uint8Array {
  if (typeName === "tag40") {
    const hasChain = opts?.chainId !== undefined;
    const hasContract = opts?.contractAddress !== undefined;
    if (hasChain !== hasContract) {
      throw new Error("Both chainId and contractAddress must be provided together to verify tag40 arguments");
    }
    if (hasChain && hasContract) {
      return parseTag40Input(value as Uint8Array | string, opts!.chainId!, opts!.contractAddress!);
    }
    return parseTag40Unchecked(value as Uint8Array | string);
  }
  if (typeName === "bytes40") {
    if (typeof value === "string" && value.trim().toLowerCase().startsWith("fort1")) {
      throw new Error(
        "bytes40 rejects 32-byte fort1... addresses; pass a 40-byte tag40 (ft1... Base36, 80-char hex, or Uint8Array(40))"
      );
    }
    return parseTag40Unchecked(value as Uint8Array | string);
  }
  if (value instanceof Uint8Array) {
    if (value.length !== width) throw new Error(`${typeName} must be exactly ${width} bytes (got ${value.length})`);
    return value;
  }
  if (typeof value === "string") {
    const s = value.trim();
    const lower = s.toLowerCase();
    if (typeName === "address") {
      if (lower.startsWith("ft1")) {
        throw new Error(
          "address rejects 40-byte ft1... tag40 strings; pass a 32-byte fort1... Bech32m address, 64-char hex, or Uint8Array(32)"
        );
      }
      if (lower.startsWith("fort1")) {
        return decodeFortAddress(s);
      }
    }
    if (typeName === "tag32") {
      if (lower.startsWith("fort1")) {
        throw new Error(
          "tag32 rejects raw fort1... addresses; pass a 32-byte contract-scoped caller tag derived via wallet.deriveContractTag(contractAddress)"
        );
      }
      if (lower.startsWith("ft1")) {
        throw new Error("tag32 expects a legacy 32-byte raw tag, got 40-byte ft1... tag40");
      }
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

export interface EncodeAbiParamOptions {
  isZkProof?: boolean;
  /** Optional chain ID + contract address to strictly verify `tag40` (and `tag40[]`) checksums while encoding. */
  chainId?: bigint | number;
  contractAddress?: string | Uint8Array;
}

/** Encodes a single FIP-4 ABI parameter value according to its canonical Forlica/FIP-4 type. */
export function encodeAbiParam(
  rawType: string,
  value: unknown,
  opts?: EncodeAbiParamOptions
): Uint8Array {
  const t = normalizeAbiType(rawType);
  if (t.endsWith("[]")) {
    const inner = normalizeAbiType(t.slice(0, -2));
    if (inner === "string" || inner === "bytes" || inner.endsWith("[]")) {
      throw new Error(`Unsupported FIP-4 dynamic array element type: ${rawType}`);
    }
    if (!Array.isArray(value)) throw new TypeError(`Expected array for ${rawType}`);
    if (value.length > 0xffff) throw new RangeError(`FIP-4 array exceeds u16 length (${value.length})`);
    const elemOpts =
      opts?.chainId !== undefined || opts?.contractAddress !== undefined
        ? { chainId: opts.chainId, contractAddress: opts.contractAddress }
        : undefined;
    return concatBytes(u16le(value.length), ...value.map((el) => encodeAbiParam(inner, el, elemOpts)));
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
    case "tag40":
    case "bytes40":
      return coerceFixedBytesArg(value, 40, t, opts);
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
    const inner = normalizeAbiType(t.slice(0, -2));
    if (inner === "string" || inner === "bytes" || inner.endsWith("[]")) {
      throw new Error(`Unsupported FIP-4 dynamic array element type: ${rawType}`);
    }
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
    case "tag40":
      return { value: encodeTag40Base36(need(40)), nextOffset: offset + 40 };
    case "bytes40":
      return { value: "0x" + bytesToHex(need(40)), nextOffset: offset + 40 };
    case "address":
      return { value: encodeFortAddress(need(32)), nextOffset: offset + 32 };
    case "tag32":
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

function normalizeSelectorHex(sel: string): string {
  const b = hexToBytes(sel);
  if (b.length !== 4) {
    throw new Error(`Invalid ABI selector: ${sel}`);
  }
  return bytesToHex(b);
}

function canonicalEntrySignature(e: Fip4AbiEntry): string | null {
  if (e.signature) {
    try {
      return canonicalizeFip4Signature(e.signature);
    } catch {
      return null;
    }
  }
  const name = e.name || (e.kind === "constructor" ? "init" : "");
  if (!ABI_IDENT_RE.test(name)) return null;
  try {
    const types = (e.inputs ?? []).map((p) => canonicalizeFip4Type(p.type));
    return `${name}(${types.join(",")})`;
  } catch {
    return null;
  }
}

function assertCallableAbiEntry(entry: Fip4AbiEntry): void {
  if (entry.kind === "event" || entry.kind === "error") {
    throw new Error(
      `ABI entry '${entry.signature ?? entry.name}' has non-callable kind '${entry.kind}'`
    );
  }
  if (entry.kind !== "constructor" && !ABI_IDENT_RE.test(entry.name)) {
    throw new Error(`Invalid FIP-4 ABI method name: '${entry.name}'`);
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
  if (!matched && needle.includes("(")) {
    const canonicalNeedle = canonicalizeFip4Signature(needle);
    matched = entries.find((e) => canonicalEntrySignature(e) === canonicalNeedle);
  }
  if (!matched) {
    const byName = entries.filter(
      (e) => e.name === needle || (needle === "init" && e.kind === "constructor")
    );
    const callableByName = byName.filter((e) => e.kind !== "event" && e.kind !== "error");
    const pool = callableByName.length > 0 ? callableByName : byName;
    if (pool.length === 1) {
      matched = pool[0];
    } else if (pool.length > 1 && argCount !== undefined) {
      const byCount = pool.filter((e) => (e.inputs?.length ?? 0) === argCount);
      if (byCount.length === 1) {
        matched = byCount[0];
      } else if (byCount.length > 1) {
        throw new Error(
          `Ambiguous overloaded ABI method '${methodNameOrSig}' with ${argCount} argument(s); pass full canonical signature`
        );
      }
    }
  }
  if (!matched) {
    throw new Error(`ABI method not found: ${methodNameOrSig}`);
  }
  assertCallableAbiEntry(matched);

  const matchedCanonicalSig = canonicalEntrySignature(matched);
  let matchedSelectorHex: string | null = null;
  if (matched.kind !== "constructor" && matched.name !== "init" && matchedCanonicalSig) {
    matchedSelectorHex = bytesToHex(fip4Selector(matchedCanonicalSig));
  }
  const sameNameCallables = entries.filter(
    (e) => e.kind !== "event" && e.kind !== "error" && e.name === matched!.name
  );

  // Overload-safe circuit matching (`Grok SDK-001`):
  // - If a circuit declares `selector` or `signature`, match ONLY on exact canonical equality
  //   (NEVER fall back to `function_name` when `selector`/`signature` disagrees!).
  // - If a legacy circuit entry omits BOTH `selector` and `signature`, NEVER treat an explicit
  //   `kind: "function"` entry (or any overloaded method) as shielded.
  const isShieldedCircuit = circuits.some((c) => {
    if (c.selector !== undefined) {
      if (!matchedSelectorHex) return false;
      try {
        return normalizeSelectorHex(c.selector) === matchedSelectorHex;
      } catch {
        return false;
      }
    }
    if (c.signature !== undefined) {
      if (!matchedCanonicalSig) return false;
      try {
        return canonicalizeFip4Signature(c.signature) === matchedCanonicalSig;
      } catch {
        return false;
      }
    }
    return (
      c.function_name === matched!.name &&
      matched!.kind !== "function" &&
      sameNameCallables.length === 1
    );
  });
  return { entry: matched, isShieldedCircuit };
}

export interface EncodeCallOptions {
  /** Explicitly opt into FIP-114 Level 2 4-byte `u32 LE` framing for a trailing `bytes` proof parameter. */
  isShielded?: boolean;
  /** Optional chain ID + contract address to strictly verify `tag40` (and `tag40[]`) checksums while encoding. */
  chainId?: bigint | number;
  contractAddress?: string | Uint8Array;
}

/**
 * Generic FIP-4 calldata encoder for any `forc` JSON ABI (`Grok SDK-001`, `SDK-011`).
 * - Canonicalizes parameter types per FIP-4 (`uint64 -> u64`, `address -> address`, `tag40 -> tag40`, `bytes40 -> bytes40`, etc.).
 * - Always recomputes the 4-byte SHA3-256 selector from the canonical signature and THROWS
 *   if an ABI-supplied `selector` or `signature` disagrees (prevents ABI selector spoofing!).
 * - Applies 4-byte `u32 LE` framing to trailing `bytes` proof parameters ONLY on verified
 *   shielded functions (`kind === "shielded_function"`, declared in `abi.circuits`, or `opts.isShielded`).
 */
export function encodeCall(
  abi: Fip4ContractAbi | readonly Fip4AbiEntry[],
  methodNameOrSignature: string,
  args: readonly unknown[] = [],
  opts?: EncodeCallOptions
): Uint8Array {
  const { entry, isShieldedCircuit } = resolveAbiEntry(abi, methodNameOrSignature, args.length);
  const inputs = entry.inputs ?? [];
  if (args.length !== inputs.length) {
    throw new Error(
      `Method ${entry.signature ?? entry.name} expects ${inputs.length} argument(s), got ${args.length}`
    );
  }
  const canonicalTypes = inputs.map((p) => canonicalizeFip4Type(p.type));
  const isConstructorEntry = entry.kind === "constructor";
  const isInitName = entry.name === "init";
  let selector: Uint8Array;
  if (isConstructorEntry || isInitName) {
    if (isConstructorEntry && entry.name && entry.name !== "init" && entry.name !== "constructor") {
      throw new Error(
        `ABI constructor entry has non-init method name '${entry.name}' (refusing to force 0x00000000 selector)`
      );
    }
    if (entry.signature) {
      const canonicalDecl = canonicalizeFip4Signature(entry.signature);
      const expectedName = entry.name === "constructor" ? "constructor" : "init";
      const expectedDecl = `${expectedName}(${canonicalTypes.join(",")})`;
      const expectedInitDecl = `init(${canonicalTypes.join(",")})`;
      if (canonicalDecl !== expectedDecl && canonicalDecl !== expectedInitDecl) {
        throw new Error(
          `ABI constructor signature mismatch: declared '${entry.signature}', canonical '${expectedInitDecl}'`
        );
      }
    }
    selector = INIT_SELECTOR.slice();
    if (entry.selector) {
      const selBytes = hexToBytes(entry.selector);
      if (selBytes.length !== 4) throw new Error(`Invalid ABI selector: ${entry.selector}`);
      if (bytesToHex(selBytes) !== bytesToHex(INIT_SELECTOR)) {
        throw new Error(
          `ABI constructor selector mismatch: declared ${entry.selector}, expected 0x00000000`
        );
      }
    }
  } else {
    const canonicalSig = `${entry.name}(${canonicalTypes.join(",")})`;
    if (entry.signature) {
      const canonicalDecl = canonicalizeFip4Signature(entry.signature);
      if (canonicalDecl !== canonicalSig) {
        throw new Error(
          `ABI signature mismatch for '${entry.name}': declared '${entry.signature}' (canonical '${canonicalDecl}') != inputs '${canonicalSig}'`
        );
      }
    }
    const recomputed = fip4Selector(canonicalSig);
    if (entry.selector) {
      const selBytes = hexToBytes(entry.selector);
      if (selBytes.length !== 4) throw new Error(`Invalid ABI selector: ${entry.selector}`);
      if (bytesToHex(selBytes) !== bytesToHex(recomputed)) {
        throw new Error(
          `ABI selector mismatch for '${canonicalSig}': declared ${entry.selector}, recomputed 0x${bytesToHex(recomputed)}`
        );
      }
    }
    selector = recomputed;
  }

  const isShielded =
    entry.kind === "shielded_function" || isShieldedCircuit || opts?.isShielded === true;

  const encodedArgs = inputs.map((param, idx) => {
    const isTrailingZkProof =
      idx === inputs.length - 1 &&
      normalizeAbiType(param.type) === "bytes" &&
      isShielded;
    return encodeAbiParam(param.type, args[idx], {
      isZkProof: isTrailingZkProof,
      chainId: opts?.chainId,
      contractAddress: opts?.contractAddress,
    });
  });
  return concatBytes(selector, ...encodedArgs);
}

/**
 * Generic FIP-4 return-value decoder for any `forc` JSON ABI (`Grok SDK-001`, `SDK-011`).
 * Strictly verifies exact byte consumption (rejects trailing garbage bytes).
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
  if (outputs.length === 0) {
    if (bytes.length !== 0) {
      throw new Error(
        `Unexpected trailing bytes in void FIP-4 return data for ${entry.signature ?? entry.name}: got ${bytes.length} byte(s)`
      );
    }
    return undefined as T;
  }
  if (outputs.length === 1) {
    const dec = decodeAbiParam(outputs[0].type, bytes, 0);
    if (dec.nextOffset !== bytes.length) {
      throw new Error(
        `Unexpected trailing bytes in FIP-4 return data for ${entry.signature ?? entry.name}: consumed ${dec.nextOffset} of ${bytes.length} byte(s)`
      );
    }
    return dec.value as T;
  }
  const tuple: unknown[] = [];
  let offset = 0;
  for (const out of outputs) {
    const dec = decodeAbiParam(out.type, bytes, offset);
    tuple.push(dec.value);
    offset = dec.nextOffset;
  }
  if (offset !== bytes.length) {
    throw new Error(
      `Unexpected trailing bytes in FIP-4 return data for ${entry.signature ?? entry.name}: consumed ${offset} of ${bytes.length} byte(s)`
    );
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
