import { sha256 } from "@noble/hashes/sha2";
import { bytesToHex, concatBytes, sha3256 } from "./crypto.js";

const te = new TextEncoder();
const leafDomain = te.encode("fort:fip113:lf:");
const nodeDomain = te.encode("fort:fip113:nd1:");
const sectorBytes = 2 ** 35;

export interface ArchivePiece {
  segment: Uint8Array;
  shard: number;
  /** Offset in padded sector bytes. */
  offset: number;
  usefulLen: number;
  root: Uint8Array;
  bytes: Uint8Array;
}

function parent(left: Uint8Array, right: Uint8Array): Uint8Array {
  const hash = sha256(concatBytes(left, right));
  hash[31] &= 63;
  return hash;
}

export function archiveShardRoot(bytes: Uint8Array): Uint8Array {
  if (!bytes.length) throw new RangeError("empty shard");
  let level: Uint8Array[] = [];
  for (let i = 0; i < bytes.length; i += 4096)
    level.push(sha3256(concatBytes(leafDomain, bytes.subarray(i, i + 4096))));
  while (level.length > 1) {
    const next: Uint8Array[] = [];
    for (let i = 0; i < level.length; i += 2)
      next.push(sha3256(concatBytes(nodeDomain, level[i], level[i+1] ?? level[i])));
    level = next;
  }
  return level[0];
}

/** Compute the FIP-106 data input from previously authenticated FIP-108
 * assignments. This checks bytes and packing only. No registry mutation. */
export function archiveCommD(pieces: readonly ArchivePiece[]): Uint8Array {
  if (!pieces.length) throw new RangeError("empty archive assignment");
  const seen = new Set<string>();
  const zeros: Uint8Array[] = [new Uint8Array(32)];
  for (let i = 0; i < 30; i++) zeros.push(parent(zeros[i], zeros[i]));
  const stack: (Uint8Array | undefined)[] = [];
  let next = 0;
  function append(level: number, hash: Uint8Array) {
    next += 2 ** level;
    while (stack[level]) {
      hash = parent(stack[level]!, hash);
      stack[level++] = undefined;
    }
    stack[level] = hash;
  }
  function pad(target: number) {
    while (next < target) {
      let level = 0;
      while (next % (2 ** (level+1)) === 0 && next + 2 ** (level+1) <= target) level++;
      append(level, zeros[level]);
    }
  }
  for (const p of pieces) {
    const key = bytesToHex(p.segment) + "/" + p.shard;
    if (p.segment.length !== 32 || !Number.isInteger(p.shard) || p.shard < 0 ||
        p.shard >= 10 || seen.has(key)) throw new RangeError("invalid or duplicate placement");
    seen.add(key);
    if (!Number.isSafeInteger(p.offset) || p.offset % 128 || p.offset < next * 32 ||
        p.usefulLen !== p.bytes.length || !p.usefulLen ||
        p.offset + Math.ceil(p.usefulLen / 127) * 128 > sectorBytes)
      throw new RangeError("invalid archive range");
    if (bytesToHex(archiveShardRoot(p.bytes)) !== bytesToHex(p.root))
      throw new RangeError("wrong archive root");
    pad(p.offset / 32);
    for (let i = 0; i < p.bytes.length; i += 127) {
      // Independent, little-endian bit accumulator. Split after every 254 bits.
      let bits = 0n;
      for (let j = Math.min(i+127, p.bytes.length) - 1; j >= i; j--)
        bits = (bits << 8n) | BigInt(p.bytes[j]);
      for (let n = 0; n < 4; n++) {
        const leaf = new Uint8Array(32);
        for (let k = 0; k < 32; k++) leaf[k] = Number((bits >> BigInt(8*k)) & 255n);
        leaf[31] &= 63;
        bits >>= 254n;
        append(0, leaf);
      }
    }
  }
  pad(2 ** 30);
  return stack[30]!;
}
