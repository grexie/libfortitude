import test from "node:test";
import assert from "node:assert/strict";
import {
  bytesToHex,
  CUSTODY_SEALED_ENVELOPE_BYTES,
  decodeAbiParam,
  decodeCustodySealedEnvelope,
  decodeResult,
  encodeAbiParam,
  encodeCall,
  encodeCustodySealedEnvelope,
  encodeFip4Bytes,
  encodeFip4ZkProof,
  encodeShieldedAddressV2,
  encodeShieldedAddressV3,
  fip4Selector,
  formatUnits,
  FortitudeRpcClient,
  initFortZk,
  parseUnits,
  tryOpenShieldedNote,
  u8le,
  u16le,
  u32le,
  u64le,
  u128le,
  u256le,
  WebAuthnPrfWallet,
} from "../src/index.js";

test("v0.8.4 generic FIP-4 encodeCall & decodeResult cover primitives, arrays, tuples, init, and u32-framed zkProof", () => {
  const sampleAbi = {
    compiler: "forc 0.8.4",
    contract: "SampleVault",
    entries: [
      {
        kind: "constructor",
        name: "init",
        signature: "init(string,u8,u16,u64)",
        selector: "0x00000000",
        inputs: [
          { name: "name", type: "string" },
          { name: "decimals", type: "u8" },
          { name: "feeBps", type: "u16" },
          { name: "chainId", type: "u64" },
        ],
        outputs: [],
      },
      {
        kind: "function",
        name: "quote",
        signature: "quote(uint256,bool)",
        inputs: [
          { name: "amountIn", type: "uint256" },
          { name: "exactIn", type: "bool" },
        ],
        outputs: [
          { name: "amountOut", type: "uint256" },
          { name: "feePaid", type: "uint128" },
        ],
      },
      {
        kind: "shielded_function",
        name: "shieldedSwap",
        signature: "shieldedSwap(tag32,uint128,bytes)",
        inputs: [
          { name: "asset", type: "tag32" },
          { name: "amount", type: "uint128" },
          { name: "zkProof", type: "bytes" },
        ],
        outputs: [{ name: "ok", type: "bool" }],
      },
      {
        kind: "function",
        name: "batchFlags",
        signature: "batchFlags(bool[])",
        inputs: [{ name: "flags", type: "bool[]" }],
        outputs: [{ name: "out", type: "u32[]" }],
      },
    ],
  };

  // Constructor uses reserved 0x00000000 selector
  const initCd = encodeCall(sampleAbi, "init", ["Vault", 18, 30, 4314n]);
  assert.equal(bytesToHex(initCd.slice(0, 4)), "00000000");
  // u16("Vault")=5 + "Vault"(5) + u8(18) + u16(30) + u64(4314) = 4 + 7 + 1 + 2 + 8 = 22 bytes
  assert.equal(initCd.length, 22);
  assert.equal(initCd[11], 18);
  assert.deepEqual(initCd.slice(12, 14), u16le(30));
  assert.deepEqual(initCd.slice(14, 22), u64le(4314n));

  // Regular call + multi-return tuple decode
  const quoteCd = encodeCall(sampleAbi, "quote", [1000n, true]);
  assert.deepEqual(quoteCd.slice(0, 4), fip4Selector("quote(uint256,bool)"));
  assert.deepEqual(quoteCd.slice(4, 36), u256le(1000n));
  assert.equal(quoteCd[36], 1);

  const rawTuple = new Uint8Array(48);
  rawTuple.set(u256le(997n), 0);
  rawTuple.set(u128le(3n), 32);
  const [outAmt, feeAmt] = decodeResult<[bigint, bigint]>(sampleAbi, "quote", rawTuple);
  assert.equal(outAmt, 997n);
  assert.equal(feeAmt, 3n);

  // FIP-114 Level 2 trailing zkProof uses 4-byte u32 LE length framing (supports >64 KiB proofs!)
  const bigProof = new Uint8Array(70_000).fill(0x5a);
  const assetTag = new Uint8Array(32).fill(0x11);
  const swapCd = encodeCall(sampleAbi, "shieldedSwap", [assetTag, 500n, bigProof]);
  // 4 (sel) + 32 (tag32) + 16 (u128) + 4 (u32 len!) + 70_000
  assert.equal(swapCd.length, 4 + 32 + 16 + 4 + 70_000);
  assert.deepEqual(swapCd.slice(52, 56), u32le(70_000));
  assert.deepEqual(encodeFip4ZkProof(bigProof).slice(0, 4), u32le(70_000));
  assert.deepEqual(encodeFip4Bytes(new Uint8Array([1, 2, 3])), new Uint8Array([3, 0, 1, 2, 3]));
  assert.equal(decodeResult<boolean>(sampleAbi, "shieldedSwap", new Uint8Array([1])), true);

  // Dynamic array round-trip
  const flagsCd = encodeCall(sampleAbi, "batchFlags", [[true, false, true]]);
  assert.deepEqual(flagsCd.slice(4), new Uint8Array([3, 0, 1, 0, 1]));
  const rawU32Arr = new Uint8Array([2, 0, 7, 0, 0, 0, 42, 0, 0, 0]);
  assert.deepEqual(decodeResult<number[]>(sampleAbi, "batchFlags", rawU32Arr), [7, 42]);

  // Primitive u8/u16 helpers
  assert.deepEqual(u8le(255), new Uint8Array([255]));
  assert.equal(decodeAbiParam("u16", encodeAbiParam("u16", 65000)).value, 65000);
});

test("v0.8.4 formatUnits defaults to grouping: false (round-trips with parseUnits) and accepts partial decimals", () => {
  const big = 1_234_500_000_000_000_000_000n; // 1234.5 * 1e18
  assert.equal(formatUnits(big, 18), "1234.5");
  assert.equal(formatUnits(big, 18, { grouping: true }), "1,234.5");
  assert.equal(parseUnits(formatUnits(big, 18), 18), big);

  // Common partial forms `.5` and `5.` accepted
  assert.equal(parseUnits(".5", 18), 500_000_000_000_000_000n);
  assert.equal(parseUnits("5.", 18), 5_000_000_000_000_000_000n);
  assert.equal(parseUnits("+1.25", 18), 1_250_000_000_000_000_000n);

  // Commas still rejected by default ([P1-09]), allowed only when opt-in allowGrouping: true & valid US grouping
  assert.throws(() => parseUnits("1,5", 18), /Commas are not allowed/);
  assert.throws(() => parseUnits("1,234.5", 18), /Commas are not allowed/);
  assert.equal(parseUnits("1,234.5", 18, { allowGrouping: true }), big);
  assert.throws(() => parseUnits("1,5", 18, { allowGrouping: true }), /Commas are not allowed/);
});

test("v0.8.4 submitTx retries idempotently on stale keep-alive UND_ERR_SOCKET reset", async () => {
  const origFetch = globalThis.fetch;
  let calls = 0;
  let sawCloseHeaderOnRetry = false;
  try {
    globalThis.fetch = (async (_url: unknown, init?: RequestInit) => {
      calls++;
      const headers = (init?.headers ?? {}) as Record<string, string>;
      if (calls === 1) {
        const err = new TypeError("fetch failed") as TypeError & { cause?: unknown };
        err.cause = Object.assign(new Error("other side closed"), { code: "UND_ERR_SOCKET" });
        throw err;
      }
      if (headers["connection"] === "close") {
        sawCloseHeaderOnRetry = true;
      }
      return new Response(JSON.stringify({ tx_hash: "ab".repeat(32) }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }) as typeof fetch;

    const client = new FortitudeRpcClient("http://127.0.0.1:8545", { retry503DelayMs: 5 });
    const res = await client.submitTx({} as never);
    assert.equal(calls, 2);
    assert.equal(sawCloseHeaderOnRetry, true);
    assert.equal(res.tx_hash, "ab".repeat(32));
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("v0.8.10 encodeCustodySealedEnvelope packs canonical 1813-byte FIP-115+FIP-118 ML-KEM-1024 layout and round-trips to spendable note", async () => {
  await initFortZk();
  const prfSeed = new Uint8Array(32).fill(0x42);
  const wallet = WebAuthnPrfWallet.fromMasterSecret(prfSeed);
  const forts3 = encodeShieldedAddressV3(wallet.shieldedPaymentAddress);
  const amount = 2_500_000_000_000_000_000n; // 2.5 FORT
  const memo = new TextEncoder().encode("wfort-unwrap");

  const encoded = encodeCustodySealedEnvelope(forts3, amount, memo);
  assert.equal(encoded.envelope.length, CUSTODY_SEALED_ENVELOPE_BYTES);
  assert.equal(encoded.envelope.length, 1813);
  assert.equal(encoded.envelopeHex.length, 1813 * 2);

  const unpacked = decodeCustodySealedEnvelope(encoded.envelope);
  assert.deepEqual(unpacked.stealthPkHash, encoded.note.stealth_pk_hash);
  assert.deepEqual(unpacked.blinding, encoded.note.blinding);
  assert.equal(unpacked.kemAlg, 2);
  assert.equal(unpacked.kemCiphertext.length, 1568);
  assert.equal(unpacked.ephemeralTag.length, 4);
  assert.equal(unpacked.mac.length, 32);
  assert.equal(unpacked.ciphertext.length, 144);

  // Verify the recipient wallet can trial-decrypt and open the note with exact commitment & value
  const opened = tryOpenShieldedNote(wallet, encoded.noteCommitment, unpacked.encrypted);
  assert.ok(opened, "recipient wallet must open FIP-115+FIP-118 custody sealed envelope");
  assert.equal(opened.value, amount);
  assert.deepEqual(opened.commitment, encoded.noteCommitment);
  assert.equal(new TextDecoder().decode(opened.memo.slice(0, memo.length)), "wfort-unwrap");

  // Reject wrong lengths or zero amount
  assert.throws(() => encodeCustodySealedEnvelope(forts3, 0n), /out of range|1\.\.=2\^128-1/);
  assert.throws(() => decodeCustodySealedEnvelope(new Uint8Array(100)), /expected 1813 bytes/);
});
