import test from "node:test";
import assert from "node:assert/strict";
import { deriveFip107Window, type Fip106SectorRecord } from "../src/porep.js";
import { bytesToHex } from "../src/crypto.js";

test("FIP-107 Appendix A checks ordered regions and eligibility", () => {
  const rep = (b: number) => new Uint8Array(32).fill(b);
  const r: Fip106SectorRecord = {
    chainId: 4080n,
    sectorNumber: 42n,
    regEpoch: 7n,
    precommitHeight: 100n,
    minChallengeDelay: 3n,
    proveWindow: 2n,
    kind: 1,
    genesisHash: rep(0x22),
    profile: rep(0x33),
    regAnchor: rep(0x44),
    regBeacon: rep(0x55),
    assignmentId: rep(0x66),
    replacesPcId: rep(0),
    providerPubkey: new Uint8Array(1952).fill(0x11),
    commD: rep(7),
    commC: rep(8),
    commR: rep(9),
  };
  const derive = (e: bigint, c: number) => deriveFip107Window(r, e, c, rep(0xbb), rep(0xcc));
  const w = derive(8n, 3)!;
  assert.equal(w.header.length, 149);
  assert.equal(bytesToHex(w.seed), "f6f9f1fadb55cf66673ea6e5b3a4e050109b28b801ed22f5faca23e0b8dcb098");
  assert.deepEqual(w.header.slice(117), w.seed);
  assert.deepEqual(w.indices, [
    7261418, 2336625, 1520677, 810623, 705761, 3501661, 5463533, 6875049,
    7955141, 679128, 627655, 4214737, 6964512, 3429176, 3181263, 462824,
    3454900, 7763384, 8111059, 4598724, 6581491, 4001751, 4873356, 7941594,
    2483245, 5554050, 5196974, 8950, 623057, 3202080, 4731007, 7032353,
  ]);
  assert.throws(() => derive(7n, 3));
  assert.throws(() => derive(8n, 60));
  assert.throws(() => derive(1n << 64n, 3));
  assert.throws(() => deriveFip107Window(r, 8n, 3, rep(0).slice(1), rep(0)));
  assert.notDeepEqual(derive(8n, 2)!.seed, w.seed);
  r.sectorNumber++;
  assert.notDeepEqual(derive(8n, 3)!.seed, w.seed);
});
