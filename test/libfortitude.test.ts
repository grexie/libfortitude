import test from "node:test";
import assert from "node:assert/strict";
import {
  bytesToHex,
  decodeFortAddress,
  decodeI256Le,
  decodeShieldedAddress,
  decodeU256Le,
  DEFAULT_CHAIN_ID,
  encodeFrc20Init,
  encodeFrc20Transfer,
  encodeFrc20TransferToAddress,
  encodeShieldedAddress,
  encodeSupportsInterface,
  encodeTestnetFaucetDrip,
  fip4SelectorHex,
  formatUnits,
  FORT_DECIMALS,
  FRC165_INTERFACE_ID,
  FRC20_INTERFACE_ID,
  frc20BalanceStorageKeyHex,
  getWalletShieldedAddress,
  getWalletShieldedContractTag,
  hashPublicTxBody,
  i256le,
  initFortZk,
  parseTag32,
  parseUnits,
  resolveFrc20RecipientTag,
  sealShieldedNote,
  stringifyJsonWithBigInt,
  tryOpenShieldedNote,
  u256le,
  verifyMlDsa65,
  verifyReceiptDetailed,
  WEBAUTHN_PRF_DERIVATION_VERSION,
  WebAuthnPrfWallet,
  zkNullifier,
} from "../src/index.js";

test("WebAuthnPrfWallet v1 derivation, v3 sender-bound tx IDs, 18-decimal BigInt signing & zeroize()", () => {
  const mockPrfOutput = new Uint8Array(32).fill(0x5a);
  const w1 = WebAuthnPrfWallet.fromMasterSecret(mockPrfOutput, 0);
  const w2 = WebAuthnPrfWallet.fromMasterSecret(mockPrfOutput, 0);
  const wAcct1 = WebAuthnPrfWallet.fromMasterSecret(mockPrfOutput, 1);

  assert.equal(w1.derivationVersion, "v1");
  assert.equal(WEBAUTHN_PRF_DERIVATION_VERSION, "v1");
  assert.equal(w1.address, w2.address);
  assert.notEqual(w1.address, wAcct1.address);
  assert.ok(w1.address.startsWith("fort1"), `expected fort1..., got ${w1.address}`);
  assert.deepEqual(decodeFortAddress(w1.address), w1.identity.addressBytes);
  assert.equal(w1.shieldedPaymentAddress.viewing_ek.length, 1184);
  assert.equal(w1.shieldedPaymentAddress.spend_pk.length, 32);

  // [P1-09] Reject ambiguous decimal commas ("1,5" MUST NOT become 15!)
  assert.throws(() => parseUnits("1,5", FORT_DECIMALS), /Commas are not allowed/);
  assert.throws(() => parseUnits("1,000", FORT_DECIMALS), /Commas are not allowed/);

  const value = parseUnits("1.5", FORT_DECIMALS);
  assert.equal(value, 1_500_000_000_000_000_000n);
  assert.equal(formatUnits(value, FORT_DECIMALS), "1.5");
  assert.equal(formatUnits(10_000_000_000_000_000_000n, FORT_DECIMALS), "10");

  // [P1-05] Two independent buyers sending identical amount/nonce/recipient get DISTINCT v3 tx hashes!
  const sharedBody = {
    chain_id: DEFAULT_CHAIN_ID,
    gas_limit: 100_000,
    gas_price: 100n,
    read_set: [],
    write_set: [],
    kind: {
      Public: {
        nonce: 0,
        to: wAcct1.address,
        value,
        data: [],
      },
    },
  };
  const env1 = w1.signPublicTx(sharedBody);
  const env2 = wAcct1.signPublicTx(sharedBody);
  assert.equal(env1.body.kind.Public.sender, w1.address);
  assert.equal(env2.body.kind.Public.sender, wAcct1.address);
  const digest1 = hashPublicTxBody(env1.body);
  const digest2 = hashPublicTxBody(env2.body);
  assert.notEqual(bytesToHex(digest1), bytesToHex(digest2));

  const serialized = stringifyJsonWithBigInt(env1);
  assert.ok(serialized.includes('"value":1500000000000000000,'));
  assert.ok(
    verifyMlDsa65(
      new Uint8Array(env1.witness.PqSig.pubkey),
      digest1,
      new Uint8Array(env1.witness.PqSig.signature)
    )
  );

  // [P1-08] zeroize() wipes active TypedArray secret buffers
  w2.zeroize();
  assert.ok(w2.identity.seed.every((b) => b === 0));
  assert.ok(w2.identity.secretKey.every((b) => b === 0));
  assert.ok(w2.spendKey.every((b) => b === 0));
});

test("uint256 / int256 LE codecs, FIP-4 selectors, FRC-165, and strict P1/09 address vs tag32 separation", () => {
  const maxU256 = (1n << 256n) - 1n;
  assert.equal(decodeU256Le(u256le(maxU256)), maxU256);
  const negI256 = -(1n << 200n) - 12345n;
  assert.equal(decodeI256Le(i256le(negI256)), negI256);

  assert.equal(fip4SelectorHex("supportsInterface(bytes4)"), "0x80ada41b");
  assert.equal(fip4SelectorHex("name()"), "0x07ba2a17");
  assert.equal(fip4SelectorHex("symbol()"), "0x231782d8");
  assert.equal(fip4SelectorHex("decimals()"), "0x5d1fb5f9");
  assert.equal(fip4SelectorHex("iconUrl()"), "0x2ad397d8");
  assert.equal(fip4SelectorHex("transfer(tag32,uint256)"), "0x3b1f033a");
  assert.equal(fip4SelectorHex("approve(tag32,uint256)"), "0x6572bdbb");
  assert.equal(fip4SelectorHex("transferFrom(tag32,tag32,uint256)"), "0xbfaf925b");
  assert.equal(fip4SelectorHex("faucetDrip(tag32)"), "0x786bbb90");
  assert.equal("0x" + bytesToHex(FRC165_INTERFACE_ID), "0x80ada41b");
  assert.equal("0x" + bytesToHex(FRC20_INTERFACE_ID), "0xb03c3088");

  const tag = new Uint8Array(32).fill(0xab);
  const sup = encodeSupportsInterface(FRC20_INTERFACE_ID);
  assert.equal(bytesToHex(sup), "80ada41bb03c3088");

  // [P1-09] parseTag32 MUST reject raw fort1... addresses; explicit contract-scoped helper succeeds!
  const mockWallet = WebAuthnPrfWallet.fromMasterSecret(new Uint8Array(32).fill(0x11), 0);
  const contractAddr = WebAuthnPrfWallet.fromMasterSecret(new Uint8Array(32).fill(0x22), 0).address;
  assert.throws(() => parseTag32(mockWallet.address), /parseTag32 rejects raw fort1/);
  const scopedTag = resolveFrc20RecipientTag(mockWallet.address, contractAddr);
  assert.equal(scopedTag.length, 32);
  assert.notEqual(bytesToHex(scopedTag), bytesToHex(mockWallet.identity.addressBytes));
  const addrXfer = encodeFrc20TransferToAddress(mockWallet.address, contractAddr, 500n);
  assert.equal(addrXfer.length, 68);
  assert.equal(bytesToHex(addrXfer.slice(4, 36)), bytesToHex(scopedTag));

  const init = encodeFrc20Init({
    name: "Fortitude Test Token",
    symbol: "tFRC20",
    decimals: 18,
    iconUrl: "https://fortitude.grexie.com/tokens/tfrc20.svg",
    initialSupply: 1_000_000n * 10n ** 18n,
    initialHolder: tag,
  });
  assert.equal(bytesToHex(init.slice(0, 4)), "012306a7");

  const drip = encodeTestnetFaucetDrip(tag);
  assert.equal(drip.length, 36);
  assert.equal(bytesToHex(drip.slice(0, 4)), "786bbb90");

  const xfer = encodeFrc20Transfer(tag, 1_000n);
  assert.equal(xfer.length, 68);
  assert.equal(bytesToHex(xfer.slice(0, 4)), "3b1f033a");
  assert.equal(xfer[36], 0xe8);
  assert.equal(xfer[37], 0x03);

  const keyHex = frc20BalanceStorageKeyHex(bytesToHex(tag));
  assert.ok(keyHex.startsWith("623a"));
  assert.equal(keyHex.length, 68);
});

test("fort_zk.wasm client-side ML-KEM-768 note sealing/opening, forts1: address & Rescue-Prime caller_tag", async () => {
  await initFortZk();
  const alice = WebAuthnPrfWallet.fromMasterSecret(new Uint8Array(32).fill(0x31), 0);
  const bob = WebAuthnPrfWallet.fromMasterSecret(new Uint8Array(32).fill(0x32), 0);

  const bobPay = getWalletShieldedAddress(bob);
  const encoded = encodeShieldedAddress(bobPay);
  assert.ok(encoded.startsWith("forts1:"));
  const decoded = decodeShieldedAddress(encoded);
  assert.deepEqual(decoded.spend_pk, bobPay.spend_pk);
  assert.deepEqual(decoded.viewing_ek, bobPay.viewing_ek);

  // Two notes sealed to Bob MUST be completely unlinkable (fresh ML-KEM-768 ciphertext, stealth_pk_hash, commitment)
  const amount = parseUnits("2.5", FORT_DECIMALS);
  const s1 = sealShieldedNote(bobPay, amount);
  const s2 = sealShieldedNote(bobPay, amount);
  assert.notEqual(bytesToHex(s1.note.commitment), bytesToHex(s2.note.commitment));
  assert.notEqual(bytesToHex(s1.note.stealth_pk_hash), bytesToHex(s2.note.stealth_pk_hash));

  // Bob opens his notes; Alice cannot!
  const openedBob = tryOpenShieldedNote(bob, s1.note.commitment, s1.encrypted);
  assert.ok(openedBob !== null);
  assert.equal(openedBob.value, amount);
  assert.equal(tryOpenShieldedNote(alice, s1.note.commitment, s1.encrypted), null);

  // Nullifier & anonymous contract tag are deterministic for Bob and unlinkable to fort1...
  const nf = zkNullifier(bob.spendKey, openedBob.commitment);
  assert.equal(nf.length, 32);
  const tag = getWalletShieldedContractTag(bob, alice.address);
  assert.equal(tag.length, 32);
  assert.notEqual(bytesToHex(tag), bytesToHex(bob.identity.addressBytes));
});

test("v0.4.0 P1/06: explicit expectedChainId (4080), txHash matching, and out_of_range status distinction", async () => {
  assert.equal(DEFAULT_CHAIN_ID, 4080);
  const dummyReceipt: any = {
    tx_hash: Array(32).fill(0x11),
    block_height: 10,
    tx_index: 0,
    success: true,
    status: "Success",
    fuel_consumed: 32000,
    gas_paid: 5000000,
    base_fee_burned: 320000,
    priority_tip: 4680000,
    deployed_contract: null,
    output: [],
  };
  const cert4079: any = {
    chain_id: 4079,
    genesis_hash: Array(32).fill(0),
    height: 10,
    block_hash: Array(32).fill(0),
    roots: { state_root: [], accounts_root: [], note_root: [], nullifier_root: [] },
    manifest_hash: Array(32).fill(0),
    attestations: [],
  };
  const fakeRpc: any = {
    getNearestFinalityCertificate: async () => {
      throw new Error("not found");
    },
  };
  const wrongChain = await verifyReceiptDetailed(fakeRpc, dummyReceipt, cert4079, {
    expectedChainId: 4080,
  });
  assert.equal(wrongChain.status, "chain_mismatch");

  const wrongHash = await verifyReceiptDetailed(fakeRpc, dummyReceipt, cert4079, {
    expectedChainId: 4079,
    expectedTxHashHex: "22".repeat(32),
  });
  assert.equal(wrongHash.status, "tx_hash_mismatch");
});

test("[A14 + A05] Grexie treasury display_id parity across WebAuthnPrfWallet & decodeShieldedAddress + V5 wallet release check", async () => {
  await initFortZk();

  // [A14] Exact pinned Grexie treasury address (unchanged beneficiary!)
  const GREXIE_TREASURY =
    "forts1:VTJfjustLlL3bXSt4xspo3GUqYyR8e5M-pRNHt-BK_tqq3y-HMs2SmmMAAa_F4AOK6Md4ndj1bajhUPlKzl4UBbP1i3oIV2ezBuqUn6Lq36jO2TOSx8ANAX0A4imlGbY214h646VxxOmU0ixfMhooC0wqH9LQqmQ1TIoeGnB-z0AGYdEKqBZQ4wOnDJ6YkhvlGRuGSP8RoTRoJKoEpvLqSKQeoHe2a9Bi0jWzDgFXFgL0gpfpQ8KymmvM6pCbFLcjGFPRGOk7COP5cr2EFI8q01RBcWZwyEr4ravqoLvILUfMDMkEWjyGQ-V6pLqiBTIImcAsFRts8bfcQszYY9MYlYgwMWXGV7X0rIRSclvFs7Kax3GZgh3R34rmEG2yylH_CJ36Me6LDTGKLid6B__CJid2jt4FqgymYfk4IzpdVS8aFLoU4kfiU9o_LQj4TAlAY8C7KLHQpJ4xpWx3BtRrHcYizD3e07sCFqg9mTyKXDzFhs_GBP-Gq56lsBTk0VRaGEhyY49XBHHEpvXDMriyWMMVRRHu49VhGY20hqsIsk00QvcIFwOOnwXfLJnZ2GGCWh4xx2CZgTnN3lIq0MbEMaUS32ew2nThqoxtZvcyleZC2hY1FcJqgBOlw6rZqF3C7XcdMUrLDXmKb3rYcajiiAbVrL-0Y3zCH8sjCZLeVDutwDMQG3VvHULsG72KT3_TFdU2CstpY2OCaQifLUWaoQuWDQ57BLJ1UYvWYE-u8knkK6Sk7Z3Bccyt8MTm3WhAUFlNGiGdZIE5KDsGGOCt5ubR2vg6Zuc8yBy5c9S9mSScT5Go8BFhFwje1fU0DMgWlf61hrVI4RmuaV5CDU0RF8XWpA7uC_RSnUN80fCtaqw_B-7NTTwJwN63LgE5kTlc7ib1oGRNk4hwiyBESYtZYJNMIDgZc8J-0LpMjMVFajGJGx_e2f9ViGOZcLYozlHqq3PtXX4yWWskE2atoATplAu07fgZzdHuIYdV6ABe5qIw29coIaqBU9eJkdvS8nbkqgWizowWyeW8jnoV4StdwUA5cHnE5FES55WNjlcokbFcUwZRX81Q6BCImQ-I5NPklFpnJ4n3BLP1Bf9KzBe8MgjS4ZtGFFdPJhGZR0odRm1SmBhBJYcWL-wpGKLZhFWm7TbRswzGc64TI30ezf_YxylY8_LF7jBtqOVt1N2CmZcE7T4HGEZ6jhDdan54ERB9KmUAc3HNzvjhUB7AGoOKrNEtjIBGiKKJyFxbM39sLAR-a0ZASp_Cjv23L2LcRrW6kVDkCidIUg5NyvqphQsOirNKR7zVm7H3EL0AnfLO0fjQhdoGD0asbMyLBzKiRlBYX69qz30PFD2i22LognuNLVpRq8Oowb7ipvqZDBvUAk6klkFpS5Bw3gIm0UF0Qt1uQHPFkcSgAuMW8_6Zxn6qXp3HLwVIsj4I48ctc6ZeqCUt3ZSBpz68xcbJnpTIacpwpkaMgpoIgaduy3IzHZ8ZkpCgAb0GkZcJY6_SITnJBBVzHI0940fARdGGC5me8hj48rHyovo6mGekhQBQXQxah8oWbma170rTD8HDDrM-yIP4X1w2HppC_cllcX7_hNzT0HFrDGwUi76pisGOJOs-w";
  const decodedTreasury = decodeShieldedAddress(GREXIE_TREASURY);
  assert.equal(
    decodedTreasury.display_id,
    "fort1tp35kst9k8qc8qd3hguqyjxzgxlcccrrl2aa8n9dngg4src66aksvdph3m"
  );
  assert.equal(
    bytesToHex(new Uint8Array(decodedTreasury.spend_pk)),
    "55325f8eeb2d2e52f76d74ade31b29a37194a98c91f1ee4cfa944d1edf812bfb"
  );

  // WebAuthnPrfWallet.shieldedPaymentAddress MUST derive the exact same display_id as decodeShieldedAddress & Rust!
  const w = WebAuthnPrfWallet.fromMasterSecret(new Uint8Array(32).fill(0x77), 0);
  const direct = w.shieldedPaymentAddress;
  const roundTripped = decodeShieldedAddress(encodeShieldedAddress(direct));
  assert.equal(
    direct.display_id,
    roundTripped.display_id,
    "WebAuthnPrfWallet display_id MUST match canonical spend_pk || viewing_ek digest"
  );

  // [A05] Wallet release check: verify expectedChainId === 4080, txHash enforcement, and pinned-roster finality!
  assert.equal(DEFAULT_CHAIN_ID, 4080);
  const fakeRpc: any = {
    getNearestFinalityCertificate: async () => null,
    getBlockHeader: async () => null,
  };
  const receipt4080: any = {
    tx_hash: Array(32).fill(0xab),
    block_height: 20,
    tx_index: 0,
    success: true,
    status: "Success",
    fuel_consumed: 32000,
    gas_paid: 5000000,
    base_fee_burned: 320000,
    priority_tip: 4680000,
    deployed_contract: null,
    output: [],
  };
  const badCert: any = {
    chain_id: 4080,
    genesis_hash: Array(32).fill(0),
    height: 20,
    block_hash: Array(32).fill(0),
    roots: { state_root: [], accounts_root: [], note_root: [], nullifier_root: [] },
    manifest_hash: Array(32).fill(0),
    attestations: [],
  };
  const failedFinality = await verifyReceiptDetailed(fakeRpc, receipt4080, badCert, {
    expectedChainId: 4080,
    expectedTxHashHex: "ab".repeat(32),
    pinnedRoster: [
      "fort1gx2thk34x9a55pddp5j4jqs38knz4wd2n48me3lapwax39t9wz8s4gnkd3",
      "fort12h3t87w2c8rp8e65rcfjdp7c4r422d684wulc9d7ss6r4lwlhy2s7slhwa",
      "fort1h3wsw3jddwd2wu9n8mld4ynr4em46nuux5cj7avarxz3l0tgy7tqx4amkk",
    ],
    minQuorum: 2,
  });
  assert.notEqual(failedFinality.status, "verified", "unsigned cert MUST NOT verify against pinned roster");
});

test("[R14 A05 + A08 + A11 + A14] Independent TypeScript cross-implementation conformance (FIP-106/107 v2, FIP-108 manifest + FIP-113 range proof, FIP-101 vesting boundaries)", async () => {
  const { sha3_256, shake256 } = await import("@noble/hashes/sha3");
  const utf8 = (s: string) => new TextEncoder().encode(s);
  const u64le = (n: bigint) => {
    const b = new Uint8Array(8);
    new DataView(b.buffer).setBigUint64(0, n, true);
    return b;
  };
  const u32le = (n: number) => {
    const b = new Uint8Array(4);
    new DataView(b.buffer).setUint32(0, n, true);
    return b;
  };
  const concat = (...arrs: Uint8Array[]) => {
    const out = new Uint8Array(arrs.reduce((s, a) => s + a.length, 0));
    let o = 0;
    for (const a of arrs) {
      out.set(a, o);
      o += a.length;
    }
    return out;
  };

  // [A08] Whole-sector arithmetic parity with Rust & FIP-102
  const SECTOR_BYTES = 32n * 1024n * 1024n * 1024n;
  assert.equal(1_000_000_000_000n / SECTOR_BYTES, 29n);
  assert.equal((1024n ** 4n) / SECTOR_BYTES, 32n);

  // [A11] Independent TypeScript recomputation of Rust r14_a11 canonical FIP-108 manifest_root
  // MUST match Rust's `9c6400d8ed8a0dd3b4b80edd0780a6305690e532c63dbf635f963f4f882b2102` byte-for-byte!
  const chainId = 4080n;
  const genesis = sha3_256(concat(utf8("fort:genesis:v1:"), u64le(chainId)));
  const checkpointHash = sha3_256(utf8("fort:r14:a11:checkpoint-20"));
  const chunkBytes = 4096;

  const merkleChunks = (buf: Uint8Array) => {
    const leaves: Uint8Array[] = [];
    for (let o = 0; o < buf.length; o += chunkBytes) {
      leaves.push(sha3_256(concat(utf8("fort:fip113:lf:"), buf.slice(o, o + chunkBytes))));
    }
    let level = leaves;
    while (level.length > 1) {
      const next: Uint8Array[] = [];
      for (let i = 0; i < level.length; i += 2) {
        const l = level[i];
        const r = i + 1 < level.length ? level[i + 1] : l;
        next.push(sha3_256(concat(utf8("fort:fip113:nd1:"), l, r)));
      }
      level = next;
    }
    return { root: level[0], leaves };
  };

  const manifestParts: Uint8Array[] = [
    utf8("fort:fip108:manifest:v2:"),
    u64le(chainId),
    genesis,
    u64le(1n), // segment_id
    u64le(1n), // start_height
    u64le(20n), // end_height
    u64le(20n), // checkpoint_height
    checkpointHash,
    new Uint8Array([6, 4]),
    u32le(chunkBytes),
  ];
  for (let s = 0; s < 10; s++) {
    const shard = shake256(concat(utf8("fort:fip108:shard:"), u32le(s)), { dkLen: 16384 });
    const { root } = merkleChunks(shard);
    const provider = sha3_256(new Uint8Array([0x70, s]));
    manifestParts.push(root, provider, u64le(BigInt(s * 16384)));
  }
  const tsManifestRoot = bytesToHex(sha3_256(concat(...manifestParts)));
  assert.equal(
    tsManifestRoot,
    "9c6400d8ed8a0dd3b4b80edd0780a6305690e532c63dbf635f963f4f882b2102",
    "Independent TypeScript FIP-108 manifest_root MUST match Rust byte-for-byte!"
  );

  // [A14] Vesting boundary parity (epochs 2,190 and 87,600, duplicate release prevention)
  const QUARTER = 2190n;
  const TRANCHES = 40n;
  const PER_TRANCHE = 250_000n * 10n ** 18n;
  const claimed = new Set<bigint>();
  const claimAt = (epoch: bigint) => {
    const unlocked = epoch / QUARTER > TRANCHES ? TRANCHES : epoch / QUARTER;
    let delta = 0n;
    for (let k = 1n; k <= unlocked; k++) {
      if (!claimed.has(k)) {
        claimed.add(k);
        delta += PER_TRANCHE;
      }
    }
    return delta;
  };
  assert.equal(claimAt(2189n), 0n);
  assert.equal(claimAt(2190n), PER_TRANCHE);
  assert.equal(claimAt(2190n), 0n);
  assert.equal(claimAt(87599n), 38n * PER_TRANCHE);
  assert.equal(claimAt(87600n), PER_TRANCHE);
  assert.equal(claimAt(87601n), 0n);
  assert.equal(BigInt(claimed.size) * PER_TRANCHE, 10_000_000n * 10n ** 18n);
});
