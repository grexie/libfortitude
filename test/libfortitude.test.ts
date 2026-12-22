import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import {
  bytesToHex,
  archiveCommD, archiveShardRoot,
  computeAccountCommitment,
  computeFip109CommitteeRoot,
  computeHandoverDigest,
  computeUnifiedStateRoot,
  decodeFortAddress,
  defaultGenesisHash,
  deriveFip106ChallengeIndices,
  deriveFip106Ids,
  encodeFortAddress,
  encodePreCommitUnsignedBody,
  encodeProveCommitUnsignedBody,
  Fip106SectorRegistry,
  referenceReplicaId,
  FIP106_OBSERVATION_PROFILE,
  Fip109LightClient,
  hexToBytes,
  maxChurnSeats,
  mlDsa65FromSeed,
  porepHash,
  selectCappedCommittee,
  signMlDsa65,
  smtKeyHash,
  smtLeafHash,
  smtValueHash,
  verifyCertifiedArchiveRange,
  verifyCertifiedArchiveRangeTwoLevel,
  verifyFinalityCertificate,
  finalityRejection,
  FORTITUDE_TESTNET_ROSTER,
  type FinalityCertificateJson,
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
  mainnetTreasuryRecipient,
  type MainnetTreasury,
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

test("[A14] draft mainnet treasury roles map to distinct complete shielded recipients", () => {
  const expected: Record<MainnetTreasury, string> = {
    grexie_treasury: "fort196v4fpv0k39ghydkq6snxhvu8tnwsqr43zufke2a6afrh5s3kn4s43ahq2",
    ecosystem_grants: "fort1sn4sgsrlzsxfd54af7awhwvtul7gluytlsmwftvf8x3nrtspqukqr5rxtm",
    community_adoption: "fort187q7r4sdyg60qe9d37g0y80z660lalzpsuxdmktxwmp2fxq8swdq787nsk",
    security_research: "fort1jkv9c2858c959m3rmf9gplsqdywuv062sd32hrjjp974cd9m8uds3xlds9",
  };
  const spends = new Set<string>();
  const views = new Set<string>();
  for (const role of Object.keys(expected) as MainnetTreasury[]) {
    const recipient = mainnetTreasuryRecipient(role);
    assert.equal(recipient.display_id, expected[role]);
    const text = encodeShieldedAddress(recipient);
    assert.match(text, /^forts1:[A-Za-z0-9_-]{1622}$/);
    assert.deepEqual(decodeShieldedAddress(text), recipient);
    spends.add(bytesToHex(Uint8Array.from(recipient.spend_pk)));
    views.add(bytesToHex(Uint8Array.from(recipient.viewing_ek)));
    recipient.spend_pk.fill(0);
    assert.equal(encodeShieldedAddress(mainnetTreasuryRecipient(role)), text);
  }
  assert.equal(spends.size, 4);
  assert.equal(views.size, 4);
  for (const unknown of ["validator_rewards", "__proto__", "constructor", ["grexie_treasury"]]) {
    assert.throws(() => mainnetTreasuryRecipient(unknown as MainnetTreasury), /unknown FIP-101/);
  }
});

test("[A14 + A05] Grexie treasury display_id parity across WebAuthnPrfWallet & decodeShieldedAddress + V5 wallet release check", async () => {
  await initFortZk();

  const GREXIE_TREASURY = encodeShieldedAddress(mainnetTreasuryRecipient("grexie_treasury"));
  const decodedTreasury = decodeShieldedAddress(GREXIE_TREASURY);
  assert.equal(encodeShieldedAddress(decodedTreasury), GREXIE_TREASURY);
  assert.deepEqual(decodeShieldedAddress(JSON.stringify(decodedTreasury)), decodedTreasury);
  const keys = {spend_pk: decodedTreasury.spend_pk, viewing_ek: decodedTreasury.viewing_ek};
  assert.deepEqual(decodeShieldedAddress(JSON.stringify(keys)), decodedTreasury);
  // @ts-expect-error Untyped callers must provide the display ID when encoding.
  assert.throws(() => encodeShieldedAddress(keys), /display ID/);
  const wrong = {...decodedTreasury, display_id: "fort1wrong"};
  assert.throws(() => decodeShieldedAddress(JSON.stringify(wrong)), /display ID/);
  assert.throws(() => encodeShieldedAddress(wrong), /display ID/);
  assert.throws(() => decodeShieldedAddress(GREXIE_TREASURY + "=="));
  for (const first of [-1, 256, true, "0", 0.5, null]) {
    const spend_pk = [first, ...decodedTreasury.spend_pk.slice(1)];
    assert.throws(() => decodeShieldedAddress(JSON.stringify({spend_pk, viewing_ek: decodedTreasury.viewing_ek})));
  }
  assert.throws(() => encodeShieldedAddress({...decodedTreasury, viewing_ek: Array(1184).fill(255)}));
  assert.throws(() => encodeShieldedAddress({...decodedTreasury, spend_pk: Array(32).fill(255)}));
  assert.equal(
    decodedTreasury.display_id,
    "fort196v4fpv0k39ghydkq6snxhvu8tnwsqr43zufke2a6afrh5s3kn4s43ahq2"
  );
  assert.equal(
    bytesToHex(new Uint8Array(decodedTreasury.spend_pk)),
    "595e028a024eea7228201f0e1cb7b47d42581feabbfc228735847ac518364136"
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

test("[R11 A05 + A08 + A11 + A14] Independent TypeScript cross-implementation conformance (FIP-106 §3.1-5 RC->AC transcript, 1,072-byte FIP-108 manifest + FIP-113 range proof, FIP-101 vesting boundaries)", async () => {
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
  const u16le = (n: number) => {
    const b = new Uint8Array(2);
    new DataView(b.buffer).setUint16(0, n, true);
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
  const fill32 = (b: number) => new Uint8Array(32).fill(b);
  const porepH = (tag: string, x: Uint8Array) =>
    sha3_256(concat(utf8(`fort:porep:${tag}:v2:`), x));

  // [A08] Whole-sector arithmetic parity with Rust & FIP-102
  const SECTOR_BYTES = 32n * 1024n * 1024n * 1024n;
  assert.equal(1_000_000_000_000n / SECTOR_BYTES, 29n);
  assert.equal((1024n ** 4n) / SECTOR_BYTES, 32n);

  // [A08] Canonical FIP-106 §3.1-§5 RC (sector 42) -> AC (sector 43, replaces=pc_id_rc) transcript parity with Rust r11_a08!
  const chainId = 4080n;
  const genesisP = fill32(0x22);
  const profileP = fill32(0x33);
  const provider = porepH("provider", new Uint8Array(1952).fill(0x11));
  assert.equal(bytesToHex(provider), "fe0a7e8ed41939015c51d04bd5a18ab04390679f85ac3b02b56de4c9c141246c");
  const derivePc = (
    sectorNo: bigint,
    regEpoch: bigint,
    kind: number,
    asgn: Uint8Array,
    cd: Uint8Array,
    cc: Uint8Array,
    cr: Uint8Array,
    replaces: Uint8Array
  ) => {
    const ctx = concat(
      u64le(chainId),
      genesisP,
      profileP,
      provider,
      u64le(sectorNo),
      u64le(regEpoch),
      fill32(0x44),
      fill32(0x55),
      new Uint8Array([kind]),
      asgn,
      cd,
      replaces
    );
    assert.equal(ctx.length, 281);
    const ticket = porepH("ticket", ctx);
    const pcId = porepH("precommit", concat(ticket, cc, cr));
    return { ticket, pcId };
  };
  const rc = derivePc(42n, 7n, 0x00, fill32(0x00), fill32(0x01), fill32(0x02), fill32(0x03), fill32(0x00));
  assert.equal(bytesToHex(rc.ticket), "0e33e7848f731d453fa9a8f8d3b23c9eab1b230264581675dd753c721a6b7980");
  assert.equal(bytesToHex(rc.pcId), "2a1cca8c5582dd6e2f8e5519ede81c6febc08bc813170801d1727f7b71990f6f");
  const ac = derivePc(43n, 8n, 0x01, fill32(0x66), fill32(0x07), fill32(0x08), fill32(0x09), rc.pcId);
  assert.equal(bytesToHex(ac.ticket), "dc219580c5e65b905c2253362bde4e54c4a4234417011c913aea3ff07bd167f4");
  assert.equal(bytesToHex(ac.pcId), "505197b8dbef817088b5b45afa4da0e90bb24f5a6d60b830122194ebcc943808");

  // [A08] Fresh sector 44 replacement derivation (replaces=pc_id_42 after sector 43 expires) MUST match Rust r10_a08 byte-for-byte!
  const ac44 = derivePc(44n, 9n, 0x01, fill32(0x66), fill32(0x07), fill32(0x08), fill32(0x09), rc.pcId);
  assert.equal(bytesToHex(ac44.ticket), "3113f41349a5e541f6f1190cca633b61de574db1f45e075e655050a18526bd5f");
  assert.equal(bytesToHex(ac44.pcId), "f9deed2a774020fe8561eeb14ce9320854256d6e8707bb2b7fbf9eff99a250ca");
  assert.notEqual(bytesToHex(ac44.pcId), bytesToHex(ac.pcId));

  // [A11] Independent TypeScript recomputation of exact 1,072-byte FIP-108 ArchiveSegmentManifest
  // MUST match Rust r11_a11 `70834b6b4534b27afbae1315bb64cbf8fb886d087bbde9a1fd72f88c91c607f7` byte-for-byte!
  const genesis = sha3_256(concat(utf8("fort:genesis:v1:"), u64le(chainId)));
  const checkpointHash = sha3_256(utf8("fort:r11:a11:checkpoint-20"));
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

  const shardRoots: Uint8Array[] = [];
  const providers: Uint8Array[] = [];
  const offsets: Uint8Array[] = [];
  for (let s = 0; s < 10; s++) {
    const shard = shake256(concat(utf8("fort:fip108:shard:"), u32le(s)), { dkLen: 16384 });
    shardRoots.push(merkleChunks(shard).root);
    providers.push(sha3_256(new Uint8Array([0x70, s])));
    offsets.push(u64le(BigInt(s * 16384)));
  }

  const manifestBody = concat(
    u64le(chainId),
    genesis,
    u32le(1), // codec_version
    u32le(1), // compression_id
    u64le(1n), // start_height
    u64le(20n), // end_height
    sha3_256(utf8("fort:r11:a11:first-1")),
    checkpointHash,
    sha3_256(utf8("fort:r11:a11:state-20")),
    sha3_256(utf8("fort:r11:a11:accounts-20")),
    sha3_256(utf8("fort:r11:a11:note-20")),
    sha3_256(utf8("fort:r11:a11:nullifier-20")),
    u64le(6n * 16384n), // uncompressed_len
    u64le(6n * 16384n), // compressed_len
    u16le(6), // k
    u16le(10), // n
    u32le(chunkBytes),
    u64le(20n), // certified_checkpoint_height
    checkpointHash,
    sha3_256(utf8("fort:r11:a11:segment-root")),
    ...shardRoots,
    ...providers,
    ...offsets
  );
  assert.equal(manifestBody.length, 1072, "FIP-108 manifest body MUST be exactly 1,072 bytes");
  const tsManifestDigest = bytesToHex(sha3_256(concat(utf8("fort:fip108:manifest:v2:"), manifestBody)));
  assert.equal(
    tsManifestDigest,
    "70834b6b4534b27afbae1315bb64cbf8fb886d087bbde9a1fd72f88c91c607f7",
    "Independent TypeScript 1,072-byte FIP-108 manifest_digest MUST match Rust byte-for-byte!"
  );

  // [A11] Fresh-client checkpoint -> unified state_root -> accounts_root SMT -> 1,072B manifest -> placement -> FIP-113 chunk proof -> range bytes!
  const regKey = utf8("fort:fip108:seg:1-20");
  const manifestDigestBytes = hexToBytes(tsManifestDigest);
  const accountsRoot = smtLeafHash(smtKeyHash(regKey), smtValueHash(manifestDigestBytes));
  const noteRoot = sha3_256(utf8("fort:r10:a11:note"));
  const nullifierRoot = sha3_256(utf8("fort:r10:a11:null"));
  const stateRoot = computeUnifiedStateRoot(accountsRoot, noteRoot, nullifierRoot);
  const snapManifest = sha3_256(utf8("fort:r10:a11:snap"));

  const mkSigner = (seedByte: number) => {
    const kp = mlDsa65FromSeed(fill32(seedByte));
    const validator = kp.address;
    const addrBytes = kp.addressBytes;
    const tsMs = 1_797_800_000_000n;
    const digest = sha3_256(
      concat(
        utf8("fort:ckpt:v2:"),
        u64le(chainId),
        genesis,
        u32le(6),
        u64le(20n),
        u64le(tsMs),
        checkpointHash,
        stateRoot,
        accountsRoot,
        noteRoot,
        nullifierRoot,
        snapManifest,
        addrBytes
      )
    );
    const sig = signMlDsa65(kp.secretKey, digest);
    return {
      validator,
      att: {
        chain_id: Number(chainId),
        genesis_hash: Array.from(genesis),
        protocol_version: 6,
        height: 20,
        timestamp_ms: Number(tsMs),
        block_hash: Array.from(checkpointHash),
        roots: {
          state_root: Array.from(stateRoot),
          accounts_root: Array.from(accountsRoot),
          note_root: Array.from(noteRoot),
          nullifier_root: Array.from(nullifierRoot),
        },
        manifest_hash: Array.from(snapManifest),
        validator,
        sig_alg: "MlDsa65" as const,
        pubkey: Array.from(kp.publicKey),
        signature: Array.from(sig),
      },
    };
  };
  const s0 = mkSigner(0x31);
  const s1 = mkSigner(0x32);
  const s2 = mkSigner(0x33);
  const cert: FinalityCertificateJson = {
    chain_id: Number(chainId),
    genesis_hash: Array.from(genesis),
    height: 20,
    block_hash: Array.from(checkpointHash),
    roots: {
      state_root: Array.from(stateRoot),
      accounts_root: Array.from(accountsRoot),
      note_root: Array.from(noteRoot),
      nullifier_root: Array.from(nullifierRoot),
    },
    manifest_hash: Array.from(snapManifest),
    attestations: [s0.att, s1.att, s2.att],
  };
  assert.equal(encodeFortAddress(decodeFortAddress(s0.validator)), s0.validator);

  const shard7 = shake256(concat(utf8("fort:fip108:shard:"), u32le(7)), { dkLen: 16384 });
  const shard7Tree = merkleChunks(shard7);
  const buildChunkProof = (leaves: Uint8Array[], idx: number) => {
    let level = leaves.slice();
    const steps: { isRightSibling: boolean; siblingHash: Uint8Array }[] = [];
    let cur = idx;
    while (level.length > 1) {
      const isRight = (cur & 1) === 0;
      const sib = isRight ? (cur + 1 < level.length ? level[cur + 1] : level[cur]) : level[cur - 1];
      steps.push({ isRightSibling: isRight, siblingHash: sib });
      const next: Uint8Array[] = [];
      for (let i = 0; i < level.length; i += 2) {
        const l = level[i];
        const r = i + 1 < level.length ? level[i + 1] : l;
        next.push(sha3_256(concat(utf8("fort:fip113:nd1:"), l, r)));
      }
      level = next;
      cur = Math.floor(cur / 2);
    }
    return steps;
  };
  const validArchResp = {
    manifestBody,
    manifestStateKey: regKey,
    manifestStateProof: [],
    provider: providers[7],
    shardIndex: 7,
    sectorOffset: BigInt(7 * 16384),
    rangeOffset: 5000,
    rangeLength: 4000,
    requestedBytes: shard7.slice(5000, 9000),
    chunks: [
      { chunkIndex: 1, chunkBytes: shard7.slice(4096, 8192), steps: buildChunkProof(shard7Tree.leaves, 1) },
      { chunkIndex: 2, chunkBytes: shard7.slice(8192, 12288), steps: buildChunkProof(shard7Tree.leaves, 2) },
    ],
  };
  const roster = [s0.validator, s1.validator, s2.validator];
  assert.equal(verifyCertifiedArchiveRange(roster, Number(chainId), genesis, 2, cert, validArchResp).ok, true);
  assert.equal(verifyCertifiedArchiveRange(roster, Number(chainId), genesis, 2, cert, { ...validArchResp, provider: providers[6] }).ok, false);
  assert.equal(verifyCertifiedArchiveRange(roster, Number(chainId), genesis, 2, cert, { ...validArchResp, shardIndex: 8 }).ok, false);
  assert.equal(verifyCertifiedArchiveRange(roster, Number(chainId), genesis, 2, cert, { ...validArchResp, sectorOffset: 1n }).ok, false);
  const badRange = shard7.slice(5000, 9000);
  badRange[0] ^= 1;
  assert.equal(verifyCertifiedArchiveRange(roster, Number(chainId), genesis, 2, cert, { ...validArchResp, requestedBytes: badRange }).ok, false);
  const badMan = manifestBody.slice();
  badMan[40] ^= 0xff;
  assert.equal(verifyCertifiedArchiveRange(roster, Number(chainId), genesis, 2, cert, { ...validArchResp, manifestBody: badMan }).ok, false);

  // Boundaries are covered by the shared treasury API tests below.
});

test("v0.4.5 FIP-106 sector registry state machine (A08)", () => {
  const fill32 = (b: number) => new Uint8Array(32).fill(b);
  const kp = mlDsa65FromSeed(fill32(0x41));
  const chainId = 4080n;
  const genesisHash = fill32(0x22);
  const profile = hexToBytes(FIP106_OBSERVATION_PROFILE);
  const regAnchor = fill32(0x44);
  const regBeacon = fill32(0x55);
  const assignmentId = fill32(0x66);
  const zero32 = new Uint8Array(32);

  const registry = new Fip106SectorRegistry();
  assert.throws(() => registry.registerProfile(fill32(0x33)));
  registry.registerProfile(profile);
  registry.authorizeAssignment(assignmentId);

  const mkRec = (over: Partial<Parameters<typeof deriveFip106Ids>[0]>) => ({
    chainId,
    genesisHash,
    profile,
    providerPubkey: kp.publicKey,
    sectorNumber: 42n,
    regEpoch: 7n,
    regAnchor,
    regBeacon,
    kind: 0 as 0 | 1,
    assignmentId: zero32,
    commD: fill32(0x01),
    commC: fill32(0x02),
    commR: fill32(0x03),
    replacesPcId: zero32,
    precommitHeight: 100n,
    minChallengeDelay: 10n,
    proveWindow: 50n,
    ...over,
  });

  const signProve = (pcId: Uint8Array, seed: Uint8Array, colDigest: Uint8Array) => {
    const out = new Uint8Array(pcId.length + seed.length + colDigest.length);
    out.set(pcId, 0);
    out.set(seed, pcId.length);
    out.set(colDigest, pcId.length + seed.length);
    return signMlDsa65(kp.secretKey, porepHash("prove", out));
  };

  // Unauthorized AC assignment must be rejected
  const badAc = mkRec({ kind: 1, assignmentId: fill32(0x99), commR: fill32(0xaa) });
  const badAcIds = deriveFip106Ids(badAc);
  assert.equal(registry.precommit(badAc, badAcIds.precommitId).ok, false);

  // Sector 42 RC precommit + prove-commit with strict timing (h_prove > h_challenge)
  const rec42 = mkRec({});
  const ids42 = deriveFip106Ids(rec42);
  assert.equal(new Fip106SectorRegistry().precommit(rec42, ids42.precommitId).ok, false);
  assert.equal(registry.precommit({...rec42, minChallengeDelay: 0n}, ids42.precommitId).ok, false);
  assert.equal(registry.precommit({...rec42, precommitHeight: (1n<<64n)-1n}, ids42.precommitId).ok, false);
  assert.equal(registry.precommit(rec42, ids42.precommitId).ok, true);
  const broken = JSON.parse(registry.exportStateJson());
  broken.reservedCommR = [];
  assert.throws(() => Fip106SectorRegistry.fromStateJson(JSON.stringify(broken)));
  const chalSeed = fill32(0xc1);
  const colDigest = fill32(0xd1);
  const sig42 = signProve(ids42.precommitId, chalSeed, colDigest);
  // h_prove === h_challenge (110) must be rejected
  assert.equal(
    registry.proveCommit({
      record: rec42,
      challengeHeight: 110n,
      proveHeight: 110n,
      challengeSeed: chalSeed,
      columnOpeningDigest: colDigest,
      signature: sig42,
    }).ok,
    false
  );
  // Invalid signature must be rejected
  const badSig = sig42.slice();
  badSig[0] ^= 0x01;
  assert.equal(
    registry.proveCommit({
      record: rec42,
      challengeHeight: 110n,
      proveHeight: 111n,
      challengeSeed: chalSeed,
      columnOpeningDigest: colDigest,
      signature: badSig,
    }).ok,
    false
  );
  // Valid strict timing h_prove = 111 succeeds
  const pc42Res = registry.proveCommit({
    record: rec42,
    challengeHeight: 110n,
    proveHeight: 111n,
    challengeSeed: chalSeed,
    columnOpeningDigest: colDigest,
    signature: sig42,
  });
  assert.equal(pc42Res.ok, true);
  assert.equal(registry.creditedLineageCount(), 1);

  // Sector 43 AC precommit expires; its comm_r_43 is permanently reserved
  const rec43 = mkRec({
    sectorNumber: 43n,
    regEpoch: 8n,
    kind: 1,
    assignmentId,
    commD: fill32(0x07),
    commC: fill32(0x08),
    commR: fill32(0x09),
    replacesPcId: ids42.precommitId,
    precommitHeight: 130n,
  });
  const ids43 = deriveFip106Ids(rec43);
  assert.equal(registry.precommit(rec43, ids43.precommitId).ok, true);
  const sig43 = signProve(ids43.precommitId, chalSeed, colDigest);
  assert.equal(
    registry.proveCommit({
      record: rec43,
      challengeHeight: 140n,
      proveHeight: 191n, // past expiry 140+50=190
      challengeSeed: chalSeed,
      columnOpeningDigest: colDigest,
      signature: sig43,
    }).ok,
    false
  );

  // Explicitly expire sector 43 past height 190 so the pending-replacement slot clears (comm_r_43 stays reserved!).
  const rec44Concurrent = mkRec({
    sectorNumber: 44n,
    regEpoch: 9n,
    kind: 1,
    assignmentId,
    commD: fill32(0x07),
    commC: fill32(0x08),
    commR: fill32(0x0b),
    replacesPcId: ids42.precommitId,
    precommitHeight: 200n,
  });
  assert.equal(registry.precommit(rec44Concurrent, deriveFip106Ids(rec44Concurrent).precommitId).ok, false);
  assert.equal(registry.expirePending(ids43.precommitId, 191n).ok, true);

  // Reusing expired comm_r_43 on sector 44 MUST fail permanent reservation
  const rec44Reused = mkRec({
    sectorNumber: 44n,
    regEpoch: 9n,
    kind: 1,
    assignmentId,
    commD: fill32(0x07),
    commC: fill32(0x08),
    commR: fill32(0x09), // reused!
    replacesPcId: ids42.precommitId,
    precommitHeight: 200n,
  });
  assert.equal(registry.precommit(rec44Reused, deriveFip106Ids(rec44Reused).precommitId).ok, false);

  // Fresh sector 44 with distinct comm_r_44 succeeds and rejects stale pc_id_43
  const rec44 = mkRec({
    sectorNumber: 44n,
    regEpoch: 9n,
    kind: 1,
    assignmentId,
    commD: fill32(0x07),
    commC: fill32(0x08),
    commR: fill32(0x0b), // distinct!
    replacesPcId: ids42.precommitId,
    precommitHeight: 200n,
  });
  const ids44 = deriveFip106Ids(rec44);
  assert.notEqual(bytesToHex(ids44.precommitId), bytesToHex(ids43.precommitId));
  assert.equal(registry.precommit(rec44, ids43.precommitId).ok, false);
  assert.equal(registry.precommit(rec44, ids44.precommitId).ok, true);
  const sig44 = signProve(ids44.precommitId, chalSeed, colDigest);
  const p44 = registry.proveCommit({
    record: rec44,
    challengeHeight: 210n,
    proveHeight: 211n,
    challengeSeed: chalSeed,
    columnOpeningDigest: colDigest,
    signature: sig44,
  });
  assert.equal(p44.ok, true);
  assert.equal(registry.creditedLineageCount(), 1);
  assert.equal(registry.isActive(bytesToHex(ids42.precommitId)), false);
  assert.equal(registry.isActive(bytesToHex(ids44.precommitId)), true);
});

test("v0.4.5 FIP-108/113 two-level non-circular fresh-client verifier (A11)", async () => {
  const { sha3_256, shake256 } = await import("@noble/hashes/sha3.js");
  const utf8 = (s: string) => new TextEncoder().encode(s);
  const concat = (...ps: Uint8Array[]) => {
    const out = new Uint8Array(ps.reduce((a, p) => a + p.length, 0));
    let o = 0;
    for (const p of ps) { out.set(p, o); o += p.length; }
    return out;
  };
  const u16le = (n: number) => { const b = new Uint8Array(2); new DataView(b.buffer).setUint16(0, n, true); return b; };
  const u32le = (n: number) => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n, true); return b; };
  const u64le = (n: bigint) => { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, n, true); return b; };
  const fill32 = (b: number) => new Uint8Array(32).fill(b);

  const chainId = 4080n;
  const genesis = defaultGenesisHash(4080);
  const chunkBytes = 4096;
  const merkleChunks = (data: Uint8Array) => {
    const leaves: Uint8Array[] = [];
    for (let i = 0; i < data.length; i += chunkBytes) {
      leaves.push(sha3_256(concat(utf8("fort:fip113:lf:"), data.slice(i, i + chunkBytes))));
    }
    let lvl = leaves.slice();
    while (lvl.length > 1) {
      const next: Uint8Array[] = [];
      for (let i = 0; i < lvl.length; i += 2) {
        next.push(sha3_256(concat(utf8("fort:fip113:nd1:"), lvl[i], lvl[i + 1] ?? lvl[i])));
      }
      lvl = next;
    }
    return { root: lvl[0], leaves };
  };
  const buildProof = (leaves: Uint8Array[], idx: number) => {
    let lvl = leaves.slice();
    const steps: { isRightSibling: boolean; siblingHash: Uint8Array }[] = [];
    let cur = idx;
    while (lvl.length > 1) {
      const isRight = (cur & 1) === 0;
      const sib = isRight ? (lvl[cur + 1] ?? lvl[cur]) : lvl[cur - 1];
      steps.push({ isRightSibling: isRight, siblingHash: sib });
      const next: Uint8Array[] = [];
      for (let i = 0; i < lvl.length; i += 2) {
        next.push(sha3_256(concat(utf8("fort:fip113:nd1:"), lvl[i], lvl[i + 1] ?? lvl[i])));
      }
      lvl = next;
      cur = Math.floor(cur / 2);
    }
    return steps;
  };

  const shards: Uint8Array[] = [];
  const shardRoots: Uint8Array[] = [];
  const providers: Uint8Array[] = [];
  const offsets: Uint8Array[] = [];
  for (let s = 0; s < 10; s++) {
    const sh = shake256(concat(utf8("fort:v045:a11:shard:"), u32le(s)), { dkLen: 16384 });
    shards.push(sh);
    shardRoots.push(merkleChunks(sh).root);
    providers.push(sha3_256(new Uint8Array([0x80, s])));
    offsets.push(u64le(BigInt(s * 16384)));
  }

  const mkManifest = (endH: bigint, segCkptH: bigint) => concat(
    u64le(chainId),
    genesis,
    u32le(1), u32le(1),
    u64le(1n), u64le(endH),
    sha3_256(utf8("first-1")),
    sha3_256(utf8("last-5")),
    sha3_256(utf8("state-5")),
    sha3_256(utf8("accts-5")),
    sha3_256(utf8("note-5")),
    sha3_256(utf8("null-5")),
    u64le(6n * 16384n), u64le(6n * 16384n),
    u16le(6), u16le(10), u32le(chunkBytes),
    u64le(segCkptH),
    sha3_256(utf8("ckpt-5")),
    sha3_256(utf8("seg-root-1-5")),
    ...shardRoots, ...providers, ...offsets
  );

  const manifestBody = mkManifest(5n, 5n);
  const manifestDigest = sha3_256(concat(utf8("fort:fip108:manifest:v2:"), manifestBody));
  const regAddr = fill32(0x77);
  const codeHash = fill32(0x55);
  const storageKey = utf8("seg:1-5");
  const storageRoot = smtLeafHash(smtKeyHash(storageKey), smtValueHash(manifestDigest));
  const acctCommitment = computeAccountCommitment(0n, 0n, codeHash, storageRoot);
  const accountsRoot = smtLeafHash(smtKeyHash(regAddr), acctCommitment);
  const noteRoot = sha3_256(utf8("note-6"));
  const nullRoot = sha3_256(utf8("null-6"));
  const stateRoot = computeUnifiedStateRoot(accountsRoot, noteRoot, nullRoot);
  const regBlkHash = sha3_256(utf8("blk-6"));
  const snapManifest = sha3_256(utf8("snap-6"));

  const mkSigner = (seedByte: number) => {
    const kp = mlDsa65FromSeed(fill32(seedByte));
    const tsMs = 1_797_810_000_000n;
    const digest = sha3_256(concat(
      utf8("fort:ckpt:v2:"), u64le(chainId), genesis, u32le(6), u64le(6n), u64le(tsMs),
      regBlkHash, stateRoot, accountsRoot, noteRoot, nullRoot, snapManifest, kp.addressBytes
    ));
    return {
      validator: kp.address,
      att: {
        chain_id: Number(chainId),
        genesis_hash: Array.from(genesis),
        protocol_version: 6,
        height: 6,
        timestamp_ms: Number(tsMs),
        block_hash: Array.from(regBlkHash),
        roots: {
          state_root: Array.from(stateRoot),
          accounts_root: Array.from(accountsRoot),
          note_root: Array.from(noteRoot),
          nullifier_root: Array.from(nullRoot),
        },
        manifest_hash: Array.from(snapManifest),
        validator: kp.address,
        sig_alg: "MlDsa65" as const,
        pubkey: Array.from(kp.publicKey),
        signature: Array.from(signMlDsa65(kp.secretKey, digest)),
      },
    };
  };
  const s0 = mkSigner(0x51), s1 = mkSigner(0x52), s2 = mkSigner(0x53);
  const roster = [s0.validator, s1.validator, s2.validator];
  const certReg: FinalityCertificateJson = {
    chain_id: Number(chainId), genesis_hash: Array.from(genesis), height: 6,
    block_hash: Array.from(regBlkHash),
    roots: { state_root: Array.from(stateRoot), accounts_root: Array.from(accountsRoot), note_root: Array.from(noteRoot), nullifier_root: Array.from(nullRoot) },
    manifest_hash: Array.from(snapManifest),
    attestations: [s0.att, s1.att, s2.att],
  };

  const sh7Tree = merkleChunks(shards[7]);
  const resp = {
    manifestBody,
    registryAddress: regAddr,
    registryAccountNonce: 0n,
    registryAccountBalance: 0n,
    registryAccountCodeHash: codeHash,
    registryAccountStorageRoot: storageRoot,
    manifestStorageKey: storageKey,
    storageProof: [],
    accountProof: [],
    provider: providers[7],
    shardIndex: 7,
    sectorOffset: BigInt(7 * 16384),
    rangeOffset: 5000,
    rangeLength: 4000,
    requestedBytes: shards[7].slice(5000, 9000),
    chunks: [
      { chunkIndex: 1, chunkBytes: shards[7].slice(4096, 8192), steps: buildProof(sh7Tree.leaves, 1) },
      { chunkIndex: 2, chunkBytes: shards[7].slice(8192, 12288), steps: buildProof(sh7Tree.leaves, 2) },
    ],
  };
  assert.equal(verifyCertifiedArchiveRangeTwoLevel(roster, 4080, genesis, 2, certReg, resp).ok, true);
  // Circular manifest (segCkptH === certReg.height = 6) MUST be rejected
  assert.equal(verifyCertifiedArchiveRangeTwoLevel(roster, 4080, genesis, 2, certReg, { ...resp, manifestBody: mkManifest(5n, 6n) }).ok, false);
  // Bad provider/shard/offset/bytes/storageRoot/accountCommitment all rejected
  assert.equal(verifyCertifiedArchiveRangeTwoLevel(roster, 4080, genesis, 2, certReg, { ...resp, provider: providers[6] }).ok, false);
  assert.equal(verifyCertifiedArchiveRangeTwoLevel(roster, 4080, genesis, 2, certReg, { ...resp, shardIndex: 8 }).ok, false);
  assert.equal(verifyCertifiedArchiveRangeTwoLevel(roster, 4080, genesis, 2, certReg, { ...resp, sectorOffset: 1n }).ok, false);
  assert.equal(verifyCertifiedArchiveRangeTwoLevel(roster, 4080, genesis, 2, certReg, { ...resp, registryAccountNonce: 1n }).ok, false);
  assert.equal(verifyCertifiedArchiveRangeTwoLevel(roster, 4080, genesis, 2, certReg, { ...resp, registryAccountStorageRoot: fill32(0xff) }).ok, false);
  const badBytes = shards[7].slice(5000, 9000);
  badBytes[10] ^= 1;
  assert.equal(verifyCertifiedArchiveRangeTwoLevel(roster, 4080, genesis, 2, certReg, { ...resp, requestedBytes: badBytes }).ok, false);
});

test("v0.4.5 FIP-109 500B epoch layout, proportional churn, light client (A13)", async () => {
  const { sha3_256 } = await import("@noble/hashes/sha3.js");
  const fill32 = (b: number) => new Uint8Array(32).fill(b);
  const kps = Array.from({ length: 16 }, (_, i) => {
    const kp = mlDsa65FromSeed(fill32(0x60 + i));
    return { provider: kp.addressBytes, pubkey: kp.publicKey, secretKey: kp.secretKey };
  });
  const byProv = new Map(kps.map((k) => [bytesToHex(k.provider), k]));
  const rawW = [5000n, 4000n, 1200n, 1200n, 1100n, 1100n, 1000n, 1000n, 900n, 900n, 800n, 800n];
  const e1Cands = rawW.map((w, i) => ({ provider: kps[i].provider, pubkey: kps[i].pubkey, weight: w }));
  const e1 = selectCappedCommittee(1n, e1Cands);
  assert.equal(e1.seats.length, 12);
  // 8 (epoch) + 8 (D) + 4 (count) + 12 * (32 + 8) = 500 bytes!
  assert.equal(e1.body.length, 500);
  assert.equal(bytesToHex(computeFip109CommitteeRoot(e1.body)), bytesToHex(e1.root));
  for (const s of e1.seats) assert.ok(s.weight * 10n <= e1.denominator);
  assert.equal(maxChurnSeats(12), 1);

  const client = new Fip109LightClient(e1);
  const stateRoot = sha3_256(new TextEncoder().encode("fort:v045:a13:state"));

  // 2-seat churn (> max(1, floor(12/10)) = 1) MUST fail and freeze Epoch 1!
  const e2BadChurn = selectCappedCommittee(2n, [
    ...e1Cands.slice(0, 10),
    { provider: kps[12].provider, pubkey: kps[12].pubkey, weight: 850n },
    { provider: kps[13].provider, pubkey: kps[13].pubkey, weight: 850n },
  ]);
  const dBad = computeHandoverDigest(e1.root, e2BadChurn.root, e2BadChurn.denominator, 100n, stateRoot);
  const sigsFull = e1.seats.slice(0, 9).map((s) => ({
    provider: s.provider,
    signature: signMlDsa65(byProv.get(bytesToHex(s.provider))!.secretKey, dBad),
  }));
  assert.equal(client.applyHandover({ prevRoot: e1.root, nextCommittee: e2BadChurn, boundaryHeight: 100n, stateRoot, sigs: sigsFull }).ok, false);
  assert.equal(client.isStalled(), true);
  assert.equal(bytesToHex(client.activeCommittee().root), bytesToHex(e1.root));

  // < 10 seats MUST fail and freeze Epoch 1!
  const e2Small = selectCappedCommittee(2n, e1Cands.slice(0, 9));
  assert.equal(client.applyHandover({ prevRoot: e1.root, nextCommittee: e2Small, boundaryHeight: 100n, stateRoot, sigs: sigsFull }).ok, false);

  // Valid 1-seat churn (drop 11, admit 12)
  const e2 = selectCappedCommittee(2n, [
    ...e1Cands.slice(0, 11),
    { provider: kps[12].provider, pubkey: kps[12].pubkey, weight: 850n },
  ]);
  assert.equal(e2.body.length, 500);
  const dOk = computeHandoverDigest(e1.root, e2.root, e2.denominator, 100n, stateRoot);
  // Stalled handover (<= 2/3 weight, 7 of 12) keeps Epoch 1 active
  const sigs7 = e1.seats.slice(0, 7).map((s) => ({
    provider: s.provider,
    signature: signMlDsa65(byProv.get(bytesToHex(s.provider))!.secretKey, dOk),
  }));
  assert.equal(client.applyHandover({ prevRoot: e1.root, nextCommittee: e2, boundaryHeight: 100n, stateRoot, sigs: sigs7 }).ok, false);
  assert.equal(bytesToHex(client.activeCommittee().root), bytesToHex(e1.root));

  // > 2/3 weight (9 of 12) promotes Epoch 2 cleanly!
  const sigs9 = e1.seats.slice(0, 9).map((s) => ({
    provider: s.provider,
    signature: signMlDsa65(byProv.get(bytesToHex(s.provider))!.secretKey, dOk),
  }));
  assert.equal(client.applyHandover({ prevRoot: e1.root, nextCommittee: e2, boundaryHeight: 100n, stateRoot, sigs: sigs9 }).ok, true);
  assert.equal(client.isStalled(), false);
  assert.equal(bytesToHex(client.activeCommittee().root), bytesToHex(e2.root));

  // Subsequent distinct checkpoint under Epoch 2 with immutable D(e2)
  const ckpt2 = sha3_256(new TextEncoder().encode("fort:v045:a13:ckpt-101"));
  const rem10 = e2.seats.slice(2).map((s) => ({
    provider: s.provider,
    signature: signMlDsa65(byProv.get(bytesToHex(s.provider))!.secretKey, ckpt2),
  }));
  assert.equal(client.verifyCheckpoint(ckpt2, rem10), true);
  const rem7 = e2.seats.slice(5).map((s) => ({
    provider: s.provider,
    signature: signMlDsa65(byProv.get(bytesToHex(s.provider))!.secretKey, ckpt2),
  }));
  assert.equal(client.verifyCheckpoint(ckpt2, rem7), false);
});

test("v0.4.6 R6 [A08] Fip106SectorRegistry durable JSON round-trip, envelope codecs & Rust parity", () => {
  const vecDir = process.env.FORT_R6_VECTORS_DIR;
  if (!vecDir) {
    // Still test durable exportStateJson/fromStateJson & <= 1 pending replacement standalone!
    const kp = mlDsa65FromSeed(new Uint8Array(32).fill(0x5a));
    const profile = hexToBytes(FIP106_OBSERVATION_PROFILE);
    const asgn = new Uint8Array(32).fill(0x66);
    const zero = new Uint8Array(32);
    const reg = new Fip106SectorRegistry();
    reg.registerProfile(profile);
    reg.authorizeAssignment(asgn);
    const r42 = {
      chainId: 4080n,
      genesisHash: new Uint8Array(32).fill(0x22),
      profile,
      providerPubkey: kp.publicKey,
      sectorNumber: 42n,
      regEpoch: 7n,
      regAnchor: new Uint8Array(32).fill(0x44),
      regBeacon: new Uint8Array(32).fill(0x55),
      kind: 0 as const,
      assignmentId: zero,
      commD: new Uint8Array(32).fill(0x01),
      commC: new Uint8Array(32).fill(0x02),
      commR: new Uint8Array(32).fill(0x03),
      replacesPcId: zero,
      precommitHeight: 100n,
      minChallengeDelay: 10n,
      proveWindow: 50n,
    };
    const ids42 = deriveFip106Ids(r42);
    assert.equal(reg.precommit(r42, ids42.precommitId).ok, true);
    const snap = reg.exportStateJson();
    const restored = Fip106SectorRegistry.fromStateJson(snap);
    assert.equal(restored.isCommRReserved(r42.commR), true);
    assert.equal(restored.highWaterFor(ids42.provider), 42n);
    return;
  }

  const raw = JSON.parse(fs.readFileSync(path.join(vecDir, "a08-fip106.json"), "utf8"));
  const chainId = BigInt(raw.chain_id);
  const genesisHash = hexToBytes(raw.genesis_hash_hex);
  const profile = hexToBytes(raw.profile_hex);
  const pubkey = hexToBytes(raw.provider_pubkey_hex);
  const assignmentId = hexToBytes(raw.assignment_id_hex);
  const regAnchor = hexToBytes(raw.reg_anchor_hex);
  const beacon0 = hexToBytes(raw.beacon_0_hex);
  const zero = new Uint8Array(32);

  const s42 = raw.sector_42;
  const r42 = {
    chainId,
    genesisHash,
    profile,
    providerPubkey: pubkey,
    sectorNumber: BigInt(s42.sector_number),
    regEpoch: BigInt(s42.reg_epoch),
    regAnchor,
    regBeacon: beacon0,
    kind: s42.kind as 0 | 1,
    assignmentId: hexToBytes(s42.assignment_id_hex),
    commD: hexToBytes(s42.comm_d_hex),
    commC: hexToBytes(s42.comm_c_hex),
    commR: hexToBytes(s42.comm_r_hex),
    replacesPcId: hexToBytes(s42.replaces_pc_id_hex),
    precommitHeight: BigInt(s42.precommit_height),
    minChallengeDelay: BigInt(s42.min_delay),
    proveWindow: BigInt(s42.prove_window),
  };
  const ids42 = deriveFip106Ids(r42);
  assert.equal(bytesToHex(ids42.provider), raw.provider_id_hex);
  if (s42.reference_replica_id_hex) {
    assert.equal(bytesToHex(referenceReplicaId(ids42.provider, r42.sectorNumber, ids42.ticket, r42.commD)),
      s42.reference_replica_id_hex);
  }
  assert.equal(bytesToHex(ids42.ticket), s42.ticket_hex);
  assert.equal(bytesToHex(ids42.precommitId), s42.pc_id_hex);

  const screenIdx = deriveFip106ChallengeIndices(hexToBytes(s42.screen_seed_hex), 4);
  const chalIdx = deriveFip106ChallengeIndices(hexToBytes(s42.challenge_seed_hex), 4);
  assert.deepEqual(screenIdx, s42.screen_indices);
  assert.deepEqual(chalIdx, s42.challenge_indices);

  const pcProof = hexToBytes(s42.precommit_proof_hex);
  const pcBody = encodePreCommitUnsignedBody(ids42.context281, pubkey, r42.commC, r42.commR, pcProof);
  assert.equal(pcBody.length, s42.precommit_unsigned_len);
  assert.equal(bytesToHex(porepHash("message", pcBody)), s42.precommit_msg_digest_hex);

  const pvProof = hexToBytes(s42.provecommit_proof_hex);
  const pvBody = encodeProveCommitUnsignedBody(chainId, genesisHash, profile, ids42.precommitId, pvProof);
  assert.equal(pvBody.length, s42.provecommit_unsigned_len);
  assert.equal(bytesToHex(porepHash("message", pvBody)), s42.provecommit_msg_digest_hex);

  // Verify sectors 43 & 44 parity + JSON export/import persistence + permanent comm_r reservation!
  const s43 = raw.sector_43;
  const r43 = {
    ...r42,
    sectorNumber: BigInt(s43.sector_number),
    regEpoch: BigInt(s43.reg_epoch),
    kind: s43.kind as 0 | 1,
    assignmentId,
    commD: hexToBytes(s43.comm_d_hex),
    commC: hexToBytes(s43.comm_c_hex),
    commR: hexToBytes(s43.comm_r_hex),
    replacesPcId: hexToBytes(s43.replaces_pc_id_hex),
    precommitHeight: BigInt(s43.precommit_height),
  };
  const ids43 = deriveFip106Ids(r43);
  assert.equal(bytesToHex(ids43.ticket), s43.ticket_hex);
  assert.equal(bytesToHex(ids43.precommitId), s43.pc_id_hex);

  const s44 = raw.sector_44;
  const r44 = {
    ...r43,
    sectorNumber: BigInt(s44.sector_number),
    regEpoch: BigInt(s44.reg_epoch),
    commR: hexToBytes(s44.comm_r_hex),
    precommitHeight: BigInt(s44.precommit_height),
  };
  const ids44 = deriveFip106Ids(r44);
  assert.equal(bytesToHex(ids44.ticket), s44.ticket_hex);
  assert.equal(bytesToHex(ids44.precommitId), s44.pc_id_hex);

  const reg = new Fip106SectorRegistry();
  reg.registerProfile(profile);
  reg.authorizeAssignment(assignmentId);
  assert.equal(reg.precommit(r42, ids42.precommitId).ok, true);
  const re = Fip106SectorRegistry.fromStateJson(reg.exportStateJson());
  assert.equal(re.isCommRReserved(r42.commR), true);
  assert.equal(re.highWaterFor(ids42.provider), 42n);
  assert.equal(re.precommit({ ...r42, sectorNumber: 42n, commR: zero }, deriveFip106Ids({ ...r42, sectorNumber: 42n, commR: zero }).precommitId).ok, false);
});

test("v0.4.6 R6 [A11] verifies exact Rust-produced replayable ArchiveRegistry.for block-6 proof", () => {
  const vecDir = process.env.FORT_R6_VECTORS_DIR;
  if (!vecDir) {
    assert.notEqual(process.env.FORT_REQUIRE_SEGMENT_CERT, "1", "Rust vector directory required");
    return;
  }
  const raw = JSON.parse(fs.readFileSync(path.join(vecDir, "a11-replayable.json"), "utf8"));
  if (raw.cert_seg5) {
    assert(verifyFinalityCertificate(raw.cert_seg5, raw.chain_id, raw.roster, raw.min_quorum));
    assert.equal(raw.cert_seg5.height, 5);
    assert.equal(raw.cert_reg6.height, 6);
    assert.equal(raw.range_length, 2500);
    assert.equal(raw.chunks.length, 2);
    const manifest = Buffer.from(raw.manifest_body_hex, "hex");
    for (const start of [96, 288])
      assert.deepEqual(manifest.subarray(start, start + 32), Buffer.from(raw.cert_seg5.block_hash));
    for (const [i, name] of ["state_root", "accounts_root", "note_root", "nullifier_root"].entries())
      assert.deepEqual(manifest.subarray(128 + 32*i, 160 + 32*i), Buffer.from(raw.cert_seg5.roots[name]));
  } else if (process.env.FORT_REQUIRE_SEGMENT_CERT === "1") {
    assert.fail("expected the earlier segment certificate");
  }
  const parseSteps = (arr: Array<{ is_right: boolean; sibling_hex: string }>) =>
    arr.map((s) => ({ isRightSibling: s.is_right, siblingHash: hexToBytes(s.sibling_hex) }));

  const res = verifyCertifiedArchiveRangeTwoLevel(
    raw.roster,
    raw.chain_id,
    hexToBytes(raw.genesis_hash_hex),
    raw.min_quorum,
    raw.cert_reg6 as FinalityCertificateJson,
    {
      manifestBody: hexToBytes(raw.manifest_body_hex),
      registryAddress: hexToBytes(raw.registry_address_hex),
      registryAccountNonce: BigInt(raw.registry_account.nonce),
      registryAccountBalance: BigInt(raw.registry_account.balance),
      registryAccountCodeHash: raw.registry_account.code_hash_hex
        ? hexToBytes(raw.registry_account.code_hash_hex)
        : null,
      registryAccountStorageRoot: hexToBytes(raw.registry_account.storage_root_hex),
      manifestStorageKey: hexToBytes(raw.manifest_storage_key_hex),
      storageProof: parseSteps(raw.storage_proof),
      accountProof: parseSteps(raw.account_proof),
      provider: hexToBytes(raw.provider_hex),
      shardIndex: raw.shard_index,
      sectorOffset: BigInt(raw.sector_offset),
      rangeOffset: raw.range_offset,
      rangeLength: raw.range_length,
      requestedBytes: hexToBytes(raw.requested_bytes_hex),
      chunks: raw.chunks.map((c: { chunk_index: number; chunk_bytes_hex: string; steps: Array<{ is_right: boolean; sibling_hex: string }> }) => ({
        chunkIndex: c.chunk_index,
        chunkBytes: hexToBytes(c.chunk_bytes_hex),
        steps: parseSteps(c.steps),
      })),
    }
  );
  assert.equal(res.ok, true, `TS verifier rejected Rust A11 replayable proof: ${res.reason}`);
  assert.equal(res.manifestDigestHex, raw.expected_manifest_digest_hex);
});

test("FIP-106 reference replica identifier matches the pinned input vector", () => {
  const fill = (n: number) => new Uint8Array(32).fill(n);
  assert.equal(bytesToHex(referenceReplicaId(fill(1), 42n, fill(2), fill(3))),
    "f050b35daef7ee40858ab23c9524b8336e2e378fb5bc867f02d07bc59f5fc43a");
  assert.throws(() => referenceReplicaId(fill(1), -1n, fill(2), fill(3)));
});

test("FIP-108 padded archive placement agrees with Rust across sparse gaps", () => {
  function piece(id: number, offset: number, bytes: Uint8Array) {
    return { segment: new Uint8Array(32).fill(id), shard: 3, bytes, root: archiveShardRoot(bytes),
             usefulLen: bytes.length, offset };
  }
  const a = piece(1, 128, Uint8Array.from({length: 255}, (_, i) => i));
  const b = piece(2, 2**35-128, new Uint8Array(127).fill(255));
  assert.equal(bytesToHex(archiveCommD([a,b])),
    "a5904e708d6274b074028ae63ac18d69d8f59709c18a835b71a8870263ca410c");
  for (const bad of [{offset: 513}, {offset: 384}, {offset: 2**35}, {usefulLen: 126},
                     {root: a.root}, {segment: a.segment}, {shard: 10}, {offset: NaN}])
    assert.throws(() => archiveCommD([a, {...b, ...bad}]));
  assert.throws(() => archiveCommD([b,a]));
  assert.throws(() => archiveCommD([]));
  assert.equal(bytesToHex(archiveCommD([piece(1, 128, new Uint8Array(128))])),
    "077e5fde35c50a9303a55009e3498a4ebedff39c42b710b730d8ec7ac7afa63e");
});

import { treasuryVesting, VESTING_TERM_MS, MAINNET_CHAIN_ID, FINAL_TESTNET_CHAIN_ID } from "../src/index.js";
test("FIP-101 release uses block milliseconds on the production chain", () => {
  assert.deepEqual([MAINNET_CHAIN_ID, FINAL_TESTNET_CHAIN_ID, DEFAULT_CHAIN_ID], [4134,4314,4080]);
  let total = 0n;
  for (const role of ["grexie_treasury", "ecosystem_grants", "community_adoption", "security_research"] as const) {
    const at = (ms: bigint, paid=0n) => treasuryVesting(role,1000n,ms,paid);
    const {cap,vested}=at(1000n);
    total+=vested;
    assert.equal(at(999n).vested,0n);
    assert.equal(vested,cap/10n);
    assert.equal(at(1000n,vested).claimable,0n);
    assert.equal(at(1001n,vested).claimable,(cap-vested)/VESTING_TERM_MS);
    assert.equal(at(1000n+VESTING_TERM_MS/2n).vested,55n*cap/100n);
    assert.equal(at(1000n+VESTING_TERM_MS).vested,cap);
    assert.equal(at(1001n+VESTING_TERM_MS,cap).claimable,0n);
    assert.throws(()=>at(1000n,vested+1n));
    assert.throws(()=>at(-1n));
  }
  assert.equal(total,4_000_000n*10n**18n);
});

test("A18 diagnoses the original two-vote checkpoint and one-vote state transfer at 4080 height 20", () => {
  const c: FinalityCertificateJson = JSON.parse(fs.readFileSync("test/4080-height-20.json","utf8"));
  const roster = Array.from(FORTITUDE_TESTNET_ROSTER);
  assert.equal(c.height, 20);
  assert.equal(finalityRejection(c,4080,roster), null);
  const [first] = c.attestations;
  for (const attestations of [[first], [first, first]]) {
    const one = { ...c, attestations };
    assert.equal(finalityRejection(one,4080,roster), "insufficient_distinct_votes");
    assert.equal(verifyFinalityCertificate(one,4080,roster), false);
    assert.equal(verifyFinalityCertificate(one,4080,roster,1), false);
  }
  assert.equal(finalityRejection(c,4080,[]), "roster");
  assert.equal(finalityRejection(c,4080,roster,NaN), "threshold");
  assert.equal(finalityRejection({...c, height:21},4080,roster), "statement");
  assert.equal(finalityRejection({...c, attestations:[{...first, pubkey: []}]},4080,roster), "encoding");
  const damaged = structuredClone(c);
  damaged.attestations[0].signature[0] ^= 1;
  assert.equal(finalityRejection(damaged,4080,roster), "signature");
});
