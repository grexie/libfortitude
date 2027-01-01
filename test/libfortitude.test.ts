import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import {
  buildShieldedCloneDeployTx,
  buildShieldedContractCallTx,
  buildShieldedDeployTx,
  buildShieldedTransferTx,
  concatBytes,
  computeFip115BucketStateKey,
  computeFip115CustodyStateKey,
  foldCustodyIntoStateRoot,
  sha3256,
  computeFrc134PkHash,
  computeFrc134TicketId,
  computeFrc134TicketSigningDigest,
  computeFrc134VetoSigningDigest,
  encodeFortClonePayload,
  encodeFortDeployEnvelope,
  FIXED_FORT_FEES,
  fixedResourceBaseFee,
  FRC134_ASSURANCE,
  FRC134_SELECTORS,
  FRC134_TIMEOUT_POLICY,
  FRC134_VETO_MODE,
  INIT_SELECTOR,
  PROTOCOL_VERSION_V12_CLONE_INIT,
  bytesToHex,
  archiveCommD, archiveShardRoot,
  computeAccountCommitment,
  computeBlockHeaderHash,
  computeSupplyRoot,
  FORTITUDE_TESTNET_ROSTER,
  PROTOCOL_VERSION_V10_BFT,
  PROTOCOL_VERSION_V11_GENESIS_ECON,
  strictBftQuorum,
  computeFip109CommitteeRoot,
  computeHandoverDigest,
  computeHandoverDigestChainBound,
  computeLocalNoteMerklePath,
  computeReceiptDigest,
  computeShieldedPubInputsDigest,
  computeUnifiedStateRoot,
  countChurnChanges,
  decodeFortAddress,
  defaultGenesisHash,
  deriveContractAddress,
  deriveFip106ChallengeIndices,
  deriveFip106Ids,
  encodeFortAddress,
  encodeFrc4634Init,
  encodePreCommitUnsignedBody,
  encodeProveCommitUnsignedBody,
  encodeShieldedAddressV2,
  encodeShieldedAddressV3,
  Fip106SectorRegistry,
  FRC34_CIRCUITS,
  FRC734_CIRCUITS,
  FRC3455_CIRCUITS,
  FRC2634_CIRCUITS,
  FRC4634_CIRCUITS,
  STANDARD_FRC_CIRCUITS,
  getStandardFrcCircuit,
  referenceReplicaId,
  FIP106_OBSERVATION_PROFILE,
  Fip109LightClient,
  DOM_SPEND_PK,
  FRC34_INTERFACE_ID,
  FRC734_INTERFACE_ID,
  FRC3455_INTERFACE_ID,
  FRC2634_INTERFACE_ID,
  FRC2634_REVOCABLE_INTERFACE_ID,
  FRC2634_SCOPED_PERMIT_INTERFACE_ID,
  FRC4634_INTERFACE_ID,
  ShieldedMapTree,
  computeFrcDomainSeparator,
  deriveFrcKoalaSpendSk,
  deriveFrcOwnerPk,
  deriveFrcStealthOwner,
  deriveFrc34MapTag,
  deriveFrc34EntryCommitment,
  deriveFrc34MintNullifier,
  deriveFrc34Nullifier,
  encodeFrc34ShieldedMint,
  encodeL2Proof,
  proveForlicaCircuit,
  zkPoseidon2HashBytes,
  zkProveFip114L2,
  zkVerifyFip114L2,
  FORT_ZK_WASM_SHA256,
  FortitudeRpcClient,
  hexToBytes,
  isCanonicalKoalaSpendPk,
  koalaPoseidon2Permute16,
  maxChurnSeats,
  mlDsa65FromSeed,
  parseJsonSafeBigInt,
  porepHash,
  selectCappedCommittee,
  signMlDsa65,
  signPublicTx,
  smtKeyHash,
  smtLeafHash,
  smtNodeHash,
  smtValueHash,
  u32le,
  u64le,
  u128le,
  validateKoalaTreasuryRecipient,
  verifyCertifiedArchiveRange,
  verifyCertifiedArchiveRangeTwoLevel,
  verifyFip113ChunkProof,
  verifyFinalityCertificate,
  verifyNoteMerklePath,
  verifySmtProof,
  type FinalityCertificateJson,
  decodeI256Le,
  decodeShieldedAddress,
  decodeU256Le,
  DEFAULT_CHAIN_ID,
  deriveTag40,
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
  legacyPreDaoTreasuryRecipient,
  type LegacyPreDaoTreasury,
  mainnetTreasuryRecipient,
  type MainnetTreasury,
  treasuryPoolDestination,
  getWalletShieldedContractTag,
  hashPublicTxBody,
  i256le,
  initFortZk,
  parseTag32,
  parseTag40,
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
  zkDeriveSpendPk,
  zkDeriveStealthPkHash,
  zkNoteCommitment,
  zkNullifier,
} from "../src/index.js";

test("WebAuthnPrfWallet v1 derivation, v3 sender-bound tx IDs, 18-decimal BigInt signing & zeroize()", async () => {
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
  // Before initFortZk(), KoalaBear shieldedPaymentAddress & deriveContractTag must throw clearly
  assert.throws(() => w1.shieldedPaymentAddress, /initFortZk/);
  assert.throws(() => w1.deriveContractTag(wAcct1.address), /initFortZk/);
  await initFortZk();
  assert.equal(w1.shieldedPaymentAddress.viewing_ek.length, 1568);
  assert.equal(w1.shieldedPaymentAddress.spend_pk.length, 32);
  assert.deepEqual(w1.shieldedPaymentAddress, getWalletShieldedAddress(w1));
  assert.deepEqual(
    w1.deriveContractTag(wAcct1.address),
    getWalletShieldedContractTag(w1, wAcct1.address)
  );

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

  // [P1-08] + [LIB-M02] + [SDK-009] zeroize() wipes active TypedArray secret buffers and blocks ALL subsequent access
  assert.equal(w2.identity.seed, undefined);
  const w2SkRef = w2.identity.secretKey;
  const w2SpendRef = w2.spendKey;
  w2.zeroize();
  assert.equal(w2.zeroized, true);
  assert.ok(w2SkRef.every((b) => b === 0));
  assert.ok(w2SpendRef.every((b) => b === 0));
  assert.throws(() => w2.identity, /zeroized/);
  assert.throws(() => w2.viewing, /zeroized/);
  assert.throws(() => w2.spendKey, /zeroized/);
  assert.throws(() => w2.signPublicTx(sharedBody), /zeroized/);
  assert.throws(() => w2.shieldedPaymentAddress, /zeroized/);
  assert.throws(() => w2.deriveContractTag(wAcct1.address), /zeroized/);
  assert.throws(() => w2.spendPk, /zeroized/);
  assert.throws(() => getWalletShieldedAddress(w2), /zeroized/);
  assert.throws(() => getWalletShieldedContractTag(w2, wAcct1.address), /zeroized/);
});

test("uint256 / int256 LE codecs, FIP-4 selectors, FRC-165, and strict P1/09 address vs tag40/tag32 separation", () => {
  const maxU256 = (1n << 256n) - 1n;
  assert.equal(decodeU256Le(u256le(maxU256)), maxU256);
  const negI256 = -(1n << 200n) - 12345n;
  assert.equal(decodeI256Le(i256le(negI256)), negI256);

  assert.equal(fip4SelectorHex("supportsInterface(bytes4)"), "0x80ada41b");
  assert.equal(fip4SelectorHex("name()"), "0x07ba2a17");
  assert.equal(fip4SelectorHex("symbol()"), "0x231782d8");
  assert.equal(fip4SelectorHex("decimals()"), "0x5d1fb5f9");
  assert.equal(fip4SelectorHex("iconUrl()"), "0x2ad397d8");
  assert.equal(fip4SelectorHex("balanceOf(tag40)"), "0x900a5b6b");
  assert.equal(fip4SelectorHex("transfer(tag40,uint256)"), "0x0983a48d");
  assert.equal(fip4SelectorHex("approve(tag40,uint256)"), "0x3ae532dd");
  assert.equal(fip4SelectorHex("allowance(tag40,tag40)"), "0xc6a48dc1");
  assert.equal(fip4SelectorHex("transferFrom(tag40,tag40,uint256)"), "0x62bc3bd8");
  assert.equal(fip4SelectorHex("faucetDrip(tag40)"), "0xa731138a");
  assert.equal("0x" + bytesToHex(FRC165_INTERFACE_ID), "0x80ada41b");
  assert.equal("0x" + bytesToHex(FRC20_INTERFACE_ID), "0x4b0d7034");

  const rawTag = new Uint8Array(32).fill(0xab);
  const sup = encodeSupportsInterface(FRC20_INTERFACE_ID);
  assert.equal(bytesToHex(sup), "80ada41b4b0d7034");

  // [P1-09] + [FRC-003] parseTag32, parseTag40 AND default resolveFrc20RecipientTag/encodeFrc20TransferToAddress
  // MUST reject raw fort1... addresses unless legacy pre-V5 opt-in is explicitly supplied!
  const mockWallet = WebAuthnPrfWallet.fromMasterSecret(new Uint8Array(32).fill(0x11), 0);
  const contractAddr = WebAuthnPrfWallet.fromMasterSecret(new Uint8Array(32).fill(0x22), 0).address;
  const tag40 = deriveTag40(rawTag, DEFAULT_CHAIN_ID, contractAddr);
  assert.throws(() => parseTag32(mockWallet.address), /parseTag32 rejects raw fort1/);
  assert.throws(() => parseTag40(mockWallet.address), /tag40 rejects raw fort1/);
  assert.throws(() => resolveFrc20RecipientTag(mockWallet.address, contractAddr), /rejects fort1/);
  assert.throws(() => encodeFrc20TransferToAddress(mockWallet.address, contractAddr, 500n), /rejects fort1/);
  const scopedTag = resolveFrc20RecipientTag(mockWallet.address, contractAddr, {
    allowLegacyPublicAccount: true,
  });
  assert.equal(scopedTag.length, 40);
  assert.notEqual(bytesToHex(scopedTag.slice(0, 32)), bytesToHex(mockWallet.identity.addressBytes));
  const addrXfer = encodeFrc20TransferToAddress(mockWallet.address, contractAddr, 500n, {
    allowLegacyPublicAccount: true,
  });
  assert.equal(addrXfer.length, 76);
  assert.equal(bytesToHex(addrXfer.slice(4, 44)), bytesToHex(scopedTag));

  const init = encodeFrc20Init({
    name: "Fortitude Test Token",
    symbol: "tFRC20",
    decimals: 18,
    iconUrl: "https://fortitude.grexie.com/tokens/tfrc20.svg",
    initialSupply: 1_000_000n * 10n ** 18n,
    initialHolder: tag40,
  });
  assert.equal(bytesToHex(init.slice(0, 4)), "00000000");

  const drip = encodeTestnetFaucetDrip(tag40);
  assert.equal(drip.length, 44);
  assert.equal(bytesToHex(drip.slice(0, 4)), "a731138a");

  const xfer = encodeFrc20Transfer(tag40, 1_000n);
  assert.equal(xfer.length, 76);
  assert.equal(bytesToHex(xfer.slice(0, 4)), "0983a48d");
  assert.equal(xfer[44], 0xe8);
  assert.equal(xfer[45], 0x03);

  const keyHex = frc20BalanceStorageKeyHex(bytesToHex(rawTag));
  assert.ok(keyHex.startsWith("623a"));
  assert.equal(keyHex.length, 68);
  assert.equal(frc20BalanceStorageKeyHex(tag40), keyHex);
});

test("fort_zk.wasm client-side ML-KEM-1024 note sealing/opening, forts3: address & Poseidon2 caller_tag", async () => {
  await initFortZk();
  const alice = WebAuthnPrfWallet.fromMasterSecret(new Uint8Array(32).fill(0x31), 0);
  const bob = WebAuthnPrfWallet.fromMasterSecret(new Uint8Array(32).fill(0x32), 0);

  const bobPay = getWalletShieldedAddress(bob);
  const encoded = encodeShieldedAddressV3(bobPay);
  assert.ok(encoded.startsWith("forts3:"));
  const decoded = decodeShieldedAddress(encoded);
  assert.deepEqual(decoded.spend_pk, bobPay.spend_pk);
  assert.deepEqual(decoded.viewing_ek, bobPay.viewing_ek);

  // Two notes sealed to Bob MUST be completely unlinkable (fresh ML-KEM-1024 ciphertext, stealth_pk_hash, commitment)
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

test("v0.5.0 P1/06: explicit expectedChainId (4314), txHash matching, and out_of_range status distinction", async () => {
  assert.equal(DEFAULT_CHAIN_ID, 4314);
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
    expectedChainId: 4314,
    expectedTxHashHex: "11".repeat(32),
  });
  assert.equal(wrongChain.status, "chain_mismatch");

  const wrongHash = await verifyReceiptDetailed(fakeRpc, dummyReceipt, cert4079, {
    expectedChainId: 4079,
    expectedTxHashHex: "22".repeat(32),
  });
  assert.equal(wrongHash.status, "tx_hash_mismatch");
});

test("[A14 + MONETARY-012] mainnet treasury roles map to canonical FIP-101/FIP-116 destinations & historical pre-DAO pins", () => {
  const expectedPreDao: Record<LegacyPreDaoTreasury, string> = {
    grexie_treasury: "fort1g4cksmed4xdl9hlzegpa7c5ns6lwq2cw7qtqe8mcdxytlg8r5nystpsduq",
    ecosystem_grants: "fort1n3m39th689j2hwpzl7glwh7f9p89qlddd8wd9dtxgg7j3txzamksscxgv5",
    community_adoption: "fort10jjjvpducauh95kc4aqyugddu7w9qssth5ux2792hyg7jysjg48s9qlpjf",
    security_research: "fort1ezyzeqc4ss3ajwn7aahqazqypvw3dekv6j2nlk2rq9pmkgvwf5xsn7sxkj",
  };
  const spends = new Set<string>();
  const views = new Set<string>();
  for (const role of Object.keys(expectedPreDao) as LegacyPreDaoTreasury[]) {
    const legacy = legacyPreDaoTreasuryRecipient(role);
    const recipient = legacy.recipient;
    assert.equal(recipient.display_id, expectedPreDao[role]);
    // Historical pre-DAO forts2: pins pass with allowRetiredPreDaoFixture opt-in & forts2: round-trip
    assert.deepEqual(validateKoalaTreasuryRecipient(recipient, { allowRetiredPreDaoFixture: true }), recipient);
    const text = encodeShieldedAddressV2(recipient);
    assert.match(text, /^forts2:[A-Za-z0-9_-]{1627}$/);
    assert.throws(() => decodeShieldedAddress(text), /rejected on Protocol V16/);
    assert.deepEqual(decodeShieldedAddress(text, { allowLegacyMlKem768: true }), recipient);
    spends.add(bytesToHex(Uint8Array.from(recipient.spend_pk)));
    views.add(bytesToHex(Uint8Array.from(recipient.viewing_ek)));
    recipient.spend_pk.fill(0);
    assert.equal(encodeShieldedAddressV2(legacyPreDaoTreasuryRecipient(role).recipient), text);
  }
  assert.equal(spends.size, 4);
  assert.equal(views.size, 4);
  // Active mainnet shielded recipient is FIP-118 ML-KEM-1024 grexie_treasury; DAO-governed roles reject unless explicit pre-DAO opt-in
  const grexieActive = mainnetTreasuryRecipient("grexie_treasury");
  assert.equal(grexieActive.display_id, "fort10ukha7h8v58fdj3fp4dyjglaqd9v5zq6ncxswyj8rraf8cvks6xs8lpw5d");
  assert.equal(grexieActive.viewing_ek.length, 1568);
  assert.throws(() => mainnetTreasuryRecipient("ecosystem_grants"), /Fortitude Grants DAO/);
  assert.throws(() => mainnetTreasuryRecipient("sponsored_transactions"), /Fortitude Grants DAO/);
  assert.equal(
    treasuryPoolDestination(4134, "grexie_treasury").beneficiaryKind,
    "shielded_wallet"
  );
  assert.equal(
    treasuryPoolDestination(4134, "sponsored_transactions").beneficiaryKind,
    "grants_dao_pool"
  );
  for (const unknown of ["validator_rewards", "__proto__", "constructor", ["grexie_treasury"]]) {
    assert.throws(() => mainnetTreasuryRecipient(unknown as MainnetTreasury), /unknown FIP-101/);
  }
});

test("[A14 + A05] Grexie treasury display_id parity across WebAuthnPrfWallet & decodeShieldedAddress + V5 wallet release check", async () => {
  await initFortZk();

  const GREXIE_TREASURY = encodeShieldedAddressV3(mainnetTreasuryRecipient("grexie_treasury"));
  const decodedTreasury = decodeShieldedAddress(GREXIE_TREASURY);
  assert.equal(encodeShieldedAddressV3(decodedTreasury), GREXIE_TREASURY);
  assert.deepEqual(decodeShieldedAddress(JSON.stringify(decodedTreasury)), decodedTreasury);
  const keys = {spend_pk: decodedTreasury.spend_pk, viewing_ek: decodedTreasury.viewing_ek};
  assert.deepEqual(decodeShieldedAddress(JSON.stringify(keys)), decodedTreasury);
  // @ts-expect-error Untyped callers must provide the display ID when encoding.
  assert.throws(() => encodeShieldedAddressV3(keys), /display ID/);
  const wrong = {...decodedTreasury, display_id: "fort1wrong"};
  assert.throws(() => decodeShieldedAddress(JSON.stringify(wrong)), /display ID/);
  assert.throws(() => encodeShieldedAddressV3(wrong), /display ID/);
  assert.throws(() => decodeShieldedAddress(GREXIE_TREASURY + "=="));
  for (const first of [-1, 256, true, "0", 0.5, null]) {
    const spend_pk = [first, ...decodedTreasury.spend_pk.slice(1)];
    assert.throws(() =>
      decodeShieldedAddress(JSON.stringify({spend_pk, viewing_ek: decodedTreasury.viewing_ek}))
    );
  }
  assert.throws(() => encodeShieldedAddressV3({...decodedTreasury, viewing_ek: Array(1568).fill(255)}));
  assert.throws(() => encodeShieldedAddressV3({...decodedTreasury, spend_pk: Array(32).fill(255)}));
  assert.equal(
    decodedTreasury.display_id,
    "fort10ukha7h8v58fdj3fp4dyjglaqd9v5zq6ncxswyj8rraf8cvks6xs8lpw5d"
  );
  assert.equal(
    bytesToHex(new Uint8Array(decodedTreasury.spend_pk)),
    "4d2252453ed5442f12868062cf6a756f83848c11346af216fb3222301e9ccf06"
  );

  // WebAuthnPrfWallet.shieldedPaymentAddress MUST derive canonical KoalaBear keys matching decodeShieldedAddress & Rust!
  const w = WebAuthnPrfWallet.fromMasterSecret(new Uint8Array(32).fill(0x77), 0);
  const direct = w.shieldedPaymentAddress;
  assert.equal(isCanonicalKoalaSpendPk(Uint8Array.from(direct.spend_pk)), true);
  assert.deepEqual(validateKoalaTreasuryRecipient(direct), direct);
  const roundTripped = decodeShieldedAddress(encodeShieldedAddressV3(direct));
  assert.equal(
    direct.display_id,
    roundTripped.display_id,
    "WebAuthnPrfWallet display_id MUST match canonical spend_pk || viewing_ek digest"
  );

  // [A05] Wallet release check: verify expectedChainId === 4314, txHash enforcement, and pinned-roster finality!
  assert.equal(DEFAULT_CHAIN_ID, 4314);
  const fakeRpc: any = {
    getNearestFinalityCertificate: async () => null,
    getBlockHeader: async () => null,
  };
  const receipt4314: any = {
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
    chain_id: 4314,
    genesis_hash: Array(32).fill(0),
    height: 20,
    block_hash: Array(32).fill(0),
    roots: { state_root: [], accounts_root: [], note_root: [], nullifier_root: [] },
    manifest_hash: Array(32).fill(0),
    attestations: [],
  };
  const failedFinality = await verifyReceiptDetailed(fakeRpc, receipt4314, badCert, {
    expectedChainId: 4314,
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
  const v1Pins = { expectedManifestStorageKey: regKey };
  assert.equal(verifyCertifiedArchiveRange(roster, Number(chainId), genesis, 3, cert, validArchResp, v1Pins).ok, true);
  assert.equal(verifyCertifiedArchiveRange(roster, Number(chainId), genesis, 3, cert, { ...validArchResp, provider: providers[6] }, v1Pins).ok, false);
  assert.equal(verifyCertifiedArchiveRange(roster, Number(chainId), genesis, 3, cert, { ...validArchResp, shardIndex: 8 }, v1Pins).ok, false);
  assert.equal(verifyCertifiedArchiveRange(roster, Number(chainId), genesis, 3, cert, { ...validArchResp, sectorOffset: 1n }, v1Pins).ok, false);
  const badRange = shard7.slice(5000, 9000);
  badRange[0] ^= 1;
  assert.equal(verifyCertifiedArchiveRange(roster, Number(chainId), genesis, 3, cert, { ...validArchResp, requestedBytes: badRange }, v1Pins).ok, false);
  const badMan = manifestBody.slice();
  badMan[40] ^= 0xff;
  assert.equal(verifyCertifiedArchiveRange(roster, Number(chainId), genesis, 3, cert, { ...validArchResp, manifestBody: badMan }, v1Pins).ok, false);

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
  const pins = { expectedRegistryAddress: regAddr, expectedManifestStorageKey: storageKey };
  assert.equal(verifyCertifiedArchiveRangeTwoLevel(roster, 4080, genesis, 3, certReg, resp, pins).ok, true);
  // Sub-BFT minQuorum (2 of 3 < strictBftQuorum(3)=3) MUST fail closed ([SDK-006])
  assert.equal(verifyCertifiedArchiveRangeTwoLevel(roster, 4080, genesis, 2, certReg, resp, pins).ok, false);
  // Missing or mismatched expectedRegistryAddress MUST fail closed ([LIB-H08])
  // @ts-expect-error testing untyped omission
  assert.equal(verifyCertifiedArchiveRangeTwoLevel(roster, 4080, genesis, 3, certReg, resp, undefined).ok, false);
  assert.equal(
    verifyCertifiedArchiveRangeTwoLevel(roster, 4080, genesis, 3, certReg, resp, {
      expectedRegistryAddress: fill32(0x99),
      expectedManifestStorageKey: storageKey,
    }).ok,
    false
  );
  // Omitted expectedManifestStorageKey MUST fail closed ([LIB-03])
  // @ts-expect-error testing untyped omission
  assert.equal(verifyCertifiedArchiveRangeTwoLevel(roster, 4080, genesis, 3, certReg, resp, { expectedRegistryAddress: regAddr }).ok, false);
  // Circular manifest (segCkptH === certReg.height = 6) MUST be rejected
  assert.equal(verifyCertifiedArchiveRangeTwoLevel(roster, 4080, genesis, 3, certReg, { ...resp, manifestBody: mkManifest(5n, 6n) }, pins).ok, false);
  // Bad provider/shard/offset/bytes/storageRoot/accountCommitment all rejected
  assert.equal(verifyCertifiedArchiveRangeTwoLevel(roster, 4080, genesis, 3, certReg, { ...resp, provider: providers[6] }, pins).ok, false);
  assert.equal(verifyCertifiedArchiveRangeTwoLevel(roster, 4080, genesis, 3, certReg, { ...resp, shardIndex: 8 }, pins).ok, false);
  assert.equal(verifyCertifiedArchiveRangeTwoLevel(roster, 4080, genesis, 3, certReg, { ...resp, sectorOffset: 1n }, pins).ok, false);
  assert.equal(verifyCertifiedArchiveRangeTwoLevel(roster, 4080, genesis, 3, certReg, { ...resp, registryAccountNonce: 1n }, pins).ok, false);
  assert.equal(verifyCertifiedArchiveRangeTwoLevel(roster, 4080, genesis, 3, certReg, { ...resp, registryAccountStorageRoot: fill32(0xff) }, pins).ok, false);
  const badBytes = shards[7].slice(5000, 9000);
  badBytes[10] ^= 1;
  assert.equal(verifyCertifiedArchiveRangeTwoLevel(roster, 4080, genesis, 3, certReg, { ...resp, requestedBytes: badBytes }, pins).ok, false);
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

  const a13ChainCtx = { chainId: 4314n, genesisHash: defaultGenesisHash(4314) };
  const client = new Fip109LightClient(e1, a13ChainCtx);
  const stateRoot = sha3_256(new TextEncoder().encode("fort:v045:a13:state"));

  // 2-seat churn (> max(1, floor(12/10)) = 1) MUST fail and freeze Epoch 1!
  const e2BadChurn = selectCappedCommittee(2n, [
    ...e1Cands.slice(0, 10),
    { provider: kps[12].provider, pubkey: kps[12].pubkey, weight: 850n },
    { provider: kps[13].provider, pubkey: kps[13].pubkey, weight: 850n },
  ]);
  const dBad = computeHandoverDigestChainBound(
    a13ChainCtx.chainId,
    a13ChainCtx.genesisHash,
    e1.root,
    e2BadChurn.root,
    e2BadChurn.denominator,
    100n,
    stateRoot
  );
  const sigsFull = e1.seats.slice(0, 9).map((s) => ({
    provider: s.provider,
    signature: signMlDsa65(byProv.get(bytesToHex(s.provider))!.secretKey, dBad),
  }));
  assert.equal(client.applyHandover({ prevRoot: e1.root, nextCommittee: e2BadChurn, boundaryHeight: 100n, stateRoot, sigs: sigsFull, useWeightedHandoverDigest: false }).ok, false);
  // [LIB-02]: invalid/unauthenticated handover MUST NOT poison client.isStalled()!
  assert.equal(client.isStalled(), false);
  assert.equal(bytesToHex(client.activeCommittee().root), bytesToHex(e1.root));

  // < 10 seats MUST fail closed inside selectCappedCommittee ([LIB-02])
  assert.throws(() => selectCappedCommittee(2n, e1Cands.slice(0, 9)), /at least 10/);
  // Explicit timeout/missed-epoch transition sets stalled, cleared upon valid handover
  client.markStalled();
  assert.equal(client.isStalled(), true);

  // Valid 1-seat churn (drop 11, admit 12)
  const e2 = selectCappedCommittee(2n, [
    ...e1Cands.slice(0, 11),
    { provider: kps[12].provider, pubkey: kps[12].pubkey, weight: 850n },
  ]);
  assert.equal(e2.body.length, 500);
  const dOk = computeHandoverDigestChainBound(
    a13ChainCtx.chainId,
    a13ChainCtx.genesisHash,
    e1.root,
    e2.root,
    e2.denominator,
    100n,
    stateRoot
  );
  // Stalled handover (<= 2/3 weight, 7 of 12) keeps Epoch 1 active
  const sigs7 = e1.seats.slice(0, 7).map((s) => ({
    provider: s.provider,
    signature: signMlDsa65(byProv.get(bytesToHex(s.provider))!.secretKey, dOk),
  }));
  assert.equal(client.applyHandover({ prevRoot: e1.root, nextCommittee: e2, boundaryHeight: 100n, stateRoot, sigs: sigs7, useWeightedHandoverDigest: false }).ok, false);
  assert.equal(bytesToHex(client.activeCommittee().root), bytesToHex(e1.root));

  // > 2/3 weight (9 of 12) promotes Epoch 2 cleanly!
  const sigs9 = e1.seats.slice(0, 9).map((s) => ({
    provider: s.provider,
    signature: signMlDsa65(byProv.get(bytesToHex(s.provider))!.secretKey, dOk),
  }));
  assert.equal(client.applyHandover({ prevRoot: e1.root, nextCommittee: e2, boundaryHeight: 100n, stateRoot, sigs: sigs9, useWeightedHandoverDigest: false }).ok, true);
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
    assert(
      verifyFinalityCertificate(
        raw.cert_seg5,
        raw.chain_id,
        raw.roster,
        raw.min_quorum,
        hexToBytes(raw.genesis_hash_hex)
      )
    );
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
    },
    {
      expectedRegistryAddress: hexToBytes(raw.registry_address_hex),
      expectedManifestStorageKey: hexToBytes(raw.manifest_storage_key_hex),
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

test("[v0.5.1 LIB-C04] Protocol V7/V8 fort:rcpt:v3: eventful receipt hashing", async () => {
  const { sha3_256 } = await import("@noble/hashes/sha3");
  const te = new TextEncoder();
  const baseReceipt = {
    tx_hash: Array(32).fill(0x42),
    block_height: 123,
    tx_index: 4,
    success: true,
    status: "Success",
    fuel_consumed: 50_000,
    gas_paid: "123456789012345678901234567890",
    base_fee_burned: "100000000000000000000",
    priority_tip: "23456789012345678901234567890",
    deployed_contract: null,
    output: [0xde, 0xad],
  };

  // Empty or absent events MUST preserve exact fort:rcpt:v2: digest
  const dNoEvents = computeReceiptDigest(baseReceipt);
  const dEmptyEvents = computeReceiptDigest({ ...baseReceipt, events: [] });
  assert.deepEqual(dNoEvents, dEmptyEvents);

  // Non-empty events MUST switch domain prefix to fort:rcpt:v3: and append u32le(len) || (u32le(ev.len) || ev)*
  const ev0 = [1, 2, 3];
  const ev1 = [0xaa, 0xbb];
  const eventful = { ...baseReceipt, events: [ev0, ev1] };
  const dV3 = computeReceiptDigest(eventful);
  assert.notEqual(bytesToHex(dV3), bytesToHex(dNoEvents));

  // Independently recompute fort:rcpt:v3: byte-for-byte
  const statusB = te.encode(baseReceipt.status);
  const u128 = (v: bigint) => {
    const out = new Uint8Array(16);
    let x = v;
    for (let i = 0; i < 16; i++) { out[i] = Number(x & 0xffn); x >>= 8n; }
    return out;
  };
  const parts = [
    te.encode("fort:rcpt:v3:"),
    new Uint8Array(baseReceipt.tx_hash),
    u64le(baseReceipt.block_height),
    u32le(baseReceipt.tx_index),
    new Uint8Array([1]),
    u32le(statusB.length),
    statusB,
    u64le(baseReceipt.fuel_consumed),
    u128(BigInt(baseReceipt.gas_paid)),
    u128(BigInt(baseReceipt.base_fee_burned)),
    u128(BigInt(baseReceipt.priority_tip)),
    new Uint8Array([0]),
    u32le(2),
    new Uint8Array([0xde, 0xad]),
    u32le(2),
    u32le(3),
    new Uint8Array(ev0),
    u32le(2),
    new Uint8Array(ev1),
  ];
  const total = parts.reduce((a, b) => a + b.length, 0);
  const buf = new Uint8Array(total);
  let off = 0;
  for (const p of parts) { buf.set(p, off); off += p.length; }
  assert.equal(bytesToHex(dV3), bytesToHex(sha3_256(buf)));
});

test("[v0.5.1 LIB-C05] BigInt-safe JSON parsing preserves u128 > 2^53 without corrupting string literals", async (t) => {
  const hugeU128 = "340282366920938463463374607431768211455";
  const bigU64 = "18446744073709551615";
  const trickyLiteral = 'error: "gas_paid": 999999999999999999999999 and \\"balance\\": 12345678901234567890123';
  const rawJson =
    `{"tx_hash":[1,2],"block_height":42,"gas_paid":${hugeU128},"base_fee_burned":9007199254740993,` +
    `"priority_tip":0,"status":${JSON.stringify(trickyLiteral)},"extra_u64":${bigU64},"disclosed_value":null}`;

  const parsed = parseJsonSafeBigInt(rawJson);
  assert.equal(parsed.gas_paid, hugeU128);
  assert.equal(BigInt(parsed.gas_paid), (1n << 128n) - 1n);
  assert.equal(parsed.base_fee_burned, "9007199254740993");
  assert.equal(parsed.priority_tip, "0");
  assert.equal(parsed.block_height, 42);
  assert.equal(parsed.extra_u64, bigU64);
  assert.equal(parsed.disclosed_value, null);
  assert.equal(parsed.status, trickyLiteral, "string literals MUST NEVER be corrupted");

  // Also verify FortitudeRpcClient.getReceipt uses BigInt-safe parsing end-to-end
  const rpc = new FortitudeRpcClient("https://rpc.invalid");
  t.mock.method(globalThis, "fetch", async () => new Response(rawJson, { status: 200 }));
  const rcpt = await rpc.getReceipt("abcd");
  assert.equal(rcpt.gas_paid, hugeU128);
  assert.equal(rcpt.status, trickyLiteral);
});

test("[v0.5.1 LIB-H08] Fip109LightClient rejects body mismatch, pubkey swap, duplicate providers, mass removal, and non-monotonic epoch", async () => {
  const { sha3_256 } = await import("@noble/hashes/sha3");
  const fill32 = (b: number) => new Uint8Array(32).fill(b);
  const kps = Array.from({ length: 14 }, (_, i) => {
    const kp = mlDsa65FromSeed(fill32(0xa0 + i));
    return { provider: kp.addressBytes, pubkey: kp.publicKey, secretKey: kp.secretKey };
  });
  const byProv = new Map(kps.map((k) => [bytesToHex(k.provider), k]));
  const baseCands = kps.slice(0, 12).map((k) => ({ provider: k.provider, pubkey: k.pubkey, weight: 1000n }));

  // selectCappedCommittee MUST deduplicate duplicate provider entries
  const dupSnap = selectCappedCommittee(1n, [...baseCands, { ...baseCands[0], weight: 500n }]);
  assert.equal(dupSnap.seats.length, 12);

  // Symmetric churn catches mass removals (12 -> 10 drops 2 seats, adds 0)
  assert.equal(countChurnChanges(baseCands, baseCands.slice(0, 10)), 2);

  const h08ChainCtx = { chainId: 4314n, genesisHash: defaultGenesisHash(4314) };
  const client = new Fip109LightClient(dupSnap, h08ChainCtx);
  const stateRoot = sha3_256(new TextEncoder().encode("fort:v051:h08:state"));
  const signHandover = (next: ReturnType<typeof selectCappedCommittee>) => {
    const d = computeHandoverDigestChainBound(
      h08ChainCtx.chainId,
      h08ChainCtx.genesisHash,
      dupSnap.root,
      next.root,
      next.denominator,
      200n,
      stateRoot
    );
    return dupSnap.seats.slice(0, 9).map((s) => ({
      provider: s.provider,
      signature: signMlDsa65(byProv.get(bytesToHex(s.provider))!.secretKey, d),
    }));
  };

  // Valid epoch 2 snapshot
  const e2Valid = selectCappedCommittee(2n, [
    ...baseCands.slice(0, 11),
    { provider: kps[12].provider, pubkey: kps[12].pubkey, weight: 1000n },
  ]);

  // 1) Body mismatch: forged body bytes hashed into root while seats claim something else
  const forgedBody = e2Valid.body.slice();
  forgedBody[0] ^= 0x01;
  const bodyMismatch = {
    ...e2Valid,
    body: forgedBody,
    root: computeFip109CommitteeRoot(forgedBody),
  };
  assert.equal(
    client.applyHandover({
      prevRoot: dupSnap.root,
      nextCommittee: bodyMismatch,
      boundaryHeight: 200n,
      stateRoot,
      sigs: signHandover(bodyMismatch),
      useWeightedHandoverDigest: false,
    }).ok,
    false
  );

  // 2) Pubkey substitution (real provider ID, attacker pubkey!)
  const swappedPubkey = {
    ...e2Valid,
    seats: e2Valid.seats.map((s, idx) => (idx === 0 ? { ...s, pubkey: kps[13].pubkey } : s)),
  };
  assert.equal(
    client.applyHandover({
      prevRoot: dupSnap.root,
      nextCommittee: swappedPubkey,
      boundaryHeight: 200n,
      stateRoot,
      sigs: signHandover(swappedPubkey),
      useWeightedHandoverDigest: false,
    }).ok,
    false
  );

  // 3) Non-monotonic epoch (epoch 1 <= active epoch 1)
  const sameEpoch = selectCappedCommittee(1n, baseCands);
  assert.equal(
    client.applyHandover({
      prevRoot: dupSnap.root,
      nextCommittee: sameEpoch,
      boundaryHeight: 200n,
      stateRoot,
      sigs: signHandover(sameEpoch),
      useWeightedHandoverDigest: false,
    }).ok,
    false
  );

  // 4) Mass removal (drop 2 seats, add 0 -> symmetric churn = 2 > maxChurnSeats(12)=1)
  const massRemoval = selectCappedCommittee(2n, baseCands.slice(0, 10));
  assert.equal(
    client.applyHandover({
      prevRoot: dupSnap.root,
      nextCommittee: massRemoval,
      boundaryHeight: 200n,
      stateRoot,
      sigs: signHandover(massRemoval),
      useWeightedHandoverDigest: false,
    }).ok,
    false
  );
});

test("[v0.5.1 LIB-H08] archive.ts enforces chunkIndex bit-direction & expectedDepth", async () => {
  const { sha3_256 } = await import("@noble/hashes/sha3");
  const utf8 = (s: string) => new TextEncoder().encode(s);
  const concat = (...ps: Uint8Array[]) => {
    const out = new Uint8Array(ps.reduce((a, p) => a + p.length, 0));
    let o = 0;
    for (const p of ps) { out.set(p, o); o += p.length; }
    return out;
  };
  const c0 = utf8("chunk-0");
  const c1 = utf8("chunk-1");
  const l0 = sha3_256(concat(utf8("fort:fip113:lf:"), c0));
  const l1 = sha3_256(concat(utf8("fort:fip113:lf:"), c1));
  const root = sha3_256(concat(utf8("fort:fip113:nd1:"), l0, l1));

  // Correct chunkIndex 0 (left child -> sibling is right)
  assert.equal(verifyFip113ChunkProof(0, c0, [{ isRightSibling: true, siblingHash: l1 }], root, 1), true);
  // Wrong chunkIndex 1 claimed for chunk 0's proof -> MUST reject!
  assert.equal(verifyFip113ChunkProof(1, c0, [{ isRightSibling: true, siblingHash: l1 }], root, 1), false);
  // Wrong expectedDepth -> MUST reject!
  assert.equal(verifyFip113ChunkProof(0, c0, [{ isRightSibling: true, siblingHash: l1 }], root, 2), false);
});

test("[v0.5.1 LIB-H09] verifyFinalityCertificate hardening & local KoalaBear Poseidon2 note Merkle tree", async (t) => {
  const { sha3_256 } = await import("@noble/hashes/sha3");
  const utf8 = (s: string) => new TextEncoder().encode(s);
  const fill32 = (b: number) => new Uint8Array(32).fill(b);
  const concat = (...ps: Uint8Array[]) => {
    const out = new Uint8Array(ps.reduce((a, p) => a + p.length, 0));
    let o = 0;
    for (const p of ps) { out.set(p, o); o += p.length; }
    return out;
  };

  // 1) Pure-TS KoalaBear Poseidon2-16 permutation MUST match p3-koala-bear reference test vector!
  const p2Input = [
    894848333n, 1437655012n, 1200606629n, 1690012884n, 71131202n, 1749206695n, 1717947831n,
    120589055n, 19776022n, 42382981n, 1831865506n, 724844064n, 171220207n, 1299207443n, 227047920n,
    1783754913n,
  ];
  const p2Expected = [
    1934285469n, 604889435n, 133449501n, 1026180808n, 1830659359n, 176667110n, 1391183747n,
    351743874n, 1238264085n, 1292768839n, 2023573270n, 1201586780n, 1360691759n, 1230682461n,
    748270449n, 651545025n,
  ];
  koalaPoseidon2Permute16(p2Input);
  assert.deepEqual(p2Input, p2Expected);

  // 2) Local note-tree Merkle path & RPC getNoteMerklePath verification against certified note_root
  await initFortZk();
  const cms = [
    zkDeriveSpendPk(fill32(1)),
    zkDeriveSpendPk(fill32(2)),
    zkDeriveSpendPk(fill32(3)),
  ];
  const { noteRoot, path: localPath } = computeLocalNoteMerklePath(cms, 1);
  assert.equal(verifyNoteMerklePath(cms[1], localPath, noteRoot), true);
  assert.equal(verifyNoteMerklePath(cms[0], localPath, noteRoot), false);

  const rpc = new FortitudeRpcClient("https://rpc.invalid");
  t.mock.method(globalThis, "fetch", async () =>
    Response.json({ note_root: bytesToHex(noteRoot), path: localPath })
  );
  const verified = await rpc.getNoteMerklePath(1, { expectedNoteRoot: noteRoot, commitment: cms[1] });
  assert.equal(verified.path.leaf_index, 1);
  await assert.rejects(
    rpc.getNoteMerklePath(1, { expectedNoteRoot: fill32(0xee), commitment: cms[1] }),
    /does not match certified note_root/
  );
  await assert.rejects(
    rpc.getNoteMerklePath(1, { expectedNoteRoot: noteRoot, commitment: cms[0] }),
    /failed KoalaBear Poseidon2 verification/
  );

  // 3) verifyFinalityCertificate rejects empty roster, wrong sig_alg, inconsistent protocol_version, and bad unified state_root
  const chainId = 4314;
  const genesis = defaultGenesisHash(chainId);
  const acctsRoot = fill32(0x11);
  const nullRoot = fill32(0x33);
  const stateRoot = computeUnifiedStateRoot(acctsRoot, noteRoot, nullRoot);
  const blkHash = fill32(0x44);
  const manifestHash = fill32(0x55);

  const mkAtt = (seedByte: number, protocolVersion = 10, sigAlg = "MlDsa65") => {
    const kp = mlDsa65FromSeed(fill32(seedByte));
    const tsMs = 1_797_850_000_000n;
    const digest = sha3_256(
      concat(
        utf8("fort:ckpt:v2:"),
        u64le(chainId),
        genesis,
        u32le(protocolVersion),
        u64le(10n),
        u64le(tsMs),
        blkHash,
        stateRoot,
        acctsRoot,
        noteRoot,
        nullRoot,
        manifestHash,
        kp.addressBytes
      )
    );
    return {
      validator: kp.address,
      att: {
        chain_id: chainId,
        genesis_hash: Array.from(genesis),
        protocol_version: protocolVersion,
        height: 10,
        timestamp_ms: Number(tsMs),
        block_hash: Array.from(blkHash),
        roots: {
          state_root: Array.from(stateRoot),
          accounts_root: Array.from(acctsRoot),
          note_root: Array.from(noteRoot),
          nullifier_root: Array.from(nullRoot),
        },
        manifest_hash: Array.from(manifestHash),
        validator: kp.address,
        sig_alg: sigAlg,
        pubkey: Array.from(kp.publicKey),
        signature: Array.from(signMlDsa65(kp.secretKey, digest)),
      },
    };
  };
  const v0 = mkAtt(0xc1);
  const v1 = mkAtt(0xc2);
  const roster = [v0.validator, v1.validator];
  const validCert: FinalityCertificateJson = {
    chain_id: chainId,
    genesis_hash: Array.from(genesis),
    height: 10,
    block_hash: Array.from(blkHash),
    roots: {
      state_root: Array.from(stateRoot),
      accounts_root: Array.from(acctsRoot),
      note_root: Array.from(noteRoot),
      nullifier_root: Array.from(nullRoot),
    },
    manifest_hash: Array.from(manifestHash),
    attestations: [v0.att, v1.att],
  };
  assert.equal(verifyFinalityCertificate(validCert, chainId, roster, 2), true);
  // Empty trustedValidators MUST be rejected!
  assert.equal(verifyFinalityCertificate(validCert, chainId, [], 2), false);
  assert.equal(verifyFinalityCertificate(validCert, chainId, [v0.validator], 2), false);
  // Unknown sig_alg MUST be rejected!
  const badAlgCert: FinalityCertificateJson = {
    ...validCert,
    attestations: [{ ...v0.att, sig_alg: "MlDsa87" }, v1.att],
  };
  assert.equal(verifyFinalityCertificate(badAlgCert, chainId, roster, 2), false);
  // Inconsistent protocol_version across attestations MUST be rejected!
  const v1OtherPv = mkAtt(0xc2, 7);
  assert.equal(
    verifyFinalityCertificate({ ...validCert, attestations: [v0.att, v1OtherPv.att] }, chainId, roster, 2),
    false
  );
  // Corrupted unified state_root MUST be rejected!
  const badStateCert: FinalityCertificateJson = {
    ...validCert,
    roots: { ...validCert.roots, state_root: Array(32).fill(0xff) },
  };
  assert.equal(verifyFinalityCertificate(badStateCert, chainId, roster, 2), false);
  // verifyMlDsa65 MUST return false (never throw) on malformed key/sig lengths
  assert.equal(verifyMlDsa65(new Uint8Array(5), new Uint8Array(32), new Uint8Array(5)), false);
});

test("[v0.5.1 LIB-C03 + LIB-M02 + LIB-L01] forts2: checksum, hexToBytes/u32le/u64le/Bech32m, signPublicTx sender check & wallet secret validation", async () => {
  await initFortZk();
  const w = WebAuthnPrfWallet.fromMasterSecret(new Uint8Array(32).fill(0x91), 0);
  const wOther = WebAuthnPrfWallet.fromMasterSecret(new Uint8Array(32).fill(0x92), 0);

  // forts3: FIP-118 ML-KEM-1024 checksummed address round-trip & single-char tamper rejection
  const pay = w.shieldedPaymentAddress;
  const f3 = encodeShieldedAddressV3(pay);
  assert.match(f3, /^forts3:[A-Za-z0-9_-]{2140}$/);
  assert.deepEqual(decodeShieldedAddress(f3), pay);
  const tampered = f3.slice(0, -1) + (f3.endsWith("A") ? "B" : "A");
  assert.throws(() => decodeShieldedAddress(tampered), /checksum|noncanonical/);

  // hexToBytes MUST reject non-hex characters
  assert.throws(() => hexToBytes("zzzz"), /invalid hex/);
  assert.throws(() => hexToBytes("0x12gg"), /invalid hex/);
  assert.deepEqual(hexToBytes("0x0aFF"), new Uint8Array([0x0a, 0xff]));

  // u32le & u64le bounds checks
  assert.throws(() => u32le(-1), /u32 out of range/);
  assert.throws(() => u32le(0x1_0000_0000), /u32 out of range/);
  assert.throws(() => u32le(1.5), /u32 out of range/);
  assert.throws(() => u64le(-1n), /u64 out of range/);
  assert.throws(() => u64le(1n << 64n), /u64 out of range/);

  // Case-insensitive Bech32m (uppercase FORT1... accepted, mixed-case rejected)
  assert.deepEqual(decodeFortAddress(w.address.toUpperCase()), w.identity.addressBytes);
  const mixed = w.address.slice(0, 6).toUpperCase() + w.address.slice(6);
  assert.throws(() => decodeFortAddress(mixed), /mixed-case/);

  // signPublicTx MUST reject explicit sender mismatch
  assert.throws(
    () =>
      signPublicTx(
        {
          chain_id: DEFAULT_CHAIN_ID,
          gas_limit: 50_000,
          gas_price: 100n,
          read_set: [],
          write_set: [],
          kind: { Public: { sender: wOther.address, nonce: 0, to: wOther.address, value: 1n, data: [] } },
        },
        w.identity
      ),
    /sender mismatch/
  );

  // WebAuthnPrfWallet secret & accountIndex validation
  assert.throws(() => WebAuthnPrfWallet.fromMasterSecret(new Uint8Array(32), 0), /all-zero/);
  assert.throws(() => WebAuthnPrfWallet.fromMasterSecret(new Uint8Array(31).fill(1), 0), /exactly 32 bytes/);
  assert.throws(() => WebAuthnPrfWallet.fromMasterSecret(new Uint8Array(64).fill(1), 0), /exactly 32 bytes/);
  assert.throws(() => WebAuthnPrfWallet.fromMasterSecret(new Uint8Array(32).fill(1), -1), /accountIndex/);
  assert.throws(() => WebAuthnPrfWallet.fromMasterSecret(new Uint8Array(32).fill(1), 0x1_0000_0000), /accountIndex/);

  // sealShieldedNote rejects non-KoalaBear spend_pk, negative amount, non-native asset_id, and memo > 64B
  const badKoalaRecipient = { ...pay, spend_pk: Array(32).fill(0xff) };
  assert.throws(() => sealShieldedNote(badKoalaRecipient, 10n), /KoalaBear/);
  assert.throws(() => validateKoalaTreasuryRecipient(badKoalaRecipient), /KoalaBear/);
  assert.throws(() => sealShieldedNote(pay, -1n), /non-negative/);
  assert.throws(() => sealShieldedNote(pay, 10n, new Uint8Array(32).fill(1)), /native FORT/);
  assert.throws(() => sealShieldedNote(pay, 10n, new Uint8Array(32), new Uint8Array(65)), /64-byte/);

  // encodeFrc20Init validates decimals 0..=255
  assert.throws(
    () =>
      encodeFrc20Init({
        name: "X",
        symbol: "X",
        decimals: 256,
        iconUrl: "",
        initialSupply: 1n,
        initialHolder: new Uint8Array(32),
      }),
    /decimals/
  );
});

test("[v0.5.2 LIB-01..LIB-07] Wasm SHA-256 pinning, committee invariants, SMT bit-order, safe-int & JSON/receipt checks", async () => {
  // LIB-01: FORT_ZK_WASM_SHA256 matches actual wasm/fort_zk.wasm
  assert.match(FORT_ZK_WASM_SHA256, /^[0-9a-f]{64}$/);
  const { sha256 } = await import("@noble/hashes/sha2");
  const wasmPath = path.resolve(process.cwd(), "wasm/fort_zk.wasm");
  assert.equal(bytesToHex(sha256(fs.readFileSync(wasmPath))), FORT_ZK_WASM_SHA256);

  // LIB-02: Fip109LightClient constructor validates invariants; computeHandoverDigest enforces 32B roots
  const fill32 = (b: number) => new Uint8Array(32).fill(b);
  assert.throws(
    () => computeHandoverDigest(new Uint8Array(31), fill32(1), 100n, 1n, fill32(2)),
    /prevRoot must be 32 bytes/
  );
  assert.throws(
    () => computeHandoverDigest(fill32(1), new Uint8Array(16), 100n, 1n, fill32(2)),
    /nextRoot must be 32 bytes/
  );
  assert.throws(
    () => computeHandoverDigest(fill32(1), fill32(2), 100n, 1n, new Uint8Array(33)),
    /stateRoot must be 32 bytes/
  );
  const chainBoundDigest = computeHandoverDigestChainBound(4314, fill32(9), fill32(1), fill32(2), 100n, 1n, fill32(3));
  assert.equal(chainBoundDigest.length, 32);

  const kps12 = Array.from({ length: 12 }, (_, i) => mlDsa65FromSeed(fill32(0xb0 + i)));
  const snap12 = selectCappedCommittee(
    1n,
    kps12.map((k) => ({ provider: k.addressBytes, pubkey: k.publicKey, weight: 1000n }))
  );
  const testCtx = { chainId: 4314n, genesisHash: fill32(7) };
  assert.throws(
    () => new Fip109LightClient({ ...snap12, denominator: 0n }, testCtx),
    /denominator/
  );
  assert.throws(
    () => new Fip109LightClient({ ...snap12, seats: snap12.seats.slice(0, 9) }, testCtx),
    /fewer than 10/
  );
  assert.throws(
    () =>
      new Fip109LightClient(
        {
          ...snap12,
          seats: snap12.seats.map((s, idx) => (idx === 0 ? { ...s, pubkey: kps12[1].publicKey } : s)),
        },
        testCtx
      ),
    /pubkey/
  );
  const badRootSnap = { ...snap12, root: fill32(0xee) };
  assert.throws(() => new Fip109LightClient(badRootSnap, testCtx), /root/);

  // LIB-03: verifySmtProof enforces depth <= 256 and exact MSB-first keyHash bit direction
  const kh = smtKeyHash(new TextEncoder().encode("test-key"));
  const vh = smtValueHash(new TextEncoder().encode("test-val"));
  const sib0 = fill32(0x11);
  const sib1 = fill32(0x22);
  // depth 1 is bottom step (i=0), depth 0 is top step (i=1)
  const bit1 = ((kh[0] >> 6) & 1) !== 0;
  const bit0 = ((kh[0] >> 7) & 1) !== 0;
  const step0 = { isRightSibling: !bit1, siblingHash: sib0 };
  const step1 = { isRightSibling: !bit0, siblingHash: sib1 };
  const leaf = smtLeafHash(kh, vh);
  const lvl1 = step0.isRightSibling ? smtNodeHash(leaf, sib0) : smtNodeHash(sib0, leaf);
  const expectedRoot = step1.isRightSibling ? smtNodeHash(lvl1, sib1) : smtNodeHash(sib1, lvl1);
  assert.equal(verifySmtProof(kh, vh, [step0, step1], expectedRoot), true);
  // Flipping bit direction MUST fail even if root were recomputed with flipped step!
  const flippedStep0 = { isRightSibling: bit1, siblingHash: sib0 };
  const badLvl1 = flippedStep0.isRightSibling ? smtNodeHash(leaf, sib0) : smtNodeHash(sib0, leaf);
  const badRoot = step1.isRightSibling ? smtNodeHash(badLvl1, sib1) : smtNodeHash(sib1, badLvl1);
  assert.equal(verifySmtProof(kh, vh, [flippedStep0, step1], badRoot), false);
  // Depth > 256 MUST fail
  const tooDeep = Array.from({ length: 257 }, () => ({ isRightSibling: true, siblingHash: fill32(1) }));
  assert.equal(verifySmtProof(kh, vh, tooDeep, expectedRoot), false);

  // computeAccountCommitment validates 32B lengths & u64/u128 ranges
  assert.throws(() => computeAccountCommitment(-1n, 0n, null, fill32(1)), /u64/);
  assert.throws(() => computeAccountCommitment(0n, -1n, null, fill32(1)), /u128/);
  assert.throws(() => computeAccountCommitment(0n, 0n, new Uint8Array(16), fill32(1)), /32 bytes/);
  assert.throws(() => computeAccountCommitment(0n, 0n, null, new Uint8Array(16)), /32 bytes/);

  // LIB-04: safe integer checks on u128le, u256le, i256le, signPublicTx
  assert.throws(() => u128le(Number.MAX_SAFE_INTEGER + 1), /u128 out of range/);
  assert.throws(() => u128le(1.5), /u128 out of range/);
  assert.throws(() => u256le(Number.MAX_SAFE_INTEGER + 1), /uint256 out of range/);
  assert.throws(() => i256le(Number.MAX_SAFE_INTEGER + 1), /int256 out of range/);
  assert.throws(() => i256le(1.5), /int256 out of range/);
  const kp = kps12[0];
  assert.throws(
    () =>
      signPublicTx(
        {
          chain_id: DEFAULT_CHAIN_ID,
          gas_limit: 50_000,
          gas_price: 100n,
          read_set: [],
          write_set: [],
          kind: { Public: { nonce: 0, to: kp.address, value: Number.MAX_SAFE_INTEGER + 1, data: [] } },
        },
        kp
      ),
    /safe integer/
  );

  // LIB-07: stringifyJsonWithBigInt rejects undefined; parseJsonSafeBigInt rejects leading zeros;
  // computeReceiptDigest & computeBlockHeaderHash reject wrong lengths / out-of-range bytes;
  // verifyReceiptDetailed rejects negative/unsafe block_height
  assert.throws(() => stringifyJsonWithBigInt(undefined), TypeError);
  assert.throws(() => parseJsonSafeBigInt('{"balance": 01}'), SyntaxError);
  assert.throws(() => parseJsonSafeBigInt('{"x": 007}'), SyntaxError);
  assert.throws(
    () =>
      computeReceiptDigest({
        tx_hash: Array(31).fill(0),
        block_height: 1,
        tx_index: 0,
        success: true,
        status: "Success",
        fuel_consumed: 1,
        gas_paid: 1n,
        base_fee_burned: 0n,
        priority_tip: 0n,
        deployed_contract: null,
        output: [],
      }),
    /32 bytes/
  );
  assert.throws(
    () =>
      computeReceiptDigest({
        tx_hash: Array(32).fill(256),
        block_height: 1,
        tx_index: 0,
        success: true,
        status: "Success",
        fuel_consumed: 1,
        gas_paid: 1n,
        base_fee_burned: 0n,
        priority_tip: 0n,
        deployed_contract: null,
        output: [],
      }),
    /valid byte/
  );
  assert.throws(
    () =>
      computeBlockHeaderHash({
        chain_id: 4314,
        protocol_version: 8,
        upgrade_signal: null,
        height: 1,
        timestamp_ms: 1,
        parent_hash: Array(16).fill(0),
        state_root: Array(32).fill(0),
        accounts_root: Array(32).fill(0),
        note_root: Array(32).fill(0),
        nullifier_root: Array(32).fill(0),
        txs_root: Array(32).fill(0),
        witness_root: Array(32).fill(0),
        receipts_root: Array(32).fill(0),
        base_fee_burned: 0n,
        priority_tips: 0n,
        proposer: kp.address,
        proposer_sig_alg: "MlDsa65",
        proposer_pubkey: [1, 2],
      }),
    /32 bytes/
  );
  const rpcDummy = new FortitudeRpcClient("https://rpc.invalid");
  const badHRes = await verifyReceiptDetailed(
    rpcDummy,
    {
      tx_hash: Array(32).fill(1),
      block_height: -5,
      tx_index: 0,
      success: true,
      status: "Success",
      fuel_consumed: 1,
      gas_paid: 1n,
      base_fee_burned: 0n,
      priority_tip: 0n,
      deployed_contract: null,
      output: [],
    },
    {} as FinalityCertificateJson,
    { expectedChainId: 4314, expectedTxHashHex: "01".repeat(32) }
  );
  assert.equal(badHRes.status, "invalid");

  // Post-audit LIB-02: Fip109LightClient deep-clone immutability, non-iterable sigs, chainContext binding
  const immutClient = new Fip109LightClient(snap12, { chainId: 4314n, genesisHash: fill32(7) });
  snap12.root[0] ^= 0xff;
  assert.notEqual(immutClient.activeCommittee().root[0], snap12.root[0]);
  snap12.root[0] ^= 0xff;
  const exposed = immutClient.activeCommittee();
  exposed.root[0] ^= 0xff;
  assert.notEqual(immutClient.activeCommittee().root[0], exposed.root[0]);
  assert.equal(immutClient.verifyWeightedQuorum(fill32(1), null as any), false);
  assert.equal(immutClient.verifyWeightedQuorum(fill32(1), [null as any, undefined as any]), false);

  // Post-audit LIB-04/LIB-07: strict toSafeUint128, status/success types, and verifyFinalityCertificate [256, ...] rejection
  assert.throws(
    () =>
      computeReceiptDigest({
        tx_hash: Array(32).fill(1),
        block_height: 1,
        tx_index: 0,
        success: true,
        status: "Success",
        fuel_consumed: 1,
        gas_paid: Number.MAX_SAFE_INTEGER + 1,
        base_fee_burned: 0n,
        priority_tip: 0n,
        deployed_contract: null,
        output: [],
      }),
    /safe integer/
  );
  assert.throws(
    () =>
      computeReceiptDigest({
        tx_hash: Array(32).fill(1),
        block_height: 1,
        tx_index: 0,
        success: "yes" as any,
        status: "Success",
        fuel_consumed: 1,
        gas_paid: 1n,
        base_fee_burned: 0n,
        priority_tip: 0n,
        deployed_contract: null,
        output: [],
      }),
    /boolean/
  );
  assert.throws(
    () =>
      computeReceiptDigest({
        tx_hash: Array(32).fill(1),
        block_height: 1,
        tx_index: 0,
        success: true,
        status: 123 as any,
        fuel_consumed: 1,
        gas_paid: 1n,
        base_fee_burned: 0n,
        priority_tip: 0n,
        deployed_contract: null,
        output: [],
      }),
    /string/
  );
  const badByteCert: FinalityCertificateJson = {
    chain_id: 4314,
    genesis_hash: Array.from(defaultGenesisHash(4314)),
    height: 1,
    block_hash: [256, ...Array(31).fill(0)],
    roots: {
      state_root: Array(32).fill(0),
      accounts_root: Array(32).fill(0),
      note_root: Array(32).fill(0),
      nullifier_root: Array(32).fill(0),
    },
    manifest_hash: Array(32).fill(0),
    attestations: [],
  };
  assert.equal(verifyFinalityCertificate(badByteCert, 4314, [kp.address], 1), false);

  // Post-audit LIB-06: tryOpenShieldedNote rejects spoofed non-native assetId by default (FIP-118 ML-KEM-1024 v3)
  await initFortZk();
  const { ml_kem1024 } = await import("@noble/post-quantum/ml-kem");
  const { sha3_256, shake256 } = await import("@noble/hashes/sha3");
  const wSpoof = WebAuthnPrfWallet.fromMasterSecret(fill32(0x77), 0);
  const payAddr = wSpoof.shieldedPaymentAddress;
  const { cipherText: kemCt, sharedSecret } = ml_kem1024.encapsulate(Uint8Array.from(payAddr.viewing_ek));
  const spoofAsset = fill32(0xab);
  const blinding = fill32(0xcd);
  const memo = new Uint8Array(64);
  const pt = new Uint8Array(144);
  pt.set(u128le(1000n), 0);
  pt.set(spoofAsset, 16);
  pt.set(blinding, 48);
  pt.set(memo, 80);
  const teLocal = new TextEncoder();
  const concatLocal = (...ps: Uint8Array[]) => {
    const out = new Uint8Array(ps.reduce((a, b) => a + b.length, 0));
    let o = 0;
    for (const p of ps) { out.set(p, o); o += p.length; }
    return out;
  };
  const kemTag = new Uint8Array([2]);
  const ks = shake256(concatLocal(teLocal.encode("fort:enc:v3:"), kemTag, sharedSecret, kemCt), { dkLen: 144 });
  const ct = new Uint8Array(144);
  for (let i = 0; i < 144; i++) ct[i] = pt[i] ^ ks[i];
  const etagH = sha3_256(concatLocal(teLocal.encode("fort:etag:v3:"), kemTag, sharedSecret, kemCt));
  const mac = sha3_256(concatLocal(teLocal.encode("fort:mac:v3:"), kemTag, sharedSecret, kemCt, ct));
  const spk = zkDeriveSpendPk(wSpoof.spendKey);
  const stealth = zkDeriveStealthPkHash(spk, sharedSecret, blinding);
  const spoofCommitment = zkNoteCommitment(1000n, stealth, spoofAsset, blinding);
  const spoofEnc = {
    kem_alg: 2,
    kem_ciphertext: Array.from(kemCt),
    ephemeral_tag: [etagH[0], etagH[1], etagH[2], etagH[3]] as [number, number, number, number],
    ciphertext: Array.from(ct),
    mac: Array.from(mac),
  };
  assert.equal(tryOpenShieldedNote(wSpoof, spoofCommitment, spoofEnc), null);
  const openedOptIn = tryOpenShieldedNote(wSpoof, spoofCommitment, spoofEnc, { allowNonNative: true });
  assert.ok(openedOptIn);
  assert.equal(openedOptIn.value, 1000n);
});

test("v0.5.3 FIP-114 Level 2 Wasm prover/verifier and private FRC interface parity", async () => {
  // Exact cross-language FRC-165 interface ID parity with hardened `forc` contracts!
  assert.equal("0x" + bytesToHex(FRC34_INTERFACE_ID), "0x8aca7b37");
  assert.equal("0x" + bytesToHex(FRC734_INTERFACE_ID), "0x08239655");
  assert.equal("0x" + bytesToHex(FRC3455_INTERFACE_ID), "0x3460c4e6");
  assert.equal("0x" + bytesToHex(FRC2634_INTERFACE_ID), "0xccd20671");
  assert.equal("0x" + bytesToHex(FRC2634_REVOCABLE_INTERFACE_ID), "0x32342f83");
  assert.equal("0x" + bytesToHex(FRC2634_SCOPED_PERMIT_INTERFACE_ID), "0x3d5937a6");
  assert.equal("0x" + bytesToHex(FRC4634_INTERFACE_ID), "0xe948e7cd");

  await initFortZk();
  // Verify `[HIGH-06]` parity: deriveFrcOwnerPk(deriveFrcKoalaSpendSk(raw)) === zkDeriveSpendPk(raw)!
  const rawWalletSk = new Uint8Array(32).fill(0xee);
  const koalaSk = deriveFrcKoalaSpendSk(rawWalletSk);
  assert.equal(bytesToHex(deriveFrcOwnerPk(koalaSk)), bytesToHex(zkDeriveSpendPk(rawWalletSk)));

  const contractRaw = new Uint8Array(32).fill(0x34);
  const domainSep = computeFrcDomainSeparator(contractRaw, 4314);
  const minterSk = deriveFrcKoalaSpendSk(new Uint8Array(32).fill(0x11));
  const minterComm = deriveFrcOwnerPk(minterSk);
  const mintNonce = zkPoseidon2HashBytes(new TextEncoder().encode("sdk-mint-nonce-0"));
  const mintNf = deriveFrc34MintNullifier(domainSep, minterSk, mintNonce);
  const alicePk = deriveFrcOwnerPk(koalaSk);
  const tweak = zkPoseidon2HashBytes(new TextEncoder().encode("sdk-l2-tweak"));
  const stealth = deriveFrcStealthOwner(alicePk, tweak);
  const zero32 = new Uint8Array(32);
  const mapTag = deriveFrc34MapTag(domainSep, zero32, zero32);
  const blind0 = zkPoseidon2HashBytes(new TextEncoder().encode("sdk-l2-blind0"));
  const blind1 = zkPoseidon2HashBytes(new TextEncoder().encode("sdk-l2-blind1"));
  const cm0 = deriveFrc34EntryCommitment(mapTag, stealth, 500n, blind0);
  const cm1 = deriveFrc34EntryCommitment(mapTag, zero32, 0n, blind1);
  const nf = deriveFrc34Nullifier(domainSep, koalaSk, cm0);
  assert.equal(nf.length, 32);

  // Verify ShieldedMapTree O(20) incremental root + defensive copy against caller zeroization (`[MED-06]`)!
  const tree = new ShieldedMapTree();
  const emptyRoot = tree.root();
  const idx = tree.insert(cm0);
  assert.equal(idx, 0);
  const rootBeforeZero = bytesToHex(tree.root());
  assert.notEqual(bytesToHex(emptyRoot), rootBeforeZero);
  const mPath = tree.merklePath(0);
  assert.equal(mPath.length, 20);
  // Zeroizing returned path sibling MUST NOT corrupt tree's internal zeros/levels!
  mPath[5][1].fill(0xff);
  assert.equal(bytesToHex(tree.merklePath(0)[5][1]), bytesToHex(tree.zeros[5]));

  // `[CRIT-09]` + `[CRIT-10]`: Prove a REAL `forc`-emitted `FRC34::shieldedMint` circuit via `proveForlicaCircuit`!
  const frc34MintCircuit = JSON.parse(
    fs.readFileSync(path.resolve(process.cwd(), "test/frc34-mint-circuit.json"), "utf8")
  );
  const encNotes = new TextEncoder().encode("mlkem768-sdk-mint-payload");
  const auxHash = zkPoseidon2HashBytes(encNotes);
  const res = proveForlicaCircuit(frc34MintCircuit, contractRaw, {
    privateDigests: {
      minterSk,
      mintNonce,
      outMap0: zero32,
      outSlot0: zero32,
      outStealth0: stealth,
      outBlind0: blind0,
      outMap1: zero32,
      outSlot1: zero32,
      outStealth1: zero32,
      outBlind1: blind1,
    },
    privateU128s: { valOut0: 500n, valOut1: 0n },
    publicBytes32: {
      domainSep,
      minterComm,
      mintNf,
      outCm0: cm0,
      outCm1: cm1,
      auxHash,
    },
    publicU128s: { amount: 500n },
    chainId: 4314,
    zkBlindingSeedHex: "55".repeat(32),
  });
  assert.equal(res.proofWeight, 1);
  assert.ok(res.proof.length > 10_000 && res.proof.length <= 262_144);
  const encPf = encodeL2Proof(res.proof);
  assert.equal(encPf.length, 4 + res.proof.length);
  const calldata = encodeFrc34ShieldedMint({
    domainSep,
    amount: 500n,
    minterComm,
    mintNf,
    outCm0: cm0,
    outCm1: cm1,
    auxHash,
    encryptedNotes: encNotes,
    zkProof: res.proof,
  });
  assert.ok(calldata.length > res.proof.length);

  const ver = zkVerifyFip114L2(res.verifierId, res.proof, res.statementEnvelope, {
    chainId: 4314,
    contractAddress: contractRaw,
  });
  assert.equal(ver.proofWeight, 1);

  // Tampered proof MUST fail verification
  const tampered = res.proof.slice();
  tampered[tampered.length - 1] ^= 0x01;
  assert.throws(() => zkVerifyFip114L2(res.verifierId, tampered, res.statementEnvelope));
});

test("v0.5.4 integrator helpers: buildShieldedDeployTx, encodeFrc4634Init Bech32m, bundled standard circuits & contracts", async () => {
  await initFortZk();

  // 1. Bundled standard FRC circuit descriptors cover all 6 private standards (21 circuits total)
  assert.equal(FRC34_CIRCUITS.length, 5);
  assert.equal(FRC734_CIRCUITS.length, 3);
  assert.equal(FRC3455_CIRCUITS.length, 4);
  assert.equal(FRC2634_CIRCUITS.length, 3);
  assert.equal(FRC4634_CIRCUITS.length, 5);
  assert.equal(Object.keys(STANDARD_FRC_CIRCUITS).length, 6);
  const bundledMint = getStandardFrcCircuit("FRC34", "shieldedMint");
  const fixtureMint = JSON.parse(
    fs.readFileSync(path.resolve(process.cwd(), "test/frc34-mint-circuit.json"), "utf8")
  );
  assert.deepEqual(bundledMint, fixtureMint);
  assert.throws(() => getStandardFrcCircuit("FRC34", "nonExistent"), /Unknown circuit/);

  // Bundled compiled .solid contracts exist and carry valid .solid headers
  for (const name of ["FRC34", "FRC734", "FRC3455", "FRC2634", "FRC4634", "FRC20"]) {
    const bytes = fs.readFileSync(path.resolve(process.cwd(), `contracts/${name}.solid`));
    assert.ok(bytes.length > 10_000, `${name}.solid unexpectedly small`);
  }

  // 2. encodeFrc4634Init accepts fort1... Bech32m asset addresses directly (byte-identical to decoded bytes & hex)
  const assetRaw = new Uint8Array(32).fill(0x42);
  const assetBech32 = encodeFortAddress(assetRaw);
  const stewardComm = deriveFrcOwnerPk(deriveFrcKoalaSpendSk(new Uint8Array(32).fill(0x19)));
  const initFromBech32 = encodeFrc4634Init({
    name: "Private Vault",
    symbol: "pVLT",
    decimals: 18,
    iconUrl: "https://fortitude.grexie.com/tokens/tfrc20.svg",
    asset: assetBech32,
    stewardCommitment: stewardComm,
    chainId: 4314,
  });
  const initFromBytes = encodeFrc4634Init({
    name: "Private Vault",
    symbol: "pVLT",
    decimals: 18,
    iconUrl: "https://fortitude.grexie.com/tokens/tfrc20.svg",
    asset: decodeFortAddress(assetBech32),
    stewardCommitment: stewardComm,
    chainId: 4314,
  });
  const initFromHex = encodeFrc4634Init({
    name: "Private Vault",
    symbol: "pVLT",
    decimals: 18,
    iconUrl: "https://fortitude.grexie.com/tokens/tfrc20.svg",
    asset: bytesToHex(assetRaw),
    stewardCommitment: stewardComm,
    chainId: 4314,
  });
  assert.deepEqual(initFromBech32, initFromBytes);
  assert.deepEqual(initFromBech32, initFromHex);

  // 3. buildShieldedDeployTx proves real KoalaBear FRI STARK anonymous contract deploy tx
  const wallet = WebAuthnPrfWallet.fromMasterSecret(new Uint8Array(32).fill(0x5a), 0);
  const payAddr = wallet.shieldedPaymentAddress;
  const sealed = sealShieldedNote(payAddr, 1_000_000_000_000n);
  const opened = tryOpenShieldedNote(wallet, sealed.note.commitment, sealed.encrypted);
  assert.ok(opened);
  const nf0 = zkNullifier(wallet.spendKey, opened.commitment);
  const ownedNote = {
    ...opened,
    leaf_index: 0,
    nullifier: nf0,
    nullifier_hex: bytesToHex(nf0),
  };
  const { noteRoot, path: merklePath } = computeLocalNoteMerklePath([sealed.note.commitment], 0);
  const frc34Solid = new Uint8Array(fs.readFileSync(path.resolve(process.cwd(), "contracts/FRC34.solid")));
  const customSalt = new Uint8Array(32).fill(0x99);

  const deployTx = buildShieldedDeployTx({
    wallet,
    spends: [{ note: ownedNote, merklePath }],
    bytecode: frc34Solid,
    deploySalt: customSalt,
    anchorRoot: noteRoot,
    chainId: 4314,
  });
  const shielded = deployTx.body.kind.Shielded;
  assert.equal(shielded.target_contract, null);
  assert.deepEqual(shielded.deploy_salt, Array.from(customSalt));
  assert.equal(shielded.payload.length, frc34Solid.length);
  assert.equal(deployTx.witness.Shielded.version, 3);
  assert.ok(deployTx.witness.Shielded.stark_proof.length > 30_000);
  assert.ok(deployTx.body.gas_limit >= 350_000 + frc34Solid.length * 20);
  assert.equal(shielded.fee, 250_000_000_000n + BigInt(frc34Solid.length) * 1_000_000n);

  // Deterministic contract address helper matches fort_crypto::Address::derive_contract
  const derivedAddr = deriveContractAddress(
    Uint8Array.from(shielded.caller_tag),
    customSalt,
    new Uint8Array(32).fill(0xab)
  );
  assert.ok(derivedAddr.startsWith("fort1"));
  assert.equal(decodeFortAddress(derivedAddr).length, 32);

  // computeShieldedPubInputsDigest is exported and deterministic for deploy payloads
  const d1 = computeShieldedPubInputsDigest({
    chainId: 4314,
    genesisHash: defaultGenesisHash(4314),
    anchorRoot: noteRoot,
    nullifiers: shielded.nullifiers.map((n) => Uint8Array.from(n)),
    outputCommitments: shielded.output_commitments.map((c) => Uint8Array.from(c)),
    encryptedNotes: shielded.encrypted_notes,
    attachedValueCommitment: Uint8Array.from(shielded.attached_value_commitment),
    disclosedValue: null,
    fee: BigInt(shielded.fee),
    gasLimit: deployTx.body.gas_limit,
    gasPrice: BigInt(deployTx.body.gas_price),
    readSet: [],
    writeSet: [],
    callerTag: Uint8Array.from(shielded.caller_tag),
    targetContractBytes: new Uint8Array(32),
    deploySalt: customSalt,
    payload: frc34Solid,
  });
  assert.equal(d1.length, 32);

  // Invalid bytecode or deploySalt fails closed
  assert.throws(() =>
    buildShieldedDeployTx({
      wallet,
      spends: [{ note: ownedNote, merklePath }],
      bytecode: new Uint8Array(),
      anchorRoot: noteRoot,
      chainId: 4314,
    })
  );
  assert.throws(() =>
    buildShieldedDeployTx({
      wallet,
      spends: [{ note: ownedNote, merklePath }],
      bytecode: frc34Solid,
      deploySalt: new Uint8Array(16),
      anchorRoot: noteRoot,
      chainId: 4314,
    })
  );
});

test("v0.6.0 Protocol V10 BFT header v4 hashing and strict >2N/3 quorum math", () => {
  assert.equal(PROTOCOL_VERSION_V10_BFT, 10);
  assert.equal(strictBftQuorum(1), 1);
  assert.equal(strictBftQuorum(2), 2);
  assert.equal(strictBftQuorum(3), 3);
  assert.equal(strictBftQuorum(4), 3);
  assert.equal(strictBftQuorum(7), 5);
  assert.equal(strictBftQuorum(10), 7);
  assert.equal(strictBftQuorum(21), 15);

  const z32 = Array.from(new Uint8Array(32));
  const parentQc = Array.from(new Uint8Array(32).fill(0x11));
  const evRoot = Array.from(new Uint8Array(32).fill(0x22));
  const commRoot = Array.from(new Uint8Array(32).fill(0x33));
  const baseHeader = {
    chain_id: 4314,
    protocol_version: 9,
    upgrade_signal: null,
    height: 12,
    timestamp_ms: 1_700_000_000_000,
    parent_hash: z32,
    state_root: z32,
    accounts_root: z32,
    note_root: z32,
    nullifier_root: z32,
    txs_root: z32,
    witness_root: z32,
    receipts_root: z32,
    base_fee_burned: "0",
    priority_tips: "0",
    proposer: FORTITUDE_TESTNET_ROSTER[0],
    proposer_sig_alg: "MlDsa65",
    proposer_pubkey: [1, 2, 3, 4],
  };

  // Pre-V10 ignores V4 fields and preserves fort:blk:hdr:v3:
  const hV9a = computeBlockHeaderHash(baseHeader);
  const hV9b = computeBlockHeaderHash({ ...baseHeader, round: 3, parent_qc_hash: parentQc });
  assert.deepEqual(hV9a, hV9b);

  // V10+ switches to fort:blk:hdr:v4: and commits round, parent_qc_hash, evidence_root, committee_root
  const v10Base = {
    ...baseHeader,
    protocol_version: 10,
    round: 0,
    parent_qc_hash: parentQc,
    evidence_root: null,
    committee_root: commRoot,
  };
  const hV10a = computeBlockHeaderHash(v10Base);
  const hV10OmittedRound = computeBlockHeaderHash({ ...v10Base, round: undefined });
  assert.deepEqual(hV10a, hV10OmittedRound);
  assert.notDeepEqual(hV10a, hV9a);

  // Changing any single V10 header field changes the hash
  assert.notDeepEqual(hV10a, computeBlockHeaderHash({ ...v10Base, round: 1 }));
  assert.notDeepEqual(
    hV10a,
    computeBlockHeaderHash({ ...v10Base, parent_qc_hash: Array.from(new Uint8Array(32).fill(0x99)) })
  );
  assert.notDeepEqual(hV10a, computeBlockHeaderHash({ ...v10Base, evidence_root: evRoot }));
  assert.notDeepEqual(hV10a, computeBlockHeaderHash({ ...v10Base, committee_root: null }));

  // Malformed V10 fields fail closed
  assert.throws(() => computeBlockHeaderHash({ ...v10Base, round: -1 }));
  assert.throws(() => computeBlockHeaderHash({ ...v10Base, parent_qc_hash: [1, 2, 3] }));

  // Protocol V11 switches to fort:blk:hdr:v5: and commits FIP-104 supply_root
  assert.equal(PROTOCOL_VERSION_V11_GENESIS_ECON, 11);
  const supplyRoot = computeSupplyRoot({
    genesis_initial_minted: "40000000000000000000000000",
    validator_rewards_emitted: "0",
    validator_pending_liabilities: "0",
    ecosystem_grants_emitted: "0",
    community_adoption_emitted: "0",
    grexie_treasury_emitted: "0",
    security_research_emitted: "0",
    total_base_fee_burned: "0",
    total_priority_tips_paid: "0",
    legacy_v5_frozen_public_tips: "0",
    total_emitted: "40000000000000000000000000",
    issued_net_of_burns: "40000000000000000000000000",
  });
  assert.equal(supplyRoot.length, 32);
  const v11Base = { ...v10Base, protocol_version: 11, supply_root: supplyRoot };
  const hV11a = computeBlockHeaderHash(v11Base);
  assert.notDeepEqual(hV11a, hV10a);
  assert.notDeepEqual(hV11a, computeBlockHeaderHash({ ...v11Base, supply_root: null }));
  assert.throws(() => computeBlockHeaderHash({ ...v11Base, supply_root: [1, 2, 3] }));
});

test("v0.7.1 V11 fixed-resource default fees & FRC-134 / FIP-115 helpers", async () => {
  assert.equal(fixedResourceBaseFee({ kind: "transfer" }), 50_000_000_000n);
  assert.equal(fixedResourceBaseFee({ kind: "call", fuelLimit: 100_000n }), 100_000_000_000n);
  assert.equal(fixedResourceBaseFee({ kind: "call", fuelLimit: 800_000n }), 800_000_000_000n);
  assert.equal(fixedResourceBaseFee({ kind: "deploy", codeBytes: 1000n }), 251_000_000_000n);

  await initFortZk();
  const wallet = WebAuthnPrfWallet.fromMasterSecret(new Uint8Array(32).fill(0x71), 0);
  const payAddr = wallet.shieldedPaymentAddress;
  const sealed = sealShieldedNote(payAddr, 5_000_000_000_000n);
  const opened = tryOpenShieldedNote(wallet, sealed.note.commitment, sealed.encrypted)!;
  const nf = zkNullifier(wallet.spendKey, opened.commitment);
  const ownedNote = { ...opened, leaf_index: 0, nullifier: nf, nullifier_hex: bytesToHex(nf) };
  const { noteRoot, path: merklePath } = computeLocalNoteMerklePath([sealed.note.commitment], 0);

  // Default transfer fee matches V11 50B floor
  const xfer = buildShieldedTransferTx({
    wallet,
    spends: [{ note: ownedNote, merklePath }],
    recipient: payAddr,
    amount: 1_000_000n,
    anchorRoot: noteRoot,
    chainId: 4314,
  });
  assert.equal(xfer.body.kind.Shielded.fee, FIXED_FORT_FEES.transfer);

  // Default contract call fee matches V11 gasLimit * 1M floor (800B for 800k default)
  const target = encodeFortAddress(new Uint8Array(32).fill(0x22));
  const callDefault = buildShieldedContractCallTx({
    wallet,
    spends: [{ note: ownedNote, merklePath }],
    contractAddress: target,
    payload: new Uint8Array([1, 2, 3, 4]),
    anchorRoot: noteRoot,
    chainId: 4314,
  });
  assert.equal(callDefault.body.gas_limit, 800_000);
  assert.equal(callDefault.body.kind.Shielded.fee, 800_000_000_000n);

  // Explicit simpleCall fee without gasLimit aligns gasLimit to 100_000 so V11 accepts it
  const callSimple = buildShieldedContractCallTx({
    wallet,
    spends: [{ note: ownedNote, merklePath }],
    contractAddress: target,
    payload: new Uint8Array([1, 2, 3, 4]),
    fee: FIXED_FORT_FEES.simpleCall,
    anchorRoot: noteRoot,
    chainId: 4314,
  });
  assert.equal(callSimple.body.gas_limit, 100_000);
  assert.equal(callSimple.body.kind.Shielded.fee, FIXED_FORT_FEES.simpleCall);

  // FIP-115 state keys & FRC-134 canonical ticket derivation
  const bucketId = new Uint8Array(32).fill(0x42);
  assert.equal(computeFip115CustodyStateKey(target).length, 32);
  assert.equal(computeFip115BucketStateKey(target, bucketId).length, 32);
  const pkHash = computeFrc134PkHash(new Uint8Array(1952).fill(0x11));
  assert.equal(pkHash.length, 32);
  assert.throws(() => computeFrc134PkHash(new Uint8Array(32)));
  const tid = computeFrc134TicketId({
    chainId: 4314,
    genesisHash: defaultGenesisHash(4314),
    contractAddress: target,
    assuranceClass: FRC134_ASSURANCE.GuaranteedRouter,
    sourceId: bucketId,
    epoch: 1n,
    seq: 1n,
    payerPkHash: pkHash,
    beneficiaryPkHash: pkHash,
    consumerVetoPkHash: pkHash,
    grossAmount: 1_000_000_000_000n,
    deliveryDeadline: 20_000n,
    satisfactionBlocks: 200n,
    deltaFinalityBlocks: 16n,
    vetoMode: FRC134_VETO_MODE.Burn,
    timeoutPolicy: FRC134_TIMEOUT_POLICY.AutoRelease,
  });
  assert.equal(tid.length, 32);
  assert.equal(computeFrc134TicketSigningDigest(tid, 0n).length, 32);
  assert.equal(computeFrc134VetoSigningDigest(tid).length, 32);
  assert.equal(FRC134_SELECTORS.registerKey.length, 4);

  // Protocol V12 reserved init opcode 0x00000000 & FORTDEP1 / FORTCLN1 payloads
  assert.equal(PROTOCOL_VERSION_V12_CLONE_INIT, 12);
  assert.deepEqual(INIT_SELECTOR, new Uint8Array([0, 0, 0, 0]));
  assert.equal(fip4SelectorHex("init()"), "0x00000000");
  assert.equal(fip4SelectorHex("init(string,string,u8)"), "0x00000000");
  const creatorTag = new Uint8Array(32).fill(0x5a);
  const depEnv = encodeFortDeployEnvelope(creatorTag, new Uint8Array([0x00, 0x61, 0x73, 0x6d]));
  assert.equal(depEnv.length, 44);
  assert.equal(new TextDecoder().decode(depEnv.slice(0, 8)), "FORTDEP1");
  const clnEnv = encodeFortClonePayload(target, creatorTag);
  assert.equal(clnEnv.length, 72);
  assert.equal(new TextDecoder().decode(clnEnv.slice(0, 8)), "FORTCLN1");
  assert.equal(typeof buildShieldedCloneDeployTx, "function");

  // [NEW-H1] verifyFinalityCertificate MUST accept V11/V12 FIP-115 custody-folded state_root
  // certs signed by a trusted quorum while still strictly rejecting tampered V10 certs.
  const v1 = mlDsa65FromSeed(new Uint8Array(32).fill(0x21));
  const v2 = mlDsa65FromSeed(new Uint8Array(32).fill(0x22));
  const v3 = mlDsa65FromSeed(new Uint8Array(32).fill(0x23));
  const v4 = mlDsa65FromSeed(new Uint8Array(32).fill(0x24));
  const roster = [v1.address, v2.address, v3.address, v4.address];
  const gen = defaultGenesisHash(4314);
  const accR = sha3256(new TextEncoder().encode("new-h1-accounts"));
  const noteR = sha3256(new TextEncoder().encode("new-h1-note"));
  const nullR = sha3256(new TextEncoder().encode("new-h1-nullifier"));
  const custodyR = sha3256(new TextEncoder().encode("new-h1-custody"));
  const baseStateR = computeUnifiedStateRoot(accR, noteR, nullR);
  const foldedStateR = foldCustodyIntoStateRoot(baseStateR, custodyR);
  const blkHash = sha3256(new TextEncoder().encode("new-h1-block-19268"));
  const manHash = sha3256(new TextEncoder().encode("new-h1-manifest-19268"));
  const makeCert = (protoVer: number, stateRootBytes: Uint8Array, extraCustody?: Uint8Array) => {
    const signers = [v1, v2, v3];
    const atts = signers.map((kp) => {
      const digest = sha3256(
        concatBytes(
          new TextEncoder().encode("fort:ckpt:v2:"),
          u64le(4314),
          gen,
          u32le(protoVer),
          u64le(19268),
          u64le(1_798_300_000_000),
          blkHash,
          stateRootBytes,
          accR,
          noteR,
          nullR,
          manHash,
          kp.addressBytes
        )
      );
      return {
        chain_id: 4314,
        genesis_hash: Array.from(gen),
        protocol_version: protoVer,
        height: 19268,
        timestamp_ms: 1_798_300_000_000,
        block_hash: Array.from(blkHash),
        roots: {
          state_root: Array.from(stateRootBytes),
          accounts_root: Array.from(accR),
          note_root: Array.from(noteR),
          nullifier_root: Array.from(nullR),
        },
        manifest_hash: Array.from(manHash),
        validator: kp.address,
        sig_alg: "MlDsa65",
        pubkey: Array.from(kp.publicKey),
        signature: Array.from(signMlDsa65(kp.secretKey, digest)),
      };
    });
    return {
      chain_id: 4314,
      genesis_hash: Array.from(gen),
      height: 19268,
      block_hash: Array.from(blkHash),
      roots: {
        state_root: Array.from(stateRootBytes),
        accounts_root: Array.from(accR),
        note_root: Array.from(noteR),
        nullifier_root: Array.from(nullR),
        ...(extraCustody ? { custody_root: Array.from(extraCustody) } : {}),
      },
      manifest_hash: Array.from(manHash),
      attestations: atts,
    };
  };
  assert.equal(
    verifyFinalityCertificate(makeCert(12, foldedStateR), 4314, roster, 3, gen),
    true,
    "V12 custody-folded finality cert MUST verify"
  );
  assert.equal(
    verifyFinalityCertificate(makeCert(12, foldedStateR, custodyR), 4314, roster, 3, gen),
    true,
    "V12 cert with matching optional custody_root MUST verify"
  );
  assert.equal(
    verifyFinalityCertificate(
      makeCert(12, foldedStateR, new Uint8Array(32).fill(0xee)),
      4314,
      roster,
      3,
      gen
    ),
    false,
    "V12 cert with mismatched optional custody_root MUST be rejected"
  );
  assert.equal(
    verifyFinalityCertificate(makeCert(10, foldedStateR), 4314, roster, 3, gen),
    false,
    "V10 cert MUST strictly reject non-3-root state_root"
  );

  // [AUD-01] Protocol-version downgrade quorum bypass MUST be rejected on Chain 4314:
  // a 2-of-4 V9 cert without explicit minQuorum must NEVER lower quorum below strict 2f+1=3!
  const v9Cert = makeCert(9, computeUnifiedStateRoot(accR, noteR, nullR));
  const twoAttsV9 = { ...v9Cert, attestations: v9Cert.attestations.slice(0, 2) };
  assert.equal(
    verifyFinalityCertificate(twoAttsV9, 4314, roster, undefined, gen),
    false,
    "[AUD-01] 2-of-4 V9 downgrade cert MUST be rejected on Chain 4314"
  );
  // [AUD-12] Duplicate validator signer in attestations MUST be rejected even if >= minQuorum entries!
  const dupCert = {
    ...makeCert(12, foldedStateR),
    attestations: [
      makeCert(12, foldedStateR).attestations[0],
      makeCert(12, foldedStateR).attestations[0],
      makeCert(12, foldedStateR).attestations[1],
    ],
  };
  assert.equal(
    verifyFinalityCertificate(dupCert, 4314, roster, 3, gen),
    false,
    "[AUD-12] duplicate validator attestation MUST be rejected"
  );
});
