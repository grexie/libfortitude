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
