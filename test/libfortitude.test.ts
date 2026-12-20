import test from "node:test";
import assert from "node:assert/strict";
import {
  bytesToHex,
  decodeFortAddress,
  DEFAULT_CHAIN_ID,
  encodeFrc20Init,
  encodeFrc20Transfer,
  encodeSupportsInterface,
  encodeTestnetFaucetDrip,
  fip4SelectorHex,
  FRC165_INTERFACE_ID,
  FRC20_INTERFACE_ID,
  frc20BalanceStorageKeyHex,
  hashPublicTxBody,
  verifyMlDsa65,
  WebAuthnPrfWallet,
} from "../src/index.js";

test("WebAuthnPrfWallet deterministic derivation, Bech32m fort1... address & ML-DSA-65 signing", () => {
  const mockPrfOutput = new Uint8Array(32).fill(0x5a);
  const w1 = WebAuthnPrfWallet.fromMasterSecret(mockPrfOutput, 0);
  const w2 = WebAuthnPrfWallet.fromMasterSecret(mockPrfOutput, 0);
  const wAcct1 = WebAuthnPrfWallet.fromMasterSecret(mockPrfOutput, 1);

  assert.equal(w1.address, w2.address);
  assert.notEqual(w1.address, wAcct1.address);
  assert.ok(w1.address.startsWith("fort1"), `expected fort1..., got ${w1.address}`);
  assert.deepEqual(decodeFortAddress(w1.address), w1.identity.addressBytes);
  assert.equal(w1.shieldedPaymentAddress.viewing_ek.length, 1184);
  assert.equal(w1.shieldedPaymentAddress.spend_pk.length, 32);

  const body = {
    chain_id: DEFAULT_CHAIN_ID,
    gas_limit: 100_000,
    gas_price: 100,
    read_set: [],
    write_set: [],
    kind: {
      Public: {
        nonce: 0,
        to: wAcct1.address,
        value: 1_000_000,
        data: [],
      },
    },
  };
  const env = w1.signPublicTx(body);
  const digest = hashPublicTxBody(body);
  assert.ok(
    verifyMlDsa65(
      new Uint8Array(env.witness.PqSig.pubkey),
      digest,
      new Uint8Array(env.witness.PqSig.signature)
    )
  );
});

test("FIP-4 4-byte SHA3-256 selectors, FRC-165 interface IDs & FRC-20 ABI", () => {
  assert.equal(fip4SelectorHex("supportsInterface(bytes4)"), "0x80ada41b");
  assert.equal(fip4SelectorHex("name()"), "0x07ba2a17");
  assert.equal(fip4SelectorHex("symbol()"), "0x231782d8");
  assert.equal(fip4SelectorHex("decimals()"), "0x5d1fb5f9");
  assert.equal(fip4SelectorHex("iconUrl()"), "0x2ad397d8");
  assert.equal(fip4SelectorHex("transfer(tag32,u128)"), "0x83aac79f");
  assert.equal(fip4SelectorHex("faucetDrip(tag32)"), "0x786bbb90");
  assert.equal("0x" + bytesToHex(FRC165_INTERFACE_ID), "0x80ada41b");
  assert.equal("0x" + bytesToHex(FRC20_INTERFACE_ID), "0x786fdb69");

  const tag = new Uint8Array(32).fill(0xab);
  const sup = encodeSupportsInterface(FRC20_INTERFACE_ID);
  assert.equal(bytesToHex(sup), "80ada41b786fdb69");

  const init = encodeFrc20Init({
    name: "Fortitude Test Token",
    symbol: "tFRC20",
    decimals: 18,
    iconUrl: "https://fortitude.grexie.com/tokens/tfrc20.svg",
    initialSupply: 1_000_000n,
    initialHolder: tag,
  });
  assert.equal(bytesToHex(init.slice(0, 4)), "889e6831");

  const drip = encodeTestnetFaucetDrip(tag);
  assert.equal(drip.length, 36);
  assert.equal(bytesToHex(drip.slice(0, 4)), "786bbb90");

  const xfer = encodeFrc20Transfer(tag, 1_000n);
  assert.equal(xfer.length, 52);
  assert.equal(bytesToHex(xfer.slice(0, 4)), "83aac79f");
  assert.equal(xfer[36], 0xe8); // 1000 & 0xff
  assert.equal(xfer[37], 0x03); // 1000 >> 8

  const keyHex = frc20BalanceStorageKeyHex(bytesToHex(tag));
  assert.ok(keyHex.startsWith("623a")); // "b:"
  assert.equal(keyHex.length, 68);
});
