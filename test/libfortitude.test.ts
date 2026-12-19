import test from "node:test";
import assert from "node:assert/strict";
import {
  bytesToHex,
  decodeFortAddress,
  DEFAULT_CHAIN_ID,
  encodeFir1FaucetDrip,
  encodeFir1Transfer,
  fir1BalanceStorageKeyHex,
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

  // Sign & verify a canonical PublicTxBody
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

test("FIR1 binary ABI encoder & storage key derivation", () => {
  const tag = new Uint8Array(32).fill(0xab);
  const drip = encodeFir1FaucetDrip(tag);
  assert.equal(drip.length, 33);
  assert.equal(drip[0], 0x07);

  const xfer = encodeFir1Transfer(tag, 1_000n);
  assert.equal(xfer.length, 49);
  assert.equal(xfer[0], 0x03);
  assert.equal(xfer[33], 0xe8); // 1000 & 0xff
  assert.equal(xfer[34], 0x03); // 1000 >> 8

  const keyHex = fir1BalanceStorageKeyHex(bytesToHex(tag));
  assert.ok(keyHex.startsWith("623a")); // "b:"
  assert.equal(keyHex.length, 68);
});
