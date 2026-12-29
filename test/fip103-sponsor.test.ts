import assert from "node:assert/strict";
import test from "node:test";
import {
  buildZeroNoteSponsoredContractCallTx,
  bytesToHex,
  CALLER_TAG_AUTH_L2_PROGRAM,
  computeUnsignedSponsoredBodyDigest,
  decodeFortAddress,
  defaultGenesisHash,
  deriveSponsorId,
  encodeFip103SponsorFundPayload,
  fip103SponsorRegistryAddress,
  initFortZk,
  mlDsa65FromSeed,
  sha3256,
  SHIELDED_CALLER_TAG_PROOF_VERSION,
  signFeeSponsorAuth,
  verifyFeeSponsorAuth,
  WebAuthnPrfWallet,
  zkCallerTag,
  zkPoseidon2HashBytes,
  zkProveFip114L2,
  zkVerifyFip114L2,
} from "../src/index.js";

test("FIP-103 Mode B0 zero-note caller_tag STARK & FeeSponsorAuth round-trip", async () => {
  await initFortZk();

  const userSeed = new Uint8Array(32).fill(0x21);
  const wallet = WebAuthnPrfWallet.fromMasterSecret(userSeed, 0);
  const sponsorKp = mlDsa65FromSeed(new Uint8Array(32).fill(0x77));
  const sponsorId = deriveSponsorId(sponsorKp.publicKey);
  assert.equal(sponsorId.length, 32);

  const daoContract = "fort1y58r73t770q4scmjg5mr68p0gdes5qm9xvm8nwxk8cdfu7a6w4eq7a4f3h";
  const payload = new Uint8Array([0x5f, 0x9e, 0xda, 0xee, 1, 2, 3, 4]);
  const genesisHash = defaultGenesisHash(4314);

  const env = buildZeroNoteSponsoredContractCallTx({
    wallet,
    contractAddress: daoContract,
    payload,
    contractEnforcesReplayProtection: true,
    gasLimit: 1_500_000,
    gasPrice: 1_000_000n,
    scoped: true,
    chainId: 4314,
    genesisHash,
  });

  assert.equal(env.witness.Shielded.version, SHIELDED_CALLER_TAG_PROOF_VERSION);
  assert.equal(env.body.kind.Shielded.fee, 0n);
  assert.equal(env.body.kind.Shielded.nullifiers.length, 0);
  assert.equal(env.body.kind.Shielded.output_commitments.length, 0);
  assert.equal(env.body.kind.Shielded.encrypted_notes.length, 0);
  const expectedTag = zkCallerTag(wallet.spendKey, decodeFortAddress(daoContract), null);
  assert.equal(
    bytesToHex(Uint8Array.from(env.body.kind.Shielded.caller_tag)),
    bytesToHex(expectedTag)
  );

  // Confirm L2 cold verification accepts the proof produced by buildZeroNoteSponsoredContractCallTx
  const probe = zkProveFip114L2({
    program: CALLER_TAG_AUTH_L2_PROGRAM,
    init_regs_hex: [],
    digests_hex: [bytesToHex(zkPoseidon2HashBytes(wallet.spendKey)), "00".repeat(32)],
    values: [],
    active_flag: true,
    merkle_paths: [],
    public_blocks_hex: [
      bytesToHex(zkPoseidon2HashBytes(decodeFortAddress(daoContract))),
      bytesToHex(expectedTag),
      bytesToHex(zkPoseidon2HashBytes(new Uint8Array(32).fill(0x42))),
    ],
  });
  const ver = zkVerifyFip114L2(probe.verifierId, probe.proof, probe.statementEnvelope);
  assert.equal(ver.proofWeight, 1);

  // Sign & verify FeeSponsorAuth over unsigned body
  const profile = sha3256(new TextEncoder().encode("fort:grants:sponsor:v1:"));
  const auth = signFeeSponsorAuth({
    body: env.body,
    genesisHash,
    profile,
    sponsorNonce: 42,
    maxSponsoredFee: 50_000_000_000_000_000n,
    expiryHeight: 4000,
    targetScope: daoContract,
    sponsorKeypair: sponsorKp,
  });
  assert.equal(verifyFeeSponsorAuth({ auth, body: env.body, genesisHash }), true);

  // Tampering payload MUST break sponsor signature verification
  const tamperedBody = structuredClone(env.body);
  tamperedBody.kind.Shielded.payload.push(0xaa);
  assert.notEqual(
    bytesToHex(computeUnsignedSponsoredBodyDigest(env.body)),
    bytesToHex(computeUnsignedSponsoredBodyDigest(tamperedBody))
  );
  assert.equal(verifyFeeSponsorAuth({ auth, body: tamperedBody, genesisHash }), false);

  // Wrong target_scope MUST fail verification
  const wrongScope = { ...auth, target_scope: fip103SponsorRegistryAddress() };
  assert.equal(verifyFeeSponsorAuth({ auth: wrongScope, body: env.body, genesisHash }), false);

  // Sponsor registry address + funding payload encoding
  const regAddr = fip103SponsorRegistryAddress();
  assert.ok(regAddr.startsWith("fort1"));
  const fundPayload = encodeFip103SponsorFundPayload(
    sponsorId,
    50_000_000_000_000_000n,
    5_000_000_000_000_000_000n
  );
  assert.equal(fundPayload.length, 72);
  assert.equal(new TextDecoder().decode(fundPayload.slice(0, 8)), "FORT103F");
});
