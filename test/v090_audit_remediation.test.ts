import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { sha3_256 } from "@noble/hashes/sha3.js";
import {
  buildShieldedCloneDeployTx,
  buildShieldedContractCallTx,
  buildShieldedDeployTx,
  buildShieldedTransferTx,
  buildZeroNoteSponsoredContractCallTx,
  bytesToHex,
  CALLER_TAG_AUTH_L2_PROGRAM,
  computeBlockHeaderHash,
  computeFrcDomainSeparator,
  computeLocalNoteMerklePath,
  computeReceiptDigest,
  computeShieldedPubInputsDigest,
  computeUnifiedStateRoot,
  computeWeightedCommitteeRoot,
  computeWeightedHandoverDigestV3,
  concatBytes,
  decodeFortAddress,
  defaultGenesisHash,
  deriveFrcKoalaSpendSk,
  deriveFrcOwnerPk,
  deriveFrcStealthOwner,
  deriveFrc2634PermitCommitment,
  deriveFrc2634RevokeNullifier,
  deriveFrc2634SpenderCommit,
  deriveSponsorId,
  encodeCustodySealedEnvelope,
  encodeFortAddress,
  encodeL2Proof,
  encodeShieldedAddressV3,
  finalityRejection,
  Fip109LightClient,
  FortitudeRpcClient,
  getStandardFrcCircuit,
  hexToBytes,
  initFortZk,
  legacyDefaultGenesisHash,
  MAINNET_CHAIN_ID,
  MAINNET_GENESIS_HASH,
  MARANAIA_GENESIS_HASH,
  MAX_L2_STARK_PROOF_BYTES,
  mlDsa65FromSeed,
  PROTOCOL_VERSION_V17_090,
  proveForlicaCircuit,
  scanOwnedNotes,
  sealShieldedNote,
  selectCappedCommittee,
  sha3256,
  ShieldedMapTree,
  signFeeSponsorAuth,
  signMlDsa65,
  tryOpenShieldedNote,
  u32le,
  u64le,
  validateKoalaTreasuryRecipient,
  verifyFeeSponsorAuth,
  verifyReceiptAgainstCertificate,
  WebAuthnPrfWallet,
  zkCallerTag,
  zkNullifier,
  zkPoseidon2HashBytes,
  zkProveFip114L2,
  zkVerifyFip114L2,
  type FinalityCertificateJson,
  type ShieldedNoteRecord,
  type TxReceipt,
} from "../src/index.js";

const te = new TextEncoder();
const fill32 = (b: number) => new Uint8Array(32).fill(b);

test("[SDK-001] MAX_L2_STARK_PROOF_BYTES is 256 KiB (262,144) and encodeL2Proof enforces exact bound", () => {
  assert.equal(MAX_L2_STARK_PROOF_BYTES, 262_144);
  const maxProof = new Uint8Array(262_144).fill(0xab);
  const encoded = encodeL2Proof(maxProof);
  assert.equal(encoded.length, 4 + 262_144);
  assert.deepEqual(encoded.slice(0, 4), u32le(262_144));

  assert.throws(() => encodeL2Proof(new Uint8Array(262_145)), RangeError);
  assert.throws(() => encodeL2Proof(new Uint8Array(0)), RangeError);
});

test("[SDK-002] deriveSponsorId uses canonical fort:fip103:sponsor-id:v1:, safe nonce/expiry bounds, and max_sponsored_fee >= fee", async () => {
  await initFortZk();
  const sponsorKp = mlDsa65FromSeed(fill32(0x71));
  const expectedSponsorId = sha3_256(
    concatBytes(te.encode("fort:fip103:sponsor-id:v1:"), sponsorKp.publicKey)
  );
  assert.deepEqual(deriveSponsorId(sponsorKp.publicKey), expectedSponsorId);

  const wallet = WebAuthnPrfWallet.fromMasterSecret(fill32(0x72), 0);
  const daoContract = "fort1y58r73t770q4scmjg5mr68p0gdes5qm9xvm8nwxk8cdfu7a6w4eq7a4f3h";
  const genesisHash = hexToBytes(MARANAIA_GENESIS_HASH);
  const profile = sha3256(te.encode("fort:grants:sponsor:v1:"));
  const env = buildZeroNoteSponsoredContractCallTx({
    wallet,
    contractAddress: daoContract,
    payload: new Uint8Array([1, 2, 3, 4]),
    contractEnforcesReplayProtection: true,
    chainId: 4314,
    genesisHash,
  });

  // High u64 bigint nonce (> Number.MAX_SAFE_INTEGER) preserves exact bigint without truncation
  const bigNonce = (1n << 60n) + 123456789n;
  const bigExpiry = (1n << 58n) + 999n;
  const authBig = signFeeSponsorAuth({
    body: env.body,
    genesisHash,
    profile,
    sponsorNonce: bigNonce,
    maxSponsoredFee: 10_000_000_000_000_000n,
    expiryHeight: bigExpiry,
    targetScope: daoContract,
    sponsorKeypair: sponsorKp,
  });
  assert.equal(authBig.sponsor_nonce, bigNonce);
  assert.equal(authBig.expiry_height, bigExpiry);
  assert.equal(verifyFeeSponsorAuth({ auth: authBig, body: env.body, genesisHash }), true);

  // Unsafe JS numbers (> Number.MAX_SAFE_INTEGER) rejected in signFeeSponsorAuth and verifyFeeSponsorAuth
  const unsafeNum = Number.MAX_SAFE_INTEGER + 2;
  assert.throws(
    () =>
      signFeeSponsorAuth({
        body: env.body,
        genesisHash,
        profile,
        sponsorNonce: unsafeNum,
        maxSponsoredFee: 10_000_000_000_000_000n,
        expiryHeight: 4000,
        targetScope: daoContract,
        sponsorKeypair: sponsorKp,
      }),
    RangeError
  );
  assert.equal(
    verifyFeeSponsorAuth({
      auth: { ...authBig, sponsor_nonce: unsafeNum },
      body: env.body,
      genesisHash,
    }),
    false
  );
  assert.equal(
    verifyFeeSponsorAuth({
      auth: { ...authBig, expiry_height: unsafeNum },
      body: env.body,
      genesisHash,
    }),
    false
  );

  // verifyFeeSponsorAuth rejects max_sponsored_fee < body.fee
  const feeBody = structuredClone(env.body);
  feeBody.kind.Shielded.fee = 200_000_000_000_000n;
  const underfundedAuth = signFeeSponsorAuth({
    body: feeBody,
    genesisHash,
    profile,
    sponsorNonce: 1,
    maxSponsoredFee: 199_999_999_999_999n,
    expiryHeight: 4000,
    targetScope: daoContract,
    sponsorKeypair: sponsorKp,
  });
  assert.equal(verifyFeeSponsorAuth({ auth: underfundedAuth, body: feeBody, genesisHash }), false);
});

test("[SDK-003] proveForlicaCircuit requires witness.chainId (emitting FTL2PF02) and ci/github-actions-release.yml builds + verifies WASM before test", async () => {
  await initFortZk();
  const wallet = WebAuthnPrfWallet.fromMasterSecret(fill32(0x73), 0);
  const contractAddr = fill32(0x74);
  const dom = computeFrcDomainSeparator(contractAddr, 4314);
  const revokeCircuit = getStandardFrcCircuit("FRC2634", "shieldedRevokePermit");
  const ownerSk = deriveFrcKoalaSpendSk(wallet.spendKey);
  const ownerPk = deriveFrcOwnerPk(ownerSk);
  const permitSalt = zkPoseidon2HashBytes(te.encode("sdk003-salt"));
  const ownerCommit = deriveFrcStealthOwner(ownerPk, permitSalt);
  const spenderPk = deriveFrcOwnerPk(deriveFrcKoalaSpendSk(fill32(0x75)));
  const spenderCommit = deriveFrc2634SpenderCommit(spenderPk, permitSalt);
  const permitCm = deriveFrc2634PermitCommitment(dom, ownerCommit, spenderCommit, 100n, 9999n, permitSalt);
  const revokeNf = deriveFrc2634RevokeNullifier(dom, permitCm, permitSalt);
  const tree = new ShieldedMapTree([permitCm]);
  const auxHash = zkPoseidon2HashBytes(te.encode("sdk003-aux"));

  // Omitting chainId MUST throw
  assert.throws(
    () =>
      proveForlicaCircuit(revokeCircuit, contractAddr, {
        privateDigests: { ownerSk, permitSalt, spenderCommit },
        privateU128s: { valueCap: 100n, deadlineHeight: 9999n },
        privateMerklePaths: { permitPath: tree.merklePath(0) },
        publicBytes32: { domainSep: dom, anchorRoot: tree.root(), revokeNf, auxHash },
      } as any),
    /chainId/
  );

  // Providing chainId emits FTL2PF02
  const res = proveForlicaCircuit(revokeCircuit, contractAddr, {
    privateDigests: { ownerSk, permitSalt, spenderCommit },
    privateU128s: { valueCap: 100n, deadlineHeight: 9999n },
    privateMerklePaths: { permitPath: tree.merklePath(0) },
    publicBytes32: { domainSep: dom, anchorRoot: tree.root(), revokeNf, auxHash },
    chainId: 4314,
  });
  assert.equal(new TextDecoder().decode(res.proof.slice(0, 8)), "FTL2PF02");
  assert.equal(new TextDecoder().decode(res.statementEnvelope.slice(0, 8)), "FTL2ST02");
  assert.equal(
    zkVerifyFip114L2(res.verifierId, res.proof, res.statementEnvelope, {
      chainId: 4314,
      contractAddress: contractAddr,
    }).proofWeight,
    1
  );

  // Verify ci/github-actions-release.yml runs npm run build & fort_zk.wasm SHA-256 verification before npm test
  const ciYaml = fs.readFileSync(
    path.resolve(process.cwd(), "ci/github-actions-release.yml"),
    "utf8"
  );
  const buildPos = ciYaml.indexOf("npm run build");
  const wasmCheckPos = ciYaml.indexOf("npm run verify:provenance");
  const testPos = ciYaml.indexOf("npm test");
  assert.ok(buildPos > 0 && wasmCheckPos > buildPos && testPos > wasmCheckPos);
});

test("[SDK-004] Committee 1952B guard, default v3 weighted handover, RPC address validation, and header/subprotocol WS auth", async (t) => {
  const kps = Array.from({ length: 14 }, (_, i) => {
    const kp = mlDsa65FromSeed(fill32(0x10 + i));
    return {
      provider: kp.addressBytes,
      pubkey: kp.publicKey,
      secretKey: kp.secretKey,
      operatorId: fill32(0x50 + i),
      weight: 1000n,
    };
  });
  const byProv = new Map(kps.map((k) => [bytesToHex(k.provider), k]));
  const e1 = selectCappedCommittee(1n, kps.slice(0, 12));
  const ctx = { chainId: 4314n, genesisHash: hexToBytes(MARANAIA_GENESIS_HASH) };
  const client = new Fip109LightClient(e1, ctx);
  const stateRoot = sha3256(te.encode("sdk004-state"));

  const e2 = selectCappedCommittee(2n, [...kps.slice(0, 11), kps[12]]);
  const badPubkeySnapshot = {
    ...e2,
    seats: e2.seats.map((s, idx) => (idx === 0 ? { ...s, pubkey: new Uint8Array(32) } : s)),
  };
  const badRes = client.applyHandover({
    prevRoot: e1.root,
    nextCommittee: badPubkeySnapshot,
    boundaryHeight: 100n,
    stateRoot,
    sigs: [],
  });
  assert.equal(badRes.ok, false);
  assert.match(badRes.reason ?? "", /1952/);

  // Omitting useWeightedHandoverDigest defaults to v3 (computeWeightedHandoverDigestV3)
  const wRoot1 = client.activeWeightedCommitteeRoot();
  const wRoot2 = computeWeightedCommitteeRoot(
    e2.seats.map((s) => ({
      validator: s.provider,
      operatorId: s.operatorId ?? s.provider,
      weight: s.weight,
    }))
  );
  const v3Digest = computeWeightedHandoverDigestV3(
    ctx.chainId,
    ctx.genesisHash,
    wRoot1,
    wRoot2,
    e2.denominator,
    100n,
    stateRoot
  );
  const sigs = e1.seats.slice(0, 9).map((s) => ({
    provider: s.provider,
    signature: signMlDsa65(byProv.get(bytesToHex(s.provider))!.secretKey, v3Digest),
  }));
  const okRes = client.applyHandover({
    prevRoot: e1.root,
    nextCommittee: e2,
    boundaryHeight: 100n,
    stateRoot,
    sigs,
  });
  assert.equal(okRes.ok, true, okRes.reason);

  // RPC path-dot traversal / malformed addresses fail BEFORE fetch
  let fetchCalled = false;
  t.mock.method(globalThis, "fetch", async () => {
    fetchCalled = true;
    return new Response("{}");
  });
  const rpc = new FortitudeRpcClient("https://rpc.invalid", { apiKey: "secret-partner-key" });
  for (const badAddr of ["..", ".", "foo/bar", "not-an-address"]) {
    assert.throws(() => rpc.getAccount(badAddr));
    assert.throws(() => rpc.getCustodyInfo(badAddr));
    assert.throws(() => rpc.getBucket(badAddr, "ab".repeat(32)));
    assert.throws(() => rpc.getDeferred({ contract: badAddr }));
    await assert.rejects(() => rpc.getStorage(badAddr, "ab".repeat(32)));
  }
  assert.equal(fetchCalled, false);

  // WS auth defaults to header (Node) / subprotocol (browser) without leaking api_key in URL
  const origWs = (globalThis as any).WebSocket;
  const seenWs: Array<{ url: string; init: unknown }> = [];
  (globalThis as any).WebSocket = class MockWs {
    constructor(url: string, init?: unknown) {
      seenWs.push({ url, init });
    }
    close() {}
  };
  try {
    const unsub1 = rpc.subscribeBlocks(() => {}, { reconnect: false });
    unsub1();
    assert.equal(seenWs[0].url, "wss://rpc.invalid");
    assert.deepEqual(seenWs[0].init, { headers: { "x-api-key": "secret-partner-key" } });

    const unsub2 = rpc.subscribeBlocks(() => {}, { reconnect: false, wsAuthMode: "subprotocol" });
    unsub2();
    assert.equal(seenWs[1].url, "wss://rpc.invalid");
    assert.ok(Array.isArray(seenWs[1].init));
    assert.equal((seenWs[1].init as string[])[0], "fortitude-ws-v1");
    assert.match((seenWs[1].init as string[])[1], /^fortitude-api-key\.[A-Za-z0-9_-]+$/);
  } finally {
    (globalThis as any).WebSocket = origWs;
  }
});

test("[PQ-004 + LIVE-004] Pinned MARANAIA_GENESIS_HASH / defaultGenesisHash(4314), legacyDefaultGenesisHash, Mainnet fail-closed receipt & builder checks", async () => {
  await initFortZk();
  assert.equal(
    MARANAIA_GENESIS_HASH,
    "0xd3ea96d20030ba39d0af8a32b6e37ed7feca0c63b565992120583c6669002aad"
  );
  assert.equal(
    "0x" + bytesToHex(defaultGenesisHash(4314)),
    MARANAIA_GENESIS_HASH
  );
  assert.equal(
    bytesToHex(legacyDefaultGenesisHash(4314)),
    "79c5bed52116e8416992857aa4c56ef8a3523dabb480bcf6d9274554b0cf51cd"
  );
  assert.deepEqual(defaultGenesisHash(4080), legacyDefaultGenesisHash(4080));
  assert.equal(MAINNET_GENESIS_HASH, null);
  assert.equal(PROTOCOL_VERSION_V17_090, 17);

  // Verify verifyReceiptAgainstCertificate accepts GenesisDocument cert when expectedGenesisHash is passed
  // and fails closed on Mainnet 4134 when expectedGenesisHash is omitted.
  const validators = [0x81, 0x82, 0x83, 0x84].map((b) => mlDsa65FromSeed(fill32(b)));
  const roster = validators.map((v) => v.address);
  const maranaiaGen = hexToBytes(MARANAIA_GENESIS_HASH);
  const accR = sha3256(te.encode("pq004-acc"));
  const noteR = sha3256(te.encode("pq004-note"));
  const nullR = sha3256(te.encode("pq004-null"));
  const stateR = computeUnifiedStateRoot(accR, noteR, nullR);

  const txHash = sha3256(te.encode("pq004-tx"));
  const receipt: TxReceipt = {
    tx_hash: Array.from(txHash),
    block_height: 10,
    tx_index: 0,
    success: true,
    status: "Success",
    fuel_consumed: 1000,
    gas_paid: 1000n,
    base_fee_burned: 0n,
    priority_tip: 0n,
    deployed_contract: null,
    output: [],
  };
  const rcptRoot = sha3256(
    concatBytes(te.encode("fort:list:v1:"), computeReceiptDigest(receipt))
  );
  const header = {
    height: 10,
    parent_hash: bytesToHex(fill32(0x10)),
    parent_qc_hash: bytesToHex(fill32(0x11)),
    proposer: roster[0],
    proposer_pubkey: bytesToHex(validators[0].publicKey),
    proposer_sig_alg: "MlDsa65",
    state_root: bytesToHex(stateR),
    accounts_root: bytesToHex(accR),
    note_root: bytesToHex(noteR),
    nullifier_root: bytesToHex(nullR),
    txs_root: bytesToHex(fill32(0x12)),
    receipts_root: bytesToHex(rcptRoot),
    witness_root: bytesToHex(fill32(0x13)),
    timestamp_ms: 1_798_600_000_000,
    chain_id: 4314,
    genesis_hash: bytesToHex(maranaiaGen),
    protocol_version: 17,
    upgrade_signal: 17,
    base_fee_burned: 0n,
    priority_tips: 0n,
    supply_root: bytesToHex(fill32(0x14)),
    committee_root: bytesToHex(fill32(0x15)),
    beacon_root: bytesToHex(fill32(0x16)),
    evidence_root: bytesToHex(fill32(0x17)),
    storage_root: bytesToHex(fill32(0x18)),
    archive_manifest_root: bytesToHex(fill32(0x19)),
  };
  const blockHash = computeBlockHeaderHash(header);
  const manifestHash = sha3256(te.encode("pq004-manifest"));
  const cert: FinalityCertificateJson = {
    chain_id: 4314,
    genesis_hash: bytesToHex(maranaiaGen),
    height: 10,
    block_hash: bytesToHex(blockHash),
    roots: {
      state_root: bytesToHex(stateR),
      accounts_root: bytesToHex(accR),
      note_root: bytesToHex(noteR),
      nullifier_root: bytesToHex(nullR),
    },
    manifest_hash: bytesToHex(manifestHash),
    attestations: validators.slice(0, 3).map((v) => {
      const digest = sha3256(
        concatBytes(
          te.encode("fort:ckpt:v2:"),
          u64le(4314),
          maranaiaGen,
          u32le(17),
          u64le(10),
          u64le(1_798_600_000_000),
          blockHash,
          stateR,
          accR,
          noteR,
          nullR,
          manifestHash,
          v.addressBytes
        )
      );
      return {
        chain_id: 4314,
        genesis_hash: bytesToHex(maranaiaGen),
        protocol_version: 17,
        height: 10,
        timestamp_ms: 1_798_600_000_000,
        block_hash: bytesToHex(blockHash),
        roots: {
          state_root: bytesToHex(stateR),
          accounts_root: bytesToHex(accR),
          note_root: bytesToHex(noteR),
          nullifier_root: bytesToHex(nullR),
        },
        manifest_hash: bytesToHex(manifestHash),
        validator: v.address,
        sig_alg: "MlDsa65",
        pubkey: bytesToHex(v.publicKey),
        signature: bytesToHex(signMlDsa65(v.secretKey, digest)),
      };
    }),
  };
  const fakeRpc = {
    getBlock: async () => ({ header, receipts: [receipt] }),
  } as unknown as FortitudeRpcClient;

  // Passes when MARANAIA_GENESIS_HASH is passed AND when expectedGenesisHash is omitted (LIVE-004)
  assert.equal(
    await verifyReceiptAgainstCertificate(
      fakeRpc,
      receipt,
      cert,
      bytesToHex(txHash),
      roster,
      3,
      4314,
      MARANAIA_GENESIS_HASH
    ),
    true
  );
  assert.equal(
    await verifyReceiptAgainstCertificate(
      fakeRpc,
      receipt,
      cert,
      bytesToHex(txHash),
      roster,
      3,
      4314
    ),
    true
  );
  // Retired pre-v0.8.10 / --dev 79c5bed5... cert on 4314 fails by default ("genesis") unless
  // caller explicitly passes expectedGenesisHash = legacyDefaultGenesisHash(4314)
  const devGen4314 = legacyDefaultGenesisHash(4314);
  const devCert4314: FinalityCertificateJson = {
    ...cert,
    genesis_hash: bytesToHex(devGen4314),
    attestations: validators.slice(0, 3).map((v) => {
      const digest = sha3256(
        concatBytes(
          te.encode("fort:ckpt:v2:"),
          u64le(4314),
          devGen4314,
          u32le(17),
          u64le(10),
          u64le(1_798_600_000_000),
          blockHash,
          stateR,
          accR,
          noteR,
          nullR,
          manifestHash,
          v.addressBytes
        )
      );
      return {
        ...cert.attestations[0],
        genesis_hash: bytesToHex(devGen4314),
        validator: v.address,
        pubkey: bytesToHex(v.publicKey),
        signature: bytesToHex(signMlDsa65(v.secretKey, digest)),
      };
    }),
  };
  assert.equal(finalityRejection(devCert4314, 4314, roster, 3), "genesis");
  assert.equal(finalityRejection(devCert4314, 4314, roster, 3, devGen4314), null);
  // Fails closed on Mainnet 4134 when expectedGenesisHash is omitted
  const mainnetCert = {
    ...cert,
    chain_id: MAINNET_CHAIN_ID,
    genesis_hash: bytesToHex(legacyDefaultGenesisHash(MAINNET_CHAIN_ID)),
  };
  assert.equal(finalityRejection(mainnetCert, MAINNET_CHAIN_ID, roster, 3), "genesis");
  assert.equal(
    await verifyReceiptAgainstCertificate(
      fakeRpc,
      { ...receipt, block_height: 10 },
      mainnetCert,
      bytesToHex(txHash),
      roster,
      3,
      MAINNET_CHAIN_ID
    ),
    false
  );

  // Shielded tx builders require explicit genesisHash on chainId === 4134
  const wallet = WebAuthnPrfWallet.fromMasterSecret(fill32(0x85), 0);
  const sealed = sealShieldedNote(wallet.shieldedPaymentAddress, 10_000_000_000_000_000n);
  const opened = tryOpenShieldedNote(wallet, sealed.note.commitment, sealed.encrypted)!;
  const nf = zkNullifier(wallet.spendKey, opened.commitment);
  const local = computeLocalNoteMerklePath([opened.commitment], 0);
  const spends = [{ note: { ...opened, leaf_index: 0, nullifier: nf, nullifier_hex: bytesToHex(nf) }, merklePath: local.path }];
  const contractAddr = encodeFortAddress(fill32(0x86));

  assert.throws(
    () =>
      buildShieldedTransferTx({
        wallet,
        spends,
        recipient: wallet.shieldedPaymentAddress,
        amount: 1_000_000_000n,
        anchorRoot: local.noteRoot,
        chainId: MAINNET_CHAIN_ID,
      }),
    /genesisHash/
  );
  assert.throws(
    () =>
      buildShieldedContractCallTx({
        wallet,
        spends,
        contractAddress: contractAddr,
        payload: new Uint8Array([1, 2]),
        anchorRoot: local.noteRoot,
        chainId: MAINNET_CHAIN_ID,
      }),
    /genesisHash/
  );
  assert.throws(
    () =>
      buildZeroNoteSponsoredContractCallTx({
        wallet,
        contractAddress: contractAddr,
        payload: new Uint8Array([1, 2]),
        contractEnforcesReplayProtection: true,
        chainId: MAINNET_CHAIN_ID,
      }),
    /genesisHash/
  );
  assert.throws(
    () =>
      buildShieldedDeployTx({
        wallet,
        spends,
        bytecode: new Uint8Array([0, 0x61, 0x73, 0x6d]),
        anchorRoot: local.noteRoot,
        chainId: MAINNET_CHAIN_ID,
      }),
    /genesisHash/
  );
  assert.throws(
    () =>
      buildShieldedCloneDeployTx({
        wallet,
        spends,
        sourceContractAddress: contractAddr,
        sourceCodeHash: fill32(0x87),
        anchorRoot: local.noteRoot,
        chainId: MAINNET_CHAIN_ID,
      }),
    /genesisHash/
  );

  // LIVE-004: Omitting genesisHash on Maranaia 4314 binds shielded tx proofs to MARANAIA_GENESIS_HASH
  // (NOT retired legacyDefaultGenesisHash(4314))!
  const defaultMaranaiaTx = buildZeroNoteSponsoredContractCallTx({
    wallet,
    contractAddress: contractAddr,
    payload: new Uint8Array([0xde, 0xad, 0xbe, 0xef]),
    contractEnforcesReplayProtection: true,
    chainId: 4314,
  });
  const targetBytes = decodeFortAddress(contractAddr);
  const expectedTag = zkCallerTag(wallet.spendKey, targetBytes, null);
  const makePubDigest = (gh: Uint8Array) =>
    computeShieldedPubInputsDigest({
      chainId: 4314,
      genesisHash: gh,
      anchorRoot: new Uint8Array(32),
      nullifiers: [],
      outputCommitments: [],
      encryptedNotes: [],
      attachedValueCommitment: new Uint8Array(32),
      disclosedValue: null,
      hasModeBDeposit: false,
      fee: 0n,
      gasLimit: defaultMaranaiaTx.body.gas_limit,
      gasPrice: BigInt(defaultMaranaiaTx.body.gas_price),
      readSet: [],
      writeSet: [],
      callerTag: expectedTag,
      targetContractBytes: targetBytes,
      deploySalt: null,
      payload: new Uint8Array([0xde, 0xad, 0xbe, 0xef]),
    });
  const probeMaranaia = zkProveFip114L2({
    program: CALLER_TAG_AUTH_L2_PROGRAM,
    init_regs_hex: [],
    digests_hex: [bytesToHex(zkPoseidon2HashBytes(wallet.spendKey)), "00".repeat(32)],
    values: [],
    active_flag: true,
    merkle_paths: [],
    public_blocks_hex: [
      bytesToHex(zkPoseidon2HashBytes(targetBytes)),
      bytesToHex(expectedTag),
      bytesToHex(zkPoseidon2HashBytes(makePubDigest(maranaiaGen))),
    ],
  });
  const probeLegacy = zkProveFip114L2({
    program: CALLER_TAG_AUTH_L2_PROGRAM,
    init_regs_hex: [],
    digests_hex: [bytesToHex(zkPoseidon2HashBytes(wallet.spendKey)), "00".repeat(32)],
    values: [],
    active_flag: true,
    merkle_paths: [],
    public_blocks_hex: [
      bytesToHex(zkPoseidon2HashBytes(targetBytes)),
      bytesToHex(expectedTag),
      bytesToHex(zkPoseidon2HashBytes(makePubDigest(devGen4314))),
    ],
  });
  const emittedProof = Uint8Array.from(defaultMaranaiaTx.witness.Shielded.stark_proof);
  assert.equal(
    zkVerifyFip114L2(probeMaranaia.verifierId, emittedProof, probeMaranaia.statementEnvelope).proofWeight,
    1
  );
  assert.throws(() =>
    zkVerifyFip114L2(probeLegacy.verifierId, emittedProof, probeLegacy.statementEnvelope)
  );
});

test("[PQ-008 + FS-V090-3] Shielded tx builders use chain-and-commitment-bound v4 AEAD with safe well-known chainId fallback and strict cross-chain isolation", async () => {
  await initFortZk();
  const alice = WebAuthnPrfWallet.fromMasterSecret(fill32(0x88), 0);
  const bob = WebAuthnPrfWallet.fromMasterSecret(fill32(0x89), 0);
  const sealed = sealShieldedNote(alice.shieldedPaymentAddress, 5_000_000_000_000_000_000n);
  const opened = tryOpenShieldedNote(alice, sealed.note.commitment, sealed.encrypted)!;
  const nf = zkNullifier(alice.spendKey, opened.commitment);
  const local = computeLocalNoteMerklePath([opened.commitment], 0);
  const spends = [{ note: { ...opened, leaf_index: 0, nullifier: nf, nullifier_hex: bytesToHex(nf) }, merklePath: local.path }];

  // Transfer tx
  const xfer = buildShieldedTransferTx({
    wallet: alice,
    spends,
    recipient: bob.shieldedPaymentAddress,
    amount: 1_000_000_000_000_000_000n,
    fee: 50_000_000_000n,
    anchorRoot: local.noteRoot,
    chainId: 4314,
    genesisHash: hexToBytes(MARANAIA_GENESIS_HASH),
  });
  const xferNotes = xfer.body.kind.Shielded.encrypted_notes;
  const xferCms = xfer.body.kind.Shielded.output_commitments;
  // Decrypts for bob on matching chainId 4314
  const bobIdx = xferNotes.findIndex(
    (n, i) => tryOpenShieldedNote(bob, Uint8Array.from(xferCms[i]), n, { chainId: 4314 }) !== null
  );
  assert.notEqual(bobIdx, -1);
  // FS-V090-3: When opts is omitted, well-known chain ID fallback (4134/4314/4080) recovers V4 notes!
  const bobRecs: ShieldedNoteRecord[] = xferNotes.map((encrypted_note, leaf_index) => ({
    leaf_index,
    commitment: xferCms[leaf_index],
    encrypted_note,
  }));
  const openedNoOpts = tryOpenShieldedNote(bob, Uint8Array.from(xferCms[bobIdx]), xferNotes[bobIdx]);
  assert.ok(openedNoOpts, "FS-V090-3: tryOpenShieldedNote without opts must recover V4 note for well-known chain 4314");
  assert.equal(openedNoOpts.value, 1_000_000_000_000_000_000n);
  const scannedNoOpts = scanOwnedNotes(bob, bobRecs);
  assert.equal(scannedNoOpts.length, 1, "FS-V090-3: scanOwnedNotes without opts must recover V4 transfer note");
  assert.equal(scannedNoOpts[0].value, 1_000_000_000_000_000_000n);
  // Alice's V4 change note is also recovered by scanOwnedNotes(alice, recs) without opts
  const aliceChangeNoOpts = scanOwnedNotes(alice, bobRecs);
  assert.equal(aliceChangeNoOpts.length, 1);
  assert.equal(aliceChangeNoOpts[0].value, 5_000_000_000_000_000_000n - 1_000_000_000_000_000_000n - 50_000_000_000n);
  // Strict cross-chain isolation MUST hold when chainId is specified (proves V4 MAC rejects wrong chain AND is not V3)!
  assert.equal(
    tryOpenShieldedNote(bob, Uint8Array.from(xferCms[bobIdx]), xferNotes[bobIdx], { chainId: 4134 }),
    null
  );
  assert.deepEqual(scanOwnedNotes(bob, bobRecs, { chainId: 4134 }), []);
  assert.deepEqual(scanOwnedNotes(alice, bobRecs, { chainId: 4134 }), []);

  // Well-known fallback also covers Mainnet 4134 and legacy 4080 V4 notes while preserving isolation,
  // and does NOT open V4 notes for non-well-known custom chain IDs when opts is omitted.
  for (const cid of [4134, 4314, 4080]) {
    const s = sealShieldedNote(bob.shieldedPaymentAddress, 777n, undefined, new Uint8Array(), cid);
    const rec: ShieldedNoteRecord = {
      leaf_index: 0,
      commitment: Array.from(s.note.commitment),
      encrypted_note: s.encrypted,
    };
    const otherCid = cid === 4134 ? 4314 : 4134;
    assert.equal(scanOwnedNotes(bob, [rec]).length, 1);
    assert.equal(scanOwnedNotes(bob, [rec], { chainId: cid }).length, 1);
    assert.equal(scanOwnedNotes(bob, [rec], { chainId: otherCid }).length, 0);
  }
  const customChainNote = sealShieldedNote(bob.shieldedPaymentAddress, 888n, undefined, new Uint8Array(), 9999);
  assert.equal(tryOpenShieldedNote(bob, customChainNote.note.commitment, customChainNote.encrypted), null);
  assert.equal(
    tryOpenShieldedNote(bob, customChainNote.note.commitment, customChainNote.encrypted, { chainId: 9999 })?.value,
    888n
  );
  // allowLegacyV3: false rejects legacy v3 notes while accepting v4 notes
  assert.equal(
    tryOpenShieldedNote(alice, sealed.note.commitment, sealed.encrypted, { allowLegacyV3: false }),
    null
  );
  assert.equal(
    tryOpenShieldedNote(bob, Uint8Array.from(xferCms[bobIdx]), xferNotes[bobIdx], {
      chainId: 4314,
      allowLegacyV3: false,
    })?.value,
    1_000_000_000_000_000_000n
  );

  // Contract call tx change output
  const callTx = buildShieldedContractCallTx({
    wallet: alice,
    spends,
    contractAddress: encodeFortAddress(fill32(0x8a)),
    payload: new Uint8Array([1, 2, 3, 4]),
    anchorRoot: local.noteRoot,
    chainId: 4314,
    genesisHash: hexToBytes(MARANAIA_GENESIS_HASH),
  });
  const callNotes = callTx.body.kind.Shielded.encrypted_notes;
  const callCms = callTx.body.kind.Shielded.output_commitments;
  const callIdx = callNotes.findIndex(
    (n, i) => tryOpenShieldedNote(alice, Uint8Array.from(callCms[i]), n, { chainId: 4314 }) !== null
  );
  assert.notEqual(callIdx, -1);
  assert.ok(tryOpenShieldedNote(alice, Uint8Array.from(callCms[callIdx]), callNotes[callIdx]));
  assert.equal(
    tryOpenShieldedNote(alice, Uint8Array.from(callCms[callIdx]), callNotes[callIdx], { chainId: 4134 }),
    null
  );

  // Deploy tx change output
  const deployTx = buildShieldedDeployTx({
    wallet: alice,
    spends,
    bytecode: new Uint8Array(64).fill(0x42),
    anchorRoot: local.noteRoot,
    chainId: 4314,
    genesisHash: hexToBytes(MARANAIA_GENESIS_HASH),
  });
  const depNotes = deployTx.body.kind.Shielded.encrypted_notes;
  const depCms = deployTx.body.kind.Shielded.output_commitments;
  const depIdx = depNotes.findIndex(
    (n, i) => tryOpenShieldedNote(alice, Uint8Array.from(depCms[i]), n, { chainId: 4314 }) !== null
  );
  assert.notEqual(depIdx, -1);
  assert.ok(tryOpenShieldedNote(alice, Uint8Array.from(depCms[depIdx]), depNotes[depIdx]));
  assert.equal(
    tryOpenShieldedNote(alice, Uint8Array.from(depCms[depIdx]), depNotes[depIdx], { chainId: 4134 }),
    null
  );
});

test("[SDK-005 + Codex SDK-01] validateKoalaTreasuryRecipient kem_alg validation & contracts.provenance.json fields", async () => {
  await initFortZk();
  const wallet = WebAuthnPrfWallet.fromMasterSecret(fill32(0x8b), 0);
  const pay = wallet.shieldedPaymentAddress;
  const wire = {
    display_id: pay.display_id,
    spend_pk: "0x" + bytesToHex(Uint8Array.from(pay.spend_pk)),
    viewing_ek: "0x" + bytesToHex(Uint8Array.from(pay.viewing_ek)),
  };

  assert.deepEqual(validateKoalaTreasuryRecipient({ ...wire, kem_alg: undefined }), pay);
  assert.deepEqual(validateKoalaTreasuryRecipient({ ...wire, kem_alg: "MlKem1024" }), pay);
  assert.deepEqual(validateKoalaTreasuryRecipient({ ...wire, kem_alg: 2 }), pay);

  assert.throws(
    () => validateKoalaTreasuryRecipient({ ...wire, kem_alg: "MlKem768" }),
    /kem_alg/
  );
  assert.throws(() => validateKoalaTreasuryRecipient({ ...wire, kem_alg: 1 }), /kem_alg/);
  assert.throws(() => validateKoalaTreasuryRecipient({ ...wire, kem_alg: "X25519" as any }), /kem_alg/);

  // Codex SDK-01: contracts.provenance.json records fort_commit, forc_commit, forc_sha256, build_flags, target, fortswap_commit
  const prov = JSON.parse(
    fs.readFileSync(path.resolve(process.cwd(), "contracts/contracts.provenance.json"), "utf8")
  );
  assert.match(prov.fort_commit, /^[0-9a-f]{40}$/);
  assert.match(prov.forc_commit, /^[0-9a-f]{40}$/);
  assert.match(prov.forc_sha256, /^[0-9a-f]{64}$/);
  assert.deepEqual(prov.build_flags, ["--storage", "slots"]);
  assert.equal(prov.target, "wasm32-wasip2");
  assert.match(prov.fortswap_commit, /^[0-9a-f]{40}$/);
});

test("[v0.9.2 SDK-001] RFC 6455 browser WS subprotocol auth uses unpadded base64url (no =/+/\\/) and round-trips UTF-8 keys", async () => {
  const origWs = (globalThis as any).WebSocket;
  const origWindow = (globalThis as any).window;
  const seen: Array<{ url: string; protocols: unknown }> = [];
  // RFC 6455 §4.1 HTTP token charset (RFC 7230 tchar): strictly forbids `=`, `/`, whitespace, etc.
  const RFC6455_TOKEN_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

  (globalThis as any).WebSocket = class MockWs {
    constructor(url: string, protocols?: unknown) {
      seen.push({ url, protocols });
    }
    close() {}
  };
  try {
    // Cover all length % 3 remainders (0, 1, 2) + bytes whose standard base64 contains `+`, `/`, and `=`, plus UTF-8!
    const testKeys = [
      "a", // len 1 -> standard b64 has `==`
      "ab", // len 2 -> standard b64 has `=`
      "abc", // len 3 -> no padding
      "?>~?>~?>", // standard b64 contains `+` and `/`
      "fs_live_test+key/with=chars_✓_🔐", // UTF-8 + special chars
    ];
    (globalThis as any).window = {}; // Simulate browser environment (default wsAuthMode === "subprotocol")
    for (const key of testKeys) {
      seen.length = 0;
      const rpc = new FortitudeRpcClient("https://rpc.testnet-maranaia.fortitude.grexie.com", {
        apiKey: key,
      });
      const unsub = rpc.subscribeBlocks(() => {}, { reconnect: false });
      unsub();

      assert.equal(seen.length, 1);
      assert.equal(seen[0].url, "wss://rpc.testnet-maranaia.fortitude.grexie.com");
      assert.ok(Array.isArray(seen[0].protocols), "browser default must pass subprotocol array");
      const protos = seen[0].protocols as string[];
      assert.equal(protos.length, 2);
      assert.equal(protos[0], "fortitude-ws-v1");
      assert.ok(protos[1].startsWith("fortitude-api-key."));
      const encoded = protos[1].slice("fortitude-api-key.".length);
      assert.ok(!encoded.includes("="), `subprotocol token must NOT contain '=' padding: ${encoded}`);
      assert.ok(!encoded.includes("+"), `subprotocol token must use base64url '-' not '+': ${encoded}`);
      assert.ok(!encoded.includes("/"), `subprotocol token must use base64url '_' not '/': ${encoded}`);
      assert.match(protos[0], RFC6455_TOKEN_RE);
      assert.match(protos[1], RFC6455_TOKEN_RE);
      assert.match(encoded, /^[A-Za-z0-9_-]+$/);

      // Verify exact lossless round-trip decode back to original UTF-8 API key
      const b64 = encoded.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (encoded.length % 4)) % 4);
      const decoded = Buffer.from(b64, "base64").toString("utf8");
      assert.equal(decoded, key);
    }
  } finally {
    (globalThis as any).WebSocket = origWs;
    if (origWindow === undefined) {
      delete (globalThis as any).window;
    } else {
      (globalThis as any).window = origWindow;
    }
  }
});

test("[v0.9.2 SDK-002] CI release template is SHA-pinned and build-contracts.sh has no stale fallback SHA", () => {
  const releaseYml = fs.readFileSync(
    path.resolve(process.cwd(), "ci/github-actions-release.yml"),
    "utf8"
  );
  assert.doesNotMatch(releaseYml, /uses:\s+actions\/checkout@v\d+/);
  assert.doesNotMatch(releaseYml, /uses:\s+actions\/setup-node@v\d+/);
  assert.match(
    releaseYml,
    /actions\/checkout@34e114876b0b11c390a56381ad16ebd13914f8d5/
  );
  assert.match(
    releaseYml,
    /actions\/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020/
  );
  const buildScript = fs.readFileSync(
    path.resolve(process.cwd(), "scripts/build-contracts.sh"),
    "utf8"
  );
  assert.ok(!buildScript.includes("7934b92365eb351489293529572f57c71fe01f19"));
});

test("[v0.9.2 SDK-003] defaultGenesisHash(4134) fails closed while MAINNET_GENESIS_HASH === null & encodeCustodySealedEnvelope binds optional chainId", async () => {
  await initFortZk();
  assert.equal(MAINNET_GENESIS_HASH, null);
  assert.throws(
    () => defaultGenesisHash(MAINNET_CHAIN_ID),
    /MAINNET_GENESIS_HASH === null|not yet pinned/
  );
  // Maranaia 4314 and devnet 4080 continue to resolve deterministically.
  assert.equal("0x" + bytesToHex(defaultGenesisHash(4314)), MARANAIA_GENESIS_HASH);
  assert.deepEqual(defaultGenesisHash(4080), legacyDefaultGenesisHash(4080));

  // encodeCustodySealedEnvelope with chainId produces V4 chain-bound note encryption.
  const alice = WebAuthnPrfWallet.fromMasterSecret(fill32(0x9c), 0);
  const forts3 = encodeShieldedAddressV3(alice.shieldedPaymentAddress);
  const memo = new TextEncoder().encode("sdk003-chain-bound");
  const bound = encodeCustodySealedEnvelope(forts3, 123_456n, memo, 4314);
  assert.equal(bound.envelope.length, 1813);

  const openedMatch = tryOpenShieldedNote(alice, bound.noteCommitment, bound.encrypted, {
    chainId: 4314,
  });
  assert.ok(openedMatch, "V4 chain-bound custody envelope must decrypt with matching chainId 4314");
  assert.equal(openedMatch.value, 123_456n);

  const openedWrongChain = tryOpenShieldedNote(alice, bound.noteCommitment, bound.encrypted, {
    chainId: 4134,
  });
  assert.equal(
    openedWrongChain,
    null,
    "V4 chain-bound custody envelope MUST NOT decrypt under mismatched chainId 4134"
  );

  // Without chainId, legacy V3 custody envelope remains backwards-compatible.
  const legacyEnv = encodeCustodySealedEnvelope(forts3, 654_321n, memo);
  assert.equal(legacyEnv.envelope.length, 1813);
  const openedLegacy = tryOpenShieldedNote(alice, legacyEnv.noteCommitment, legacyEnv.encrypted);
  assert.ok(openedLegacy);
  assert.equal(openedLegacy.value, 654_321n);
});
