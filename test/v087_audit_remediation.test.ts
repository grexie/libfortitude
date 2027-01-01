import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { sha256 } from "@noble/hashes/sha2.js";
import { sha3_256, shake256 } from "@noble/hashes/sha3.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import {
  buildShieldedContractCallTx,
  buildShieldedTransferTx,
  buildZeroNoteSponsoredContractCallTx,
  bytesToHex,
  canonicalizeFip4Type,
  computeAccountCommitment,
  computeFip109CommitteeRoot,
  computeFrc134ResizeCoSigDigest,
  computeFrc134VetoSigningDigest,
  computeFrc134VetoSigningDigestV2,
  computeFrc2634ScopedDomainSeparator,
  computeFrcDomainSeparator,
  computeHandoverDigestChainBound,
  computeLocalNoteMerklePath,
  computeSupplyRoot,
  computeSupplyRootV2,
  computeUnifiedStateRoot,
  computeWeightedCommitteeRoot,
  computeWeightedHandoverDigestV3,
  concatBytes,
  daoTreasuryAddressForChain,
  decodeAbiParam,
  decodeCustodySealedEnvelope,
  decodeFortAddress,
  decodeFortAddressStrict,
  decodeResult,
  decodeShieldedAddress,
  decodeU128Le,
  defaultGenesisHash,
  legacyDefaultGenesisHash,
  deriveAddressBytes,
  deriveFrc2634PermitCommitment,
  deriveFrc2634RevokeNullifier,
  deriveFrc2634SpenderCommit,
  deriveFrcKoalaSpendSk,
  deriveFrcOwnerPk,
  deriveFrcStealthOwner,
  derivePublicCallerTag,
  deriveShieldedDisplayId,
  deriveTag40,
  encodeAbiParam,
  encodeCall,
  encodeCustodySealedEnvelope,
  encodeFortAddress,
  encodeFrc20TransferAndCall,
  encodeFrc20TransferToAddress,
  encodeFrc2634ShieldedRevokePermit,
  encodeFrc4634ShieldedRedeem,
  encodeShieldedAddressV2,
  encodeShieldedAddressV3,
  encodeShieldedDisplayIdNonPayable,
  encodeWeightedCommitteeV2,
  finalityRejection,
  FIP101_GENESIS_POOLS,
  FIP101_GREXIE_CUSTODY_POOLS,
  FIP101_SCHEDULE_VERSION,
  liquidityPoolAddressForChain,
  listFip101GrexieCustodyPools,
  ROLE0_INITIAL_RELEASE_FORT,
  Fip109LightClient,
  fip4Selector,
  fip4SelectorHex,
  foldCustodyIntoStateRoot,
  foldCustodyNotesIntoStateRoot,
  FORT_ZK_WASM_SHA256,
  FortitudeRpcClient,
  FRC134_INTERFACE_ID,
  FRC134_SELECTORS,
  FRC134_SIGNATURES,
  FRC20_PUSH_INTERFACE_ID,
  FRC20_RECEIVER_MAGIC,
  FRC2634_REVOCABLE_INTERFACE_ID,
  FRC2634_SCOPED_PERMIT_CIRCUITS,
  FRC2634_SCOPED_PERMIT_INTERFACE_ID,
  FRC4634_INTERFACE_ID,
  getStandardFrcCircuit,
  hasWeightedSupermajority,
  hexToBytes,
  initFortZk,
  isFortZkReady,
  legacyPreDaoTreasuryRecipient,
  listFip101TreasuryRoles,
  mainnetTreasuryRecipient,
  mlDsa65FromSeed,
  mlKem768FromSeed,
  proveForlicaCircuit,
  proveFrc2634ScopedPermit,
  quoteResourceFee,
  resetFortZk,
  resolveFrc20RecipientTag,
  sealShieldedNote,
  selectCappedCommittee,
  sha3256,
  ShieldedMapTree,
  signMlDsa65,
  smtKeyHash,
  smtLeafHash,
  smtValueHash,
  strictBftQuorum,
  treasuryPoolDestination,
  treasuryVesting,
  tryOpenShieldedNote,
  u128le,
  u32le,
  u64le,
  validateKoalaTreasuryRecipient,
  verifyCertifiedArchiveRange,
  verifyCertifiedArchiveRangeTwoLevel,
  verifyFinalityCertificate,
  verifyMlDsa65,
  verifyNoteMerklePath,
  verifyReceiptAgainstCertificate,
  verifyReceiptDetailed,
  VESTING_TERM_MS_10Y,
  VESTING_TERM_MS_20Y,
  vestingContractAddressForChain,
  WebAuthnPrfWallet,
  weightedDeterministicProposer,
  zeroizeKemKeypair,
  zeroizeKeypair,
  zkNullifier,
  zkPoseidon2HashBytes,
  zkVerifyFip114L2,
  type FinalityCertificateJson,
  type TxReceipt,
} from "../src/index.js";

const te = new TextEncoder();
const fill32 = (b: number) => new Uint8Array(32).fill(b);

function buildSignedFinalityCert(params: {
  chainId: number;
  genesisHash: Uint8Array;
  protocolVersion: number;
  height: number;
  signers: ReturnType<typeof mlDsa65FromSeed>[];
  accountsRoot: Uint8Array;
  noteRoot: Uint8Array;
  nullifierRoot: Uint8Array;
  stateRoot: Uint8Array;
  custodyRoot?: Uint8Array;
  custodyNotesRoot?: Uint8Array;
  blockHash?: Uint8Array;
  manifestHash?: Uint8Array;
}): FinalityCertificateJson {
  const blockHash = params.blockHash ?? sha3256(te.encode(`blk-${params.chainId}-${params.height}`));
  const manifestHash =
    params.manifestHash ?? sha3256(te.encode(`man-${params.chainId}-${params.height}`));
  const tsMs = 1_798_500_000_000;
  const atts = params.signers.map((kp) => {
    const digest = sha3256(
      concatBytes(
        te.encode("fort:ckpt:v2:"),
        u64le(params.chainId),
        params.genesisHash,
        u32le(params.protocolVersion),
        u64le(params.height),
        u64le(tsMs),
        blockHash,
        params.stateRoot,
        params.accountsRoot,
        params.noteRoot,
        params.nullifierRoot,
        manifestHash,
        kp.addressBytes
      )
    );
    return {
      chain_id: params.chainId,
      genesis_hash: Array.from(params.genesisHash),
      protocol_version: params.protocolVersion,
      height: params.height,
      timestamp_ms: tsMs,
      block_hash: Array.from(blockHash),
      roots: {
        state_root: Array.from(params.stateRoot),
        accounts_root: Array.from(params.accountsRoot),
        note_root: Array.from(params.noteRoot),
        nullifier_root: Array.from(params.nullifierRoot),
      },
      manifest_hash: Array.from(manifestHash),
      validator: kp.address,
      sig_alg: "MlDsa65",
      pubkey: Array.from(kp.publicKey),
      signature: Array.from(signMlDsa65(kp.secretKey, digest)),
    };
  });
  return {
    chain_id: params.chainId,
    genesis_hash: Array.from(params.genesisHash),
    height: params.height,
    block_hash: Array.from(blockHash),
    roots: {
      state_root: Array.from(params.stateRoot),
      accounts_root: Array.from(params.accountsRoot),
      note_root: Array.from(params.noteRoot),
      nullifier_root: Array.from(params.nullifierRoot),
      ...(params.custodyRoot ? { custody_root: Array.from(params.custodyRoot) } : {}),
      ...(params.custodyNotesRoot
        ? { custody_notes_root: Array.from(params.custodyNotesRoot) }
        : {}),
    },
    manifest_hash: Array.from(manifestHash),
    attestations: atts,
  };
}

test("[SDK-001] buildZeroNoteSponsoredContractCallTx fails closed without explicit replay-protection attestation", async () => {
  await initFortZk();
  const wallet = WebAuthnPrfWallet.fromMasterSecret(fill32(0x11), 0);
  const contractAddress = encodeFortAddress(fill32(0x22));
  const payload = new Uint8Array([1, 2, 3, 4]);

  assert.throws(
    () =>
      buildZeroNoteSponsoredContractCallTx({
        wallet,
        contractAddress,
        payload,
        chainId: 4314,
      } as any),
    /contractEnforcesReplayProtection/
  );
  assert.throws(
    () =>
      buildZeroNoteSponsoredContractCallTx({
        wallet,
        contractAddress,
        payload,
        contractEnforcesReplayProtection: false as any,
        chainId: 4314,
      }),
    /contractEnforcesReplayProtection/
  );
});

test("[SDK-002] Protocol V13 Mode A + Mode B custody_notes_root state_root folding matches Rust exactly", () => {
  const accR = sha3256(te.encode("v13-acc"));
  const noteR = sha3256(te.encode("v13-note"));
  const nullR = sha3256(te.encode("v13-null"));
  const custodyR = sha3256(te.encode("v13-custody"));
  const custodyNotesR = sha3256(te.encode("v13-custody-notes"));

  const baseState = computeUnifiedStateRoot(accR, noteR, nullR);
  const modeAState = foldCustodyIntoStateRoot(baseState, custodyR);
  const modeABState = foldCustodyNotesIntoStateRoot(modeAState, custodyNotesR);

  // Exact byte-for-byte parity with fort-state/src/custody.rs::fold_custody_notes_into_state_root
  const expectedModeAB = sha3_256(
    concatBytes(te.encode("fort:state:v3:modeb:"), modeAState, custodyNotesR)
  );
  assert.deepEqual(modeABState, expectedModeAB);
  // Null/undefined custodyNotesRoot is identity
  assert.deepEqual(foldCustodyNotesIntoStateRoot(modeAState, null), modeAState);

  const validators = [0x11, 0x22, 0x33, 0x44].map((b) => mlDsa65FromSeed(fill32(b)));
  const roster = validators.map((v) => v.address);
  const gen = defaultGenesisHash(4314);

  // V13 cert with BOTH custody_root and custody_notes_root verifies
  const v13Cert = buildSignedFinalityCert({
    chainId: 4314,
    genesisHash: gen,
    protocolVersion: 13,
    height: 100,
    signers: validators.slice(0, 3),
    accountsRoot: accR,
    noteRoot: noteR,
    nullifierRoot: nullR,
    stateRoot: modeABState,
    custodyRoot: custodyR,
    custodyNotesRoot: custodyNotesR,
  });
  assert.equal(finalityRejection(v13Cert, 4314, roster, 3, gen), null);
  assert.equal(verifyFinalityCertificate(v13Cert, 4314, roster, 3, gen), true);

  // Mismatched custody_notes_root on V13 MUST reject with "statement"
  const badV13 = buildSignedFinalityCert({
    chainId: 4314,
    genesisHash: gen,
    protocolVersion: 13,
    height: 100,
    signers: validators.slice(0, 3),
    accountsRoot: accR,
    noteRoot: noteR,
    nullifierRoot: nullR,
    stateRoot: modeABState,
    custodyRoot: custodyR,
    custodyNotesRoot: fill32(0xee),
  });
  assert.equal(finalityRejection(badV13, 4314, roster, 3, gen), "statement");

  // Mode B custody_notes_root on V12 MUST reject (V13+ only)
  const v12WithModeB = buildSignedFinalityCert({
    chainId: 4314,
    genesisHash: gen,
    protocolVersion: 12,
    height: 100,
    signers: validators.slice(0, 3),
    accountsRoot: accR,
    noteRoot: noteR,
    nullifierRoot: nullR,
    stateRoot: modeABState,
    custodyRoot: custodyR,
    custodyNotesRoot: custodyNotesR,
  });
  assert.equal(finalityRejection(v12WithModeB, 4314, roster, 3, gen), "statement");

  // Defense-in-depth SDK-002: explicit JSON `null` for optional custody_root / custody_notes_root
  // (as emitted by Rust Option::None) MUST NOT spuriously fail with "encoding"
  const v13NullCustody = buildSignedFinalityCert({
    chainId: 4314,
    genesisHash: gen,
    protocolVersion: 13,
    height: 101,
    signers: validators.slice(0, 3),
    accountsRoot: accR,
    noteRoot: noteR,
    nullifierRoot: nullR,
    stateRoot: baseState,
  });
  v13NullCustody.roots.custody_root = null;
  v13NullCustody.roots.custody_notes_root = null;
  for (const att of v13NullCustody.attestations) {
    att.roots.custody_root = null;
    att.roots.custody_notes_root = null;
  }
  assert.equal(finalityRejection(v13NullCustody, 4314, roster, 3, gen), null);
});

test("[SDK-003] computeSupplyRoot matches Rust v1 (14-field) and v2 (15-field sponsored_transactions_emitted) hashes", () => {
  const base: Record<string, bigint> = {
    genesis_initial_minted: 1_000n,
    validator_rewards_emitted: 2_000n,
    validator_pending_liabilities: 3_000n,
    ecosystem_grants_emitted: 4_000n,
    community_adoption_emitted: 5_000n,
    grexie_treasury_emitted: 6_000n,
    security_research_emitted: 7_000n,
    total_base_fee_burned: 100n,
    total_contract_burned: 200n,
    total_contract_custody: 300n,
    total_priority_tips_paid: 400n,
    legacy_v5_frozen_public_tips: 500n,
    total_emitted: 28_000n,
    issued_net_of_burns: 27_700n,
  };

  // V1 (sponsored_transactions_emitted omitted or 0n)
  const expectedV1 = sha3_256(
    concatBytes(
      te.encode("fort:supply:v1:"),
      u128le(1_000n),
      u128le(2_000n),
      u128le(3_000n),
      u128le(4_000n),
      u128le(5_000n),
      u128le(6_000n),
      u128le(7_000n),
      u128le(100n),
      u128le(200n),
      u128le(300n),
      u128le(400n),
      u128le(500n),
      u128le(28_000n),
      u128le(27_700n)
    )
  );
  assert.deepEqual(computeSupplyRoot(base), expectedV1);
  assert.deepEqual(
    computeSupplyRoot({ ...base, sponsored_transactions_emitted: 0n }),
    expectedV1
  );

  // V2 (sponsored_transactions_emitted > 0n) inserts field immediately after security_research_emitted
  const withSponsored: Record<string, bigint> = {
    ...base,
    sponsored_transactions_emitted: 9_000n,
    total_emitted: 37_000n,
    issued_net_of_burns: 36_700n,
  };
  const expectedV2 = sha3_256(
    concatBytes(
      te.encode("fort:supply:v2:"),
      u128le(1_000n),
      u128le(2_000n),
      u128le(3_000n),
      u128le(4_000n),
      u128le(5_000n),
      u128le(6_000n),
      u128le(7_000n),
      u128le(9_000n),
      u128le(100n),
      u128le(200n),
      u128le(300n),
      u128le(400n),
      u128le(500n),
      u128le(37_000n),
      u128le(36_700n)
    )
  );
  assert.deepEqual(computeSupplyRoot(withSponsored), expectedV2);
  assert.deepEqual(computeSupplyRootV2(withSponsored), expectedV2);
  assert.notDeepEqual(computeSupplyRootV2(base), expectedV1);
});

test("[SDK-004] Rust 0x-hex ShieldedPaymentAddress and /note-path Merkle siblings interoperate cleanly", async () => {
  await initFortZk();
  const wallet = WebAuthnPrfWallet.fromMasterSecret(fill32(0x37), 0);
  const pay = wallet.shieldedPaymentAddress;
  const rustWire = {
    display_id: pay.display_id,
    spend_pk: "0x" + bytesToHex(Uint8Array.from(pay.spend_pk)),
    viewing_ek: "0x" + bytesToHex(Uint8Array.from(pay.viewing_ek)),
  };

  // decodeShieldedAddress accepts Rust 0x-hex JSON wire format
  const decoded = decodeShieldedAddress(JSON.stringify(rustWire));
  assert.deepEqual(decoded, pay);
  // validateKoalaTreasuryRecipient accepts Rust 0x-hex wire format
  assert.deepEqual(validateKoalaTreasuryRecipient(rustWire), pay);
  // Non-canonical KoalaBear 0x-hex spend_pk still rejected
  assert.throws(
    () =>
      validateKoalaTreasuryRecipient({
        ...rustWire,
        spend_pk: "0x" + "ff".repeat(32),
      }),
    /KoalaBear/
  );
  // sealShieldedNote accepts Rust 0x-hex wire format and recipient opens it
  const sealed = sealShieldedNote(rustWire, 555n);
  const opened = tryOpenShieldedNote(wallet, sealed.note.commitment, sealed.encrypted);
  assert.ok(opened);
  assert.equal(opened.value, 555n);

  // /note-path 0x-hex siblings accepted by verifyNoteMerklePath
  const local = computeLocalNoteMerklePath([sealed.note.commitment], 0);
  const hexSiblingsPath = {
    ...local.path,
    siblings: local.path.siblings.map(
      ([isRight, sib]) => [isRight, "0x" + bytesToHex(Uint8Array.from(sib))] as [boolean, string]
    ),
  };
  assert.equal(verifyNoteMerklePath(sealed.note.commitment, hexSiblingsPath, local.noteRoot), true);
  // Malformed sibling length rejected
  const badHexPath = {
    ...hexSiblingsPath,
    siblings: hexSiblingsPath.siblings.map(([r, s], i) => (i === 0 ? [r, "0xdead"] : [r, s])) as [
      boolean,
      string
    ][],
  };
  assert.equal(verifyNoteMerklePath(sealed.note.commitment, badHexPath, local.noteRoot), false);
});

test("[SDK-005] Fip109LightClient mandatory chainContext, monotonic boundaryHeight & V13 weighted committee parity", () => {
  const kps = Array.from({ length: 14 }, (_, i) => {
    const kp = mlDsa65FromSeed(fill32(0x70 + i));
    return { provider: kp.addressBytes, pubkey: kp.publicKey, secretKey: kp.secretKey, address: kp.address };
  });
  const byProv = new Map(kps.map((k) => [bytesToHex(k.provider), k]));
  const cands = kps.slice(0, 12).map((k) => ({ provider: k.provider, pubkey: k.pubkey, weight: 1000n }));
  const e1 = selectCappedCommittee(1n, cands);
  const ctx = { chainId: 4314n, genesisHash: defaultGenesisHash(4314) };

  // Omitting chainContext MUST throw
  assert.throws(() => new Fip109LightClient(e1, undefined as any), /chainContext/i);

  const client = new Fip109LightClient(e1, ctx);
  assert.equal(client.lastHandoverHeight(), null);

  const e2 = selectCappedCommittee(2n, [
    ...cands.slice(0, 11),
    { provider: kps[12].provider, pubkey: kps[12].pubkey, weight: 1000n },
  ]);
  const e3 = selectCappedCommittee(3n, [
    ...cands.slice(0, 10),
    { provider: kps[12].provider, pubkey: kps[12].pubkey, weight: 1000n },
    { provider: kps[13].provider, pubkey: kps[13].pubkey, weight: 1000n },
  ]);
  const stateRoot = sha3256(te.encode("sdk-005-state"));
  const sign = (prev: typeof e1, next: typeof e1, bh: bigint) => {
    const d = computeHandoverDigestChainBound(
      ctx.chainId,
      ctx.genesisHash,
      prev.root,
      next.root,
      next.denominator,
      bh,
      stateRoot
    );
    return prev.seats.slice(0, 9).map((s) => ({
      provider: s.provider,
      signature: signMlDsa65(byProv.get(bytesToHex(s.provider))!.secretKey, d),
    }));
  };

  // boundaryHeight === 0n rejected
  assert.equal(
    client.applyHandover({ prevRoot: e1.root, nextCommittee: e2, boundaryHeight: 0n, stateRoot, sigs: sign(e1, e2, 0n), useWeightedHandoverDigest: false }).ok,
    false
  );
  // Valid handover at height 500 advances lastHandoverHeight to 500n
  assert.equal(
    client.applyHandover({ prevRoot: e1.root, nextCommittee: e2, boundaryHeight: 500n, stateRoot, sigs: sign(e1, e2, 500n), useWeightedHandoverDigest: false }).ok,
    true
  );
  assert.equal(client.lastHandoverHeight(), 500n);
  // Non-increasing boundaryHeight (500n or 499n) rejected
  assert.equal(
    client.applyHandover({ prevRoot: e2.root, nextCommittee: e3, boundaryHeight: 500n, stateRoot, sigs: sign(e2, e3, 500n), useWeightedHandoverDigest: false }).ok,
    false
  );
  assert.equal(
    client.applyHandover({ prevRoot: e2.root, nextCommittee: e3, boundaryHeight: 499n, stateRoot, sigs: sign(e2, e3, 499n), useWeightedHandoverDigest: false }).ok,
    false
  );
  assert.equal(
    client.applyHandover({ prevRoot: e2.root, nextCommittee: e3, boundaryHeight: 501n, stateRoot, sigs: sign(e2, e3, 501n), useWeightedHandoverDigest: false }).ok,
    true
  );
  assert.equal(client.lastHandoverHeight(), 501n);

  // V13 fort:bft:wcomm:v2: weighted committee root & proposer parity with Rust
  const seatA = { validator: kps[0].address, operatorId: fill32(0xa1), weight: 300n };
  const seatB = { validator: kps[1].address, operatorId: fill32(0xb2), weight: 700n };
  const seatC = { validator: kps[2].address, operatorId: fill32(0xc3), weight: 500n };
  const root1 = computeWeightedCommitteeRoot([seatA, seatB, seatC]);
  const root2 = computeWeightedCommitteeRoot([seatC, seatA, seatB]);
  assert.deepEqual(root1, root2, "V13 committee root must be order-independent (sorted by validator ASC)");

  const manualSorted = [seatA, seatB, seatC]
    .map((s) => ({ v: decodeFortAddress(s.validator), op: s.operatorId, w: s.weight }))
    .sort((a, b) => Buffer.compare(a.v, b.v));
  const manualBody = concatBytes(
    u32le(3),
    ...manualSorted.flatMap((s) => [s.v, s.op, u64le(s.w)])
  );
  assert.deepEqual(encodeWeightedCommitteeV2([seatA, seatB, seatC]), manualBody);
  assert.deepEqual(root1, sha3_256(concatBytes(te.encode("fort:bft:wcomm:v2:"), manualBody)));

  assert.equal(hasWeightedSupermajority(1000n, 1500n), false); // 1000*3 == 1500*2 (not strictly > 2/3)
  assert.equal(hasWeightedSupermajority(1001n, 1500n), true);

  const h = 12345n;
  const r = 2;
  const slotHash = sha3_256(concatBytes(te.encode("fort:bft:wprop:v2:"), u64le(h), u32le(r)));
  const target = decodeU128Le(slotHash.subarray(0, 16)) % 1500n;
  let acc = 0n;
  let expectedProp = manualSorted[2].v;
  for (const s of manualSorted) {
    acc += s.w;
    if (target < acc) {
      expectedProp = s.v;
      break;
    }
  }
  assert.deepEqual(weightedDeterministicProposer([seatC, seatA, seatB], h, r), expectedProp);

  // Pass 1 Blocker 3: selectCappedCommittee preserves cloned distinct operatorIds,
  // validateCommitteeSnapshot enforces 32B operatorId, and Fip109LightClient.activeWeightedCommitteeRoot()
  // matches fort-node fort:bft:wcomm:v2: root + weighted handover commitment!
  const candsWithOp = kps.slice(0, 12).map((k, idx) => ({
    provider: k.provider,
    pubkey: k.pubkey,
    weight: 1000n,
    operatorId: fill32(0x10 + idx),
  }));
  const eOp1 = selectCappedCommittee(1n, candsWithOp);
  // Mutating caller operatorId must NOT mutate snapshot
  candsWithOp[0].operatorId[0] ^= 0xff;
  assert.equal(eOp1.seats[0].operatorId?.length, 32);
  assert.notEqual(
    bytesToHex(eOp1.seats[0].operatorId!),
    bytesToHex(eOp1.seats[0].provider),
    "distinct operatorId must be preserved"
  );
  // Invalid operatorId length rejected in selectCappedCommittee & Fip109LightClient
  assert.throws(
    () =>
      selectCappedCommittee(1n, [
        ...candsWithOp.slice(0, 11),
        { ...candsWithOp[11], operatorId: new Uint8Array(16) },
      ]),
    /operatorId must be 32 bytes/
  );
  assert.throws(
    () =>
      new Fip109LightClient(
        {
          ...eOp1,
          seats: eOp1.seats.map((s, idx) => (idx === 0 ? { ...s, operatorId: new Uint8Array(8) } : s)),
        },
        ctx
      ),
    /operatorId must be 32 bytes/
  );
  const opClient = new Fip109LightClient(eOp1, ctx);
  const expectedOpWeightedRoot = computeWeightedCommitteeRoot(
    eOp1.seats.map((s) => ({ validator: s.provider, operatorId: s.operatorId!, weight: s.weight }))
  );
  assert.deepEqual(opClient.activeWeightedCommitteeRoot(), expectedOpWeightedRoot);
  assert.notDeepEqual(
    opClient.activeWeightedCommitteeRoot(),
    computeWeightedCommitteeRoot(
      eOp1.seats.map((s) => ({ validator: s.provider, operatorId: s.provider, weight: s.weight }))
    ),
    "activeWeightedCommitteeRoot must commit distinct operatorId rather than falling back to provider"
  );

  // Handover with expectedNextWeightedRoot + useWeightedHandoverDigest (fort:committee:handover:wcomm:v2:)
  const eOp2 = selectCappedCommittee(2n, [
    ...kps.slice(0, 11).map((k, idx) => ({
      provider: k.provider,
      pubkey: k.pubkey,
      weight: 1000n,
      operatorId: fill32(0x10 + idx),
    })),
    {
      provider: kps[12].provider,
      pubkey: kps[12].pubkey,
      weight: 1000n,
      operatorId: fill32(0x9c),
    },
  ]);
  const nextWRoot = computeWeightedCommitteeRoot(
    eOp2.seats.map((s) => ({ validator: s.provider, operatorId: s.operatorId!, weight: s.weight }))
  );
  const wDigest = computeWeightedHandoverDigestV3(
    ctx.chainId,
    ctx.genesisHash,
    expectedOpWeightedRoot,
    nextWRoot,
    eOp2.denominator,
    700n,
    stateRoot
  );
  const wSigs = eOp1.seats.slice(0, 9).map((s) => ({
    provider: s.provider,
    signature: signMlDsa65(byProv.get(bytesToHex(s.provider))!.secretKey, wDigest),
  }));
  // Wrong expectedNextWeightedRoot MUST reject
  assert.equal(
    opClient.applyHandover({
      prevRoot: eOp1.root,
      nextCommittee: eOp2,
      boundaryHeight: 700n,
      stateRoot,
      sigs: wSigs,
      expectedNextWeightedRoot: fill32(0xee),
      useWeightedHandoverDigest: true,
    }).ok,
    false
  );
  // Matching expectedNextWeightedRoot + v3 weighted handover digest succeeds
  assert.equal(
    opClient.applyHandover({
      prevRoot: eOp1.root,
      nextCommittee: eOp2,
      boundaryHeight: 700n,
      stateRoot,
      sigs: wSigs,
      expectedNextWeightedRoot: nextWRoot,
      useWeightedHandoverDigest: true,
    }).ok,
    true
  );
  assert.deepEqual(opClient.activeWeightedCommitteeRoot(), nextWRoot);
});

test("[SDK-006 + Grok SDK-002] Strict BFT quorum floor enforced on ALL networks & expectedTxHashHex mandatory", async () => {
  const validators = [0x41, 0x42, 0x43, 0x44].map((b) => mlDsa65FromSeed(fill32(b)));
  const roster = validators.map((v) => v.address);
  assert.equal(strictBftQuorum(4), 3);

  for (const chainId of [4134, 4314, 9999]) {
    const gen = chainId === 4134 ? legacyDefaultGenesisHash(chainId) : defaultGenesisHash(chainId);
    const accR = fill32(0x11);
    const noteR = fill32(0x22);
    const nullR = fill32(0x33);
    const stateR = computeUnifiedStateRoot(accR, noteR, nullR);
    const cert2of4 = buildSignedFinalityCert({
      chainId,
      genesisHash: gen,
      protocolVersion: 12,
      height: 50,
      signers: validators.slice(0, 2),
      accountsRoot: accR,
      noteRoot: noteR,
      nullifierRoot: nullR,
      stateRoot: stateR,
    });
    // Even if caller explicitly passes minQuorum=1 or 2, MUST reject with "threshold" on Mainnet & custom chains!
    assert.equal(finalityRejection(cert2of4, chainId, roster, 2, gen), "threshold");
    assert.equal(finalityRejection(cert2of4, chainId, roster, 1, gen), "threshold");
    assert.equal(verifyFinalityCertificate(cert2of4, chainId, roster, 2, gen), false);
  }

  // Missing/empty/malformed expectedTxHashHex fails closed
  const dummyReceipt: TxReceipt = {
    tx_hash: Array(32).fill(0x55),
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
  const fakeRpc = {} as FortitudeRpcClient;
  const fakeCert = { chain_id: 4314, height: 10 } as FinalityCertificateJson;
  const omitted = await verifyReceiptDetailed(fakeRpc, dummyReceipt, fakeCert, {
    expectedChainId: 4314,
  } as any);
  assert.equal(omitted.status, "tx_hash_mismatch");
  const malformed = await verifyReceiptDetailed(fakeRpc, dummyReceipt, fakeCert, {
    expectedChainId: 4314,
    expectedTxHashHex: "not-a-32-byte-hex",
  });
  assert.equal(malformed.status, "tx_hash_mismatch");
  assert.equal(
    await verifyReceiptAgainstCertificate(fakeRpc, dummyReceipt, fakeCert, ""),
    false
  );
});

test("[SDK-007] Archive verifiers require manifest key pin and enforce shardLen range & final-chunk bounds", () => {
  const kps = [0x61, 0x62, 0x63].map((b) => mlDsa65FromSeed(fill32(b)));
  const roster = kps.map((k) => k.address);
  const chainId = 4080;
  const gen = defaultGenesisHash(chainId);
  const regAddr = fill32(0x77);
  const storageKey = te.encode("seg:1");
  const chunkSize = 4096;
  // Non-multiple shard length: 5000 bytes (chunk 0 = 4096B, final chunk 1 = 904B)
  const shardLen = 5000;
  const shardData = shake256(te.encode("sdk-007-shard"), { dkLen: shardLen });
  const c0 = shardData.slice(0, 4096);
  const c1 = shardData.slice(4096, 5000);
  const lf0 = sha3_256(concatBytes(te.encode("fort:fip113:lf:"), c0));
  const lf1 = sha3_256(concatBytes(te.encode("fort:fip113:lf:"), c1));
  const shardRoot = sha3_256(concatBytes(te.encode("fort:fip113:nd1:"), lf0, lf1));

  // Build canonical 1,072-byte FIP-108 manifest with k=1, n=1, compressedLen=5000 (shardLen = 5000)
  const provider = fill32(0x88);
  const mkManifestBody = (ckptH: bigint, ckptHash: Uint8Array) => {
    const u16le = (v: number) => Uint8Array.of(v & 0xff, (v >>> 8) & 0xff);
    const shardRoots10 = Array.from({ length: 10 }, (_, i) => (i === 0 ? shardRoot : fill32(0x10 + i)));
    const providers10 = Array.from({ length: 10 }, (_, i) => (i === 0 ? provider : fill32(0x20 + i)));
    const offsets10 = Array.from({ length: 10 }, (_, i) => u64le(BigInt(i * 16384)));
    return concatBytes(
      u64le(BigInt(chainId)),
      gen,
      u32le(1), // codecVersion
      u32le(1), // compressionId
      u64le(1n), // startHeight
      u64le(5n), // endHeight
      fill32(0x98), // firstBlockHash
      ckptHash, // lastBlockHash
      fill32(0x01), // seg state_root
      fill32(0x02), // seg accounts_root
      fill32(0x03), // seg note_root
      fill32(0x04), // seg nullifier_root
      u64le(10_000n), // uncompressedLen
      u64le(BigInt(shardLen)), // compressedLen
      u16le(1), // k=1
      u16le(1), // n=1
      u32le(chunkSize),
      u64le(ckptH),
      ckptHash,
      fill32(0x05), // segmentRoot
      ...shardRoots10,
      ...providers10,
      ...offsets10
    );
  };
  const segBlkHash = fill32(0x99);
  const manifestBody = mkManifestBody(5n, segBlkHash);
  assert.equal(manifestBody.length, 1072);
  const manifestDigest = sha3_256(concatBytes(te.encode("fort:fip108:manifest:v2:"), manifestBody));

  // Two-level: manifestDigest -> storageRoot -> acctCommit -> accountsRoot
  const storageRoot = smtLeafHash(smtKeyHash(storageKey), smtValueHash(manifestDigest));
  const codeHash = fill32(0xcc);
  const acctCommit = computeAccountCommitment(0n, 0n, codeHash, storageRoot);
  const accountsRoot = smtLeafHash(smtKeyHash(regAddr), acctCommit);
  const noteRoot = fill32(0x31);
  const nullRoot = fill32(0x32);
  const stateRootTwoLevel = computeUnifiedStateRoot(accountsRoot, noteRoot, nullRoot);

  const certTwo = buildSignedFinalityCert({
    chainId,
    genesisHash: gen,
    protocolVersion: 10,
    height: 6,
    signers: kps,
    accountsRoot,
    noteRoot,
    nullifierRoot: nullRoot,
    stateRoot: stateRootTwoLevel,
  });

  const validTwoResp = {
    manifestBody,
    registryAddress: regAddr,
    registryAccountNonce: 0n,
    registryAccountBalance: 0n,
    registryAccountCodeHash: codeHash,
    registryAccountStorageRoot: storageRoot,
    manifestStorageKey: storageKey,
    storageProof: [],
    accountProof: [],
    provider,
    shardIndex: 0,
    sectorOffset: 0n,
    rangeOffset: 4000,
    rangeLength: 1000,
    requestedBytes: shardData.slice(4000, 5000),
    chunks: [
      { chunkIndex: 0, chunkBytes: c0, steps: [{ isRightSibling: true, siblingHash: lf1 }] },
      { chunkIndex: 1, chunkBytes: c1, steps: [{ isRightSibling: false, siblingHash: lf0 }] },
    ],
  };
  const pins = { expectedRegistryAddress: regAddr, expectedManifestStorageKey: storageKey };
  assert.equal(
    verifyCertifiedArchiveRangeTwoLevel(roster, chainId, gen, 3, certTwo, validTwoResp, pins).ok,
    true
  );

  // Range exceeding shardLen (4000 + 1001 = 5001 > 5000) MUST fail closed
  const overRange = verifyCertifiedArchiveRangeTwoLevel(
    roster,
    chainId,
    gen,
    3,
    certTwo,
    { ...validTwoResp, rangeLength: 1001, requestedBytes: new Uint8Array(1001) },
    pins
  );
  assert.equal(overRange.ok, false);
  assert.match(overRange.reason ?? "", /exceeds shardLen/i);

  // Final chunk padded to full 4096 bytes when shardLen=5000 (expected 904B) MUST fail closed
  // even when its Merkle proof matches a maliciously padded leaf!
  const c1Padded = new Uint8Array(4096);
  c1Padded.set(c1);
  const lf1Pad = sha3_256(concatBytes(te.encode("fort:fip113:lf:"), c1Padded));
  const paddedShardRoot = sha3_256(concatBytes(te.encode("fort:fip113:nd1:"), lf0, lf1Pad));
  const manifestBodyPad = concatBytes(
    manifestBody.slice(0, 352),
    paddedShardRoot,
    manifestBody.slice(384)
  );
  const manifestDigestPad = sha3_256(
    concatBytes(te.encode("fort:fip108:manifest:v2:"), manifestBodyPad)
  );
  const storageRootPad = smtLeafHash(smtKeyHash(storageKey), smtValueHash(manifestDigestPad));
  const acctCommitPad = computeAccountCommitment(0n, 0n, codeHash, storageRootPad);
  const accountsRootPad = smtLeafHash(smtKeyHash(regAddr), acctCommitPad);
  const stateRootPad = computeUnifiedStateRoot(accountsRootPad, noteRoot, nullRoot);
  const certPad = buildSignedFinalityCert({
    chainId,
    genesisHash: gen,
    protocolVersion: 10,
    height: 6,
    signers: kps,
    accountsRoot: accountsRootPad,
    noteRoot,
    nullifierRoot: nullRoot,
    stateRoot: stateRootPad,
  });
  const badFinalChunk = verifyCertifiedArchiveRangeTwoLevel(
    roster,
    chainId,
    gen,
    3,
    certPad,
    {
      ...validTwoResp,
      manifestBody: manifestBodyPad,
      registryAccountStorageRoot: storageRootPad,
      chunks: [
        { chunkIndex: 0, chunkBytes: c0, steps: [{ isRightSibling: true, siblingHash: lf1Pad }] },
        { chunkIndex: 1, chunkBytes: c1Padded, steps: [{ isRightSibling: false, siblingHash: lf0 }] },
      ],
    },
    pins
  );
  assert.equal(badFinalChunk.ok, false);
  assert.match(badFinalChunk.reason ?? "", /final chunk 1 length 4096 != expected 904/);

  // Legacy single-level verifyCertifiedArchiveRange MUST fail closed if pins omitted or empty
  const oneBlkHash = sha3256(te.encode("blk-4080-one-6"));
  const manifestBodyOne = mkManifestBody(6n, oneBlkHash);
  const manifestDigestOne = sha3_256(
    concatBytes(te.encode("fort:fip108:manifest:v2:"), manifestBodyOne)
  );
  const accountsRootOne = smtLeafHash(smtKeyHash(storageKey), smtValueHash(manifestDigestOne));
  const stateRootOne = computeUnifiedStateRoot(accountsRootOne, noteRoot, nullRoot);
  const certOne = buildSignedFinalityCert({
    chainId,
    genesisHash: gen,
    protocolVersion: 10,
    height: 6,
    signers: kps,
    accountsRoot: accountsRootOne,
    noteRoot,
    nullifierRoot: nullRoot,
    stateRoot: stateRootOne,
    blockHash: oneBlkHash,
  });
  const validOneResp = {
    manifestBody: manifestBodyOne,
    manifestStateKey: storageKey,
    manifestStateProof: [],
    provider,
    shardIndex: 0,
    sectorOffset: 0n,
    rangeOffset: 4000,
    rangeLength: 1000,
    requestedBytes: shardData.slice(4000, 5000),
    chunks: validTwoResp.chunks,
  };
  assert.equal(
    verifyCertifiedArchiveRange(roster, chainId, gen, 3, certOne, validOneResp, undefined as any).ok,
    false
  );
  assert.equal(
    verifyCertifiedArchiveRange(roster, chainId, gen, 3, certOne, validOneResp, {
      expectedManifestStorageKey: new Uint8Array(0),
    }).ok,
    false
  );
  assert.equal(
    verifyCertifiedArchiveRange(roster, chainId, gen, 3, certOne, validOneResp, {
      expectedManifestStorageKey: storageKey,
    }).ok,
    true
  );
  assert.equal(
    verifyCertifiedArchiveRange(
      roster,
      chainId,
      gen,
      3,
      certOne,
      { ...validOneResp, rangeLength: 1001, requestedBytes: new Uint8Array(1001) },
      { expectedManifestStorageKey: storageKey }
    ).ok,
    false
  );
});

test("[SDK-008] Strict key/address lengths, Bech32m-only decode, & non-payable fortid1 display IDs", async () => {
  await initFortZk();
  const kp = mlDsa65FromSeed(fill32(0x19));
  const contractAddr = encodeFortAddress(fill32(0x2a));

  // derivePublicCallerTag MUST reject 1,952-byte ML-DSA-65 pubkey
  assert.throws(() => derivePublicCallerTag(kp.publicKey, contractAddr), /32-byte address/);
  assert.equal(derivePublicCallerTag(kp.addressBytes, contractAddr).length, 32);

  // deriveAddressBytes MUST reject non-1952-byte inputs
  assert.throws(() => deriveAddressBytes(new Uint8Array(32)), /1952/);
  assert.equal(deriveAddressBytes(kp.publicKey).length, 32);

  // decodeFortAddressStrict & { bech32mOnly: true } reject raw 64-char hex
  const rawHex = bytesToHex(kp.addressBytes);
  assert.throws(() => decodeFortAddressStrict(rawHex), /Bech32m/i);
  assert.throws(() => decodeFortAddress(rawHex, { bech32mOnly: true }), /Bech32m/i);
  assert.deepEqual(decodeFortAddressStrict(kp.address), kp.addressBytes);

  // Non-payable fortid1... display ID is distinct from fort1...
  const nonPayable = encodeShieldedDisplayIdNonPayable(kp.addressBytes);
  assert.ok(nonPayable.startsWith("fortid1"));
  assert.notEqual(nonPayable, kp.address);

  // deriveShieldedDisplayId validates 32B spend_pk & 1184B viewing_ek
  const w = WebAuthnPrfWallet.fromMasterSecret(fill32(0x45), 0);
  const pay = w.shieldedPaymentAddress;
  assert.equal(
    deriveShieldedDisplayId(Uint8Array.from(pay.spend_pk), Uint8Array.from(pay.viewing_ek)),
    pay.display_id
  );
  assert.throws(() => deriveShieldedDisplayId(new Uint8Array(16), new Uint8Array(1568)), /32 bytes/);
  assert.throws(() => deriveShieldedDisplayId(new Uint8Array(32), new Uint8Array(32)), /1184 bytes|1568 bytes/);
});

test("[SDK-009] Zeroization completeness, seed non-retention, and resetFortZk() memory wipe", async () => {
  await initFortZk();

  // mlDsa65FromSeed / mlKem768FromSeed omit redundant seed by default
  const kpDefault = mlDsa65FromSeed(fill32(0x51));
  assert.equal(kpDefault.seed, undefined);
  const kpRetained = mlDsa65FromSeed(fill32(0x51), { retainSeed: true });
  assert.equal(kpRetained.seed?.length, 32);
  zeroizeKeypair(kpRetained);
  assert.ok(kpRetained.secretKey.every((b) => b === 0));
  assert.ok(kpRetained.seed!.every((b) => b === 0));

  const kemSeed64 = new Uint8Array(64).fill(0x52);
  const kemDefault = mlKem768FromSeed(kemSeed64);
  assert.equal(kemDefault.seed, undefined);
  const kemRetained = mlKem768FromSeed(kemSeed64, { retainSeed: true });
  assert.equal(kemRetained.seed?.length, 64);
  zeroizeKemKeypair(kemRetained);
  assert.ok(kemRetained.decapsulationKey.every((b) => b === 0));
  assert.ok(kemRetained.seed!.every((b) => b === 0));

  // WebAuthnPrfWallet uses true ECMAScript #private fields + redacted toJSON(), and throws post-zeroize
  const w = WebAuthnPrfWallet.fromMasterSecret(fill32(0x53), 0);
  const ownKeys = Object.keys(w);
  for (const forbidden of ["_identity", "_viewing", "_spendKey", "identity", "viewing", "spendKey"]) {
    assert.equal(ownKeys.includes(forbidden), false, `Object.keys(wallet) must not expose ${forbidden}`);
  }
  const serializedBefore = JSON.stringify(w);
  const parsedBefore = JSON.parse(serializedBefore);
  assert.equal(parsedBefore.address, w.address);
  assert.equal(parsedBefore.zeroized, false);
  assert.equal("secretKey" in parsedBefore || "spendKey" in parsedBefore || "decapsulationKey" in parsedBefore, false);
  assert.ok(!serializedBefore.includes(bytesToHex(w.spendKey)), "JSON.stringify(wallet) must never leak spendKey");

  const skRef = w.identity.secretKey;
  const dkRef = w.viewing.decapsulationKey;
  const spendRef = w.spendKey;
  w.zeroize();
  assert.ok(skRef.every((b) => b === 0));
  assert.ok(dkRef.every((b) => b === 0));
  assert.ok(spendRef.every((b) => b === 0));
  assert.throws(() => w.identity, /zeroized/);
  assert.throws(() => w.viewing, /zeroized/);
  assert.throws(() => w.spendKey, /zeroized/);
  const parsedAfter = JSON.parse(JSON.stringify(w));
  assert.equal(parsedAfter.zeroized, true);
  assert.equal(parsedAfter.address, null);

  // resetFortZk() wipes linear memory and requires re-initialization
  assert.equal(isFortZkReady(), true);
  resetFortZk();
  assert.equal(isFortZkReady(), false);
  assert.throws(() => zkPoseidon2HashBytes(new Uint8Array([1, 2, 3])), /not initialized/);
  await initFortZk();
  assert.equal(isFortZkReady(), true);
  assert.equal(zkPoseidon2HashBytes(new Uint8Array([1, 2, 3])).length, 32);
});

test("[SDK-010] Bundled contracts/*.solid match provenance manifest and include post-audit security guards", () => {
  const contractsDir = path.resolve(process.cwd(), "contracts");
  const provenance = JSON.parse(
    fs.readFileSync(path.join(contractsDir, "contracts.provenance.json"), "utf8")
  );
  for (const name of ["FRC20", "FRC34", "FRC734", "FRC3455", "FRC2634", "FRC4634"]) {
    const buf = fs.readFileSync(path.join(contractsDir, `${name}.solid`));
    const entry = provenance.contracts[name];
    assert.ok(entry, `missing provenance entry for ${name}`);
    assert.equal(buf.length, entry.solid_bytes, `${name}.solid byte size mismatch`);
    assert.equal(bytesToHex(sha256(buf)), entry.solid_sha256, `${name}.solid SHA-256 mismatch`);
  }
  // Extra circuits provenance (`FRC2634ScopedPermit`) verified against disk
  const scopedProv = provenance.extra_circuits?.FRC2634ScopedPermit;
  assert.ok(scopedProv, "missing extra_circuits.FRC2634ScopedPermit provenance");
  const scopedBuf = fs.readFileSync(path.resolve(process.cwd(), scopedProv.circuits));
  assert.equal(scopedBuf.length, scopedProv.circuits_bytes);
  assert.equal(bytesToHex(sha256(scopedBuf)), scopedProv.circuits_sha256);

  // Post-audit guards present in compiled .solid artifacts
  for (const name of ["FRC34", "FRC734", "FRC3455", "FRC4634"]) {
    const buf = fs.readFileSync(path.join(contractsDir, `${name}.solid`));
    assert.ok(
      buf.includes(Buffer.from("commitment already exists")),
      `${name}.solid missing duplicate-commitment guard`
    );
  }
  assert.ok(
    fs.readFileSync(path.join(contractsDir, "FRC34.solid")).includes(Buffer.from("kv commitment already exists"))
  );
  const frc20Buf = fs.readFileSync(path.join(contractsDir, "FRC20.solid"));
  assert.ok(frc20Buf.includes(Buffer.from("FRC20: zero initial holder")));
  assert.ok(frc20Buf.includes(Buffer.from("FRC20: zero recipient")));
  assert.ok(frc20Buf.includes(Buffer.from("FRC20: receiver rejected")));
  assert.ok(!frc20Buf.includes(Buffer.from("account frozen")), "base FRC20.solid must not contain freeze switch");
  const frc2634Buf = fs.readFileSync(path.join(contractsDir, "FRC2634.solid"));
  assert.ok(frc2634Buf.includes(Buffer.from("FRC2634: domain mismatch")));
  const frc4634Buf = fs.readFileSync(path.join(contractsDir, "FRC4634.solid"));
  assert.ok(frc4634Buf.includes(Buffer.from("FRC4634: slippage exceeded")));
});

test("[SDK-011 + Grok SDK-001] quoteResourceFee(4134), stealthPkHash, ABI selector verification, zkProof framing, trailing bytes, & subscribeBlocks", async () => {
  // 1. quoteResourceFee active on Mainnet 4134
  assert.equal(
    quoteResourceFee({
      chainId: 4134,
      operation: { kind: "transfer" },
      tip: 0n,
      maxTotal: 1_000_000_000_000n,
    }).active,
    true
  );

  // 2. decodeCustodySealedEnvelope exposes stealthPkHash (NOT spendPk)
  await initFortZk();
  const w = WebAuthnPrfWallet.fromMasterSecret(fill32(0x66), 0);
  const enc = encodeCustodySealedEnvelope(encodeShieldedAddressV3(w.shieldedPaymentAddress), 1234n);
  const dec = decodeCustodySealedEnvelope(enc.envelope);
  assert.deepEqual(dec.stealthPkHash, enc.note.stealth_pk_hash);
  assert.equal("spendPk" in dec, false);

  // 3. canonicalizeFip4Type matches forc v0.9.4 including tag40, bytes40, address, nested tuples & arrays of tuples (Pass 1 Blocker 2)
  assert.equal(canonicalizeFip4Type("uint64"), "u64");
  assert.equal(canonicalizeFip4Type("address"), "address");
  assert.equal(canonicalizeFip4Type("tag40"), "tag40");
  assert.equal(canonicalizeFip4Type("bytes40"), "bytes40");
  assert.equal(canonicalizeFip4Type("tag32"), "tag32");
  assert.equal(canonicalizeFip4Type("uint256"), "uint256");
  assert.equal(canonicalizeFip4Type("u128"), "uint128");
  assert.equal(canonicalizeFip4Type("uint32[]"), "u32[]");
  assert.equal(canonicalizeFip4Type("(uint64,address)"), "(u64,address)");
  assert.equal(canonicalizeFip4Type("(uint8,(uint64,tag40)[])"), "(u8,(u64,tag40)[])");
  assert.equal(canonicalizeFip4Type("(uint32,int64)[2]"), "(u32,i64)[2]");
  assert.throws(() => canonicalizeFip4Type("(uint8,(uint64)"), /Unbalanced parentheses/);
  assert.throws(() => canonicalizeFip4Type("(uint8),(uint8)"), /Malformed/);

  // 3b. Overloaded non-shielded vs shielded methods sharing a name + canonical sig lookup + event/error rejection
  const overloadedAbi = {
    entries: [
      {
        kind: "function" as const,
        name: "transfer",
        signature: "transfer(tag32,uint256)",
        inputs: [
          { name: "to", type: "tag32" },
          { name: "amount", type: "uint256" },
        ],
        outputs: [{ name: "ok", type: "bool" }],
      },
      {
        kind: "function" as const,
        name: "submit",
        signature: "submit(bytes)",
        inputs: [{ name: "zkProof", type: "bytes" }],
        outputs: [{ name: "ok", type: "bool" }],
      },
      {
        kind: "function" as const,
        name: "submit",
        signature: "submit(bytes32,bytes)",
        inputs: [
          { name: "commitment", type: "bytes32" },
          { name: "zkProof", type: "bytes" },
        ],
        outputs: [{ name: "ok", type: "bool" }],
      },
      {
        kind: "function" as const,
        name: "plainFn",
        signature: "plainFn(bytes)",
        inputs: [{ name: "zkProof", type: "bytes" }],
        outputs: [{ name: "ok", type: "bool" }],
      },
      {
        kind: "event" as const,
        name: "Transfer",
        signature: "Transfer(tag32,tag32,uint256)",
        inputs: [
          { name: "from", type: "tag32" },
          { name: "to", type: "tag32" },
          { name: "value", type: "uint256" },
        ],
      },
      {
        kind: "error" as const,
        name: "Unauthorized",
        signature: "Unauthorized()",
        inputs: [],
      },
      {
        kind: "function" as const,
        name: "bad(u8),evil",
        inputs: [],
      },
    ],
    circuits: [
      {
        function_name: "submit",
        signature: "submit(bytes32,bytes)",
        selector: fip4SelectorHex("submit(bytes32,bytes)"),
      },
      // Legacy circuit entry lacking signature/selector MUST NOT coerce explicit kind:"function"
      { function_name: "plainFn" },
    ],
  };
  // Canonicalized lookup: `transfer(tag32,u256)` resolves `transfer(tag32,uint256)`
  const aliasCd = encodeCall(overloadedAbi, "transfer(tag32,u256)", [fill32(0x11), 5n]);
  assert.deepEqual(aliasCd.slice(0, 4), fip4Selector("transfer(tag32,uint256)"));

  const payload3 = new Uint8Array([1, 2, 3]);
  // Non-shielded overload `submit(bytes)` MUST use 2-byte u16 framing (NOT u32!)
  const nonShieldedOverload = encodeCall(overloadedAbi, "submit(bytes)", [payload3]);
  assert.equal(nonShieldedOverload.length, 4 + 2 + 3);
  // Shielded overload `submit(bytes32,bytes)` matches circuit signature/selector -> 4-byte u32 framing
  const shieldedOverload = encodeCall(overloadedAbi, "submit(bytes32,bytes)", [fill32(0xaa), payload3]);
  assert.equal(shieldedOverload.length, 4 + 32 + 4 + 3);
  // Legacy circuit with ONLY function_name MUST NOT coerce explicit kind:"function" to u32 framing
  const plainLegacyCircuit = encodeCall(overloadedAbi, "plainFn", [payload3]);
  assert.equal(plainLegacyCircuit.length, 4 + 2 + 3);

  // Reject event, error, and invalid method identifier names in encodeCall / decodeResult
  assert.throws(
    () => encodeCall(overloadedAbi, "Transfer", [fill32(1), fill32(2), 3n]),
    /non-callable kind 'event'/
  );
  assert.throws(() => encodeCall(overloadedAbi, "Unauthorized", []), /non-callable kind 'error'/);
  assert.throws(() => decodeResult(overloadedAbi, "Unauthorized", new Uint8Array(0)), /non-callable kind 'error'/);
  assert.throws(() => encodeCall(overloadedAbi, "bad(u8),evil", []), /Invalid FIP-4 ABI/);

  // 4. Grok SDK-001: encodeCall rejects spoofed ABI selector & spoofed constructor kind
  const spoofedSelectorAbi = {
    entries: [
      {
        kind: "function" as const,
        name: "transfer",
        signature: "transfer(tag32,uint256)",
        selector: "0xdeadbeef",
        inputs: [
          { name: "to", type: "tag32" },
          { name: "amount", type: "uint256" },
        ],
        outputs: [{ name: "ok", type: "bool" }],
      },
    ],
  };
  assert.throws(
    () => encodeCall(spoofedSelectorAbi, "transfer", [fill32(0x01), 100n]),
    /selector mismatch/i
  );

  const spoofedCtorAbi = {
    entries: [
      {
        kind: "constructor" as const,
        name: "drain",
        signature: "drain()",
        selector: "0x00000000",
        inputs: [],
        outputs: [],
      },
    ],
  };
  assert.throws(() => encodeCall(spoofedCtorAbi, "drain", []), /constructor/i);

  // 5. Grok SDK-001: non-shielded `bytes zkProof` param uses u16 framing (NOT u32!), shielded uses u32
  const plainVsShieldedAbi = {
    entries: [
      {
        kind: "function" as const,
        name: "storeBlob",
        signature: "storeBlob(bytes)",
        inputs: [{ name: "zkProof", type: "bytes" }],
        outputs: [{ name: "ok", type: "bool" }],
      },
      {
        kind: "shielded_function" as const,
        name: "verifyShielded",
        signature: "verifyShielded(bytes)",
        inputs: [{ name: "zkProof", type: "bytes" }],
        outputs: [{ name: "ok", type: "bool" }],
      },
      {
        kind: "function" as const,
        name: "ping",
        signature: "ping()",
        inputs: [],
        outputs: [],
      },
      {
        kind: "function" as const,
        name: "pair",
        signature: "pair()",
        inputs: [],
        outputs: [
          { name: "a", type: "u32" },
          { name: "b", type: "bool" },
        ],
      },
    ],
  };
  const blob = new Uint8Array([0xaa, 0xbb, 0xcc]);
  const plainCd = encodeCall(plainVsShieldedAbi, "storeBlob", [blob]);
  assert.equal(plainCd.length, 4 + 2 + 3, "non-shielded bytes named zkProof must use 2-byte u16 len");
  const shieldedCd = encodeCall(plainVsShieldedAbi, "verifyShielded", [blob]);
  assert.equal(shieldedCd.length, 4 + 4 + 3, "shielded_function trailing zkProof must use 4-byte u32 len");
  const explicitShieldedCd = encodeCall(plainVsShieldedAbi, "storeBlob", [blob], { isShielded: true });
  assert.equal(explicitShieldedCd.length, 4 + 4 + 3);

  // 6. decodeResult rejects trailing bytes on void, single, and tuple returns
  assert.equal(decodeResult(plainVsShieldedAbi, "ping", new Uint8Array(0)), undefined);
  assert.throws(() => decodeResult(plainVsShieldedAbi, "ping", new Uint8Array([1])), /trailing/i);
  assert.equal(decodeResult(plainVsShieldedAbi, "storeBlob", new Uint8Array([1])), true);
  assert.throws(
    () => decodeResult(plainVsShieldedAbi, "storeBlob", new Uint8Array([1, 0])),
    /trailing/i
  );
  assert.deepEqual(
    decodeResult(plainVsShieldedAbi, "pair", new Uint8Array([7, 0, 0, 0, 1])),
    [7, true]
  );
  assert.throws(
    () => decodeResult(plainVsShieldedAbi, "pair", new Uint8Array([7, 0, 0, 0, 1, 99])),
    /trailing/i
  );

  // 7. Dynamic array element types rejected
  for (const dyn of ["string[]", "bytes[]", "u32[][]"]) {
    assert.throws(() => encodeAbiParam(dyn, []), /Unsupported FIP-4 dynamic array element type/);
    assert.throws(() => decodeAbiParam(dyn, new Uint8Array([0, 0])), /Unsupported FIP-4 dynamic array element type/);
  }

  // 8. subscribeBlocks appends ?api_key= and parses u128 via parseJsonSafeBigInt
  const origWs = (globalThis as any).WebSocket;
  let capturedUrl = "";
  let capturedEv: any = null;
  class FakeWebSocket {
    onopen: (() => void) | null = null;
    onmessage: ((m: { data: string }) => void) | null = null;
    onerror: (() => void) | null = null;
    onclose: (() => void) | null = null;
    constructor(url: string) {
      capturedUrl = url;
      queueMicrotask(() => {
        this.onopen?.();
        this.onmessage?.({
          data: '{"type":"block","height":99,"base_fee_burned":123456789012345678901234567890}',
        });
      });
    }
    close() {}
  }
  try {
    (globalThis as any).WebSocket = FakeWebSocket;
    const rpc = new FortitudeRpcClient("https://rpc.example/v1", { apiKey: "secret+key" });
    const unsubDefault = rpc.subscribeBlocks((ev) => {
      capturedEv = ev;
    });
    await new Promise((r) => setTimeout(r, 10));
    unsubDefault();
    assert.equal(capturedUrl, "wss://rpc.example/v1");
    assert.equal(capturedEv.height, 99);
    assert.equal(capturedEv.base_fee_burned, "123456789012345678901234567890");

    const unsubQuery = rpc.subscribeBlocks(
      (ev) => {
        capturedEv = ev;
      },
      { wsAuthMode: "query" }
    );
    await new Promise((r) => setTimeout(r, 10));
    unsubQuery();
    assert.equal(capturedUrl, "wss://rpc.example/v1?api_key=secret%2Bkey");
  } finally {
    (globalThis as any).WebSocket = origWs;
  }

  // 9. Mode B deposit guard (fails closed without modeBDeposit: true, proves cleanly with modeBDeposit: true)
  const sealed = sealShieldedNote(w.shieldedPaymentAddress, 1_000_000_000_000_000_000n);
  const opened = tryOpenShieldedNote(w, sealed.note.commitment, sealed.encrypted)!;
  const nf = zkNullifier(w.spendKey, opened.commitment);
  const spendable = {
    ...opened,
    leaf_index: 0,
    nullifier: nf,
    nullifier_hex: bytesToHex(nf),
  };
  const local = computeLocalNoteMerklePath([sealed.note.commitment], 0);
  const target = encodeFortAddress(fill32(0x7e));
  assert.throws(
    () =>
      buildShieldedContractCallTx({
        wallet: w,
        spends: [{ note: spendable, merklePath: local.path }],
        contractAddress: target,
        payload: new Uint8Array([1, 2, 3, 4]),
        attachedValue: 100_000_000_000_000_000n,
        disclosedValue: null,
        fee: 100_000_000_000n,
        anchorRoot: local.noteRoot,
        chainId: 4314,
      }),
    /modeBDeposit/
  );
  const modeBTx = buildShieldedContractCallTx({
    wallet: w,
    spends: [{ note: spendable, merklePath: local.path }],
    contractAddress: target,
    payload: new Uint8Array([1, 2, 3, 4]),
    attachedValue: 100_000_000_000_000_000n,
    disclosedValue: null,
    modeBDeposit: true,
    fee: 100_000_000_000n,
    anchorRoot: local.noteRoot,
    chainId: 4314,
  });
  assert.equal(modeBTx.body.kind.Shielded.disclosed_value, null);
  assert.equal(modeBTx.body.kind.Shielded.attached_value_commitment.length, 32);
  assert.ok(modeBTx.body.kind.Shielded.attached_value_commitment.some((b) => b !== 0));
});

test("[SDK-012] Exact crypto dependency pins, public ML-DSA-65 context API, build-wasm.sh & WASM provenance", async () => {
  const pkg = JSON.parse(fs.readFileSync(path.resolve(process.cwd(), "package.json"), "utf8"));
  assert.match(pkg.version, /^0\.9\.\d+$/);
  for (const dep of ["@noble/hashes", "@noble/post-quantum", "@scure/base"]) {
    const ver = pkg.dependencies[dep];
    assert.ok(typeof ver === "string" && /^\d+\.\d+\.\d+$/.test(ver), `${dep} must be exact-pinned (got ${ver})`);
  }

  // Public ML-DSA-65 sign/verify binds "fort:sig:v1" context
  const kp = mlDsa65FromSeed(fill32(0x88));
  const msg = sha3256(te.encode("sdk-012-msg"));
  const sig1 = signMlDsa65(kp.secretKey, msg);
  const sig2 = signMlDsa65(kp.secretKey, msg);
  assert.deepEqual(sig1, sig2, "signMlDsa65 must be deterministic");
  assert.equal(verifyMlDsa65(kp.publicKey, msg, sig1), true);
  // Raw uncontextualized ml_dsa65.verify MUST reject our contextualized signature
  assert.equal(ml_dsa65.verify(kp.publicKey, msg, sig1), false);

  // WASM provenance & zero imports
  const wasmPath = path.resolve(process.cwd(), "wasm/fort_zk.wasm");
  const wasmBytes = fs.readFileSync(wasmPath);
  const prov = JSON.parse(
    fs.readFileSync(path.resolve(process.cwd(), "wasm/fort_zk.wasm.provenance.json"), "utf8")
  );
  assert.equal(prov.sha256, FORT_ZK_WASM_SHA256);
  assert.equal(bytesToHex(sha256(wasmBytes)), FORT_ZK_WASM_SHA256);
  assert.equal(wasmBytes.length, prov.size_bytes);
  const mod = await WebAssembly.compile(wasmBytes);
  assert.equal(WebAssembly.Module.imports(mod).length, 0);

  // Reproducible build scripts exist, are executable, and enforce fail-closed guards (Pass 1 Blocker 4)
  for (const script of ["scripts/build-wasm.sh", "scripts/build-contracts.sh"]) {
    const st = fs.statSync(path.resolve(process.cwd(), script));
    assert.ok((st.mode & 0o111) !== 0, `${script} must be executable`);
  }
  const wasmScript = fs.readFileSync(path.resolve(process.cwd(), "scripts/build-wasm.sh"), "utf8");
  assert.ok(wasmScript.includes("--remap-path-prefix=$RUSTC_SYSROOT=/rustc"));
  assert.ok(wasmScript.includes("--allow-dirty"));
  const pinCheckPos = wasmScript.indexOf('if [[ "$UPDATE_PIN" -eq 0 && "$BUILT_SHA" != "$PINNED_SHA" ]]');
  const cpWasmPos = wasmScript.indexOf('cp "$BUILT_WASM" "$ROOT_DIR/wasm/fort_zk.wasm"');
  assert.ok(pinCheckPos > 0 && cpWasmPos > pinCheckPos, "build-wasm.sh must verify pin BEFORE overwriting wasm/fort_zk.wasm");

  // README reflects v0.9.5 / Protocol V18 / FIP-119 / FIP-120 / tag40 / 128 KiB (no stale v0.5.4/v0.5.5/0.9.0-rc1 references)
  const readme = fs.readFileSync(path.resolve(process.cwd(), "README.md"), "utf8");
  assert.ok(readme.includes("v0.9.5"));
  assert.ok(!readme.includes("0.9.0-rc1"));
  assert.ok(readme.includes("Protocol V18"));
  assert.ok(readme.includes("FIP-119"));
  assert.ok(readme.includes("FIP-120"));
  assert.ok(readme.includes("tag40"));
  assert.ok(readme.includes("128 KiB"));
  assert.ok(!readme.includes("v0.5.4") && !readme.includes("v0.5.5"));
});

test("[Codex SDK-001 + MONETARY-012 + FIP-119] Canonical 8-pool FIP-101/FIP-116/FIP-119 treasury vesting, Liquidity Pool & DAO contract destinations", () => {
  assert.equal(FIP101_SCHEDULE_VERSION, "fip101-dao-v2");
  const roles = listFip101TreasuryRoles();
  assert.deepEqual(roles, [
    "grexie_treasury",
    "ecosystem_grants",
    "community_adoption",
    "security_research",
    "sponsored_transactions",
  ]);
  const unit = 10n ** 18n;
  const totalVestingCap = roles.reduce(
    (acc, r) => acc + BigInt(FIP101_GENESIS_POOLS[r].allocationFort) * unit,
    0n
  );
  const totalCustodyCap = listFip101GrexieCustodyPools().reduce(
    (acc, p) => acc + BigInt(FIP101_GREXIE_CUSTODY_POOLS[p].allocationFort) * unit,
    0n
  );
  assert.equal(totalVestingCap, 38_000_000n * unit);
  assert.equal(totalCustodyCap, 2_000_000n * unit);
  assert.equal(totalVestingCap + totalCustodyCap, 40_000_000n * unit);

  const genesis = 1_800_000_000_000n;
  // Ecosystem Grants at 10 years MUST vest 8.25M (1.5M + 50% of 13.5M), NOT 15M!
  const eco10y = treasuryVesting("ecosystem_grants", genesis, genesis + VESTING_TERM_MS_10Y);
  assert.equal(eco10y.termMs, VESTING_TERM_MS_20Y);
  assert.equal(eco10y.cap, 15_000_000n * unit);
  assert.equal(eco10y.vested, 8_250_000n * unit);
  assert.equal(eco10y.locked, 6_750_000n * unit);
  assert.equal(eco10y.daoPoolId, 1);

  // Full 20y boundary for sponsored_transactions (2M, 20y, DAO Pool 4)
  assert.equal(treasuryVesting("sponsored_transactions", genesis, genesis - 1n).vested, 0n);
  assert.equal(treasuryVesting("sponsored_transactions", genesis, genesis).vested, 200_000n * unit);
  const spBefore = treasuryVesting("sponsored_transactions", genesis, genesis + VESTING_TERM_MS_20Y - 1n);
  assert.ok(spBefore.vested < 2_000_000n * unit);
  assert.equal(
    treasuryVesting("sponsored_transactions", genesis, genesis + VESTING_TERM_MS_20Y).vested,
    2_000_000n * unit
  );
  assert.equal(
    treasuryVesting("sponsored_transactions", genesis, genesis + VESTING_TERM_MS_20Y + 1n).vested,
    2_000_000n * unit
  );
  // Verify updated 6M Community & Adoption (Pool 2) and 7M Security & Research (Pool 3) caps
  assert.equal(
    treasuryVesting("community_adoption", genesis, genesis + VESTING_TERM_MS_20Y).vested,
    6_000_000n * unit
  );
  assert.equal(
    treasuryVesting("security_research", genesis, genesis + VESTING_TERM_MS_20Y).vested,
    7_000_000n * unit
  );

  // Grexie Development Treasury vests 8.0M over 10y: explicit 350K genesis + 7.65M linear (4.175M @ 5y, 8M @ 10y)
  // paired with 500K FIP-119 Liquidity + 500K Advisory + 1M Investor pools = 10M Grexie
  assert.equal(ROLE0_INITIAL_RELEASE_FORT, 350_000n * unit);
  assert.equal(
    treasuryVesting("grexie_treasury", genesis, genesis).vested,
    350_000n * unit
  );
  assert.equal(
    treasuryVesting("grexie_treasury", genesis, genesis + VESTING_TERM_MS_10Y / 2n).vested,
    4_175_000n * unit
  );
  assert.equal(
    treasuryVesting("grexie_treasury", genesis, genesis + VESTING_TERM_MS_10Y).vested,
    8_000_000n * unit
  );

  // Deterministic contract addresses match Rust fort-state/src/treasury.rs byte-for-byte
  for (const chainId of [4134, 4314]) {
    assert.equal(
      daoTreasuryAddressForChain(chainId),
      encodeFortAddress(sha3_256(te.encode(`fort:${chainId}:fip116:dao:v1:`)))
    );
    assert.equal(
      liquidityPoolAddressForChain(chainId),
      encodeFortAddress(sha3_256(te.encode(`fort:${chainId}:fip119:liquidity:v1:`)))
    );
    for (let i = 0; i <= 4; i++) {
      assert.equal(
        vestingContractAddressForChain(chainId, i),
        encodeFortAddress(sha3_256(concatBytes(te.encode(`fort:${chainId}:fip101:vesting:v1:`), Uint8Array.of(i))))
      );
    }
  }

  // Active vs legacy pre-DAO separation
  assert.throws(() => mainnetTreasuryRecipient("ecosystem_grants"), /DAO/);
  assert.throws(() => mainnetTreasuryRecipient("sponsored_transactions"), /DAO/);
  const legacyEco = legacyPreDaoTreasuryRecipient("ecosystem_grants");
  assert.equal(legacyEco.retiredForMainnetGenesis, true);
  assert.match(legacyEco.historicalScope, /pre-dao-v0\.7/);
  const activeDest = treasuryPoolDestination(4134, "ecosystem_grants");
  assert.equal(activeDest.beneficiaryKind, "grants_dao_pool");
  assert.equal(activeDest.daoContract, daoTreasuryAddressForChain(4134));
});

test("[PRIVACY-007] CSPRNG randomBit permutes BOTH output slots [out0, out1] and active 2-input slots [in0, in1]", async () => {
  await initFortZk();
  const alice = WebAuthnPrfWallet.fromMasterSecret(fill32(0x91), 0);
  const bob = WebAuthnPrfWallet.fromMasterSecret(fill32(0x92), 0);

  const sA = sealShieldedNote(alice.shieldedPaymentAddress, 600_000_000_000_000_000n);
  const sB = sealShieldedNote(alice.shieldedPaymentAddress, 700_000_000_000_000_000n);
  const openA = tryOpenShieldedNote(alice, sA.note.commitment, sA.encrypted)!;
  const openB = tryOpenShieldedNote(alice, sB.note.commitment, sB.encrypted)!;
  const nfA = zkNullifier(alice.spendKey, openA.commitment);
  const nfB = zkNullifier(alice.spendKey, openB.commitment);
  const spA = { ...openA, leaf_index: 0, nullifier: nfA, nullifier_hex: bytesToHex(nfA) };
  const spB = { ...openB, leaf_index: 1, nullifier: nfB, nullifier_hex: bytesToHex(nfB) };
  const commitments = [openA.commitment, openB.commitment];
  const localA = computeLocalNoteMerklePath(commitments, 0);
  const localB = computeLocalNoteMerklePath(commitments, 1);
  assert.deepEqual(localA.noteRoot, localB.noteRoot);

  // Deterministically drive ONLY the 1-byte randomBit() CSPRNG calls to verify BOTH swap=false and swap=true branches
  const origGetRandomValues = globalThis.crypto.getRandomValues.bind(globalThis.crypto);
  let forcedBit = 0;
  let randomBitCalls = 0;
  const spy = (arr: any) => {
    const out = origGetRandomValues(arr);
    if (out instanceof Uint8Array && out.length === 1) {
      randomBitCalls++;
      out[0] = forcedBit;
    }
    return out;
  };
  (globalThis.crypto as any).getRandomValues = spy;
  try {
    // Run 1: swap=0 -> in0=spA, in1=spB, out0=recipient(Bob), out1=change(Alice)
    forcedBit = 0;
    const tx0 = buildShieldedTransferTx({
      wallet: alice,
      spends: [
        { note: spA, merklePath: localA.path },
        { note: spB, merklePath: localB.path },
      ],
      recipient: bob.shieldedPaymentAddress,
      amount: 400_000_000_000_000_000n,
      fee: 50_000_000_000n,
      anchorRoot: localA.noteRoot,
      chainId: 4314,
    });
    assert.deepEqual(Uint8Array.from(tx0.body.kind.Shielded.nullifiers[0]), nfA);
    assert.deepEqual(Uint8Array.from(tx0.body.kind.Shielded.nullifiers[1]), nfB);
    assert.ok(
      tryOpenShieldedNote(
        bob,
        Uint8Array.from(tx0.body.kind.Shielded.output_commitments[0]),
        tx0.body.kind.Shielded.encrypted_notes[0],
        { chainId: 4314 }
      )
    );
    assert.ok(
      tryOpenShieldedNote(
        alice,
        Uint8Array.from(tx0.body.kind.Shielded.output_commitments[1]),
        tx0.body.kind.Shielded.encrypted_notes[1],
        { chainId: 4314 }
      )
    );

    // Run 2: swap=1 -> in0=spB, in1=spA, out0=change(Alice), out1=recipient(Bob)
    forcedBit = 1;
    const tx1 = buildShieldedTransferTx({
      wallet: alice,
      spends: [
        { note: spA, merklePath: localA.path },
        { note: spB, merklePath: localB.path },
      ],
      recipient: bob.shieldedPaymentAddress,
      amount: 400_000_000_000_000_000n,
      fee: 50_000_000_000n,
      anchorRoot: localA.noteRoot,
      chainId: 4314,
    });
    assert.deepEqual(Uint8Array.from(tx1.body.kind.Shielded.nullifiers[0]), nfB);
    assert.deepEqual(Uint8Array.from(tx1.body.kind.Shielded.nullifiers[1]), nfA);
    assert.ok(
      tryOpenShieldedNote(
        alice,
        Uint8Array.from(tx1.body.kind.Shielded.output_commitments[0]),
        tx1.body.kind.Shielded.encrypted_notes[0],
        { chainId: 4314 }
      )
    );
    assert.ok(
      tryOpenShieldedNote(
        bob,
        Uint8Array.from(tx1.body.kind.Shielded.output_commitments[1]),
        tx1.body.kind.Shielded.encrypted_notes[1],
        { chainId: 4314 }
      )
    );
    assert.equal(randomBitCalls, 4, "expected 2 randomBit() calls per 2-in/2-out transfer");
  } finally {
    (globalThis.crypto as any).getRandomValues = origGetRandomValues;
  }
});

test("[FRC-001 + FRC-007 + FRC-010] IFRC2634ScopedPermit (0x3d5937a6/0xc6d5e2bd), FRC2634Revocable, and FRC4634 minAssetsOut", async () => {
  await initFortZk();

  // FRC-001 + PRIVACY-002 interface ID & selector parity (v0.9.4 address spender)
  assert.equal("0x" + bytesToHex(FRC2634_SCOPED_PERMIT_INTERFACE_ID), "0x3d5937a6");
  assert.equal(
    fip4SelectorHex(
      "consumeScopedPermitAndCall(bytes32,address,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,uint128,uint128,u64,bytes,bytes)"
    ),
    "0xc6d5e2bd"
  );
  assert.equal(FRC2634_SCOPED_PERMIT_CIRCUITS.length, 1);

  const circuit = getStandardFrcCircuit("FRC2634ScopedPermit", "consumeScopedPermitAndCall");
  assert.equal(circuit.selector, "0xc6d5e2bd");
  assert.equal(
    circuit.verifier_id_hex,
    "df8b8b20cd59446f06ddcae64b9bac1f2b1ff9162fff806e93aab2b2b63c03c0"
  );

  const wallet = WebAuthnPrfWallet.fromMasterSecret(fill32(0xa1), 0);
  const tokenAddr = encodeFortAddress(fill32(0xb2));
  const spenderAddr = encodeFortAddress(fill32(0xc3));
  const genesis = defaultGenesisHash(4314);
  const callbackData = new Uint8Array([0xde, 0xad, 0xbe, 0xef]);

  const proved = proveFrc2634ScopedPermit({
    circuit,
    walletSpendKey: wallet.spendKey,
    tokenAddress: tokenAddr,
    spenderAddress: spenderAddr,
    chainId: 4314,
    genesisHash: genesis,
    maxAmount: 1_000_000n,
    amount: 250_000n,
    expiryMs: 1_900_000_000_000n,
    callbackData,
    zkBlindingSeedHex: "33".repeat(32),
  });
  assert.equal("0x" + bytesToHex(proved.calldata.slice(0, 4)), "0xc6d5e2bd");
  assert.deepEqual(
    proved.domainSep,
    computeFrc2634ScopedDomainSeparator(tokenAddr, 4314, genesis)
  );
  // ZK-010: forc 0.8.7 contracts emit domain-bound FTL2PF02 proofs + FTL2ST02 statement envelopes
  assert.equal(new TextDecoder().decode(proved.proveResult.proof.slice(0, 8)), "FTL2PF02");
  assert.equal(
    new TextDecoder().decode(proved.proveResult.statementEnvelope.slice(0, 8)),
    "FTL2ST02"
  );
  const verified = zkVerifyFip114L2(
    proved.proveResult.verifierId,
    proved.proveResult.proof,
    proved.proveResult.statementEnvelope,
    { chainId: 4314, contractAddress: tokenAddr }
  );
  assert.equal(verified.proofWeight, 1);
  // Wrong chainId, wrong contractAddress, or omitting domain MUST fail FTL2PF02 verification!
  assert.throws(() =>
    zkVerifyFip114L2(
      proved.proveResult.verifierId,
      proved.proveResult.proof,
      proved.proveResult.statementEnvelope,
      { chainId: 4134, contractAddress: tokenAddr }
    )
  );
  assert.throws(() =>
    zkVerifyFip114L2(
      proved.proveResult.verifierId,
      proved.proveResult.proof,
      proved.proveResult.statementEnvelope,
      { chainId: 4314, contractAddress: spenderAddr }
    )
  );
  assert.throws(() =>
    zkVerifyFip114L2(
      proved.proveResult.verifierId,
      proved.proveResult.proof,
      proved.proveResult.statementEnvelope
    )
  );

  // Adv FRC-010 + ZK-010: IFRC2634Revocable shieldedRevokePermit proves & cold-verifies FTL2PF02 cleanly
  assert.equal("0x" + bytesToHex(FRC2634_REVOCABLE_INTERFACE_ID), "0x32342f83");
  const revokeCircuit = getStandardFrcCircuit("FRC2634", "shieldedRevokePermit");
  const permitContract = fill32(0xd4);
  const dom = computeFrcDomainSeparator(permitContract, 4314);
  const ownerSk = deriveFrcKoalaSpendSk(wallet.spendKey);
  const ownerPk = deriveFrcOwnerPk(ownerSk);
  const permitSalt = zkPoseidon2HashBytes(te.encode("revoke-salt"));
  const ownerCommit = deriveFrcStealthOwner(ownerPk, permitSalt);
  const spenderPk = deriveFrcOwnerPk(deriveFrcKoalaSpendSk(fill32(0xd5)));
  const spenderCommit = deriveFrc2634SpenderCommit(spenderPk, permitSalt);
  const permitCm = deriveFrc2634PermitCommitment(dom, ownerCommit, spenderCommit, 500n, 9999n, permitSalt);
  const revokeNf = deriveFrc2634RevokeNullifier(dom, permitCm, permitSalt);
  const tree = new ShieldedMapTree([permitCm]);
  const auxHash = zkPoseidon2HashBytes(te.encode("revoke-aux"));
  const revokeProof = proveForlicaCircuit(revokeCircuit, permitContract, {
    privateDigests: { ownerSk, permitSalt, spenderCommit },
    privateU128s: { valueCap: 500n, deadlineHeight: 9999n },
    privateMerklePaths: { permitPath: tree.merklePath(0) },
    publicBytes32: { domainSep: dom, anchorRoot: tree.root(), revokeNf, auxHash },
    chainId: 4314,
    zkBlindingSeedHex: "44".repeat(32),
  });
  assert.equal(new TextDecoder().decode(revokeProof.proof.slice(0, 8)), "FTL2PF02");
  assert.equal(
    zkVerifyFip114L2(revokeProof.verifierId, revokeProof.proof, revokeProof.statementEnvelope, {
      chainId: 4314,
      contractAddress: permitContract,
    }).proofWeight,
    1
  );
  assert.throws(() =>
    zkVerifyFip114L2(revokeProof.verifierId, revokeProof.proof, revokeProof.statementEnvelope, {
      chainId: 4134,
      contractAddress: permitContract,
    })
  );
  const revokeCd = encodeFrc2634ShieldedRevokePermit({
    domainSep: dom,
    anchorRoot: tree.root(),
    revokeNf,
    auxHash,
    zkProof: revokeProof.proof,
  });
  assert.equal("0x" + bytesToHex(revokeCd.slice(0, 4)), revokeCircuit.selector);

  // Adv FRC-007: FRC4634 shieldedRedeem includes minAssetsOut & updated interface ID
  assert.equal("0x" + bytesToHex(FRC4634_INTERFACE_ID), "0xe948e7cd");
  const redeemCircuit = getStandardFrcCircuit("FRC4634", "shieldedRedeem");
  const redeemCd = encodeFrc4634ShieldedRedeem({
    domainSep: dom,
    anchorRoot: tree.root(),
    nf0: revokeNf,
    nf1: auxHash,
    changeCm: permitCm,
    sharesToRedeem: 1000n,
    minAssetsOut: 950n,
    claimCommitment: ownerCommit,
    auxHash,
    encryptedNotes: new Uint8Array([1, 2]),
    zkProof: new Uint8Array(64).fill(7),
  });
  assert.equal("0x" + bytesToHex(redeemCd.slice(0, 4)), redeemCircuit.selector);
});

test("[FRC-003 + FRC-004] FRC-20 rejects fort1... by default and supports IFRC20Push.transferAndCall", () => {
  const userAddr = encodeFortAddress(fill32(0xe1));
  const tokenAddr = encodeFortAddress(fill32(0xe2));
  const receiverContractAddr = encodeFortAddress(fill32(0xe4));
  const rawTag32 = fill32(0xe3);
  const tag40 = deriveTag40(rawTag32, 4314, tokenAddr);

  // Default calls MUST reject fort1... to prevent permanent burn on shielded-only chains
  assert.throws(() => resolveFrc20RecipientTag(userAddr, tokenAddr), /rejects fort1/);
  assert.throws(() => encodeFrc20TransferToAddress(userAddr, tokenAddr, 100n), /rejects fort1/);

  // Explicit legacy pre-V5 opt-in works (wrapped into 40-byte tag40 bound to tokenAddr)
  const legacyTag = resolveFrc20RecipientTag(userAddr, tokenAddr, { allowLegacyPublicAccount: true });
  assert.deepEqual(legacyTag, deriveTag40(derivePublicCallerTag(userAddr, tokenAddr), 4314, tokenAddr));
  const legacyCd = encodeFrc20TransferToAddress(userAddr, tokenAddr, 100n, {
    allowLegacyPublicAccount: true,
  });
  assert.deepEqual(legacyCd.slice(4, 44), legacyTag);
  assert.deepEqual(legacyCd.slice(4, 36), derivePublicCallerTag(userAddr, tokenAddr));

  // Canonical tag40 succeeds directly (and with strict chainId verification)
  assert.deepEqual(resolveFrc20RecipientTag(tag40, tokenAddr), tag40);
  assert.deepEqual(resolveFrc20RecipientTag(tag40, tokenAddr, { chainId: 4314 }), tag40);

  // IFRC20Push.transferAndCall(address,uint256,bytes) (0x5c766278)
  assert.equal("0x" + bytesToHex(FRC20_PUSH_INTERFACE_ID), "0x5c766278");
  assert.equal("0x" + bytesToHex(FRC20_RECEIVER_MAGIC), "0x150b7a02");
  const pushCd = encodeFrc20TransferAndCall(receiverContractAddr, 42n, new Uint8Array([0xaa, 0xbb]));
  assert.deepEqual(pushCd.slice(0, 4), fip4Selector("transferAndCall(address,uint256,bytes)"));
  assert.equal(pushCd.length, 4 + 32 + 32 + 2 + 2);
});

test("[FRC-005] FRC-134 ResizeCoSig binds genesisHash, Veto v2 binds buckets, & finalizeWithdraw selector matches spec", () => {
  const contractAddress = encodeFortAddress(fill32(0xf1));
  const bucketId = fill32(0xf2);
  const genA = defaultGenesisHash(4314);
  const genB = legacyDefaultGenesisHash(4134);

  const dA = computeFrc134ResizeCoSigDigest({
    chainId: 4314,
    genesisHash: genA,
    contractAddress,
    bucketId,
    epoch: 7n,
    newBalance: 500_000n,
    newAcceptanceExpiry: 10_000n,
    seqWatermark: 9n,
  });
  const expectedA = sha3_256(
    concatBytes(
      te.encode("fort:frc134:sig:resize:v1:"),
      u64le(4314n),
      genA,
      decodeFortAddress(contractAddress),
      bucketId,
      u64le(7n),
      u128le(500_000n),
      u64le(10_000n),
      u64le(9n)
    )
  );
  assert.deepEqual(dA, expectedA);

  const dB = computeFrc134ResizeCoSigDigest({
    chainId: 4314,
    genesisHash: genB,
    contractAddress,
    bucketId,
    epoch: 7n,
    newBalance: 500_000n,
    newAcceptanceExpiry: 10_000n,
    seqWatermark: 9n,
  });
  assert.notDeepEqual(dA, dB, "ResizeCoSig digest MUST change when genesisHash changes");
  assert.throws(
    () =>
      computeFrc134ResizeCoSigDigest({
        chainId: 4314,
        genesisHash: new Uint8Array(16),
        contractAddress,
        bucketId,
        epoch: 7n,
        newBalance: 500_000n,
        newAcceptanceExpiry: 10_000n,
        seqWatermark: 9n,
      }),
    /genesisHash must be 32 bytes/
  );

  // Veto v2 binds chainId, genesisHash, contractAddress, ticketId, upstreamBucketId, & downstreamBucketId
  // matching examples/frc134-settlement/src/lib.rs:1084 byte-for-byte (Pass 1 Blocker 1)!
  const ticketId = fill32(0xf3);
  const up = fill32(0xf4);
  const down1 = fill32(0xf5);
  const down2 = fill32(0xf6);
  const v1 = computeFrc134VetoSigningDigest(ticketId);
  const v2a = computeFrc134VetoSigningDigestV2({
    chainId: 4314,
    genesisHash: genA,
    contractAddress,
    ticketId,
    upstreamBucketId: up,
    downstreamBucketId: down1,
  });
  const expectedV2a = sha3_256(
    concatBytes(
      te.encode("fort:frc134:sig:veto:v2:"),
      u64le(4314n),
      genA,
      decodeFortAddress(contractAddress),
      ticketId,
      up,
      down1
    )
  );
  assert.deepEqual(v2a, expectedV2a);
  const v2b = computeFrc134VetoSigningDigestV2({
    chainId: 4314,
    genesisHash: genA,
    contractAddress,
    ticketId,
    upstreamBucketId: up,
    downstreamBucketId: down2,
  });
  const v2OtherChain = computeFrc134VetoSigningDigestV2({
    chainId: 4134,
    genesisHash: genA,
    contractAddress,
    ticketId,
    upstreamBucketId: up,
    downstreamBucketId: down1,
  });
  const v2OtherGenesis = computeFrc134VetoSigningDigestV2({
    chainId: 4314,
    genesisHash: genB,
    contractAddress,
    ticketId,
    upstreamBucketId: up,
    downstreamBucketId: down1,
  });
  const v2OtherContract = computeFrc134VetoSigningDigestV2({
    chainId: 4314,
    genesisHash: genA,
    contractAddress: encodeFortAddress(fill32(0xf9)),
    ticketId,
    upstreamBucketId: up,
    downstreamBucketId: down1,
  });
  assert.notDeepEqual(v2a, v1);
  assert.notDeepEqual(v2a, v2b);
  assert.notDeepEqual(v2a, v2OtherChain);
  assert.notDeepEqual(v2a, v2OtherGenesis);
  assert.notDeepEqual(v2a, v2OtherContract);

  // Full 16 canonical IFRC134Settlement selectors & dynamic FRC134_INTERFACE_ID === 0xb198c790
  // matching examples/frc134-settlement/src/lib.rs:90-139 byte-for-byte!
  assert.equal(FRC134_SIGNATURES.length, 16);
  const expectedSelectors: Record<keyof typeof FRC134_SELECTORS, string> = {
    registerKey: "9099f519",
    createVault: "91b5b042",
    depositVault: "e0cc909b",
    requestWithdraw: "eb99cf94",
    finalizeWithdraw: "472719bd",
    openBucket: "37c1eed0",
    resizeBucketCoSigned: "f5682a30",
    rebalanceBuckets: "a0fbf157",
    registerClaim: "11a058fc",
    submitCompletionClaim: "9becddb9",
    vetoTicket: "dba9e967",
    settleBatchTier1: "67059007",
    settleCheckpointTier2: "125e14d6",
    reclaimExpired: "d4e02cb1",
    slashEquivocation: "021505c0",
    claimInsolvencyProRata: "6cdf304c",
  };
  assert.equal(Object.keys(FRC134_SELECTORS).length, 16);
  for (const [k, hex] of Object.entries(expectedSelectors)) {
    assert.equal(
      bytesToHex(FRC134_SELECTORS[k as keyof typeof FRC134_SELECTORS]),
      hex,
      `FRC134_SELECTORS.${k} selector mismatch`
    );
  }
  assert.equal("0x" + bytesToHex(FRC134_INTERFACE_ID), "0xb198c790");
});
