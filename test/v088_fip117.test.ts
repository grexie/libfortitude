import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import {
  bytesToHex,
  computeBlockHeaderHash,
  computeSupplyRoot,
  computeSupplyRootV2,
  computeSupplyRootV3,
  computeSupplyRootV4,
  concatBytes,
  decodeFortAddress,
  defaultGenesisHash,
  finalityRejection,
  foldChainMetaIntoStateRoot,
  foldCustodyIntoStateRoot,
  foldCustodyNotesIntoStateRoot,
  foldDeferredIntoStateRoot,
  foldSponsorIntoStateRoot,
  FortitudeRpcClient,
  hexToBytes,
  mlDsa65FromSeed,
  parseJsonSafeBigInt,
  PROTOCOL_VERSION_V13_080,
  PROTOCOL_VERSION_V14_083,
  PROTOCOL_VERSION_V15_088,
  sha3256,
  signMlDsa65,
  u32le,
  u64le,
  verifyFinalityCertificate,
  type FinalityCertificateJson,
} from "../src/index.js";

// Live Maranaia Testnet (Chain 4314) Block #601 — first certified Protocol V15 (FIP-117) block.
// Expected block hash comes directly from Block #602's `parent_hash`.
const MARANAIA_BLOCK_601_HEADER = {
  accounts_root: "0x65330894a70bdcfabeb83ad3e0ca28e2a8c722e6e4125cdb8f027a6fdeb37e31",
  archive_manifest_root: "0x0000000000000000000000000000000000000000000000000000000000000000",
  base_fee_burned: 0,
  beacon_root: "0xd26c1d275f1651393298f18df79aa35d178e45337f512cac58cc6a3cdfc7e760",
  chain_id: 4314,
  committee_root: "0xd7f9288a0529fdedadc0c555beb4f25a02b0cf77c901306be0a6a4c43cac8330",
  evidence_root: "0x0000000000000000000000000000000000000000000000000000000000000000",
  genesis_hash: "0x79c5bed52116e8416992857aa4c56ef8a3523dabb480bcf6d9274554b0cf51cd",
  height: 601,
  note_root: "0x39d9f324fda8612099da44180330a9796d23630c1ac0621fdc00226dede0ff34",
  nullifier_root: "0x5fb72725944f698ae9146e4bda3651cc64ac384baa01504673c9fa0bd4d9791e",
  parent_hash: "0xa9a695011b32e41ad713b557c857e5b394ce92197011ff58e0ccf2c270adbb2a",
  parent_qc_hash: "0x2cdcdebeda2cfedbd055f65a5b9b4adc78e47ec8ddfed63820fbceb495092454",
  priority_tips: 0,
  proposer: "fort12h3t87w2c8rp8e65rcfjdp7c4r422d684wulc9d7ss6r4lwlhy2s7slhwa",
  proposer_pubkey:
    "0x7493b27e14fcfd259627fac810350998ab29db1f9896439b1f9f873d7914cd16a47475efb2f8029ff28b5f1e6ea677690c308ac1ab59e77b5450dbd879d32af1860d689f94d089b985a5133a4a00dbc051e0f53f21d096b4abadfa28bda750a4fd7c2691447944990524e501361d1abe48193209edacc97ecec2b00139916f78a409f01499842aab7d5e36f957cea821a99bb0127f97dcab49d8b377e996cd2318f3f7fc647f12e552be5b71993958e49606c0371b2641552e4c5746e30e9c5f875ab278279cd521d0a6e31a06184fadf5c6fef9077ac358a70bc74af5f9ab81da85aad406c7753e1c9e5eedf3f110605e90dbb4a849f0cfb76e37059a005dc27339b9d2a770d1725cefcdf7f4b85a6adbd37c40ea6f2c339a17da19fcdbaac30db0ef6813dc80252d216eb46c1bb97a0f47d54375746d20a379a671d91062eeafa3f254fbdf8141e28639439093b9c0d5de9d0c766f173c6598eeb12c28b2d929bc47b9f9024804f2cb6d84042c98fb1e010d6dd57f30d20a0ff26be26115737b5b6fc1cb3a51915a4f647181a99a1d073aadf824dfca3ec23a8535fc1d86b32dc45f8da02bd297e9cae37f00a89675a1a63645d7a853bff757ef1202de19b3c7b9faa4115ee28bd39192e9c44d2e05e57c90f7e89ec3262184369b200add1296629a6ccb13eb2b689596ef9d98093c3efaf319a8f2d8d748873f7423a6b2daea602fbf44c54f81cca8d93493e7c7af198452a6c057fdec3989eb1b9361749a8ef392bdc495469db5366b4ef0eae66a9285b3fa594278c0d3768d567b560f593caf86a6464ac2b926206201b8672b612ded36bdc7f009f3964f195eeb0ee6c38b947052622955daedc6281a1bca5284e754f84293483c9b4cf72c669980b2bb536db63568ac3446b270f29393836dd293345defa9b3f746ee55de2bb2b698dc69ce75e09e2adf5893b1a81bf9ce377c4fc579c366ad0a07f2a540189e02c522c139e3a2a08486ca00e821adce9ff236c9a2f184cda4d5b63b9c505352ae53dff2ae910ef8a29dfe54d32e8417736c8329d5400dcd56c0a0f11dea7270d8d0ea52e26b3a497ee699477cf47707a3190322b8346c70388571f016b369a09f1cb36ea8a29d2aad9baf862e2b805023692d6f35efd61aed7abd7f8283ec900066ae45a8d167701be1121f8819ba52e80569eb5b9804505fcaba0de26187551991a8e8d81c3a48e310f88c2cbe67e1dffae2bc01da1908a7d47be4ba581ee57b3bcf9b7b2650baf591e856fdb5981c92313e9c1b6128497c4d67c0e92a6b3f7f966e9a47e408bd7b7d980b399e9cb10ca99fabf019cbd619fd63b397b1d818c1f5205235af2766d0586ed50d66e3f5d6965977b3218532f45b395930c7e32790413504435fe7105f482ed268afc04abe706d17166a4860d449e95694c050ab9f6540948af5fa7f60576d2d544de3932072497750dad9f36a2e9853f152d1720b8ed5f28c00ccccf0b9e4214af3899dbed329c957fc28bc7069ea943395dd774792e5433451d1b7e4a8deb94c194889fb46eea4c8923f6490fe69dba59bfff78d29f9b9d34390f303756f78d49670edd0d44f96cd1327a4cc6550be453e953d5f123114add3a8371e91008f6debe38823d7bc218d6b08f5e4e98b99a4711e718711d484116bba381f6edac4a7bc301b50f824f306f2be9d291ff728b92baa970f3620ce485954cb234fbc1025d29c76c344982efda30b6cf2bb7fe0f1b1c4afb55e6853f5d51be0d889fccd3dc699cccbedfdfeeb910639160945588aacee21243b184f865f1383c5d33310fa0f57bc8f8e5a2a92187b9269c7973741498d467210864bbc44191c611149ef9bdd9d4f38ddba34475742d03e2a945364858a70580b95a118489a89d57b8e3e4a88711da4709e311b27a2ebf9583a07c0ec85f25e5a6a8d470b2b29ef00782abf292c94dcc9fd8c20c128608fa93b1a04b29c5ad05c5a985b0dd0c9812f8dafbb77f19984a4b9c9bdd77eb740e4edf0d2fa80163421eee11b803f6552d325ff57f3e595ea420bd3e4b74d9ba16522d10383aa5364440cb856c58364cec04f49327808e897eb6054e635f9e38dbed6995d2cf89c2d75512fe03874c4348f3d50a885eec02ffbfd25e77288a45a3c0e23bc551304a911e84c5db1541723fba83bfe40e80d7f5341ac6894a35d36346073075feb5227d1d49223c284a1c4961d40caec6e393e243004e6a97618091e7668b717d27d580c342e0438f9b55ee910d6e36c106ebd98f0b64ec7196f268dfede0384dd8f571844eea45df83eec4559ceae92f2a3b1866374f0c4c1b8c0e38efa05e0e200562882c1b5902c0da15a4446115868dcafc2891ed50cd62dbbd4cb265b79c96d359df298b4fbfa75be41631299fb667026b0715584a4b1db4edb5b0e86ce6c3c6809720a17568272ecce15b4cea6ffc93a195f8a28d60c9d9328bcab890b9c8f15a39656ccae6c54a6a8e80c6b95fb3729aeef451b76b366a7c3ea96250aadc96426cc61c0d5b9f46cafe815e42b46732b118ec2a91340eb7fa661c2769c2a7a9c13e1c6c40ea00aeb40f2f78337822c829af7b15a7cecb43b8998e3b9265f1d7737a4fc539f1b57e060dd4cbfcf2b9702805050b25d935bb03fc82636b34c3934e217ba53bfab1655d7f798fe38248e892ccd0b663f8a197fe6830c613f58cf326d382a43224ec177a9d05f5f3dd2bb3b37d8ce3ed0ebc699ce8a39f3a22e839bf82e",
  proposer_sig_alg: "MlDsa65",
  protocol_version: 15,
  receipts_root: "0x0000000000000000000000000000000000000000000000000000000000000000",
  state_root: "0xfbf44dc7dcfc633210dcd85a256a4b3e64cfbbf27610f83f8ba20f841609fe5f",
  storage_root: "0x9ef52264bfef095e4f573c37f6f589385091f51d04fef4bf2419465abc93f685",
  supply_root: "0xb4bc8e48ed83946a80512e7b5848e44a9d52382a5c983a1e1833277574273c73",
  timestamp_ms: 1798595383736,
  txs_root: "0x0000000000000000000000000000000000000000000000000000000000000000",
  upgrade_signal: 15,
  witness_root: "0x0000000000000000000000000000000000000000000000000000000000000000",
};

const MARANAIA_BLOCK_601_HASH =
  "7c4e9b5aa4ba37aed941e34d8814a46d9f8be6263972f80cf86823cc33db6877";

// Live Maranaia Testnet (Chain 4314) /supply snapshot at block #601.
const MARANAIA_SUPPLY_601 = {
  community_adoption_emitted: "500683762385844748858447",
  ecosystem_grants_emitted: "1502051212435787671232876",
  genesis_initial_minted: "0",
  grexie_treasury_emitted: "1002739386929223744292237",
  issued_net_of_burns: "4006841981302571125406390",
  legacy_v5_frozen_public_tips: "0",
  security_research_emitted: "500683795077054794520547",
  sponsored_transactions_emitted: "500683824800228310502283",
  total_base_fee_burned: "325568144000000",
  total_contract_burned: "0",
  total_contract_custody: "2994102694698915525114153",
  total_emitted: "4006841981628139269406390",
  total_priority_tips_paid: "899028039000000",
  validator_pending_liabilities: "0",
  validator_rewards_emitted: "0",
};

test("v0.8.8: computeBlockHeaderHash matches live Maranaia block #601 fort:blk:hdr:v7:", () => {
  assert.equal(PROTOCOL_VERSION_V14_083, 14);
  assert.equal(PROTOCOL_VERSION_V15_088, 15);

  const hash = computeBlockHeaderHash(MARANAIA_BLOCK_601_HEADER);
  assert.equal(bytesToHex(hash), MARANAIA_BLOCK_601_HASH);

  // Removing genesis_hash falls back to fort:blk:hdr:v6: (distinct digest)
  const { genesis_hash: _omit, ...legacyV6 } = MARANAIA_BLOCK_601_HEADER;
  const v6Hash = computeBlockHeaderHash(legacyV6);
  assert.notEqual(bytesToHex(v6Hash), MARANAIA_BLOCK_601_HASH);
});

test("v0.8.8: computeSupplyRoot v3 matches live Maranaia #601 and v4 activates when deferred_escrow_total > 0", () => {
  const extV3 = {
    unspent_sponsor_budgets: "9999999998846869000000",
    testnet_genesis_liquid: "1000000000000000000000000",
    deferred_escrow_total: "0",
  };
  const expectedLiveRoot =
    "b4bc8e48ed83946a80512e7b5848e44a9d52382a5c983a1e1833277574273c73";

  assert.equal(bytesToHex(computeSupplyRoot(MARANAIA_SUPPLY_601, extV3)), expectedLiveRoot);
  assert.equal(bytesToHex(computeSupplyRootV3(MARANAIA_SUPPLY_601, extV3)), expectedLiveRoot);
  // Flat merged object form also supported
  assert.equal(bytesToHex(computeSupplyRoot({ ...MARANAIA_SUPPLY_601, ...extV3 })), expectedLiveRoot);

  // With non-zero deferred_escrow_total, computeSupplyRoot switches to fort:supply:v4:
  const extV4 = { ...extV3, deferred_escrow_total: "525000000000000000" };
  const rootAutoV4 = computeSupplyRoot(MARANAIA_SUPPLY_601, extV4);
  const rootExplicitV4 = computeSupplyRootV4(MARANAIA_SUPPLY_601, extV4);
  assert.deepEqual(rootAutoV4, rootExplicitV4);
  assert.notEqual(bytesToHex(rootAutoV4), expectedLiveRoot);

  // Zero ext falls back to v2 when sponsored_transactions_emitted > 0
  assert.deepEqual(
    computeSupplyRoot(MARANAIA_SUPPLY_601),
    computeSupplyRootV2(MARANAIA_SUPPLY_601)
  );
});

test("v0.8.8: state-root folding order and V15 FinalityCertificate verification", () => {
  const k1 = mlDsa65FromSeed(new Uint8Array(32).fill(0x11));
  const k2 = mlDsa65FromSeed(new Uint8Array(32).fill(0x22));
  const k3 = mlDsa65FromSeed(new Uint8Array(32).fill(0x33));
  const roster = [k1.address, k2.address, k3.address];
  const chainId = 4314;
  const genesis = defaultGenesisHash(chainId);

  const accountsRoot = sha3256(new Uint8Array([1]));
  const noteRoot = sha3256(new Uint8Array([2]));
  const nullifierRoot = sha3256(new Uint8Array([3]));
  const custodyRoot = sha3256(new Uint8Array([4]));
  const custodyNotesRoot = sha3256(new Uint8Array([5]));
  const sponsorRoot = sha3256(new Uint8Array([6]));
  const deferredRoot = sha3256(new Uint8Array([7]));
  const chainMetaRoot = sha3256(new Uint8Array([8]));

  const base = sha3256(
    concatBytes(new TextEncoder().encode("fort:state-root:v1:"), accountsRoot, noteRoot, nullifierRoot)
  );
  const fullFolded = foldChainMetaIntoStateRoot(
    foldDeferredIntoStateRoot(
      foldSponsorIntoStateRoot(
        foldCustodyNotesIntoStateRoot(foldCustodyIntoStateRoot(base, custodyRoot), custodyNotesRoot),
        sponsorRoot
      ),
      deferredRoot
    ),
    chainMetaRoot
  );

  const buildCert = (protoVersion: number, rootsOverride: FinalityCertificateJson["roots"]) => {
    const height = 700;
    const timestampMs = 1798600000000;
    const blockHash = sha3256(new Uint8Array([99]));
    const manifestHash = sha3256(new Uint8Array([100]));
    const ckptDomain = new TextEncoder().encode("fort:ckpt:v2:");
    const attestations = [k1, k2, k3].map((k) => {
      const digest = sha3256(
        concatBytes(
          ckptDomain,
          u64le(chainId),
          genesis,
          u32le(protoVersion),
          u64le(height),
          u64le(timestampMs),
          blockHash,
          hexToBytes(rootsOverride.state_root as string),
          accountsRoot,
          noteRoot,
          nullifierRoot,
          manifestHash,
          decodeFortAddress(k.address)
        )
      );
      return {
        chain_id: chainId,
        genesis_hash: bytesToHex(genesis),
        protocol_version: protoVersion,
        height,
        timestamp_ms: timestampMs,
        block_hash: bytesToHex(blockHash),
        roots: rootsOverride,
        manifest_hash: bytesToHex(manifestHash),
        validator: k.address,
        sig_alg: "MlDsa65",
        pubkey: bytesToHex(k.publicKey),
        signature: bytesToHex(signMlDsa65(k.secretKey, digest)),
      };
    });
    return {
      chain_id: chainId,
      genesis_hash: bytesToHex(genesis),
      height,
      block_hash: bytesToHex(blockHash),
      roots: rootsOverride,
      manifest_hash: bytesToHex(manifestHash),
      attestations,
    } satisfies FinalityCertificateJson;
  };

  const v15Cert = buildCert(PROTOCOL_VERSION_V15_088, {
    state_root: bytesToHex(fullFolded),
    accounts_root: bytesToHex(accountsRoot),
    note_root: bytesToHex(noteRoot),
    nullifier_root: bytesToHex(nullifierRoot),
    custody_root: bytesToHex(custodyRoot),
    custody_notes_root: bytesToHex(custodyNotesRoot),
    sponsor_root: bytesToHex(sponsorRoot),
    deferred_root: bytesToHex(deferredRoot),
    chain_meta_root: bytesToHex(chainMetaRoot),
  });
  assert.equal(finalityRejection(v15Cert, chainId, roster), null);
  assert.equal(verifyFinalityCertificate(v15Cert, chainId, roster), true);

  // Pre-V15 certificate MUST reject deferred_root
  const invalidV14WithDeferred = buildCert(PROTOCOL_VERSION_V14_083, v15Cert.roots);
  assert.equal(finalityRejection(invalidV14WithDeferred, chainId, roster), "statement");

  // V13 certificate with sponsor_root (no deferred_root) MUST verify
  const v13StateRoot = foldSponsorIntoStateRoot(
    foldCustodyNotesIntoStateRoot(foldCustodyIntoStateRoot(base, custodyRoot), custodyNotesRoot),
    sponsorRoot
  );
  const v13Cert = buildCert(PROTOCOL_VERSION_V13_080, {
    state_root: bytesToHex(v13StateRoot),
    accounts_root: bytesToHex(accountsRoot),
    note_root: bytesToHex(noteRoot),
    nullifier_root: bytesToHex(nullifierRoot),
    custody_root: bytesToHex(custodyRoot),
    custody_notes_root: bytesToHex(custodyNotesRoot),
    sponsor_root: bytesToHex(sponsorRoot),
  });
  assert.equal(finalityRejection(v13Cert, chainId, roster), null);
});

test("v0.8.8: FortitudeRpcClient getProtocolParams, getSupply, getDeferred, getDeferredById, getSponsorBudget", async () => {
  const seenUrls: string[] = [];
  const deferId = "ab".repeat(32);
  const sponsorId = "cd".repeat(32);

  const server = http.createServer((req, res) => {
    seenUrls.push(req.url || "");
    res.setHeader("content-type", "application/json");
    if (req.url === "/protocol-params") {
      res.end(
        JSON.stringify({
          chain_id: 4314,
          genesis_hash: "79c5bed52116e8416992857aa4c56ef8a3523dabb480bcf6d9274554b0cf51cd",
          height: 601,
          finalized_height: 601,
          slot_ms: 300,
          active_base_fee: "1000000",
          shielded_verifier: "plonky3-koalabear-poseidon2-v3",
          params: {
            protocol_version: 15,
            max_tx_gas: 10000000,
            max_block_gas: 500000000,
            max_txs_per_block: 4096,
            min_base_fee: 10,
            require_stark_proofs: true,
            shielded_only: true,
            shielded_proposer_tips: true,
            allow_fee_sponsorship: true,
            fixed_resource_fees: true,
            allow_fip115_custody: true,
            allow_clone_and_creator_init: true,
            allow_cross_contract_calls: true,
            allow_fip115_mode_b: true,
            allow_storage_consensus: true,
            allow_weighted_bft_committee: true,
            allow_multi_batch_seal: true,
            allow_deferred_execution: true,
          },
          fip117: {
            enabled: true,
            slot_interval_ms: 1000,
            min_gas_limit: 50000,
            default_gas_limit: 500000,
            max_gas_limit: 8000000,
            max_per_slot: 32,
            max_gas_per_slot: 16000000,
            max_per_block: 64,
            max_gas_per_block: 32000000,
            max_horizon_slots: 31536000,
            max_total_pending: 65536,
            max_pending_per_contract: 256,
          },
        })
      );
      return;
    }
    if (req.url === "/supply") {
      res.end(
        JSON.stringify({
          active: true,
          certified: true,
          status: "certified_v11",
          chain_id: 4314,
          height: 601,
          finalized_height: 601,
          protocol_version: 15,
          supply_root: "0xb4bc8e48ed83946a80512e7b5848e44a9d52382a5c983a1e1833277574273c73",
          header_supply_root: "0xb4bc8e48ed83946a80512e7b5848e44a9d52382a5c983a1e1833277574273c73",
          invariants_ok: true,
          snapshot: MARANAIA_SUPPLY_601,
          unspent_sponsor_budgets: "9999999998846869000000",
          testnet_genesis_liquid: "1000000000000000000000000",
          deferred_escrow_total: "0",
        })
      );
      return;
    }
    if (req.url?.startsWith("/deferred?")) {
      res.end(
        JSON.stringify({
          next_seq: 2,
          pending_count: 1,
          escrow_total: "525000000000000000",
          entries: [
            {
              defer_id: deferId,
              target_slot: 1798600000,
              seq: 1,
              scheduled_timestamp_ms: 1798600000000,
              effective_contract: "fort1gx2thk34x9a55pddp5j4jqs38knz4wd2n48me3lapwax39t9wz8s4gnkd3",
              has_guard: true,
              gas_limit: 500000,
              prepaid_fort: "525000000000000000",
              scheduled_height: 601,
            },
          ],
        })
      );
      return;
    }
    if (req.url === "/deferred") {
      res.end(JSON.stringify({ next_seq: 0, pending_count: 0, escrow_total: "0", entries: [] }));
      return;
    }
    if (req.url === `/deferred/${deferId}`) {
      res.end(
        JSON.stringify({
          defer_id: deferId,
          target_slot: 1798600000,
          seq: 1,
          scheduled_timestamp_ms: 1798600000000,
          effective_contract: "fort1gx2thk34x9a55pddp5j4jqs38knz4wd2n48me3lapwax39t9wz8s4gnkd3",
          has_guard: true,
          gas_limit: 500000,
          prepaid_fort: "525000000000000000",
          scheduled_height: 601,
        })
      );
      return;
    }
    if (req.url === `/sponsor/${sponsorId}`) {
      res.end(
        JSON.stringify({
          sponsor_id: sponsorId,
          remaining_budget: "100000000000000000000",
          max_fee_per_tx: "100000000000000",
          max_spend_per_epoch: "5000000000000000000",
          epoch_spent: "0",
          current_epoch: 1,
          last_epoch: 1,
        })
      );
      return;
    }
    res.statusCode = 404;
    res.end(JSON.stringify({ error: "not found" }));
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    const addr = server.address() as { port: number };
    const rpc = new FortitudeRpcClient(`http://127.0.0.1:${addr.port}`);

    const pp = await rpc.getProtocolParams();
    assert.equal(pp.params.protocol_version, 15);
    assert.equal(pp.params.allow_deferred_execution, true);
    assert.equal(pp.fip117?.enabled, true);

    const sup = await rpc.getSupply();
    assert.equal(sup.protocol_version, 15);
    assert.equal(sup.invariants_ok, true);
    assert.equal(
      "0x" +
        bytesToHex(
          computeSupplyRoot(sup.snapshot as unknown as Record<string, string>, {
            unspent_sponsor_budgets: sup.unspent_sponsor_budgets,
            testnet_genesis_liquid: sup.testnet_genesis_liquid,
            deferred_escrow_total: sup.deferred_escrow_total,
          })
        ),
      sup.header_supply_root
    );

    const qEmpty = await rpc.getDeferred();
    assert.equal(qEmpty.pending_count, 0);

    const qFiltered = await rpc.getDeferred({
      contract: "fort1gx2thk34x9a55pddp5j4jqs38knz4wd2n48me3lapwax39t9wz8s4gnkd3",
      limit: 10,
    });
    assert.equal(qFiltered.pending_count, 1);
    assert.equal(qFiltered.entries[0].defer_id, deferId);
    assert.equal(qFiltered.entries[0].has_guard, true);

    const single = await rpc.getDeferredById(`0x${deferId}`);
    assert.equal(single.defer_id, deferId);
    assert.equal(single.prepaid_fort, "525000000000000000");

    const sponsor = await rpc.getSponsorBudget(`0x${sponsorId}`);
    assert.equal(sponsor.sponsor_id, sponsorId);
    assert.equal(sponsor.remaining_budget, "100000000000000000000");

    // Client-side validation guards
    assert.throws(() => rpc.getDeferred({ limit: 0 }), RangeError);
    assert.throws(() => rpc.getDeferred({ limit: 257 }), RangeError);
    assert.throws(() => rpc.getDeferred({ contract: "   " }), RangeError);
    assert.throws(() => rpc.getDeferredById("abcd"), RangeError);
    assert.throws(() => rpc.getSponsorBudget("abcd"), RangeError);

    assert.ok(seenUrls.includes("/deferred?contract=fort1gx2thk34x9a55pddp5j4jqs38knz4wd2n48me3lapwax39t9wz8s4gnkd3&limit=10"));
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test("v0.8.8: parseJsonSafeBigInt preserves precision on FIP-117 / FIP-103 u128 fields", () => {
  const raw =
    '{"prepaid_fort":123456789012345678901234567890,"deferred_escrow_total":99999999999999999999999999,"unspent_sponsor_budgets":9999999998846869000000,"escrow_total":42}';
  const parsed = parseJsonSafeBigInt<Record<string, string>>(raw);
  assert.equal(parsed.prepaid_fort, "123456789012345678901234567890");
  assert.equal(parsed.deferred_escrow_total, "99999999999999999999999999");
  assert.equal(parsed.unspent_sponsor_budgets, "9999999998846869000000");
  assert.equal(parsed.escrow_total, "42");
});
