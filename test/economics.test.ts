import assert from "node:assert/strict";
import test from "node:test";
import {
  ADVISORY_POOL_CAP,
  BUG_BOUNTY_ANNUAL_FORT,
  BUG_BOUNTY_GENESIS_FORT,
  BUG_BOUNTY_GENESIS_POST_MAINNET_FORT,
  BUG_BOUNTY_GENESIS_PRE_MAINNET_FORT,
  BUG_BOUNTY_LIFETIME_CAP,
  bugBountyImplAddressForChain,
  bugBountyProxyAddressForChain,
  buildShieldedDeployTx,
  bytesToHex,
  computeLocalNoteMerklePath,
  DAO_POOL3_AUDITS_ANNUAL_FORT,
  DAO_POOL3_AUDITS_GENESIS_FORT,
  DAO_POOL3_AUDITS_LIFETIME_CAP,
  daoImplementationAddressForChain,
  DEFAULT_MAINNET_BOUNTY_OP_TAG40,
  DEFAULT_MAINNET_LIQUIDITY_POOL_ISSUER_TAG_HEX,
  DEFAULT_MAINNET_LIQUIDITY_POOL_ISSUER_TAG40,
  DEFAULT_MAINNET_REGISTRY_OP_TAG40,
  DEFAULT_MARANAIA_BOUNTY_OP_TAG40,
  DEFAULT_MARANAIA_LIQUIDITY_POOL_ISSUER_TAG_HEX,
  DEFAULT_MARANAIA_LIQUIDITY_POOL_ISSUER_TAG40,
  DEFAULT_MARANAIA_REGISTRY_OP_TAG40,
  defaultBugBountyOpTagForChain,
  defaultLiquidityPoolIssuerTagForChain,
  defaultRegistryOpTagForChain,
  encodeFortDeployEnvelope,
  FIP101_GENESIS_POOLS,
  FIP101_GREXIE_CUSTODY_POOLS,
  FIP119_LIQUIDITY_POOL,
  FIP120_POOL3_HOST_SPLIT,
  FIXED_FORT_FEES,
  fixedResourceBaseFee,
  fixedResourceBaseFeeForProtocol,
  formatTag40,
  GRANTS_DAO_GENESIS_FORT,
  GRANTS_DAO_TOTAL_CAP_FORT,
  GREXIE_GENESIS_EMITTED_FORT,
  GREXIE_POOLS_TOTAL_CAP,
  GREXIE_PRIVATE_SALE_CAP,
  grexieAuthorityRegistryAddressForChain,
  grexieAuthorityRegistryImplAddressForChain,
  grexieSaleRemainingAfter,
  hexToBytes,
  IFORTITUDE_LIQUIDITY_POOL_INTERFACE_ID,
  initFortZk,
  INVESTOR_POOL_CAP,
  LIQUIDITY_POOL_CAP,
  liquidityPoolAddressForChain,
  listFip101GrexieCustodyPools,
  listFip101TreasuryRoles,
  MARANAIA_ALLOCATIONS_ROOT,
  MARANAIA_GENESIS_HASH,
  MAX_DEPLOY_CODE_BYTES,
  MAX_DEPLOY_CODE_BYTES_V17,
  MAX_DEPLOY_CODE_BYTES_V18,
  maxDeployCodeBytesForProtocol,
  POOL_CLIFF_MS_30D,
  POOL3_BUG_BOUNTY_SPLIT_BPS,
  POOL3_DAO_AUDITS_SPLIT_BPS,
  PROTOCOL_VERSION_V18_095,
  quoteResourceFee,
  ROLE0_INITIAL_RELEASE_FORT,
  ROLE3_INITIAL_RELEASE_FORT,
  sealShieldedNote,
  splitPool3Release,
  TOTAL_GENESIS_ALLOCATION_FORT,
  TOTAL_GENESIS_FLOAT_FORT,
  treasuryPool3SplitVesting,
  treasuryPoolDestination,
  treasuryVesting,
  tryOpenShieldedNote,
  verifyTag40NonZero,
  VESTING_TERM_MS,
  VESTING_TERM_MS_10Y,
  VESTING_TERM_MS_180D,
  VESTING_TERM_MS_20Y,
  VESTING_TERM_MS_4Y,
  WebAuthnPrfWallet,
  zkNullifier,
  type ResourceOperation,
} from "../src/index.js";

const req = { chainId: 4134, tip: 0n, maxTotal: (1n << 128n) - 1n };
const payment = { kind: "transfer" } as const;
const get = (operation: ResourceOperation, fields = {}) =>
  quoteResourceFee({ ...req, operation, ...fields });

test("FIP-100 fixed rates match Rust across resource limits (Protocol V18 128 KiB & V17 64 KiB replay)", () => {
  assert.equal(PROTOCOL_VERSION_V18_095, 18);
  assert.equal(MAX_DEPLOY_CODE_BYTES_V17, 65_536);
  assert.equal(MAX_DEPLOY_CODE_BYTES_V18, 131_072);
  assert.equal(MAX_DEPLOY_CODE_BYTES, 131_072);
  assert.equal(FIXED_FORT_FEES.maxCodeBytesV17, 65_536n);
  assert.equal(FIXED_FORT_FEES.maxCodeBytesV18, 131_072n);
  assert.equal(FIXED_FORT_FEES.maxCodeBytes, 131_072n);
  assert.equal(maxDeployCodeBytesForProtocol(17), 65_536);
  assert.equal(maxDeployCodeBytesForProtocol(18), 131_072);
  assert.throws(() => maxDeployCodeBytesForProtocol(-1));
  assert.throws(() => maxDeployCodeBytesForProtocol(17.5));

  for (const [operation, expected] of [
    [payment, 50_000_000_000n],
    [{ kind: "call", fuelLimit: 1n }, 100_000_000_000n],
    [{ kind: "call", fuelLimit: 100_000n }, 100_000_000_000n],
    [{ kind: "call", fuelLimit: 100_001n }, 100_001_000_000n],
    [{ kind: "call", fuelLimit: 10_000_000n }, 10_000_000_000_000n],
    [{ kind: "deploy", codeBytes: 1n }, 250_001_000_000n],
    [{ kind: "deploy", codeBytes: 65_536n }, 315_536_000_000n],
    [{ kind: "deploy", codeBytes: 65_537n }, 315_537_000_000n],
    [{ kind: "deploy", codeBytes: 131_072n }, 381_072_000_000n],
  ] as const) {
    assert.equal(get(operation).total, expected);
    assert.equal(fixedResourceBaseFee(operation), expected);
    assert.equal(fixedResourceBaseFeeForProtocol(18, operation), expected);
    assert.throws(() => get(operation, { maxTotal: expected - 1n }));
    assert.equal(get(operation, { tip: 3n, maxTotal: expected + 3n }).total, expected + 3n);
    assert.throws(() => get(operation, { tip: 4n, maxTotal: expected + 3n }));
  }

  // Historical Protocol V17 replay preserves strict 64 KiB (65,536 B) ceiling
  assert.equal(
    fixedResourceBaseFeeForProtocol(17, { kind: "deploy", codeBytes: 65_536n }),
    315_536_000_000n
  );
  assert.equal(get({ kind: "deploy", codeBytes: 65_536n }, { protocolVersion: 17 }).total, 315_536_000_000n);
  assert.throws(() => fixedResourceBaseFeeForProtocol(17, { kind: "deploy", codeBytes: 65_537n }));
  assert.throws(() => get({ kind: "deploy", codeBytes: 65_537n }, { protocolVersion: 17 }));
});

test("FIP-100 changing the display price cannot affect a quote", () => {
  for (const usd of [1n, 80_000n, 100_000n]) {
    assert.equal(get(payment, { usd }).total, 50_000_000_000n);
    assert.equal(get({ kind: "call", fuelLimit: 50_000n }, { usd }).total, 100_000_000_000n);
  }
});

test("FIP-100 rejects wrong network, invalid resources, overflow and over-budget totals", () => {
  for (const f of [{ chainId: 4080 }, { tip: -1n }, { tip: req.maxTotal }, { maxTotal: 2 }])
    assert.throws(() => get(payment, f));
  assert.equal(get(payment, { chainId: 4314 }).active, true);
  assert.equal(get(payment, { chainId: 4134 }).active, true);
  for (const n of [0n, 131_073n, 524_289n]) assert.throws(() => get({ kind: "deploy", codeBytes: n }));
  for (const n of [0n, 10_000_001n]) assert.throws(() => get({ kind: "call", fuelLimit: n }));
});

test("Protocol V18 buildShieldedDeployTx supports 128 KiB bytecode and FORTDEP1 128 KiB + 40B envelope", async () => {
  await initFortZk();
  const wallet = WebAuthnPrfWallet.fromMasterSecret(new Uint8Array(32).fill(0x5a), 0);
  const sealed = sealShieldedNote(wallet.shieldedPaymentAddress, 10n * 10n ** 18n);
  const opened = tryOpenShieldedNote(wallet, sealed.note.commitment, sealed.encrypted)!;
  const nf = zkNullifier(wallet.spendKey, opened.commitment);
  const merkle = computeLocalNoteMerklePath([opened.commitment], 0);
  const spends = [
    {
      note: { ...opened, leaf_index: 0, nullifier: nf, nullifier_hex: bytesToHex(nf) },
      merklePath: merkle.path,
    },
  ];

  // Raw 128 KiB (131,072 B) contract succeeds on V18 with exact 381,072,000,000 fee
  const raw128k = new Uint8Array(MAX_DEPLOY_CODE_BYTES_V18).fill(0x01);
  const txRaw = buildShieldedDeployTx({
    wallet,
    spends,
    bytecode: raw128k,
    anchorRoot: merkle.noteRoot,
    chainId: 4314,
  });
  assert.equal(txRaw.body.kind.Shielded.fee, 381_072_000_000n);

  // FORTDEP1-wrapped 128 KiB (131,072 + 40 = 131,112 B) strips the 40B header for fee cap parity with Rust scheduler.rs
  const wrapped128k = encodeFortDeployEnvelope(new Uint8Array(32).fill(0x22), raw128k);
  assert.equal(wrapped128k.length, MAX_DEPLOY_CODE_BYTES_V18 + 40);
  const txWrapped = buildShieldedDeployTx({
    wallet,
    spends,
    bytecode: wrapped128k,
    anchorRoot: merkle.noteRoot,
    chainId: 4314,
  });
  assert.equal(txWrapped.body.kind.Shielded.fee, 381_072_000_000n);

  // Exceeding 128 KiB raw or exceeding 64 KiB on explicit V17 fails closed
  assert.throws(() =>
    buildShieldedDeployTx({
      wallet,
      spends,
      bytecode: new Uint8Array(MAX_DEPLOY_CODE_BYTES_V18 + 1).fill(0x01),
      anchorRoot: merkle.noteRoot,
      chainId: 4314,
    })
  );
  assert.throws(() =>
    buildShieldedDeployTx({
      wallet,
      spends,
      bytecode: new Uint8Array(MAX_DEPLOY_CODE_BYTES_V17 + 1).fill(0x01),
      anchorRoot: merkle.noteRoot,
      chainId: 4314,
      protocolVersion: 17,
    })
  );
});

test("FIP-101 Founding Strategic Round (400K cap) draws strictly from 1M Grexie Investor Pool and never refills", () => {
  const unit = 10n ** 18n;
  const cap = GREXIE_PRIVATE_SALE_CAP;
  assert.equal(cap, 400_000n * unit);
  assert.equal(INVESTOR_POOL_CAP, 1_000_000n * unit);

  const first = {
    chainId: 4134,
    source: "grexie_investor_pool" as const,
    genesisMs: 1n,
    blockMs: 1n,
    released: INVESTOR_POOL_CAP,
    otherCommitted: 0n,
    soldOrReserved: 0n,
    requested: cap,
  };
  assert.equal(grexieSaleRemainingAfter(first), 0n);
  // At full 400K Founding Strategic Round size, 600K remains unallocated inside the 1M Grexie Investor Pool
  assert.equal(first.released - cap, 600_000n * unit);

  for (const patch of [
    { chainId: 4080 },
    { chainId: 4314 },
    { released: 0n },
    { released: INVESTOR_POOL_CAP + 1n },
    { blockMs: 0n },
    { soldOrReserved: 1n },
    { soldOrReserved: -1n },
    { otherCommitted: 600_000n * unit + 1n },
    { requested: cap + 1n },
    { requested: -1n },
    { released: undefined },
  ] as const) {
    assert.throws(() => grexieSaleRemainingAfter({ ...first, ...patch } as typeof first));
  }

  // Every other pool — including grexie_treasury, grexie_liquidity_pool, grexie_advisory_pool, and all 4 DAO pools — MUST be rejected
  for (const source of [
    "grexie_treasury",
    "grexie_liquidity_pool",
    "grexie_advisory_pool",
    "community_adoption",
    "security_research",
    "ecosystem_grants",
    "sponsored_transactions",
  ] as const) {
    assert.throws(() => grexieSaleRemainingAfter({ ...first, source }));
  }

  // Later vesting in other pools cannot inflate Investor Pool above 1M; partial commitments leave exact remainder
  assert.throws(() =>
    grexieSaleRemainingAfter({
      ...first,
      blockMs: 1n + VESTING_TERM_MS,
      released: 8_000_000n * unit,
      otherCommitted: 0n,
      requested: 0n,
    })
  );
  assert.equal(
    grexieSaleRemainingAfter({
      ...first,
      blockMs: 1n + VESTING_TERM_MS,
      released: INVESTOR_POOL_CAP,
      otherCommitted: 700_000n * unit,
      requested: 0n,
    }),
    300_000n * unit
  );
  assert.equal(
    grexieSaleRemainingAfter({
      ...first,
      otherCommitted: 600_000n * unit,
      soldOrReserved: 150_000n * unit,
      requested: 250_000n * unit,
    }),
    0n
  );
});

test("FIP-101 / FIP-119 v0.9.5 8M/500K/500K/1M Grexie split, 350K/4.175M/8M vesting, 3.85M genesis float, 40M total & Liquidity Pool pins", () => {
  const unit = 10n ** 18n;
  const genesis = 1_900_000_000_000n;

  // 1. Explicit Role 0 initial unlock (350K, NOT 8M / 10 = 800K!) & exact 10y vesting milestones
  assert.equal(ROLE0_INITIAL_RELEASE_FORT, 350_000n * unit);
  assert.equal(FIP101_GENESIS_POOLS.grexie_treasury.allocationFort, 8_000_000);
  assert.equal(FIP101_GENESIS_POOLS.grexie_treasury.initialReleaseFort, 350_000);

  const gPre = treasuryVesting("grexie_treasury", genesis, genesis - 1n);
  assert.equal(gPre.vested, 0n);
  assert.equal(gPre.locked, 8_000_000n * unit);

  const g0 = treasuryVesting("grexie_treasury", genesis, genesis);
  assert.equal(g0.cap, 8_000_000n * unit);
  assert.equal(g0.initialRelease, 350_000n * unit);
  assert.equal(g0.vested, 350_000n * unit);
  assert.equal(g0.locked, 7_650_000n * unit);

  const g5y = treasuryVesting("grexie_treasury", genesis, genesis + VESTING_TERM_MS_10Y / 2n);
  assert.equal(g5y.vested, 4_175_000n * unit);
  assert.equal(g5y.locked, 3_825_000n * unit);

  const g10y = treasuryVesting("grexie_treasury", genesis, genesis + VESTING_TERM_MS_10Y);
  assert.equal(g10y.vested, 8_000_000n * unit);
  assert.equal(g10y.locked, 0n);

  // 2. FIP-119 Genesis Liquidity Pool (500K, available at genesis, immutable, mandatory disclosure, no hardcoded venues)
  assert.equal(LIQUIDITY_POOL_CAP, 500_000n * unit);
  assert.equal(ADVISORY_POOL_CAP, 500_000n * unit);
  assert.equal(INVESTOR_POOL_CAP, 1_000_000n * unit);
  assert.equal(GREXIE_POOLS_TOTAL_CAP, 2_000_000n * unit);
  assert.equal(GREXIE_GENESIS_EMITTED_FORT, 2_350_000n * unit);
  assert.equal(IFORTITUDE_LIQUIDITY_POOL_INTERFACE_ID, "0x6f8e3f01");

  assert.equal(FIP119_LIQUIDITY_POOL.allocationFort, 500_000);
  assert.equal(FIP119_LIQUIDITY_POOL.immediateGenesisUnlock, true);
  assert.equal(FIP119_LIQUIDITY_POOL.publicDisclosureRequired, true);
  assert.equal(FIP119_LIQUIDITY_POOL.immutable, true);
  assert.equal(FIP119_LIQUIDITY_POOL.beneficiaryKind, "grexie_liquidity_pool");
  assert.equal("venues" in FIP119_LIQUIDITY_POOL, false);

  assert.deepEqual(listFip101GrexieCustodyPools(), [
    "grexie_liquidity_pool",
    "grexie_advisory_pool",
    "grexie_investor_pool",
  ]);
  assert.equal(FIP101_GREXIE_CUSTODY_POOLS.grexie_advisory_pool.cliffMsMainnet, POOL_CLIFF_MS_30D);
  assert.equal(FIP101_GREXIE_CUSTODY_POOLS.grexie_advisory_pool.termMs, VESTING_TERM_MS_4Y);
  assert.equal(FIP101_GREXIE_CUSTODY_POOLS.grexie_advisory_pool.revocableUnvested, true);
  assert.equal(FIP101_GREXIE_CUSTODY_POOLS.grexie_investor_pool.cliffMsMainnet, POOL_CLIFF_MS_30D);
  assert.equal(FIP101_GREXIE_CUSTODY_POOLS.grexie_investor_pool.termMs, VESTING_TERM_MS_180D);
  assert.equal(FIP101_GREXIE_CUSTODY_POOLS.grexie_investor_pool.revocableUnvested, false);

  // 3. Deterministic FIP-119 Liquidity Pool addresses & pinned Grexie Treasury issuer tag40s
  assert.equal(
    liquidityPoolAddressForChain(4134),
    "fort1tmu5mxja8grslgllewr44qfrep3jqdjmyzx64q7y4cpvrua24jtq4yvspe"
  );
  assert.equal(
    liquidityPoolAddressForChain(4314),
    "fort1dna0l5eg33frxtcvzlmwfxhju9qlwz55rj25a78pd4fseq9mwlmqtxfjgh"
  );
  assert.throws(() => liquidityPoolAddressForChain(4080));
  assert.throws(() => defaultLiquidityPoolIssuerTagForChain(4080));

  const mainnetIssuer = defaultLiquidityPoolIssuerTagForChain(4134);
  assert.equal(mainnetIssuer.contract, "fort1tmu5mxja8grslgllewr44qfrep3jqdjmyzx64q7y4cpvrua24jtq4yvspe");
  assert.equal(
    mainnetIssuer.rawHex,
    "32faa023c0b5c879834ccb397402be00e643a4733155231d908b2e1d6559603f"
  );
  assert.equal(mainnetIssuer.rawHex, DEFAULT_MAINNET_LIQUIDITY_POOL_ISSUER_TAG_HEX);
  assert.equal(
    mainnetIssuer.tag40,
    "ft14y2nm15gv4mzs959juyrus1k0bx5zqghc2mvjdn6odrx50a91pcd0qmc7s2ern"
  );
  assert.equal(mainnetIssuer.tag40, DEFAULT_MAINNET_LIQUIDITY_POOL_ISSUER_TAG40);
  assert.equal(formatTag40(hexToBytes(mainnetIssuer.rawHex), 4134, mainnetIssuer.contract), mainnetIssuer.tag40);
  assert.equal(verifyTag40NonZero(mainnetIssuer.tag40, 4134, mainnetIssuer.contract), true);
  assert.equal(verifyTag40NonZero(mainnetIssuer.tag40, 4314, mainnetIssuer.contract), false);

  const maranaiaIssuer = defaultLiquidityPoolIssuerTagForChain(4314);
  assert.equal(maranaiaIssuer.contract, "fort1dna0l5eg33frxtcvzlmwfxhju9qlwz55rj25a78pd4fseq9mwlmqtxfjgh");
  assert.equal(
    maranaiaIssuer.rawHex,
    "2ca6906989cba724f9c85a0ff5cd555d02e2bb12fbc0a957c286632a1b29d82a"
  );
  assert.equal(maranaiaIssuer.rawHex, DEFAULT_MARANAIA_LIQUIDITY_POOL_ISSUER_TAG_HEX);
  assert.equal(
    maranaiaIssuer.tag40,
    "ft14byuwcpn8011ul4hgp8ri52iy5pujfy2z1ls9mkge3t14n8hp5sw28619uaoqf"
  );
  assert.equal(maranaiaIssuer.tag40, DEFAULT_MARANAIA_LIQUIDITY_POOL_ISSUER_TAG40);
  assert.equal(formatTag40(hexToBytes(maranaiaIssuer.rawHex), 4314, maranaiaIssuer.contract), maranaiaIssuer.tag40);
  assert.equal(verifyTag40NonZero(maranaiaIssuer.tag40, 4314, maranaiaIssuer.contract), true);
  assert.equal(verifyTag40NonZero(maranaiaIssuer.tag40, 4134, maranaiaIssuer.contract), false);

  const liqDest4134 = treasuryPoolDestination(4134, "grexie_liquidity_pool");
  assert.equal(liqDest4134.allocationFort, 500_000);
  assert.equal(liqDest4134.poolContract, mainnetIssuer.contract);
  assert.equal(liqDest4134.issuerTag40, mainnetIssuer.tag40);
  assert.equal(liqDest4134.immediateGenesisUnlock, true);
  assert.equal(liqDest4134.publicDisclosureRequired, true);
  assert.equal(liqDest4134.immutable, true);

  // 4. Global conservation: 3.85M total genesis float, 36.15M time-locked, 40M total genesis allocation
  const daoRoles = listFip101TreasuryRoles().filter((r) => r !== "grexie_treasury");
  const daoGenesisUnlock = daoRoles.reduce(
    (acc, r) => acc + treasuryVesting(r, genesis, genesis).vested,
    0n
  );
  assert.equal(daoGenesisUnlock, 3_000_000n * unit);
  const daoAt20y = daoRoles.reduce(
    (acc, r) => acc + treasuryVesting(r, genesis, genesis + VESTING_TERM_MS_20Y).vested,
    0n
  );
  assert.equal(daoAt20y, 30_000_000n * unit);

  const totalGenesisFloat = g0.vested + LIQUIDITY_POOL_CAP + daoGenesisUnlock;
  assert.equal(totalGenesisFloat, 3_850_000n * unit);
  assert.equal(totalGenesisFloat, TOTAL_GENESIS_FLOAT_FORT);

  const grexieTotal = g0.cap + LIQUIDITY_POOL_CAP + ADVISORY_POOL_CAP + INVESTOR_POOL_CAP;
  assert.equal(grexieTotal, 10_000_000n * unit);

  const totalVestingContracts = listFip101TreasuryRoles().reduce(
    (acc, r) => acc + BigInt(FIP101_GENESIS_POOLS[r].allocationFort) * unit,
    0n
  );
  const totalCustodyPools = listFip101GrexieCustodyPools().reduce(
    (acc, p) => acc + BigInt(FIP101_GREXIE_CUSTODY_POOLS[p].allocationFort) * unit,
    0n
  );
  assert.equal(totalVestingContracts, 38_000_000n * unit);
  assert.equal(totalCustodyPools, 2_000_000n * unit);
  assert.equal(totalVestingContracts + totalCustodyPools, 40_000_000n * unit);
  assert.equal(totalVestingContracts + totalCustodyPools, TOTAL_GENESIS_ALLOCATION_FORT);
});

test("FIP-120 v0.9.5 deterministic system addresses, 70/30 Pool 3 Bug Bounty split & final Maranaia genesis pins", () => {
  const unit = 10n ** 18n;
  const genesis = 1_798_794_000_000n;

  // 1. Final Maranaia v0.9.5 genesis hash & allocations_root
  assert.equal(
    MARANAIA_GENESIS_HASH,
    "0xc75bd28546165c461e1d2d49f44cfd314a4e84cbd72f27852d20c3012bd5f5c7"
  );
  assert.equal(
    MARANAIA_ALLOCATIONS_ROOT,
    "0x4f415fce0b83400ea5f98136779969e00de39e0bc4a63133177c9ebaf0995dc8"
  );

  // 2. Deterministic Block-0 FIP-120 system addresses match Rust fort-state/src/treasury.rs byte-for-byte
  assert.equal(
    grexieAuthorityRegistryAddressForChain(4134),
    "fort12wvfpwlpfy7xt8cq4444jwk3y0xj4k5s208mrdm4hyl5a6rj7qqsdjjz5c"
  );
  assert.equal(
    grexieAuthorityRegistryAddressForChain(4314),
    "fort19x42eyx3wuur2sk8p5a32h8dzxva76k5nstjylprpz8jlnam8fwsqm2jm8"
  );
  assert.equal(
    bugBountyProxyAddressForChain(4134),
    "fort1ja9y5gvgepeukplu5p9s2lwfag47m57u9erugzt69tzsswwcjtjq5a5g96"
  );
  assert.equal(
    bugBountyProxyAddressForChain(4314),
    "fort14u9kp22prsuqd2q6vrau5dpfpvd4du896ypn5rccmsuq9dezds5seykwre"
  );
  assert.notEqual(
    grexieAuthorityRegistryImplAddressForChain(4134),
    grexieAuthorityRegistryAddressForChain(4134)
  );
  assert.notEqual(bugBountyImplAddressForChain(4134), bugBountyProxyAddressForChain(4134));
  assert.notEqual(daoImplementationAddressForChain(4134), daoImplementationAddressForChain(4314));
  for (const fn of [
    grexieAuthorityRegistryAddressForChain,
    grexieAuthorityRegistryImplAddressForChain,
    bugBountyProxyAddressForChain,
    bugBountyImplAddressForChain,
    daoImplementationAddressForChain,
    defaultRegistryOpTagForChain,
    defaultBugBountyOpTagForChain,
  ]) {
    assert.throws(() => fn(4080));
  }

  // Pinned FIP-120 operational tag40s match Rust byte-for-byte
  assert.equal(defaultRegistryOpTagForChain(4134).tag40, DEFAULT_MAINNET_REGISTRY_OP_TAG40);
  assert.equal(defaultRegistryOpTagForChain(4314).tag40, DEFAULT_MARANAIA_REGISTRY_OP_TAG40);
  assert.equal(defaultBugBountyOpTagForChain(4134).tag40, DEFAULT_MAINNET_BOUNTY_OP_TAG40);
  assert.equal(defaultBugBountyOpTagForChain(4314).tag40, DEFAULT_MARANAIA_BOUNTY_OP_TAG40);

  // 3. Host-enforced 70% / 30% Pool 3 split constants & exact u128 conservation
  assert.equal(POOL3_DAO_AUDITS_SPLIT_BPS, 7_000);
  assert.equal(POOL3_BUG_BOUNTY_SPLIT_BPS, 3_000);
  assert.equal(ROLE3_INITIAL_RELEASE_FORT, 700_000n * unit);
  assert.equal(DAO_POOL3_AUDITS_LIFETIME_CAP, 4_900_000n * unit);
  assert.equal(BUG_BOUNTY_LIFETIME_CAP, 2_100_000n * unit);
  assert.equal(DAO_POOL3_AUDITS_GENESIS_FORT, 490_000n * unit);
  assert.equal(BUG_BOUNTY_GENESIS_FORT, 210_000n * unit);
  assert.equal(BUG_BOUNTY_GENESIS_PRE_MAINNET_FORT, 105_000n * unit);
  assert.equal(BUG_BOUNTY_GENESIS_POST_MAINNET_FORT, 105_000n * unit);
  assert.equal(
    BUG_BOUNTY_GENESIS_PRE_MAINNET_FORT + BUG_BOUNTY_GENESIS_POST_MAINNET_FORT,
    BUG_BOUNTY_GENESIS_FORT
  );
  assert.equal(DAO_POOL3_AUDITS_ANNUAL_FORT, 220_500n * unit);
  assert.equal(BUG_BOUNTY_ANNUAL_FORT, 94_500n * unit);
  assert.equal(DAO_POOL3_AUDITS_ANNUAL_FORT + BUG_BOUNTY_ANNUAL_FORT, 315_000n * unit);
  assert.equal(GRANTS_DAO_TOTAL_CAP_FORT, 27_900_000n * unit);
  assert.equal(GRANTS_DAO_GENESIS_FORT, 2_790_000n * unit);
  assert.equal(
    ROLE0_INITIAL_RELEASE_FORT + LIQUIDITY_POOL_CAP + GRANTS_DAO_GENESIS_FORT + BUG_BOUNTY_GENESIS_FORT,
    3_850_000n * unit
  );
  assert.equal(
    ROLE0_INITIAL_RELEASE_FORT + LIQUIDITY_POOL_CAP + GRANTS_DAO_GENESIS_FORT + BUG_BOUNTY_GENESIS_FORT,
    TOTAL_GENESIS_FLOAT_FORT
  );

  // Overflow-safe splitPool3Release exact conservation across edge cases + u128::MAX
  const MAX_U128 = (1n << 128n) - 1n;
  for (const due of [
    0n,
    1n,
    2n,
    3n,
    4n,
    7n,
    9n,
    10n,
    11n,
    99n,
    100n,
    1_000_000_000_000_000_001n,
    ROLE3_INITIAL_RELEASE_FORT,
    315_000n * unit,
    7_000_000n * unit,
    MAX_U128,
  ]) {
    const { bountyShare, auditsShare } = splitPool3Release(due);
    assert.equal(bountyShare + auditsShare, due);
  }
  assert.deepEqual(splitPool3Release(10n), { bountyShare: 3n, auditsShare: 7n });
  assert.deepEqual(splitPool3Release(11n), { bountyShare: 3n, auditsShare: 8n });
  assert.deepEqual(splitPool3Release(700_000n * unit), {
    bountyShare: 210_000n * unit,
    auditsShare: 490_000n * unit,
  });
  assert.deepEqual(splitPool3Release(315_000n * unit), {
    bountyShare: 94_500n * unit,
    auditsShare: 220_500n * unit,
  });
  assert.throws(() => splitPool3Release(-1n));
  assert.throws(() => splitPool3Release(1n << 128n));

  // 4. treasuryPool3SplitVesting milestones (genesis, 1y, 10y, 20y) & treasuryPoolDestination parity
  const p3Gen = treasuryPool3SplitVesting(genesis, genesis);
  assert.equal(p3Gen.daoAudits.cap, 4_900_000n * unit);
  assert.equal(p3Gen.daoAudits.vested, 490_000n * unit);
  assert.equal(p3Gen.daoAudits.annualLinear, 220_500n * unit);
  assert.equal(p3Gen.bugBounty.cap, 2_100_000n * unit);
  assert.equal(p3Gen.bugBounty.vested, 210_000n * unit);
  assert.equal(p3Gen.bugBounty.genesisPreMainnet, 105_000n * unit);
  assert.equal(p3Gen.bugBounty.genesisPostMainnet, 105_000n * unit);
  assert.equal(p3Gen.bugBounty.annualLinear, 94_500n * unit);

  const p3Year1 = treasuryPool3SplitVesting(genesis, genesis + VESTING_TERM_MS_20Y / 20n);
  assert.equal(p3Year1.daoAudits.vested, 710_500n * unit);
  assert.equal(p3Year1.bugBounty.vested, 304_500n * unit);

  const p3Year20 = treasuryPool3SplitVesting(genesis, genesis + VESTING_TERM_MS_20Y);
  assert.equal(p3Year20.daoAudits.vested, 4_900_000n * unit);
  assert.equal(p3Year20.bugBounty.vested, 2_100_000n * unit);

  assert.deepEqual(FIP101_GENESIS_POOLS.security_research.fip120HostSplit, FIP120_POOL3_HOST_SPLIT);
  const secDest = treasuryPoolDestination(4134, "security_research");
  assert.equal(secDest.beneficiaryKind, "grants_dao_pool");
  assert.equal(secDest.bugBountyProxy, bugBountyProxyAddressForChain(4134));
  assert.deepEqual(secDest.fip120HostSplit, FIP120_POOL3_HOST_SPLIT);
});
