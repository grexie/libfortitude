# libfortitude

Open-source, MIT-licensed TypeScript RPC client, NIST post-quantum signer (`ML-DSA-65`, `ML-KEM-1024`, `SHA3-256`, Bech32m `fort1...` / `forts3:...`, native `tag40` `ft1...` Base36), Plonky3 KoalaBear + Poseidon2 FRI ZK-STARK browser/Node prover (`fort_zk.wasm`, Protocol V17+ `q=54` leaf proofs), **Protocol V18 (`v0.9.5`, `128 KiB` deploy code cap)** & **`FIP-119` Genesis Liquidity Pool** helpers, **FIP-114 Level 2** private FRC circuits & ABIs (`FRC-34`, `FRC-734`, `FRC-3455`, `FRC-2634`, `IFRC2634ScopedPermit`, `FRC-4634`, `262,144` B max proof), **FIP-117 Native Deferred Execution** RPC/state verification, **FRC-20 / FRC-134 / FIP-4** ABIs, `FIP-100`/`101`/`104`/`107`/`116`/`119` calculators, and **WebAuthn PRF self-custodial wallet** reference implementation for [Fortitude (`FORT`)](https://fortitude.grexie.com) **v0.9.5**.

## Features

- **Protocol V18 (`v0.9.5`) `128 KiB` Contract Deploy Cap, `FIP-119` Genesis Liquidity Pool & KoalaBear + Poseidon2 Shielded-Only Transactions (`fort_zk.wasm`)**: Supports Protocol V18's raised **`128 KiB` (`131,072` B)** contract deployment ceiling (`MAX_DEPLOY_CODE_BYTES`, `MAX_DEPLOY_CODE_BYTES_V18`, `maxDeployCodeBytesForProtocol`, `fixedResourceBaseFeeForProtocol`) while preserving exact V17 `64 KiB` (`65,536` B) historical replay (`MAX_DEPLOY_CODE_BYTES_V17`), alongside client-side Plonky3 KoalaBear (`p = 2^31 - 2^24 + 1`) + Poseidon2-16 PQ FRI ZK-STARK proving (`q = 54` leaf queries, `batch_pow_bits = 20`, `ood_pow_bits = 12`, >= 100b composite proven soundness) for private native `FORT` transfers (`buildShieldedTransferTx`), anonymous contract deployments (`buildShieldedDeployTx` with automatic V18 `FORTDEP1` envelope sizing), anonymous contract invocations (`buildShieldedContractCallTx`, including `FIP-115` Mode A & Mode B deposits, chain-bound v4 note AEAD, and CSPRNG input/output slot permutation), and typed `FIP-117` deferred queue (`getDeferred`, `getDeferredById`), `getProtocolParams`, `getSupply` (including `liquidity_pool_custody`, `advisory_pool_custody`, `investor_pool_custody`), and `getSponsorBudget` RPC helpers.
- **Native Contract-and-Chain-Bound `tag40` (`ft1...` Base36)**: First-class `tag40` derivation, encoding, and checksum verification (`deriveTag40`, `encodeTag40Base36`, `decodeTag40Base36`, `formatTag40`, `verifyTag40`, `verifyTag40NonZero`, `parseTag40Input`, `wallet.deriveCallerTag40`, `getWalletShieldedContractTag40`) binding every 32-byte KoalaBear Poseidon2 caller tag with an 8-byte `SHA3-256("fort:tag40:v1:" || u64le(chainId) || contractAddr || rawTag)[0..8]` checksum into a canonical 65-character lowercase `ft1...` Base36 string (preventing cross-contract and cross-chain tag confusion across `FRC-20`, `FIP-116` DAO, `GrexieVestingPool`, and `FIP-119` `FortitudeLiquidityPool`).
- **Bundled `FIP-114` Level 2 Private FRC Suite (`FRC-34`, `FRC-734`, `FRC-3455`, `FRC-2634`, `IFRC2634ScopedPermit`, `FRC-4634`)**: Ships precompiled `*.circuits.json` descriptors (`FRC34_CIRCUITS`, `FRC734_CIRCUITS`, `FRC3455_CIRCUITS`, `FRC2634_CIRCUITS`, `FRC2634_SCOPED_PERMIT_CIRCUITS`, `FRC4634_CIRCUITS`, `getStandardFrcCircuit`) and `--storage slots` compiled `contracts/*.solid` artifacts (emitting `fort:rcpt:v3:` events) alongside `proveForlicaCircuit` (requiring explicit `chainId` for domain-bound `FTL2PF02` proofs), `proveFrc2634ScopedPermit`, `ShieldedMapTree`, and full calldata encoders (`encodeFrc4634Init` accepts `fort1...` Bech32m addresses directly).
- **WebAuthn PRF Self-Custodial Wallet (`WebAuthnPrfWallet`)**: Derives hardware-backed post-quantum signing (`ML-DSA-65`), shielded viewing (`ML-KEM-1024`), and Protocol V8+ KoalaBear spend keys / contract `tag40` tags deterministically from a Passkey's W3C WebAuthn `prf` extension output, storing keys in ECMAScript `#private` fields with redacted `toJSON()` and `zeroize({ wipeZkMemory: true })`.
- **Pinned-Roster Finality & Local Note-Tree Verification**: Client-side ML-DSA-65 quorum verification (`verifyFinalityCertificate`, `finalityRejection`, `verifyReceiptDetailed`, `verifyReceiptAgainstCertificate`, `MARANAIA_GENESIS_HASH`, `MAINNET_GENESIS_HASH`, `computeBlockHeaderHash` with `fort:blk:hdr:v7:`, `computeLocalNoteMerklePath`) enforcing strict `floor(2N/3) + 1` BFT quorum floors across all networks and rosters (fail-closed on Mainnet `4134` when `expectedGenesisHash` is omitted), Mode A / Mode B / sponsor / `FIP-117` deferred / ChainMeta state-root folding, mandatory `expectedTxHashHex` binding, historical `/finality/at/:height` fallback, `fort:rcpt:v3:` eventful receipts, and BigInt-safe `u128` RPC JSON parsing.
- **Mainnet Economics, Treasury, `FIP-119` Liquidity Pool, `FIP-120` Bug Bounty & Storage Helpers**: `quoteResourceFee` / `fixedResourceBaseFee` / `fixedResourceBaseFeeForProtocol` (`FIP-100`, active on both `4134` and `4314`, Protocol V18 `128 KiB` deploy cap), canonical `treasuryVesting` / `treasuryPool3SplitVesting` / `splitPool3Release` / `treasuryPoolDestination` / `liquidityPoolAddressForChain` / `grexieAuthorityRegistryAddressForChain` / `bugBountyProxyAddressForChain` / `defaultLiquidityPoolIssuerTagForChain` / `grexieSaleRemainingAfter` (`FIP-101` / `FIP-116` / `FIP-119` / `FIP-120`), `computeSupplyRoot` v1/v2/v3/v4 (`FIP-104` + `FIP-117` `deferred_escrow_total`), and `deriveFip107Window` (`FIP-107`).
- **Rate-Limited RPC & 2-Step GitHub Gist Faucet Client (`FortitudeRpcClient`)**: Ready for `https://rpc.testnet-maranaia.fortitude.grexie.com` (Chain ID `4314`, Protocol V18 / `v0.9.5`), with `getProtocolParams`, `getSupply`, `getDeferred`, `getDeferredById`, `getSponsorBudget`, `requestFaucetCode` + `requestFaucet` helpers, header/subprotocol WebSocket auth + BigInt-safe `subscribeBlocks`, and short automatic backoff retries on transient HTTP `503` quorum-readiness responses.

## Quick Start

```ts
import {
  FortitudeRpcClient,
  WebAuthnPrfWallet,
  encodeShieldedAddressV3,
  initFortZk,
} from "libfortitude";

// 1. Initialize Plonky3 KoalaBear + Poseidon2 PQ FRI ZK-STARK prover and unlock/create a self-custodial wallet
await initFortZk();
const reg = await WebAuthnPrfWallet.createWithPasskey({ userName: "alice" });
const wallet = reg.wallet ?? await WebAuthnPrfWallet.unlockWithPasskey({
  credentialIdBase64Url: reg.credentialIdBase64Url,
});

// 2. Connect to Fortitude v0.9.5 Testnet (Chain 4314, Protocol V18)
const rpc = new FortitudeRpcClient("https://rpc.testnet-maranaia.fortitude.grexie.com");
const payAddr = wallet.shieldedPaymentAddress; // canonical KoalaBear ShieldedPaymentAddress (ML-KEM-1024)
const forts3 = encodeShieldedAddressV3(payAddr); // checksummed forts3:... address

// 3. 2-Step GitHub Gist Faucet Flow (POST /faucet):
// Step 1: Request a short-lived claim code & claim token bound to your shielded recipient
const challenge = await rpc.requestFaucetCode({
  asset: "FORT_SHIELDED",
  shielded_address: payAddr,
});
// Publish a single public GitHub Gist containing ONLY `challenge.code` in `fortitude.txt` or `gistfile1.txt`

// Step 2: Submit the claim token and public Gist URL to receive shielded FORT notes
const drip = await rpc.requestFaucet({
  asset: "FORT_SHIELDED",
  shielded_address: payAddr,
  claim_token: challenge.claim_token,
  gist_url: "https://gist.github.com/<your-user>/<gist-id>",
});
```

## FIP-101 / FIP-116 / FIP-119 / FIP-120 Mainnet Treasury, Liquidity Pool, Bug Bounty & DAO Vesting Schedule (`fip101-dao-v2`)

`treasuryVesting(role, genesisMs, blockMs, released)`, `treasuryPool3SplitVesting(genesisMs, blockMs, released)`,
`treasuryPoolDestination(chainId, role)`, `liquidityPoolAddressForChain(chainId)`,
`grexieAuthorityRegistryAddressForChain(chainId)`, and `bugBountyProxyAddressForChain(chainId)`
implement the canonical multi-horizon `FIP-101` / `FIP-116` / `FIP-119` / `FIP-120` genesis schedule
(**`40,000,000 FORT`** total genesis allocation; **`3,850,000 FORT`** total genesis float;
**`36,150,000 FORT`** time-locked):

### Grexie Founding Allocation (`10,000,000 FORT` — `8M / 500K / 500K / 1M` Split)

- `grexie_treasury` (`index 0`, **Grexie Development Treasury**): **`8,000,000 FORT`**, **10-year** linear vesting (`VESTING_TERM_MS_10Y`), with an explicit **`350,000 FORT`** automatic Block-0 genesis release (`ROLE0_INITIAL_RELEASE_FORT`, NOT `cap / 10`) and `7,650,000 FORT` vesting linearly over 10 years (`4,175,000 FORT` at Year 5, `8,000,000 FORT` at Year 10), paid to the pinned canonical KoalaBear `forts3:` (`ML-KEM-1024`) shielded wallet (`mainnetTreasuryRecipient("grexie_treasury")`).
- `grexie_liquidity_pool` (**`FIP-119` Genesis Liquidity Pool**, immutable `FortitudeLiquidityPool`): **`500,000 FORT`**, available at genesis in host-enforced `FIP-115` custody (no expiry, no proxy/upgrade, no admin transfer, **no fixed or hardcoded venue list**). Every withdrawal or recipient-bound allocation enforces mandatory on-chain 4-field public disclosure (including a commit-pinned GitHub rationale URL + `SHA3-256` hash), with permissionless `returnFort` and non-extractable on-chain `FRC-20` LP custody:
  - **Mainnet (`4134`)**: `fort1tmu5mxja8grslgllewr44qfrep3jqdjmyzx64q7y4cpvrua24jtq4yvspe` (pinned Grexie Treasury issuer `tag40`: `ft14y2nm15gv4mzs959juyrus1k0bx5zqghc2mvjdn6odrx50a91pcd0qmc7s2ern`)
  - **Maranaia (`4314`)**: `fort1dna0l5eg33frxtcvzlmwfxhju9qlwz55rj25a78pd4fseq9mwlmqtxfjgh` (pinned Grexie Treasury issuer `tag40`: `ft14byuwcpn8011ul4hgp8ri52iy5pujfy2z1ls9mkge3t14n8hp5sw28619uaoqf`)
- `grexie_advisory_pool` (**Grexie Advisory Pool**, immutable `GrexieVestingPool`): **`500,000 FORT`** (`advisoryPoolAddressForChain(chainId)`), `0%` initial unlock, `30`-day cliff on Mainnet `4134` (`0`d Maranaia `4314`), **4-year** linear vesting (`VESTING_TERM_MS_4Y`), revocable unvested only.
- `grexie_investor_pool` (**Grexie Investor Pool**, immutable `GrexieVestingPool`): **`1,000,000 FORT`** (`investorPoolAddressForChain(chainId)`), `0%` initial unlock, `30`-day cliff on Mainnet `4134` (`0`d Maranaia `4314`), **180-day** linear vesting (`VESTING_TERM_MS_180D`), strictly irrevocable once allocated. Sole source for Grexie's **`400,000 FORT`** Founding Strategic Round checked by `grexieSaleRemainingAfter`.

### Fortitude Grants DAO (`27,900,000 FORT`) & `FIP-120` Bug Bounty (`2,100,000 FORT`) — 20-Year Linear (`3,000,000 FORT` Combined Initial 10%)

- `ecosystem_grants` (`index 1`): `15,000,000 FORT` (`1,500,000 FORT` genesis), **20-year** linear vesting (`VESTING_TERM_MS_20Y`), paid into Fortitude Grants DAO Pool `1`.
- `community_adoption` (`index 2`): `6,000,000 FORT` (`600,000 FORT` genesis), **20-year** linear vesting (`VESTING_TERM_MS_20Y`), paid into Fortitude Grants DAO Pool `2`.
- `security_research` (`index 3`): `7,000,000 FORT` (`700,000 FORT` genesis), **20-year** linear vesting (`VESTING_TERM_MS_20Y`), host-split **`70% / 30%`** under **`FIP-120`** (`splitPool3Release`):
  - **70% Grants DAO Pool `3` (Community Audits)**: `4,900,000 FORT` lifetime (`490,000 FORT` genesis, `220,500 FORT/yr`), bringing Grants DAO total across Pools `1..=4` to **`27,900,000 FORT`** (`2,790,000 FORT` genesis).
  - **30% `FortitudeBugBountyProxy`** (`bugBountyProxyAddressForChain(chainId)`): `2,100,000 FORT` lifetime (`210,000 FORT` genesis split `105,000` pre-mainnet + `105,000` post-mainnet, `94,500 FORT/yr`):
    - **Mainnet (`4134`)**: `fort1ja9y5gvgepeukplu5p9s2lwfag47m57u9erugzt69tzsswwcjtjq5a5g96`
    - **Maranaia (`4314`)**: `fort14u9kp22prsuqd2q6vrau5dpfpvd4du896ypn5rccmsuq9dezds5seykwre`
- `sponsored_transactions` (`index 4`): `2,000,000 FORT` (`200,000 FORT` genesis), **20-year** linear vesting (`VESTING_TERM_MS_20Y`), paid into Fortitude Grants DAO Pool `4`.
- **`GrexieAuthorityRegistryProxy`** (`grexieAuthorityRegistryAddressForChain(chainId)`, `FIP-120` operational/recovery key registry):
  - **Mainnet (`4134`)**: `fort12wvfpwlpfy7xt8cq4444jwk3y0xj4k5s208mrdm4hyl5a6rj7qqsdjjz5c`
  - **Maranaia (`4314`)**: `fort19x42eyx3wuur2sk8p5a32h8dzxva76k5nstjylprpz8jlnam8fwsqm2jm8`

All pinned `forts3:` entries in `src/FIP-101-treasuries.json` carry canonical Protocol V8 KoalaBear
`spend_pk` digests validated by `validateKoalaTreasuryRecipient()`. Historical pre-DAO `v0.7.0`
EOA wallet fixtures are strictly separated behind `legacyPreDaoTreasuryRecipient(role)`.
The short `display_id` is non-payable and cannot receive shielded payments.

## Reproducible Binary Provenance

- `scripts/build-wasm.sh` builds and verifies `wasm/fort_zk.wasm` (0 WASI/host imports) against `FORT_ZK_WASM_SHA256` and `wasm/fort_zk.wasm.provenance.json`.
- `scripts/build-contracts.sh` rebuilds and verifies `contracts/*.solid` and `src/circuits/*.circuits.json` against `contracts/contracts.provenance.json`.

## Live Wallet

Use **[Honeypot Wallet](https://honeypot.grexie.com)** — the self-custodial multi-chain & Fortitude v0.9.5 shielded ZK-STARK wallet powered by `libfortitude`.

## License

MIT © 2026 Grexie

### FIP-106 observation tests

The sector registry simulates the lifecycle locally. Its signature checks and
lineage count cannot grant network capacity. Explicitly register the reduced
fixture with `registerProfile(hexToBytes(FIP106_OBSERVATION_PROFILE))`.
Unregistered profiles and inconsistent snapshots are rejected. Restore only
authenticated snapshots from trusted storage. Earlier experiments with other
profile identifiers require a fresh isolated store.

Run `npm run build` and `npm test`. To require the two-certificate archive
regression, use the node's `FORT_EXPORT_R6_VECTORS_DIR` output as
`FORT_R6_VECTORS_DIR` and set `FORT_REQUIRE_SEGMENT_CERT=1`.

### RPC limits and availability

A rejected HTTP request raises `FortitudeHttpError` with `status` and, when
provided, `retryAfterMs`. This includes non-JSON responses from the edge.
`waitForReceipt` bounds the entire read loop including an in-flight fetch.
It waits at least the indicated delay or stops if that delay exceeds the
remaining deadline. A timeout does not establish that a transfer failed.
Check its hash before deciding what to do. Transient HTTP `503` responses without `Retry-After` (such as `"waiting for current quorum and complete history"`) are automatically retried with short exponential backoff on `GET`, read-only `POST /call`, and quorum-readiness-rejected `POST /tx` (configurable via `retry503Attempts` and `retry503DelayMs`). The client never retries `429`, explicit `Retry-After` backoffs, `/faucet` writes, or ambiguous non-quorum `POST /tx` errors, and never switches endpoints to bypass a limit.
