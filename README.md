# libfortitude

Open-source, MIT-licensed TypeScript RPC client, NIST post-quantum signer (`ML-DSA-65`, `ML-KEM-1024`, `SHA3-256`, Bech32m `fort1...` / `forts3:...`), Plonky3 KoalaBear + Poseidon2 FRI ZK-STARK browser/Node prover (`fort_zk.wasm`, Protocol V17 `q=54` leaf proofs), **FIP-114 Level 2** private FRC circuits & ABIs (`FRC-34`, `FRC-734`, `FRC-3455`, `FRC-2634`, `IFRC2634ScopedPermit`, `FRC-4634`, `262,144` B max proof), **FIP-117 Native Deferred Execution** RPC/state verification, **FRC-20 / FRC-134 / FIP-4** ABIs, `FIP-100`/`101`/`104`/`107`/`116` calculators, and **WebAuthn PRF self-custodial wallet** reference implementation for [Fortitude (`FORT`)](https://fortitude.grexie.com) **v0.9.2**.

## Features

- **Protocol V17 (`v0.9.2`) KoalaBear + Poseidon2 Shielded-Only Transactions (`fort_zk.wasm`) & `FIP-117` Native Deferred Execution (`timer` / `.cancel()` / live truthiness)**: Client-side Plonky3 KoalaBear (`p = 2^31 - 2^24 + 1`) + Poseidon2-16 PQ FRI ZK-STARK proving (`V17` `q = 54` leaf queries, `batch_pow_bits = 20`, `ood_pow_bits = 12`, >= 100b composite proven soundness) for private native `FORT` transfers (`buildShieldedTransferTx`), anonymous contract deployments (`buildShieldedDeployTx`), and anonymous contract invocations (`buildShieldedContractCallTx`, including `FIP-115` Mode A & Mode B deposits, chain-bound v4 note AEAD, and CSPRNG input/output slot permutation), plus typed `FIP-117` deferred queue (`getDeferred`, `getDeferredById`), `getProtocolParams`, `getSupply`, and `getSponsorBudget` RPC helpers. Note: `fort_zk.wasm` generates Protocol V17 (`q = 54`) leaf and `FIP-114` L2 proofs; on Maranaia (`4314`), V17 activates in-place via `FIP-1` validator signaling.
- **Bundled `FIP-114` Level 2 Private FRC Suite (`FRC-34`, `FRC-734`, `FRC-3455`, `FRC-2634`, `IFRC2634ScopedPermit`, `FRC-4634`)**: Ships precompiled `*.circuits.json` descriptors (`FRC34_CIRCUITS`, `FRC734_CIRCUITS`, `FRC3455_CIRCUITS`, `FRC2634_CIRCUITS`, `FRC2634_SCOPED_PERMIT_CIRCUITS`, `FRC4634_CIRCUITS`, `getStandardFrcCircuit`) and `--storage slots` compiled `contracts/*.solid` artifacts (emitting `fort:rcpt:v3:` events) alongside `proveForlicaCircuit` (requiring explicit `chainId` for domain-bound `FTL2PF02` proofs), `proveFrc2634ScopedPermit`, `ShieldedMapTree`, and full calldata encoders (`encodeFrc4634Init` accepts `fort1...` Bech32m addresses directly).
- **WebAuthn PRF Self-Custodial Wallet (`WebAuthnPrfWallet`)**: Derives hardware-backed post-quantum signing (`ML-DSA-65`), shielded viewing (`ML-KEM-1024`), and Protocol V8+ KoalaBear spend keys / contract tags deterministically from a Passkey's W3C WebAuthn `prf` extension output, storing keys in ECMAScript `#private` fields with redacted `toJSON()` and `zeroize({ wipeZkMemory: true })`.
- **Pinned-Roster Finality & Local Note-Tree Verification**: Client-side ML-DSA-65 quorum verification (`verifyFinalityCertificate`, `finalityRejection`, `verifyReceiptDetailed`, `verifyReceiptAgainstCertificate`, `MARANAIA_GENESIS_HASH`, `MAINNET_GENESIS_HASH`, `computeBlockHeaderHash` with `fort:blk:hdr:v7:`, `computeLocalNoteMerklePath`) enforcing strict `floor(2N/3) + 1` BFT quorum floors across all networks and rosters (fail-closed on Mainnet `4134` when `expectedGenesisHash` is omitted), Mode A / Mode B / sponsor / `FIP-117` deferred / ChainMeta state-root folding, mandatory `expectedTxHashHex` binding, historical `/finality/at/:height` fallback, `fort:rcpt:v3:` eventful receipts, and BigInt-safe `u128` RPC JSON parsing.
- **Mainnet Economics, Treasury & Storage Helpers**: `quoteResourceFee` (`FIP-100`, active on both `4134` and `4314`), canonical 5-pool `treasuryVesting` / `treasuryPoolDestination` / `grexieSaleRemainingAfter` (`FIP-101` / `FIP-116`), `computeSupplyRoot` v1/v2/v3/v4 (`FIP-104` + `FIP-117` `deferred_escrow_total`), and `deriveFip107Window` (`FIP-107`).
- **Rate-Limited RPC & 2-Step GitHub Gist Faucet Client (`FortitudeRpcClient`)**: Ready for `https://rpc.testnet-maranaia.fortitude.grexie.com` (Chain ID `4314`, Protocol V17), with `getProtocolParams`, `getSupply`, `getDeferred`, `getDeferredById`, `getSponsorBudget`, `requestFaucetCode` + `requestFaucet` helpers, header/subprotocol WebSocket auth + BigInt-safe `subscribeBlocks`, and short automatic backoff retries on transient HTTP `503` quorum-readiness responses.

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

// 2. Connect to Fortitude v0.9.2 Testnet (Chain 4314, Protocol V17)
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

## FIP-101 / FIP-116 Mainnet Treasury & DAO Vesting Schedule (`fip101-dao-v2`)

`treasuryVesting(role, genesisMs, blockMs, released)` and `treasuryPoolDestination(chainId, role)`
implement the canonical 5-pool multi-horizon `FIP-101` / `FIP-116` genesis schedule (`40,000,000 FORT` total):

- `grexie_treasury` (`index 0`): `10,000,000 FORT`, **10-year** linear vesting (`VESTING_TERM_MS_10Y`), paid to the pinned canonical KoalaBear `forts3:` shielded wallet (`mainnetTreasuryRecipient("grexie_treasury")`).
- `ecosystem_grants` (`index 1`): `15,000,000 FORT`, **20-year** linear vesting (`VESTING_TERM_MS_20Y`), paid into Fortitude Grants DAO Pool `1`.
- `community_adoption` (`index 2`): `6,000,000 FORT`, **20-year** linear vesting (`VESTING_TERM_MS_20Y`), paid into Fortitude Grants DAO Pool `2`.
- `security_research` (`index 3`): `7,000,000 FORT`, **20-year** linear vesting (`VESTING_TERM_MS_20Y`), paid into Fortitude Grants DAO Pool `3`.
- `sponsored_transactions` (`index 4`): `2,000,000 FORT`, **20-year** linear vesting (`VESTING_TERM_MS_20Y`), paid into Fortitude Grants DAO Pool `4`.

All pinned `forts3:` entries in `src/FIP-101-treasuries.json` carry canonical Protocol V8 KoalaBear
`spend_pk` digests validated by `validateKoalaTreasuryRecipient()`. Historical pre-DAO `v0.7.0`
EOA wallet fixtures are strictly separated behind `legacyPreDaoTreasuryRecipient(role)`.
The short `display_id` is non-payable and cannot receive shielded payments.

## Reproducible Binary Provenance

- `scripts/build-wasm.sh` builds and verifies `wasm/fort_zk.wasm` (0 WASI/host imports) against `FORT_ZK_WASM_SHA256` and `wasm/fort_zk.wasm.provenance.json`.
- `scripts/build-contracts.sh` rebuilds and verifies `contracts/*.solid` and `src/circuits/*.circuits.json` against `contracts/contracts.provenance.json`.

## Live Wallet

Use **[Honeypot Wallet](https://honeypot.grexie.com)** — the self-custodial multi-chain & Fortitude v0.9.2 shielded ZK-STARK wallet powered by `libfortitude`.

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
