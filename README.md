# libfortitude

Open-source, MIT-licensed TypeScript RPC client, NIST post-quantum signer (`ML-DSA-65`, `ML-KEM-768`, `SHA3-256`, Bech32m `fort1...` / `forts1:...` / checksummed `forts2:...`), Plonky3 KoalaBear + Poseidon2 FRI ZK-STARK browser/Node prover (`fort_zk.wasm`), **FIP-114 Level 2** private FRC circuits & ABIs (`FRC-34`, `FRC-734`, `FRC-3455`, `FRC-2634`, `FRC-4634`), **FRC-20 / FIP-4** ABI, `FIP-100`/`101`/`107` calculators, and **WebAuthn PRF self-custodial wallet** reference implementation for [Fortitude (`FORT`)](https://fortitude.grexie.com) **v0.5.4 / v0.5.5**.

## Features

- **Protocol V13 (Maranaia Testnet) KoalaBear + Poseidon2 Shielded-Only Transactions (`fort_zk.wasm`)**: Client-side Plonky3 KoalaBear (`p = 2^31 - 2^24 + 1`) + Poseidon2-16 PQ FRI ZK-STARK proving for private native `FORT` transfers (`buildShieldedTransferTx`), anonymous contract deployments (`buildShieldedDeployTx`), and anonymous contract invocations (`buildShieldedContractCallTx`). Non-anonymous public transactions are disabled at the network level.
- **Bundled `FIP-114` Level 2 Private FRC Suite (`FRC-34`, `FRC-734`, `FRC-3455`, `FRC-2634`, `FRC-4634`)**: Ships precompiled `*.circuits.json` descriptors (`FRC34_CIRCUITS`, `FRC734_CIRCUITS`, `FRC3455_CIRCUITS`, `FRC2634_CIRCUITS`, `FRC4634_CIRCUITS`, `getStandardFrcCircuit`) and `--storage slots` compiled `contracts/*.solid` artifacts (emitting `fort:rcpt:v3:` events) alongside `proveForlicaCircuit`, `ShieldedMapTree`, and full calldata encoders (`encodeFrc4634Init` accepts `fort1...` Bech32m addresses directly).
- **WebAuthn PRF Self-Custodial Wallet (`WebAuthnPrfWallet`)**: Derives hardware-backed post-quantum signing (`ML-DSA-65`), shielded viewing (`ML-KEM-768`), and Protocol V8/V9 KoalaBear spend keys / contract tags deterministically from a Passkey's W3C WebAuthn `prf` extension output.
- **Pinned-Roster Finality & Local Note-Tree Verification**: Client-side ML-DSA-65 quorum verification (`verifyFinalityCertificate`, `finalityRejection`, `verifyReceiptDetailed`, `computeLocalNoteMerklePath`) against `FORTITUDE_TESTNET_ROSTER` with historical `/finality/at/:height` fallback, `fort:rcpt:v3:` eventful receipts, and BigInt-safe `u128` RPC JSON parsing.
- **Draft Mainnet Economics & Storage Helpers**: `quoteResourceFee` (`FIP-100`), `treasuryVesting` / `grexieSaleRemainingAfter` (`FIP-101`), and `deriveFip107Window` (`FIP-107`).
- **Rate-Limited RPC & 2-Step GitHub Gist Faucet Client (`FortitudeRpcClient`)**: Ready for `https://rpc.testnet-maranaia.fortitude.grexie.com` (Chain ID `4314`, Protocol V13 (Maranaia Testnet)), with `requestFaucetCode` + `requestFaucet` helpers and short automatic backoff retries on transient HTTP `503` quorum-readiness responses.

## Quick Start

```ts
import {
  FortitudeRpcClient,
  WebAuthnPrfWallet,
  encodeShieldedAddressV2,
  initFortZk,
} from "libfortitude";

// 1. Initialize Plonky3 KoalaBear + Poseidon2 PQ FRI ZK-STARK prover and unlock/create a self-custodial wallet
await initFortZk();
const reg = await WebAuthnPrfWallet.createWithPasskey({ userName: "alice" });
const wallet = reg.wallet ?? await WebAuthnPrfWallet.unlockWithPasskey({
  credentialIdBase64Url: reg.credentialIdBase64Url,
});

// 2. Connect to Fortitude v0.5.4 Testnet (Chain 4314, Protocol V13 (Maranaia Testnet))
const rpc = new FortitudeRpcClient("https://rpc.testnet-maranaia.fortitude.grexie.com");
const payAddr = wallet.shieldedPaymentAddress; // canonical KoalaBear ShieldedPaymentAddress
const forts2 = encodeShieldedAddressV2(payAddr); // checksummed forts2:... address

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

## Draft mainnet treasury recipients

`mainnetTreasuryRecipient(role)` returns the verified public payment keys and display ID for
`grexie_treasury`, `ecosystem_grants`, `community_adoption` or `security_research`.
Note that the current `src/FIP-101-treasuries.json` draft pins contain legacy Goldilocks `spend_pk`
values pending Protocol V8 KoalaBear custody re-derivation; use
`encodeShieldedAddress(recipient, { allowLegacyGoldilocks: true })` only when inspecting legacy
draft records, and call `validateKoalaTreasuryRecipient(recipient)` to fail closed unless a
recipient carries a canonical Protocol V8 KoalaBear `spend_pk`. The short display ID cannot receive
shielded payments. The lookup does not select a network, authorize a release or change the testnet faucet.

Keep `src/FIP-101-treasuries.json` byte-identical to the core repository's
`specs/FIP-101-treasuries.json`. Review each role's address digest independently.

## Live Wallet

Use **[Honeypot Wallet](https://honeypot.grexie.com)** — the self-custodial multi-chain & Fortitude v0.5.4 shielded ZK-STARK wallet powered by `libfortitude`.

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
