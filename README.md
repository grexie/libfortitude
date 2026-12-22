# libfortitude

Open-source, MIT-licensed TypeScript RPC client, NIST post-quantum signer (`ML-DSA-65`, `ML-KEM-768`, `SHA3-256`, Bech32m `fort1...` / `forts1:...`), Winterfell FRI ZK-STARK browser/Node prover (`fort_zk.wasm`), **FRC-20 / FIP-4** ABI, and **WebAuthn PRF self-custodial wallet** reference implementation for [Fortitude (`FORT`)](https://fortitude.grexie.com).

## Features

- **Protocol V6 Shielded-Only Transactions (`fort_zk.wasm`)**: Client-side Winterfell PQ FRI ZK-STARK proving for private native `FORT` transfers (`forts1:...`) and anonymous `FRC-20` contract calls (`tag32`). Non-anonymous public transactions are disabled at the network level.
- **WebAuthn PRF Self-Custodial Wallet (`WebAuthnPrfWallet`)**: Derives hardware-backed post-quantum signing (`ML-DSA-65`), shielded viewing (`ML-KEM-768`), and spend keys deterministically from a Passkey's W3C WebAuthn `prf` extension output.
- **Pinned-Roster Finality Verification**: Client-side ML-DSA-65 quorum verification (`verifyFinalityCertificate`, `verifyReceiptDetailed`) against `FORTITUDE_TESTNET_ROSTER` with historical `/finality/at/:height` fallback.
- **Rate-Limited RPC & Testnet Faucet Client (`FortitudeRpcClient`)**: Ready for `https://rpc-testnet-v0.1.2.fortitude.grexie.com` (Chain ID `4080`).

## Quick Start

```ts
import {
  FortitudeRpcClient,
  WebAuthnPrfWallet,
  getWalletShieldedAddress,
  initFortZk,
} from "libfortitude";

// 1. Initialize Winterfell PQ FRI ZK-STARK prover and unlock/create a self-custodial wallet
await initFortZk();
const reg = await WebAuthnPrfWallet.createWithPasskey({ userName: "alice" });
const wallet = reg.wallet ?? await WebAuthnPrfWallet.unlockWithPasskey({
  credentialIdBase64Url: reg.credentialIdBase64Url,
});

// 2. Connect to Fortitude v0.4.6 Testnet (Chain 4080) & request shielded FORT notes
const rpc = new FortitudeRpcClient("https://rpc-testnet-v0.1.2.fortitude.grexie.com");
const target = {
  asset: "FORT_SHIELDED" as const,
  shielded_address: getWalletShieldedAddress(wallet),
};
const {code, claim_token} = await rpc.requestFaucetCode(target);
// Only the public code goes into the gist. Keep claim_token in memory.
const gist_url = window.prompt(
  "Create a public GitHub gist with one file (fortitude.txt or gistfile1.txt) containing " +
  code + " and paste the gist URL here within ten minutes."
);
if (gist_url) await rpc.requestFaucet({...target, claim_token, gist_url});
```

One verified GitHub account can claim up to **0.5 shielded FORT** and **10 tFRC20** per rolling 24 hours on Chain 4080. Each asset has its own clock. The writer keys the allowance to the numeric GitHub user ID and asset across all recipient addresses, tags and IPs. One submission uses the full allowance for that asset, even when the relay result is uncertain. Use a new public gist with only the code. The faucet can associate the requesting account with the destination. A timeout after submission can consume the allowance. Check the wallet before retrying.

## Draft mainnet treasury recipients

`mainnetTreasuryRecipient(role)` returns the verified public payment keys and display ID for
`grexie_treasury`, `ecosystem_grants`, `community_adoption` or `security_research`.
Use `encodeShieldedAddress(mainnetTreasuryRecipient("grexie_treasury"))` to get a complete
`forts1:` address. The short display ID cannot receive shielded payments. The lookup
does not select a network, authorize a release or change the testnet faucet.

Keep `src/FIP-101-treasuries.json` byte-identical to the core repository's
`specs/FIP-101-treasuries.json`. Review each role's address digest independently.

## Live Wallet

Use **[Honeypot Wallet](https://honeypot.grexie.com)** — the production self-custodial multi-chain & Fortitude v0.4.0 shielded ZK-STARK wallet powered by `libfortitude`.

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
Check its hash before deciding what to do. The client never retries a POST
or switches to another endpoint to avoid a limit.

### Draft economics tools

Use `calibrateResourceFees(usdMicrosPerFort, revision, validFrom, validUntil)` for offline FIP-100 scenarios. Pass the resulting integer table and a chain 4134 request to `quoteResourceFee`. Supply a trusted snapshot of the target's local fee and minimum for calls. The total includes the tip and must fit the user's maximum. The quote is inactive. V6 ignores this simulation and uses its original settlement rules.

A fixed rate in FORT grows more expensive in dollars if FORT appreciates. For a wallet spending limit, use the smaller of the user's FORT limit and `feeBudgetCap(budget, observedMicros)`. The first parameter is in ten-millionths of USD (5 for a transfer or 10 for a simple call in the provisional scenarios). The second is an independent, recent price estimate in microdollars per FORT. Stop if that estimate is unavailable or stale, or if the quote exceeds the limit. This protects the budget at the supplied price. It cannot update the network schedule or guarantee inclusion.

`grexieSaleRemainingAfter` checks a proposed delivery against reconciled Grexie inventory in base units. It neither reserves nor transfers funds. Only finalized releases from the initial tranche count. Account for sales and pending reservations once, in a serialized company ledger. See [FIP-101](https://fortitude.grexie.com/specs/FIP-101.md).
