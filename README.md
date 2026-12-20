# libfortitude

Open-source, MIT-licensed TypeScript RPC client, NIST post-quantum signer (`ML-DSA-65`, `ML-KEM-768`, `SHA3-256`, Bech32m `fort1...` / `forts1:...`), Winterfell FRI ZK-STARK browser/Node prover (`fort_zk.wasm`), **FRC-20 / FIP-4** ABI, and **WebAuthn PRF self-custodial wallet** reference implementation for [Fortitude (`FORT`)](https://fortitude.grexie.com).

## Features

- **Protocol V5 Shielded-Only Transactions (`fort_zk.wasm`)**: Client-side Winterfell PQ FRI ZK-STARK proving for private native `FORT` transfers (`forts1:...`) and anonymous `FRC-20` contract calls (`tag32`). Non-anonymous public transactions are disabled at the network level.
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

// 2. Connect to Fortitude v0.4.0 Testnet (Chain 4080) & request shielded FORT notes
const rpc = new FortitudeRpcClient("https://rpc-testnet-v0.1.2.fortitude.grexie.com");
await rpc.requestFaucet({
  asset: "FORT_SHIELDED",
  shielded_address: getWalletShieldedAddress(wallet),
});
```

## Live Wallet

Use **[Honeypot Wallet](https://honeypot.grexie.com)** — the production self-custodial multi-chain & Fortitude v0.4.0 shielded ZK-STARK wallet powered by `libfortitude`.

## License

MIT © 2026 Grexie
