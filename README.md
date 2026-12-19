# libfortitude

Open-source, MIT-licensed TypeScript RPC client, NIST post-quantum signer (`ML-DSA-65`, `ML-KEM-768`, `SHA3-256`, Bech32m `fort1...`), **FIR1** private token ABI, and **WebAuthn PRF self-custodial wallet** reference implementation for [Fortitude (`FORT`)](https://fortitude.grexie.com).

## Features

- **WebAuthn PRF Self-Custodial Wallet (`WebAuthnPrfWallet`)**: Derives hardware-backed post-quantum signing (`ML-DSA-65`), shielded viewing (`ML-KEM-768`), and spend keys deterministically from a Passkey's W3C WebAuthn `prf` extension output—no seed phrases in `localStorage`.
- **NIST Post-Quantum Cryptography**: Pure TypeScript FIPS 204 `ML-DSA-65`, FIPS 203 `ML-KEM-768`, FIPS 202 `SHA3-256`/`SHAKE256`, and Bech32m `fort1...` encoding.
- **FIR1 Token ABI**: Binary encoders/decoders for Fortitude Implementation Reference 1 (`transfer`, `approve`, `allowance`, `transfer_from`, `faucet_drip`, storage queries).
- **Rate-Limited RPC & Testnet Faucet Client (`FortitudeRpcClient`)**: Ready for `https://rpc-testnet-v0.1.2.fortitude.grexie.com`.

## Quick Start

```ts
import { FortitudeRpcClient, WebAuthnPrfWallet } from "libfortitude";

// 1. Create or unlock a self-custodial WebAuthn PRF wallet in the browser
const reg = await WebAuthnPrfWallet.createWithPasskey({ userName: "alice" });
const wallet = reg.wallet ?? await WebAuthnPrfWallet.unlockWithPasskey({
  credentialIdBase64Url: reg.credentialIdBase64Url,
});

// 2. Connect to Fortitude v0.1.2 Testnet RPC & request FORT from the faucet
const rpc = new FortitudeRpcClient("https://rpc-testnet-v0.1.2.fortitude.grexie.com");
await rpc.requestFaucet({ asset: "FORT", address: wallet.address });
console.log(await rpc.getAccount(wallet.address));
```

## Live Demo

Try the MetaMask-style WebAuthn PRF Testnet Wallet built on `libfortitude` at **[demo.fortitude.grexie.com](https://demo.fortitude.grexie.com)**.

## License

MIT © 2026 Grexie
