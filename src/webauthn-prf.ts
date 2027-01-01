/**
 * Reference Implementation: WebAuthn PRF-Based Self-Custodial Post-Quantum Wallet for Fortitude (FORT).
 *
 * Uses the W3C WebAuthn `prf` extension to evaluate a hardware-bound HMAC/HKDF secret inside the
 * user's Passkey authenticator (Apple Face ID / Touch ID, YubiKey, Android Biometrics) without
 * ever storing a seed phrase in localStorage or exposing private keys to any server.
 *
 * The 32-byte PRF output is deterministically expanded via domain-separated FIPS 202 SHAKE256 into:
 *   1. ML-DSA-65 signing keypair (`fort1...` public address & transaction signer)
 *   2. ML-KEM-1024 viewing keypair (shielded note decryption)
 *   3. 32-byte shielded `spendKey` & `spendPk` (nullifiers & anonymous contract `caller-tag`s)
 */

import {
  bytesToHex,
  concatBytes,
  decodeFortAddress,
  deriveShieldedDisplayId,
  FortKemKeypair,
  FortKeypair,
  KEM_ALG_ML_KEM_1024,
  mlDsa65FromSeed,
  mlKem1024FromSeed,
  shake256Xof,
  signPublicTx,
  TxBody,
  TxEnvelope,
  u32le,
  zeroizeKemKeypair,
  zeroizeKeypair,
} from "./crypto.js";
import { isFortZkReady, resetFortZk, zkCallerTag, zkDeriveSpendPk } from "./shielded.js";
import { DerivedTag40, deriveTag40, encodeTag40Base36 } from "./tag40.js";

/** Frozen v1 WebAuthn PRF derivation identifier matching FIP-4337 + FIP-118 (`[P1-08]`). */
export const WEBAUTHN_PRF_DERIVATION_VERSION = "v1" as const;

const te = new TextEncoder();
const PRF_SALT_DOMAIN = te.encode("fortitude:webauthn:prf:v1");
const DERIV_IDENTITY_DOMAIN = te.encode("fort:wallet:mldsa65:v1:");
const DERIV_VIEWING_DOMAIN = te.encode("fort:wallet:mlkem1024:v1:");
const DERIV_SPEND_DOMAIN = te.encode("fort:wallet:spend:v1:");

export interface ShieldedPaymentAddress {
  /** FIP-118 KEM algorithm ID (`0x02` = ML-KEM-1024 for `forts3:`; `0x01` = legacy ML-KEM-768). */
  kem_alg?: number;
  /**
   * Non-payable visual identifier (`SHA3-256("fort:addr:v1:" || 0x02 || spend_pk || viewing_ek)`).
   * Has NO ML-DSA-65 private key — never send funds to `display_id` (`SDK-008`).
   */
  display_id: string;
  spend_pk: number[];
  viewing_ek: number[];
}

/**
 * Canonical Rust `fort-crypto` / `fort-node` JSON wire representation of `ShieldedPaymentAddress`,
 * where `spend_pk` and `viewing_ek` may be `"0x..."` hex strings, `Uint8Array`s, or `number[]` (`SDK-004`).
 */
export interface ShieldedPaymentAddressWire {
  kem_alg?: number | "MlKem1024" | "MlKem768";
  display_id?: string;
  spend_pk: number[] | Uint8Array | string;
  viewing_ek: number[] | Uint8Array | string;
}

export interface PasskeyRegistrationResult {
  credentialIdBase64Url: string;
  prfSupported: boolean;
  wallet?: WebAuthnPrfWallet;
}

function toBase64Url(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64Url(str: string): Uint8Array {
  const pad = str.length % 4 === 0 ? "" : "=".repeat(4 - (str.length % 4));
  const b64 = str.replace(/-/g, "+").replace(/_/g, "/") + pad;
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/**
 * Self-custodial Fortitude wallet derived deterministically from a 32-byte WebAuthn PRF secret
 * (or a 32-byte master seed for headless CLI/testing/fallback environments).
 */
export class WebAuthnPrfWallet {
  public readonly derivationVersion = WEBAUTHN_PRF_DERIVATION_VERSION;
  public readonly accountIndex: number;
  readonly #identity: FortKeypair;
  readonly #viewing: FortKemKeypair;
  readonly #spendKey: Uint8Array;
  public readonly credentialId?: string;
  #isZeroized = false;

  private constructor(
    accountIndex: number,
    identity: FortKeypair,
    viewing: FortKemKeypair,
    spendKey: Uint8Array,
    credentialId?: string
  ) {
    this.accountIndex = accountIndex;
    this.#identity = identity;
    this.#viewing = viewing;
    this.#spendKey = spendKey;
    this.credentialId = credentialId;
  }

  /** ML-DSA-65 identity keypair; throws once `zeroize()` has been called (`SDK-009`). */
  get identity(): FortKeypair {
    this.assertNotZeroized();
    return this.#identity;
  }

  /** ML-KEM-1024 shielded viewing keypair; throws once `zeroize()` has been called (`SDK-009`). */
  get viewing(): FortKemKeypair {
    this.assertNotZeroized();
    return this.#viewing;
  }

  /** 32-byte shielded spend key; throws once `zeroize()` has been called (`SDK-009`). */
  get spendKey(): Uint8Array {
    this.assertNotZeroized();
    return this.#spendKey;
  }

  /** Redacted public JSON serialization so `JSON.stringify(wallet)` never exposes private keys (`SDK-009`). */
  toJSON(): {
    derivationVersion: typeof WEBAUTHN_PRF_DERIVATION_VERSION;
    accountIndex: number;
    address: string | null;
    credentialId?: string;
    zeroized: boolean;
  } {
    return {
      derivationVersion: this.derivationVersion,
      accountIndex: this.accountIndex,
      address: this.#isZeroized ? null : this.#identity.address,
      ...(this.credentialId !== undefined ? { credentialId: this.credentialId } : {}),
      zeroized: this.#isZeroized,
    };
  }

  /** Derives a complete post-quantum Fortitude wallet from an exact 32-byte non-zero master/PRF secret. */
  static fromMasterSecret(
    prfSecret32: Uint8Array,
    accountIndex = 0,
    credentialId?: string
  ): WebAuthnPrfWallet {
    if (!Number.isInteger(accountIndex) || accountIndex < 0 || accountIndex > 0xffffffff) {
      throw new RangeError("accountIndex must be an integer in 0..=0xffffffff");
    }
    if (!(prfSecret32 instanceof Uint8Array) || prfSecret32.length !== 32) {
      throw new Error("master/PRF secret must be exactly 32 bytes");
    }
    if (prfSecret32.every((b) => b === 0)) {
      throw new Error("master/PRF secret must not be all-zero");
    }
    const idx = u32le(accountIndex);
    const idInput = concatBytes(DERIV_IDENTITY_DOMAIN, prfSecret32, idx);
    const viewInput = concatBytes(DERIV_VIEWING_DOMAIN, prfSecret32, idx);
    const spendInput = concatBytes(DERIV_SPEND_DOMAIN, prfSecret32, idx);
    let idSeed: Uint8Array | null = null;
    let viewSeed: Uint8Array | null = null;
    try {
      idSeed = shake256Xof(idInput, 32);
      viewSeed = shake256Xof(viewInput, 64);
      const spendKey = shake256Xof(spendInput, 32);

      const identity = mlDsa65FromSeed(idSeed);
      const viewing = mlKem1024FromSeed(viewSeed);
      return new WebAuthnPrfWallet(accountIndex, identity, viewing, spendKey, credentialId);
    } finally {
      idInput.fill(0);
      viewInput.fill(0);
      spendInput.fill(0);
      if (idSeed) idSeed.fill(0);
      if (viewSeed) viewSeed.fill(0);
    }
  }

  /** Generates a random ephemeral wallet (for local testing or browsers without WebAuthn PRF). */
  static generateRandom(accountIndex = 0): WebAuthnPrfWallet {
    const seed = new Uint8Array(32);
    globalThis.crypto.getRandomValues(seed);
    try {
      return WebAuthnPrfWallet.fromMasterSecret(seed, accountIndex);
    } finally {
      seed.fill(0);
    }
  }

  /** Checks whether the current browser exposes WebAuthn (`navigator.credentials`). */
  static isWebAuthnAvailable(): boolean {
    return (
      typeof globalThis !== "undefined" &&
      typeof (globalThis as any).navigator?.credentials?.create === "function" &&
      typeof (globalThis as any).PublicKeyCredential !== "undefined"
    );
  }

  /**
   * Registers a new Passkey credential with WebAuthn `prf` enabled.
   * On authenticators that return `prf.results.first` at registration time, immediately returns
   * the unlocked `WebAuthnPrfWallet`; otherwise follow up with `unlockWithPasskey(credentialId)`.
   */
  static async createWithPasskey(options: {
    rpId?: string;
    rpName?: string;
    userName?: string;
    accountIndex?: number;
  } = {}): Promise<PasskeyRegistrationResult> {
    if (!WebAuthnPrfWallet.isWebAuthnAvailable()) {
      throw new Error("WebAuthn is unavailable in this environment");
    }
    const rpId = options.rpId ?? (globalThis as any).location?.hostname ?? "localhost";
    const rpName = options.rpName ?? "Fortitude Wallet";
    const userName = options.userName ?? "fortitude-user";
    const challenge = new Uint8Array(32);
    const userId = new Uint8Array(32);
    globalThis.crypto.getRandomValues(challenge);
    globalThis.crypto.getRandomValues(userId);

    const cred = (await (globalThis as any).navigator.credentials.create({
      publicKey: {
        rp: { id: rpId, name: rpName },
        user: { id: userId, name: userName, displayName: userName },
        challenge,
        pubKeyCredParams: [
          { type: "public-key", alg: -7 },
          { type: "public-key", alg: -257 },
        ],
        authenticatorSelection: {
          residentKey: "required",
          userVerification: "required",
        },
        timeout: 60_000,
        extensions: {
          prf: {
            eval: { first: PRF_SALT_DOMAIN },
          },
        },
      },
    })) as any;

    if (!cred) throw new Error("Passkey registration cancelled");
    const credId = toBase64Url(new Uint8Array(cred.rawId));
    const ext = cred.getClientExtensionResults?.() ?? {};
    const prfSupported = Boolean(ext.prf?.enabled || ext.prf?.results?.first);
    let wallet: WebAuthnPrfWallet | undefined;
    if (ext.prf?.results?.first) {
      const prfBytes = new Uint8Array(ext.prf.results.first);
      try {
        wallet = WebAuthnPrfWallet.fromMasterSecret(
          prfBytes,
          options.accountIndex ?? 0,
          credId
        );
      } finally {
        prfBytes.fill(0);
      }
    }
    return { credentialIdBase64Url: credId, prfSupported, wallet };
  }

  /**
   * Unlocks a self-custodial Fortitude wallet by evaluating the hardware Passkey's WebAuthn `prf`
   * extension over Fortitude's domain salt.
   */
  static async unlockWithPasskey(options: {
    credentialIdBase64Url?: string;
    rpId?: string;
    accountIndex?: number;
  } = {}): Promise<WebAuthnPrfWallet> {
    if (!WebAuthnPrfWallet.isWebAuthnAvailable()) {
      throw new Error("WebAuthn is unavailable in this environment");
    }
    const rpId = options.rpId ?? (globalThis as any).location?.hostname ?? "localhost";
    const challenge = new Uint8Array(32);
    globalThis.crypto.getRandomValues(challenge);

    const allowCredentials = options.credentialIdBase64Url
      ? [{ type: "public-key", id: fromBase64Url(options.credentialIdBase64Url) }]
      : undefined;

    const assertion = (await (globalThis as any).navigator.credentials.get({
      publicKey: {
        rpId,
        challenge,
        allowCredentials,
        userVerification: "required",
        timeout: 60_000,
        extensions: {
          prf: {
            eval: { first: PRF_SALT_DOMAIN },
          },
        },
      },
    })) as any;

    if (!assertion) throw new Error("Passkey authentication cancelled");
    const ext = assertion.getClientExtensionResults?.() ?? {};
    const prfFirst = ext.prf?.results?.first;
    if (!prfFirst) {
      throw new Error(
        "Authenticator did not return WebAuthn PRF output (use a PRF-capable passkey or fallback dev seed)"
      );
    }
    const credId = toBase64Url(new Uint8Array(assertion.rawId));
    const prfBytes = new Uint8Array(prfFirst);
    try {
      return WebAuthnPrfWallet.fromMasterSecret(
        prfBytes,
        options.accountIndex ?? 0,
        credId
      );
    } finally {
      prfBytes.fill(0);
    }
  }

  /** Throws if `zeroize()` has already been called on this wallet (`[LIB-M02]`). */
  assertNotZeroized(): void {
    if (this.#isZeroized) {
      throw new Error("WebAuthnPrfWallet has been zeroized; unlock again before signing or key access");
    }
  }

  /** Returns true once `zeroize()` has wiped this wallet's secret material. */
  get zeroized(): boolean {
    return this.#isZeroized;
  }

  get address(): string {
    this.assertNotZeroized();
    return this.identity.address;
  }

  get addressHex(): string {
    this.assertNotZeroized();
    return bytesToHex(this.identity.addressBytes);
  }

  /**
   * Canonical Protocol V8 KoalaBear + Poseidon2 32-byte spend public key (`[LIB-C03]`).
   * Requires `await initFortZk()` before access.
   */
  get spendPk(): Uint8Array {
    this.assertNotZeroized();
    if (!isFortZkReady()) {
      throw new Error(
        "fort-zk Wasm module not initialized; await initFortZk() before deriving KoalaBear spendPk"
      );
    }
    return zkDeriveSpendPk(this.spendKey);
  }

  /**
   * Shareable Protocol V8 KoalaBear `ShieldedPaymentAddress` JSON (safe to share for receiving
   * unlinkable shielded FORT; matches `getWalletShieldedAddress(wallet)`).
   * Requires `await initFortZk()` before access (`[LIB-C03]`).
   */
  get shieldedPaymentAddress(): ShieldedPaymentAddress {
    this.assertNotZeroized();
    if (!isFortZkReady()) {
      throw new Error(
        "fort-zk Wasm module not initialized; await initFortZk() before reading wallet.shieldedPaymentAddress"
      );
    }
    const spk = zkDeriveSpendPk(this.#spendKey);
    const ek = this.#viewing.encapsulationKey;
    return {
      kem_alg: KEM_ALG_ML_KEM_1024,
      display_id: deriveShieldedDisplayId(spk, ek, KEM_ALG_ML_KEM_1024),
      spend_pk: Array.from(spk),
      viewing_ek: Array.from(ek),
    };
  }

  /**
   * Derives a STARK-provable Protocol V8 KoalaBear Poseidon2 anonymous 32-byte `caller-tag` /
   * `owner_tag` for a contract (never leaks `fort1...`; matches `getWalletShieldedContractTag()`).
   * Requires `await initFortZk()` before access (`[LIB-C03]`).
   */
  deriveContractTag(contractAddress: string, ephemeralSalt?: Uint8Array): Uint8Array {
    this.assertNotZeroized();
    if (!isFortZkReady()) {
      throw new Error(
        "fort-zk Wasm module not initialized; await initFortZk() before calling wallet.deriveContractTag()"
      );
    }
    return zkCallerTag(this.#spendKey, decodeFortAddress(contractAddress), ephemeralSalt ?? null);
  }

  /**
   * Derives the canonical `v0.9.4` 40-byte contract-and-chain-bound `tag40` (`{ raw, bytes, base36 }`,
   * `ft1...` Base36) for `(contractAddress, chainId, ephemeralSalt?)`.
   * Requires `await initFortZk()` before access.
   */
  deriveContractTag40(
    contractAddress: string,
    chainId: bigint | number,
    ephemeralSalt?: Uint8Array
  ): DerivedTag40 {
    const raw = this.deriveContractTag(contractAddress, ephemeralSalt);
    const bytes = deriveTag40(raw, chainId, contractAddress);
    return {
      raw,
      bytes,
      base36: encodeTag40Base36(bytes),
    };
  }

  /**
   * Alias for `deriveContractTag40(contractAddress, chainId, ephemeralSalt?)`, returning
   * `{ raw, bytes, base36 }` (`ft1...` Base36) bound to `(chainId, contractAddress)`.
   */
  deriveCallerTag40(
    contractAddress: string,
    chainId: bigint | number,
    ephemeralSalt?: Uint8Array
  ): DerivedTag40 {
    return this.deriveContractTag40(contractAddress, chainId, ephemeralSalt);
  }

  /** Signs a transparent `TxBody` using the wallet's ML-DSA-65 identity key. */
  signPublicTx(body: TxBody): TxEnvelope {
    this.assertNotZeroized();
    return signPublicTx(body, this.#identity);
  }

  /**
   * Best-effort in-place zeroization of active secret `Uint8Array` buffers (`[P1-08]`, `[LIB-M02]`, `SDK-009`).
   * Subsequent signing or key-access operations (including `wallet.spendKey`, `wallet.identity`,
   * and `wallet.viewing`) throw immediately.
   * Pass `{ wipeZkMemory: true }` on full wallet lock to also zero and reset the `fort_zk.wasm`
   * linear memory heap (`resetFortZk()`).
   * Note: JavaScript runtimes and garbage collectors cannot guarantee immediate erasure of
   * transient copies outside typed arrays; treat this as defense-in-depth on wallet lock.
   */
  zeroize(options?: { wipeZkMemory?: boolean }): void {
    this.#isZeroized = true;
    zeroizeKeypair(this.#identity);
    zeroizeKemKeypair(this.#viewing);
    this.#spendKey.fill(0);
    if (options?.wipeZkMemory) {
      resetFortZk();
    }
  }
}
