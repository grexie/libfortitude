import {
  bytesToHex,
  decodeU128Le,
  decodeU256Le,
  hexToBytes,
  stringifyJsonWithBigInt,
  TxEnvelope,
} from "./crypto.js";
import { ShieldedNoteRecord, NoteMerklePath, ShieldedTxEnvelope } from "./shielded.js";
import { decodeFip4String } from "./abi.js";
import {
  encodeFrc20BalanceOf,
  encodeFrc20Decimals,
  encodeFrc20IconUrl,
  encodeFrc20Name,
  encodeFrc20Symbol,
  encodeFrc20TotalSupply,
  frc20BalanceStorageKeyHex,
  Frc20Metadata,
  frc20MetaStorageKeyHex,
} from "./frc20.js";
import { ShieldedPaymentAddress } from "./webauthn-prf.js";

export const DEFAULT_TESTNET_RPC_URL = "https://rpc-testnet-v0.1.2.fortitude.grexie.com";

export interface NodeStatus {
  chain_id: number;
  height: number;
  slot_ms: number;
  mempool_len: number;
  validator: string;
  state_root: string;
  accounts_root: string;
  note_root: string;
  nullifier_root: string;
}

export interface AccountState {
  nonce: number;
  balance: number | string;
  code_hash: number[] | null;
  storage_root: number[];
}

export interface TxReceipt {
  tx_hash: number[];
  block_height: number;
  tx_index: number;
  success: boolean;
  status: string;
  fuel_consumed: number;
  gas_paid: number;
  base_fee_burned: number;
  priority_tip: number;
  deployed_contract: string | null;
  output: number[];
}

export interface FaucetInfo {
  enabled: boolean;
  network?: string;
  chain_id?: number;
  faucet_address?: string;
  fort_drip_amount?: string;
  frc20_contract?: string | null;
  fir1_contract?: string | null;
  cooldown_seconds?: number;
}

export interface FaucetDripResponse {
  ok: boolean;
  asset: string;
  amount: string;
  tx_hash?: string | null;
  note_leaf_index?: number | null;
  fir1_contract?: string | null;
  message: string;
}

export interface BlockEvent {
  event: "head" | "block";
  chain_id: number;
  height: number;
  state_root: string;
  accounts_root: string;
  note_root: string;
  nullifier_root: string;
  tx_count: number;
}

export class FortitudeRpcClient {
  public readonly rpcUrl: string;
  private readonly apiKey?: string;

  constructor(rpcUrl = DEFAULT_TESTNET_RPC_URL, options: { apiKey?: string } = {}) {
    this.rpcUrl = rpcUrl.replace(/\/+$/, "");
    this.apiKey = options.apiKey;
  }

  private headers(json = false): Record<string, string> {
    const h: Record<string, string> = {};
    if (json) h["content-type"] = "application/json";
    if (this.apiKey) h["x-api-key"] = this.apiKey;
    return h;
  }

  private async get<T>(path: string): Promise<T> {
    const res = await fetch(`${this.rpcUrl}${path}`, { headers: this.headers() });
    const data = await res.json();
    if (!res.ok) {
      throw new Error((data as any)?.error || `HTTP ${res.status} on ${path}`);
    }
    return data as T;
  }

  private async post<T>(path: string, body: unknown): Promise<T> {
    const res = await fetch(`${this.rpcUrl}${path}`, {
      method: "POST",
      headers: this.headers(true),
      body: stringifyJsonWithBigInt(body),
    });
    const data = await res.json();
    if (!res.ok) {
      throw new Error((data as any)?.error || `HTTP ${res.status} on ${path}`);
    }
    return data as T;
  }

  getHealth(): Promise<{ ok: boolean; service: string; version?: string }> {
    return this.get("/healthz");
  }

  getStatus(): Promise<NodeStatus> {
    return this.get("/status");
  }

  async getAccount(address: string): Promise<AccountState> {
    const path = `/account/${encodeURIComponent(address)}`;
    const res = await fetch(`${this.rpcUrl}${path}`, { headers: this.headers() });
    const text = await res.text();
    // Quote large u128 `balance` integers before JSON.parse so 18-decimal FORT balances never lose precision!
    const safeText = text.replace(/"balance"\s*:\s*(\d+)/g, '"balance":"$1"');
    const data = JSON.parse(safeText);
    if (!res.ok) {
      throw new Error((data as any)?.error || `HTTP ${res.status} on ${path}`);
    }
    return data as AccountState;
  }

  getBlock(height: number, opts: { witnesses?: boolean } = {}): Promise<any> {
    const qs = opts.witnesses === false ? "?witnesses=false" : "";
    return this.get(`/block/${height}${qs}`);
  }

  getBlockHeader(height: number): Promise<any> {
    return this.get(`/block-header/${height}`);
  }

  getReceipt(txHashHex: string): Promise<TxReceipt> {
    return this.get(`/receipt/${txHashHex.replace(/^0x/, "")}`);
  }

  getTxStatus(txHashHex: string): Promise<{ status: "finalized" | "included" | "failed" | "pending" | "unknown"; receipt?: TxReceipt }> {
    return this.get(`/tx-status/${txHashHex.replace(/^0x/, "")}`);
  }

  /** Polls until a submitted transaction has an included/finalized/failed receipt (`[P1-06]`). */
  async waitForReceipt(txHashHex: string, timeoutMs = 15_000, pollMs = 500): Promise<TxReceipt> {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      try {
        return await this.getReceipt(txHashHex);
      } catch {
        await new Promise((r) => setTimeout(r, pollMs));
      }
    }
    throw new Error(`Timed out waiting for receipt of tx ${txHashHex}`);
  }

  /** Executes a deterministic read-only view call via `POST /call` (`[P1-07]`). */
  async callContract(
    contractAddress: string,
    calldata: Uint8Array,
    callerTagHex?: string
  ): Promise<Uint8Array> {
    const res = await this.post<{ output_hex: string }>("/call", {
      to: contractAddress,
      data_hex: bytesToHex(calldata),
      caller_tag_hex: callerTagHex,
    });
    return hexToBytes(res.output_hex);
  }

  async getStorage(contractAddress: string, keyHex: string): Promise<Uint8Array | null> {
    const res = await this.get<{ value_hex: string | null }>(
      `/storage/${encodeURIComponent(contractAddress)}/${keyHex.replace(/^0x/, "")}`
    );
    return res.value_hex ? hexToBytes(res.value_hex) : null;
  }

  /**
   * Reads a holder's FRC-20 balance via deterministic read-only `balanceOf(tag32)` call first
   * (guaranteed identical across Forlica & Rust contracts — `[P1-07]`), falling back to canonical
   * `b:<tag32>` storage lookup ONLY if `/call` fails. Throws explicitly if both paths fail or
   * return an unrecognized byte width so unavailable/unsupported contracts are never masked as `0n`.
   */
  async getFrc20Balance(contractAddress: string, ownerTag: Uint8Array | string): Promise<bigint> {
    let callErr: unknown = null;
    try {
      const out = await this.callContract(contractAddress, encodeFrc20BalanceOf(ownerTag));
      if (out.length === 32) return decodeU256Le(out);
      if (out.length === 16) return decodeU128Le(out);
      callErr = new Error(`unsupported FRC-20 balanceOf return length: ${out.length}`);
    } catch (e) {
      callErr = e;
    }
    const keyHex = frc20BalanceStorageKeyHex(ownerTag);
    const val = await this.getStorage(contractAddress, keyHex);
    if (val === null) {
      const nameVal = await this.getStorage(contractAddress, frc20MetaStorageKeyHex("m:name"));
      if (nameVal !== null) return 0n;
      throw new Error(
        `FRC-20 balance unavailable for ${contractAddress}: ${callErr instanceof Error ? callErr.message : String(callErr)}`
      );
    }
    if (val.length === 32) return decodeU256Le(val);
    if (val.length === 16) return decodeU128Le(val);
    throw new Error(`unsupported FRC-20 storage balance width: ${val.length}`);
  }

  /**
   * Reads canonical FRC-20 metadata via deterministic read-only `POST /call` getters first
   * (works identically on Forlica & Rust contracts — `[P1-07]`), falling back to canonical `m:*` keys.
   */
  async getFrc20Metadata(contractAddress: string): Promise<Frc20Metadata> {
    try {
      const [nameB, symB, decB, iconB, supB] = await Promise.all([
        this.callContract(contractAddress, encodeFrc20Name()),
        this.callContract(contractAddress, encodeFrc20Symbol()),
        this.callContract(contractAddress, encodeFrc20Decimals()),
        this.callContract(contractAddress, encodeFrc20IconUrl()),
        this.callContract(contractAddress, encodeFrc20TotalSupply()),
      ]);
      return {
        name: decodeFip4String(nameB).value,
        symbol: decodeFip4String(symB).value,
        decimals: decB.length > 0 ? decB[0] : 18,
        iconUrl: decodeFip4String(iconB).value,
        totalSupply:
          supB.length === 32 ? decodeU256Le(supB) : supB.length === 16 ? decodeU128Le(supB) : 0n,
      };
    } catch {
      const td = new TextDecoder();
      const [nameB, symB, decB, iconB, supB] = await Promise.all([
        this.getStorage(contractAddress, frc20MetaStorageKeyHex("m:name")),
        this.getStorage(contractAddress, frc20MetaStorageKeyHex("m:sym")),
        this.getStorage(contractAddress, frc20MetaStorageKeyHex("m:dec")),
        this.getStorage(contractAddress, frc20MetaStorageKeyHex("m:icon")),
        this.getStorage(contractAddress, frc20MetaStorageKeyHex("m:supply")),
      ]);
      return {
        name: nameB ? td.decode(nameB) : "",
        symbol: symB ? td.decode(symB) : "",
        decimals: decB && decB.length > 0 ? decB[0] : 18,
        iconUrl: iconB ? td.decode(iconB) : "",
        totalSupply:
          supB && supB.length === 32
            ? decodeU256Le(supB)
            : supB && supB.length === 16
            ? decodeU128Le(supB)
            : 0n,
      };
    }
  }

  /** @deprecated Use `getFrc20Balance`. */
  getFir1Balance(contractAddress: string, ownerTag: Uint8Array | string): Promise<bigint> {
    return this.getFrc20Balance(contractAddress, ownerTag);
  }

  listNotes(opts: { from?: number; limit?: number; compact?: boolean } = {}): Promise<ShieldedNoteRecord[]> {
    const from = opts.from ?? 0;
    const limit = opts.limit ?? 100;
    const compact = opts.compact ? "&compact=1" : "";
    return this.get(`/notes?from=${from}&limit=${limit}${compact}`);
  }

  getNoteMerklePath(leafIndex: number): Promise<{ note_root: string; path: NoteMerklePath }> {
    return this.get(`/note-path/${leafIndex}`);
  }

  isNullifierSpent(nullifierHex: string): Promise<{ nullifier: string; spent: boolean }> {
    return this.get(`/nullifier/${encodeURIComponent(nullifierHex.replace(/^0x/, ""))}`);
  }

  getFinalityCertificate(height?: number): Promise<any> {
    return height === undefined ? this.get("/finality/latest") : this.get(`/finality/${height}`);
  }

  submitTx(
    envelope: TxEnvelope | ShieldedTxEnvelope
  ): Promise<{ tx_hash: string; relayed?: boolean }> {
    return this.post("/tx", envelope);
  }

  getFaucetInfo(): Promise<FaucetInfo> {
    return this.get("/faucet/info");
  }

  requestFaucet(req: {
    asset?: "FORT" | "FORT_SHIELDED" | "FRC20" | "FIR1";
    address?: string;
    owner_tag_hex?: string;
    shielded_address?: ShieldedPaymentAddress;
  }): Promise<FaucetDripResponse> {
    return this.post("/faucet", req);
  }

  /** Returns the WebSocket URL on the exact same path as the HTTP RPC endpoint. */
  get wsUrl(): string {
    if (this.rpcUrl.startsWith("https://")) {
      return "wss://" + this.rpcUrl.slice("https://".length);
    }
    if (this.rpcUrl.startsWith("http://")) {
      return "ws://" + this.rpcUrl.slice("http://".length);
    }
    return this.rpcUrl;
  }

  /**
   * Subscribes to real-time `head` and `block` events over WebSocket on the same path
   * as the HTTP RPC endpoint, with automatic reconnect. Returns an `unsubscribe()` callback.
   */
  subscribeBlocks(
    onEvent: (ev: BlockEvent) => void,
    options: {
      onStateChange?: (state: "connecting" | "open" | "closed") => void;
      reconnect?: boolean;
      reconnectDelayMs?: number;
    } = {}
  ): () => void {
    const WsCtor = (globalThis as any).WebSocket;
    if (typeof WsCtor !== "function") {
      throw new Error("WebSocket is not available in this runtime");
    }
    const autoReconnect = options.reconnect !== false;
    let delay = Math.max(500, options.reconnectDelayMs ?? 1500);
    let stopped = false;
    let ws: any = null;
    let timer: any = null;

    const connect = () => {
      if (stopped) return;
      options.onStateChange?.("connecting");
      ws = new WsCtor(this.wsUrl);
      ws.onopen = () => {
        delay = Math.max(500, options.reconnectDelayMs ?? 1500);
        options.onStateChange?.("open");
      };
      ws.onmessage = (msg: { data: unknown }) => {
        try {
          const ev = JSON.parse(String(msg.data)) as BlockEvent;
          if (ev && typeof ev.height === "number") {
            onEvent(ev);
          }
        } catch {
          // ignore malformed frames
        }
      };
      ws.onerror = () => {
        try {
          ws?.close();
        } catch {}
      };
      ws.onclose = () => {
        options.onStateChange?.("closed");
        if (!stopped && autoReconnect) {
          timer = setTimeout(connect, delay);
          delay = Math.min(delay * 2, 15000);
        }
      };
    };

    connect();
    return () => {
      stopped = true;
      if (timer) clearTimeout(timer);
      try {
        ws?.close();
      } catch {}
    };
  }
}
