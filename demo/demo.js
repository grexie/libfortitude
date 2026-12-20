import {
  bytesToHex,
  DEFAULT_CHAIN_ID,
  derivePublicCallerTag,
  encodeFrc20Transfer,
  FORT_DECIMALS,
  formatUnits,
  FortitudeRpcClient,
  parseUnits,
  resolveFrc20RecipientTag,
  WebAuthnPrfWallet,
} from "/libfortitude.browser.js?v=0.2.0-1";

let wallet = null;
let rpc = new FortitudeRpcClient("https://rpc-testnet-v0.1.2.fortitude.grexie.com");
let frc20Contract = null;
let frc20Meta = { name: "Fortitude Test Token", symbol: "tFRC20", decimals: 18, iconUrl: "" };
let currentNonce = 0;
let chainId = DEFAULT_CHAIN_ID;
let unsubBlocks = null;
let balanceRefreshInFlight = false;
const activity = [];

const $ = (id) => document.getElementById(id);

function shortAddr(addr) {
  return addr.length > 20 ? `${addr.slice(0, 12)}…${addr.slice(-6)}` : addr;
}

function logConsole(msg) {
  $("tx-console").textContent = typeof msg === "string" ? msg : JSON.stringify(msg, null, 2);
}

function addActivity(label, detail) {
  activity.unshift({ ts: new Date().toLocaleTimeString(), label, detail });
  const list = $("activity-list");
  list.innerHTML = "";
  for (const item of activity.slice(0, 20)) {
    const div = document.createElement("div");
    div.className = "activity-item";
    div.textContent = `[${item.ts}] ${item.label}\n${item.detail}`;
    list.appendChild(div);
  }
}

function connectBlockStream() {
  if (unsubBlocks) {
    unsubBlocks();
    unsubBlocks = null;
  }
  try {
    unsubBlocks = rpc.subscribeBlocks(
      (ev) => {
        chainId = ev.chain_id;
        $("net-dot").className = "dot online";
        $("net-label").textContent = `Block #${ev.height} · Chain ${ev.chain_id} · WS`;
        if (wallet) {
          refreshBalances(false);
        }
      },
      {
        onStateChange: (state) => {
          if (state === "closed") {
            $("net-dot").className = "dot offline";
          }
        },
      }
    );
  } catch {
    // fallback to HTTP polling on manual actions if WebSocket unavailable
  }
}

async function checkNetwork() {
  const url = $("rpc-url").value.trim();
  const changed = rpc.rpcUrl !== url.replace(/\/+$/, "");
  rpc = new FortitudeRpcClient(url);
  if (changed || !unsubBlocks) {
    connectBlockStream();
  }
  try {
    const st = await rpc.getStatus();
    chainId = st.chain_id;
    $("net-dot").className = "dot online";
    if (!$("net-label").textContent.includes("WS")) {
      $("net-label").textContent = `Block #${st.height} · Chain ${st.chain_id}`;
    }
    try {
      const info = await rpc.getFaucetInfo();
      frc20Contract = info.frc20_contract || info.fir1_contract || null;
      if ($("key-fir1-addr")) {
        $("key-fir1-addr").textContent = frc20Contract || "Not deployed on this RPC";
      }
      if (frc20Contract) {
        try {
          const meta = await rpc.getFrc20Metadata(frc20Contract);
          if (meta.symbol) {
            frc20Meta = meta;
            const opt = $("opt-frc20");
            if (opt) opt.textContent = `${meta.name} (${meta.symbol} · FRC-20)`;
            const iconEl = $("frc20-icon");
            if (iconEl && meta.iconUrl) {
              iconEl.src = meta.iconUrl;
              iconEl.alt = meta.symbol;
              iconEl.style.display = "inline-block";
            }
          }
        } catch {}
      }
    } catch {}
  } catch {
    $("net-dot").className = "dot offline";
    $("net-label").textContent = "RPC Offline";
  }
}

async function refreshBalances(withNetworkCheck = true) {
  if (!wallet || balanceRefreshInFlight) return;
  balanceRefreshInFlight = true;
  try {
    if (withNetworkCheck || !frc20Contract) {
      await checkNetwork();
    }
    try {
      const acct = await rpc.getAccount(wallet.address);
      currentNonce = Number(acct.nonce || 0);
      const bal = BigInt(acct.balance || "0");
      $("bal-fort").textContent = `${formatUnits(bal, FORT_DECIMALS, 6)} FORT`;
      $("acct-nonce").textContent = `Nonce ${currentNonce}`;
    } catch (e) {
      logConsole(`Balance query error: ${e.message}`);
    }
    if (frc20Contract) {
      try {
        const myTag = derivePublicCallerTag(wallet.identity.addressBytes, frc20Contract);
        if ($("key-fir1-tag")) {
          $("key-fir1-tag").textContent = bytesToHex(myTag);
        }
        const tokBal = await rpc.getFrc20Balance(frc20Contract, myTag);
        $("bal-fir1").textContent = `${formatUnits(tokBal, frc20Meta.decimals, 4)} ${frc20Meta.symbol}`;
      } catch {}
    }
  } finally {
    balanceRefreshInFlight = false;
  }
}

function enterWallet(w, modeLabel) {
  wallet = w;
  $("acct-mode").textContent = modeLabel;
  $("acct-addr").textContent = shortAddr(w.address);
  $("key-fort-addr").textContent = w.address;
  $("key-shielded-id").textContent = w.shieldedPaymentAddress.display_id;
  $("view-locked").classList.add("hidden");
  $("view-unlocked").classList.remove("hidden");
  refreshBalances();
}

$("btn-create-passkey").addEventListener("click", async () => {
  const userName = ($("passkey-username")?.value || "").trim() || "fortitude-testnet-user";
  $("auth-status").textContent = `Prompting hardware Passkey for "${userName}" (WebAuthn PRF)…`;
  try {
    const res = await WebAuthnPrfWallet.createWithPasskey({
      rpName: "Fortitude Wallet Demo",
      userName,
    });
    if (res.wallet) {
      enterWallet(res.wallet, `WebAuthn PRF Passkey (${userName})`);
      return;
    }
    $("auth-status").textContent = `Passkey "${userName}" created! Tap again to unlock via PRF…`;
    const w = await WebAuthnPrfWallet.unlockWithPasskey({
      credentialIdBase64Url: res.credentialIdBase64Url,
    });
    enterWallet(w, `WebAuthn PRF Passkey (${userName})`);
  } catch (err) {
    $("auth-status").textContent = `WebAuthn PRF: ${err.message}`;
  }
});

$("btn-unlock-passkey").addEventListener("click", async () => {
  $("auth-status").textContent = "Choose any saved Fortitude Passkey (WebAuthn PRF)…";
  try {
    // Pass undefined credentialId so Safari/OS passkey picker lets the user select ANY saved account!
    const w = await WebAuthnPrfWallet.unlockWithPasskey({});
    enterWallet(w, "WebAuthn PRF Hardware Passkey");
  } catch (err) {
    $("auth-status").textContent = `Unlock failed: ${err.message}`;
  }
});

$("btn-ephemeral-wallet").addEventListener("click", () => {
  const w = WebAuthnPrfWallet.generateRandom(0);
  enterWallet(w, "Ephemeral In-Memory Demo Wallet");
});

$("btn-lock").addEventListener("click", () => {
  if (wallet && typeof wallet.zeroize === "function") {
    wallet.zeroize();
  }
  wallet = null;
  $("view-unlocked").classList.add("hidden");
  $("view-locked").classList.remove("hidden");
  $("auth-status").textContent =
    "Wallet locked — active secret TypedArray buffers zeroized (JS GC may retain transient copies briefly).";
});

$("btn-copy-addr").addEventListener("click", async () => {
  if (!wallet) return;
  try {
    await navigator.clipboard.writeText(wallet.address);
    const tag = $("btn-copy-addr").querySelector(".copy-tag");
    tag.textContent = "Copied!";
    setTimeout(() => (tag.textContent = "Copy"), 1500);
  } catch {}
});

$("btn-refresh").addEventListener("click", () => refreshBalances(true));
$("rpc-url").addEventListener("change", () => checkNetwork());

$("btn-drip-fort").addEventListener("click", async () => {
  if (!wallet) return;
  const btn = $("btn-drip-fort");
  btn.disabled = true;
  logConsole("Requesting native FORT from testnet faucet…");
  try {
    const r = await rpc.requestFaucet({ asset: "FORT", address: wallet.address });
    logConsole(r);
    addActivity("Faucet FORT", r.tx_hash || r.message);
    setTimeout(refreshBalances, 900);
    setTimeout(refreshBalances, 2200);
  } catch (e) {
    logConsole(`Faucet error: ${e.message}`);
  } finally {
    btn.disabled = false;
  }
});

$("btn-drip-fir1").addEventListener("click", async () => {
  if (!wallet) return;
  const btn = $("btn-drip-fir1");
  btn.disabled = true;
  logConsole(`Requesting ${frc20Meta.symbol} from testnet faucet…`);
  try {
    if (!frc20Contract) await checkNetwork();
    const ownerTagHex = frc20Contract
      ? bytesToHex(derivePublicCallerTag(wallet.identity.addressBytes, frc20Contract))
      : undefined;
    const r = await rpc.requestFaucet({
      asset: "FRC20",
      address: wallet.address,
      owner_tag_hex: ownerTagHex,
    });
    logConsole(r);
    addActivity(`Faucet ${frc20Meta.symbol}`, r.tx_hash || r.message);
    setTimeout(() => refreshBalances(false), 1200);
  } catch (e) {
    logConsole(`FRC-20 faucet error: ${e.message}`);
  } finally {
    btn.disabled = false;
  }
});

function updateTxPreview() {
  const el = $("tx-preview-text");
  if (!el) return;
  const asset = $("send-asset").value;
  const to = ($("send-to").value || "").trim();
  const rawInput = ($("send-amount").value || "").trim();
  const isFrc20 = asset === "FRC20";
  const dec = isFrc20 ? frc20Meta.decimals : FORT_DECIMALS;
  const sym = isFrc20 ? frc20Meta.symbol : "FORT";
  const estGas = isFrc20 ? "1,500,000 gas cap @ 100 base units/gas" : "21,000+ gas @ 100 base units/gas";
  try {
    const base = parseUnits(rawInput, dec);
    const norm = formatUnits(base, dec, 6);
    el.textContent = `PUBLIC TX · ${norm} ${sym} → ${to ? shortAddr(to) : "(enter recipient)"} · Chain ${chainId} · Est. fee: ${estGas}`;
  } catch (e) {
    el.textContent = `Invalid amount: ${e.message}`;
  }
}

function syncAmountLabel(resetValue = false) {
  const isFrc20 = $("send-asset").value === "FRC20";
  $("send-amount-label").textContent = isFrc20
    ? `Amount (${frc20Meta.symbol} tokens, ${frc20Meta.decimals} decimals — use '.' not ',')`
    : `Amount (FORT, ${FORT_DECIMALS} decimals — use '.' not ',')`;
  if (resetValue) {
    $("send-amount").value = isFrc20 ? "100" : "1";
  }
  updateTxPreview();
}

$("send-asset").addEventListener("change", () => syncAmountLabel(true));
$("send-to").addEventListener("input", updateTxPreview);
$("send-amount").addEventListener("input", updateTxPreview);
syncAmountLabel(false);

$("btn-send-tx").addEventListener("click", async () => {
  if (!wallet) return;
  const asset = $("send-asset").value;
  const to = $("send-to").value.trim();
  const rawInput = $("send-amount").value.trim();
  try {
    if (!to) throw new Error("Enter a valid recipient address or 64-char hex FRC-20 tag.");
    let body;
    let displayAmt = "";
    if (asset === "FRC20") {
      if (!frc20Contract) throw new Error("FRC-20 contract address unknown on this RPC");
      const amountBase = parseUnits(rawInput, frc20Meta.decimals);
      if (amountBase <= 0n) throw new Error(`Enter a positive ${frc20Meta.symbol} amount.`);
      const recipientTag = resolveFrc20RecipientTag(to, frc20Contract);
      const calldata = encodeFrc20Transfer(recipientTag, amountBase);
      body = {
        chain_id: chainId,
        gas_limit: 1_500_000,
        gas_price: 100n,
        read_set: [],
        write_set: [],
        kind: {
          Public: {
            sender: wallet.address,
            nonce: currentNonce,
            to: frc20Contract,
            value: 0n,
            data: Array.from(calldata),
          },
        },
      };
      displayAmt = `${formatUnits(amountBase, frc20Meta.decimals, 6)} ${frc20Meta.symbol}`;
    } else {
      const amountBase = parseUnits(rawInput, FORT_DECIMALS);
      if (amountBase <= 0n) throw new Error("Enter a positive FORT amount.");
      body = {
        chain_id: chainId,
        gas_limit: 100_000,
        gas_price: 100n,
        read_set: [],
        write_set: [],
        kind: {
          Public: {
            sender: wallet.address,
            nonce: currentNonce,
            to,
            value: amountBase,
            data: [],
          },
        },
      };
      displayAmt = `${formatUnits(amountBase, FORT_DECIMALS, 6)} FORT`;
    }
    logConsole(`Signing PUBLIC v3 transaction (${displayAmt}) locally with NIST ML-DSA-65…`);
    const env = wallet.signPublicTx(body);
    const resp = await rpc.submitTx(env);
    logConsole({ status: "pending", ...resp });
    addActivity(`Pending (Public): ${displayAmt}`, `tx: ${resp.tx_hash}`);
    try {
      const receipt = await rpc.waitForReceipt(resp.tx_hash, 12_000, 400);
      if (receipt.success) {
        logConsole({ status: "confirmed", block_height: receipt.block_height, tx_hash: resp.tx_hash, fuel_consumed: receipt.fuel_consumed });
        addActivity(`Confirmed (Block #${receipt.block_height}): ${displayAmt}`, `tx: ${resp.tx_hash}`);
      } else {
        logConsole({ status: "failed", block_height: receipt.block_height, reason: receipt.status, tx_hash: resp.tx_hash });
        addActivity(`Failed (Block #${receipt.block_height}): ${displayAmt}`, `reason: ${receipt.status}`);
      }
    } catch (pollErr) {
      logConsole(`Submitted (tx ${resp.tx_hash}); receipt pending: ${pollErr.message}`);
    }
    refreshBalances(false);
  } catch (e) {
    logConsole(`Send failed: ${e.message}`);
  }
});

document.querySelectorAll(".tab").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".panel").forEach((p) => p.classList.remove("active"));
    btn.classList.add("active");
    $(`panel-${btn.dataset.panel}`).classList.add("active");
  });
});

checkNetwork();
