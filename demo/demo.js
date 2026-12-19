import {
  DEFAULT_CHAIN_ID,
  encodeFir1Transfer,
  FortitudeRpcClient,
  WebAuthnPrfWallet,
} from "/libfortitude.browser.js";

let wallet = null;
let rpc = new FortitudeRpcClient("https://rpc-testnet-v0.1.2.fortitude.grexie.com");
let fir1Contract = null;
let currentNonce = 0;
let chainId = DEFAULT_CHAIN_ID;
const activity = [];

const $ = (id) => document.getElementById(id);

function shortAddr(addr) {
  return addr.length > 20 ? `${addr.slice(0, 12)}…${addr.slice(-6)}` : addr;
}

function formatUnits(rawBigInt, decimals, maxFrac = 4) {
  const base = 10n ** BigInt(decimals);
  const whole = rawBigInt / base;
  const frac = rawBigInt % base;
  const wholeStr = whole.toLocaleString();
  if (frac === 0n) return wholeStr;
  const fracStr = frac
    .toString()
    .padStart(decimals, "0")
    .slice(0, maxFrac)
    .replace(/0+$/, "");
  return fracStr ? `${wholeStr}.${fracStr}` : wholeStr;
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

async function checkNetwork() {
  const url = $("rpc-url").value.trim();
  rpc = new FortitudeRpcClient(url);
  try {
    const st = await rpc.getStatus();
    chainId = st.chain_id;
    $("net-dot").className = "dot online";
    $("net-label").textContent = `Block #${st.height} · Chain ${st.chain_id}`;
    try {
      const info = await rpc.getFaucetInfo();
      fir1Contract = info.fir1_contract || null;
      if ($("key-fir1-addr")) {
        $("key-fir1-addr").textContent = fir1Contract || "Not deployed on this RPC";
      }
    } catch {}
  } catch {
    $("net-dot").className = "dot offline";
    $("net-label").textContent = "RPC Offline";
  }
}

async function refreshBalances() {
  if (!wallet) return;
  await checkNetwork();
  try {
    const acct = await rpc.getAccount(wallet.address);
    currentNonce = Number(acct.nonce || 0);
    const bal = BigInt(acct.balance || 0);
    $("bal-fort").textContent = `${bal.toLocaleString()} base FORT`;
    $("acct-nonce").textContent = `Nonce ${currentNonce}`;
  } catch (e) {
    logConsole(`Balance query error: ${e.message}`);
  }
  if (fir1Contract) {
    try {
      const fir1Bal = await rpc.getFir1Balance(fir1Contract, wallet.identity.addressBytes);
      $("bal-fir1").textContent = `${formatUnits(fir1Bal, 18, 4)} tFIR1`;
    } catch {}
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
  $("auth-status").textContent = "Prompting hardware Passkey (WebAuthn PRF)…";
  try {
    const res = await WebAuthnPrfWallet.createWithPasskey({
      rpName: "Fortitude Wallet Demo",
      userName: "fortitude-testnet-user",
    });
    localStorage.setItem("fort_cred_id", res.credentialIdBase64Url);
    if (res.wallet) {
      enterWallet(res.wallet, "WebAuthn PRF Hardware Passkey");
      return;
    }
    $("auth-status").textContent = "Passkey created! Tap again to unlock via PRF…";
    const w = await WebAuthnPrfWallet.unlockWithPasskey({
      credentialIdBase64Url: res.credentialIdBase64Url,
    });
    enterWallet(w, "WebAuthn PRF Hardware Passkey");
  } catch (err) {
    $("auth-status").textContent = `WebAuthn PRF: ${err.message}`;
  }
});

$("btn-unlock-passkey").addEventListener("click", async () => {
  $("auth-status").textContent = "Authenticating Passkey (WebAuthn PRF)…";
  try {
    const credId = localStorage.getItem("fort_cred_id") || undefined;
    const w = await WebAuthnPrfWallet.unlockWithPasskey({ credentialIdBase64Url: credId });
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
  wallet = null;
  $("view-unlocked").classList.add("hidden");
  $("view-locked").classList.remove("hidden");
  $("auth-status").textContent = "Wallet locked — private keys cleared from memory.";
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

$("btn-refresh").addEventListener("click", refreshBalances);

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
  logConsole("Requesting FIR1 (tFIR1) from testnet faucet…");
  try {
    const r = await rpc.requestFaucet({ asset: "FIR1", address: wallet.address });
    logConsole(r);
    addActivity("Faucet FIR1", r.tx_hash || r.message);
    setTimeout(refreshBalances, 900);
    setTimeout(refreshBalances, 2200);
  } catch (e) {
    logConsole(`FIR1 faucet error: ${e.message}`);
  } finally {
    btn.disabled = false;
  }
});

$("btn-send-tx").addEventListener("click", async () => {
  if (!wallet) return;
  const asset = $("send-asset").value;
  const to = $("send-to").value.trim();
  const amount = BigInt($("send-amount").value || "0");
  if (!to || amount <= 0n) {
    logConsole("Enter a valid recipient and positive amount.");
    return;
  }
  try {
    let body;
    if (asset === "FIR1") {
      if (!fir1Contract) throw new Error("FIR1 contract address unknown on this RPC");
      const calldata = encodeFir1Transfer(to, amount);
      body = {
        chain_id: chainId,
        gas_limit: 1_500_000,
        gas_price: 100,
        read_set: [],
        write_set: [],
        kind: {
          Public: {
            nonce: currentNonce,
            to: fir1Contract,
            value: 0,
            data: Array.from(calldata),
          },
        },
      };
    } else {
      body = {
        chain_id: chainId,
        gas_limit: 100_000,
        gas_price: 100,
        read_set: [],
        write_set: [],
        kind: {
          Public: {
            nonce: currentNonce,
            to,
            value: Number(amount),
            data: [],
          },
        },
      };
    }
    logConsole("Signing transaction locally with NIST ML-DSA-65…");
    const env = wallet.signPublicTx(body);
    const resp = await rpc.submitTx(env);
    logConsole(resp);
    addActivity(`Sent ${amount} ${asset}`, `tx: ${resp.tx_hash}`);
    setTimeout(refreshBalances, 900);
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
