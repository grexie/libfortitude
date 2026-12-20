import {
  buildShieldedContractCallTx,
  buildShieldedTransferTx,
  bytesToHex,
  decodeShieldedAddress,
  DEFAULT_CHAIN_ID,
  encodeFrc20Transfer,
  encodeShieldedAddress,
  FORT_DECIMALS,
  FORTITUDE_TESTNET_ROSTER,
  formatUnits,
  FortitudeRpcClient,
  getWalletShieldedAddress,
  getWalletShieldedContractTag,
  hexToBytes,
  initFortZk,
  isFortZkReady,
  parseUnits,
  resolveFrc20RecipientTag,
  scanOwnedNotes,
  verifyFinalityCertificate,
  verifyReceiptAgainstCertificate,
  WebAuthnPrfWallet,
} from "/libfortitude.browser.js?v=0.3.2-1";

const SHIELDED_TRANSFER_FEE = 5_000_000n;
const SHIELDED_CALL_FEE = 10_000_000n;

let wallet = null;
let rpc = new FortitudeRpcClient("https://rpc-testnet-v0.1.2.fortitude.grexie.com");
let frc20Contract = null;
let frc20Meta = { name: "Fortitude Test Token", symbol: "tFRC20", decimals: 18, iconUrl: "" };
let currentNonce = 0;
let chainId = DEFAULT_CHAIN_ID;
let trustedValidators = [];
let unsubBlocks = null;
let balanceRefreshInFlight = false;
let zkReadyPromise = null;

// Client-side shielded note cache (scoped to active wallet + RPC URL)
let scannedLeafCursor = 0;
let ownedNotesByLeaf = new Map(); // leaf_index -> OwnedShieldedNote
let spentNullifiers = new Set(); // nullifier_hex (on-chain confirmed or locally broadcast)
let unspentNotes = [];
let myShieldedAddrStr = "";
let myPrivateFrc20TagHex = "";

const activity = []; // { id, ts, label, detail, state, txHash, blockHeight }

const $ = (id) => document.getElementById(id);

function shortAddr(addr) {
  if (!addr) return "";
  return addr.length > 24 ? `${addr.slice(0, 14)}…${addr.slice(-6)}` : addr;
}

function logConsole(msg) {
  const el = $("tx-console");
  if (!el) return;
  el.textContent = typeof msg === "string" ? msg : JSON.stringify(msg, null, 2);
}

function ensureZkReady() {
  if (!zkReadyPromise) {
    zkReadyPromise = initFortZk("/fort_zk.wasm?v=0.3.0-1")
      .then(() => {
        if ($("auth-status") && $("auth-status").textContent.includes("Loading Winterfell")) {
          $("auth-status").textContent = "Winterfell PQ FRI ZK-STARK prover ready (fort_zk.wasm).";
          $("auth-status").style.color = "#86efac";
        }
      })
      .catch((err) => {
        if ($("auth-status")) {
          $("auth-status").textContent = `ZK-STARK Wasm failed to load: ${err.message}`;
          $("auth-status").style.color = "#fca5a5";
        }
        zkReadyPromise = null;
        throw err;
      });
  }
  return zkReadyPromise;
}

function resetShieldedCache() {
  scannedLeafCursor = 0;
  ownedNotesByLeaf = new Map();
  spentNullifiers = new Set();
  unspentNotes = [];
}

function renderActivity() {
  const list = $("activity-list");
  if (!list) return;
  if (activity.length === 0) {
    list.innerHTML =
      '<div class="empty-state">No transactions broadcast in this session yet. Tap 🛡️ Faucet FORT above to receive your first private shielded note!</div>';
    return;
  }
  list.innerHTML = "";
  for (const item of activity.slice(0, 25)) {
    const div = document.createElement("div");
    div.className = "activity-item";
    const badge =
      item.state === "finalized"
        ? "✅ FINALIZED"
        : item.state === "included"
        ? "📦 INCLUDED"
        : item.state === "failed"
        ? "❌ FAILED"
        : "⏳ PENDING";
    const heightStr = item.blockHeight != null ? ` (Block #${item.blockHeight})` : "";
    div.textContent = `[${item.ts}] ${badge}${heightStr} · ${item.label}\n${item.detail}`;
    list.appendChild(div);
  }
}

function addActivity({ label, detail, state = "pending", txHash = null, blockHeight = null }) {
  const entry = {
    id: `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
    ts: new Date().toLocaleTimeString(),
    label,
    detail,
    state,
    txHash,
    blockHeight,
  };
  activity.unshift(entry);
  renderActivity();
  return entry;
}

async function trackTxLifecycle(entry, txHash) {
  if (!txHash) return;
  try {
    const receipt = await rpc.waitForReceipt(txHash, 15_000, 400);
    entry.blockHeight = receipt.block_height;
    if (!receipt.success) {
      entry.state = "failed";
      entry.detail = `tx: ${txHash} · reason: ${receipt.status}`;
      renderActivity();
      return receipt;
    }
    entry.state = "included";
    entry.detail = `tx: ${txHash} · fuel: ${receipt.fuel_consumed}`;
    renderActivity();

    // Independently verify BOTH the quorum FinalityCertificate against the pinned roster AND
    // cryptographic receipt inclusion in the certified header chain (`[P1-06]`, `[P0-02]`)!
    (async () => {
      for (let i = 0; i < 15; i++) {
        try {
          const st = await rpc.getTxStatus(txHash);
          if (st.status === "finalized") {
            const cert = await rpc.getFinalityCertificate();
            const roster = FORTITUDE_TESTNET_ROSTER.length >= 2 ? FORTITUDE_TESTNET_ROSTER : trustedValidators;
            const minQ = roster.length >= 2 ? 2 : 1;
            if (
              cert &&
              cert.height >= receipt.block_height &&
              (await verifyReceiptAgainstCertificate(rpc, receipt, cert, roster, minQ))
            ) {
              entry.state = "finalized";
              entry.detail = `tx: ${txHash} · fuel: ${receipt.fuel_consumed} · receipt & ${cert.attestations.length}-validator cert verified`;
              renderActivity();
              return;
            }
          }
        } catch {}
        await new Promise((r) => setTimeout(r, 700));
      }
    })();
    return receipt;
  } catch (err) {
    entry.detail = `tx: ${txHash} · awaiting inclusion (${err.message})`;
    renderActivity();
    return null;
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
  if (changed) {
    resetShieldedCache();
  }
  if (changed || !unsubBlocks) {
    connectBlockStream();
  }
  try {
    const st = await rpc.getStatus();
    chainId = st.chain_id;
    if (Array.isArray(st.trusted_validators)) {
      trustedValidators = st.trusted_validators;
    }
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
            if (opt) opt.textContent = `🛡️ Private ${meta.symbol} (ZK-STARK Anonymous Call · ${meta.decimals} decimals)`;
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

async function syncShieldedNotes() {
  if (!wallet) return;
  await ensureZkReady();

  // Incrementally scan new encrypted ML-KEM-768 notes from the note commitment tree
  const PAGE = 200;
  for (let page = 0; page < 50; page++) {
    const records = await rpc.listNotes({ from: scannedLeafCursor, limit: PAGE });
    if (!Array.isArray(records) || records.length === 0) break;
    const discovered = scanOwnedNotes(wallet, records);
    for (const n of discovered) {
      ownedNotesByLeaf.set(n.leaf_index, n);
    }
    const maxLeaf = records[records.length - 1].leaf_index;
    scannedLeafCursor = Math.max(scannedLeafCursor, maxLeaf + 1);
    if (records.length < PAGE) break;
  }

  // Filter out spent notes via /nullifier/{hex}
  const active = [];
  for (const note of ownedNotesByLeaf.values()) {
    if (spentNullifiers.has(note.nullifier_hex)) continue;
    try {
      const res = await rpc.isNullifierSpent(note.nullifier_hex);
      if (res.spent) {
        spentNullifiers.add(note.nullifier_hex);
        continue;
      }
    } catch {}
    if (note.value > 0n) {
      active.push(note);
    }
  }
  active.sort((a, b) => (a.value > b.value ? -1 : a.value < b.value ? 1 : 0));
  unspentNotes = active;

  const shieldedTotal = unspentNotes.reduce((acc, n) => acc + n.value, 0n);
  $("bal-fort").textContent = `${formatUnits(shieldedTotal, FORT_DECIMALS, 6)} FORT`;
  $("bal-shielded-meta").textContent = `🛡️ Shielded Balance · ${unspentNotes.length} unspent ${unspentNotes.length === 1 ? "note" : "notes"}`;
  if ($("key-notes-summary")) {
    const details = unspentNotes
      .slice(0, 8)
      .map((n) => `#${n.leaf_index}: ${formatUnits(n.value, FORT_DECIMALS, 6)} FORT`)
      .join(" · ");
    $("key-notes-summary").textContent =
      unspentNotes.length === 0
        ? "0 unspent notes (tap 🛡️ Faucet FORT to receive a private note)"
        : `${unspentNotes.length} unspent (${formatUnits(shieldedTotal, FORT_DECIMALS, 6)} FORT) — ${details}`;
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
      await syncShieldedNotes();
    } catch (e) {
      logConsole(`Shielded note scan error: ${e.message}`);
    }
    try {
      const acct = await rpc.getAccount(wallet.address);
      currentNonce = Number(acct.nonce || 0);
      const pubBal = BigInt(acct.balance || "0");
      $("bal-public-fort").textContent = `Public: ${formatUnits(pubBal, FORT_DECIMALS, 4)} FORT`;
      $("acct-nonce").textContent = `Nonce ${currentNonce}`;
    } catch {}
    if (frc20Contract && isFortZkReady()) {
      try {
        const myPrivateTag = getWalletShieldedContractTag(wallet, frc20Contract);
        myPrivateFrc20TagHex = bytesToHex(myPrivateTag);
        if ($("key-fir1-tag")) {
          $("key-fir1-tag").textContent = myPrivateFrc20TagHex;
        }
        const tokBal = await rpc.getFrc20Balance(frc20Contract, myPrivateTag);
        $("bal-fir1").textContent = `${formatUnits(tokBal, frc20Meta.decimals, 4)} ${frc20Meta.symbol} (Private)`;
      } catch (e) {
        $("bal-fir1").textContent = `Unavailable ${frc20Meta.symbol}`;
      }
    }
  } finally {
    balanceRefreshInFlight = false;
  }
}

async function enterWallet(w, modeLabel) {
  await ensureZkReady();
  wallet = w;
  resetShieldedCache();

  const shieldedAddr = getWalletShieldedAddress(w);
  myShieldedAddrStr = encodeShieldedAddress(shieldedAddr);

  $("acct-mode").textContent = `${modeLabel} · ZK-STARK Shielded`;
  $("acct-addr").textContent = `🛡️ ${shortAddr(myShieldedAddrStr)}`;
  $("key-shielded-addr").textContent = myShieldedAddrStr;
  $("key-fort-addr").textContent = w.address;

  $("view-locked").classList.add("hidden");
  $("view-unlocked").classList.remove("hidden");
  updatePrivacyUI();
  refreshBalances(true);
}

function selectNotesForSpend(requiredTotal) {
  if (unspentNotes.length === 0) {
    throw new Error("No unspent shielded FORT notes available — tap 🛡️ Faucet FORT first.");
  }
  // Prefer the smallest single note that covers requiredTotal
  const singles = unspentNotes.filter((n) => n.value >= requiredTotal);
  if (singles.length > 0) {
    return [singles[singles.length - 1]];
  }
  // Otherwise try 2 largest notes (2-in-2-out ZK-STARK circuit)
  if (unspentNotes.length >= 2 && unspentNotes[0].value + unspentNotes[1].value >= requiredTotal) {
    return [unspentNotes[0], unspentNotes[1]];
  }
  const avail = unspentNotes.slice(0, 2).reduce((a, n) => a + n.value, 0n);
  throw new Error(
    `Insufficient shielded FORT in up to 2 notes (have ${formatUnits(avail, FORT_DECIMALS, 6)} FORT, need ${formatUnits(requiredTotal, FORT_DECIMALS, 6)} FORT including fee).`
  );
}

async function fetchConsistentMerklePaths(chosenNotes) {
  for (let attempt = 0; attempt < 3; attempt++) {
    const results = await Promise.all(chosenNotes.map((n) => rpc.getNoteMerklePath(n.leaf_index)));
    const rootHex = results[0].note_root;
    if (results.every((r) => r.note_root === rootHex)) {
      return {
        anchorRoot: hexToBytes(rootHex),
        spends: chosenNotes.map((note, idx) => ({
          note,
          merklePath: results[idx].path,
        })),
      };
    }
  }
  throw new Error("Note commitment root advanced while fetching Merkle paths; please retry.");
}

async function copyTextWithFeedback(text, btnEl, defaultLabel = "Copy") {
  if (!text) return;
  try {
    await navigator.clipboard.writeText(text);
    const old = btnEl.textContent;
    btnEl.textContent = "Copied!";
    setTimeout(() => (btnEl.textContent = defaultLabel || old), 1500);
  } catch {}
}

$("btn-create-passkey").addEventListener("click", async () => {
  const userName = ($("passkey-username")?.value || "").trim() || "fortitude-testnet-user";
  $("auth-status").style.color = "#d8b4fe";
  $("auth-status").textContent = `Prompting hardware Passkey for "${userName}" (WebAuthn PRF)…`;
  try {
    const res = await WebAuthnPrfWallet.createWithPasskey({
      rpName: "Fortitude Wallet Demo",
      userName,
    });
    if (res.wallet) {
      await enterWallet(res.wallet, `WebAuthn PRF (${userName})`);
      return;
    }
    $("auth-status").textContent = `Passkey "${userName}" created! Tap again to unlock via PRF…`;
    const w = await WebAuthnPrfWallet.unlockWithPasskey({
      credentialIdBase64Url: res.credentialIdBase64Url,
    });
    await enterWallet(w, `WebAuthn PRF (${userName})`);
  } catch (err) {
    $("auth-status").style.color = "#fca5a5";
    $("auth-status").textContent = `WebAuthn PRF: ${err.message}`;
  }
});

$("btn-unlock-passkey").addEventListener("click", async () => {
  $("auth-status").style.color = "#d8b4fe";
  $("auth-status").textContent = "Choose any saved Fortitude Passkey (WebAuthn PRF)…";
  try {
    const w = await WebAuthnPrfWallet.unlockWithPasskey({});
    await enterWallet(w, "WebAuthn PRF Hardware Passkey");
  } catch (err) {
    $("auth-status").style.color = "#fca5a5";
    $("auth-status").textContent = `Unlock failed: ${err.message}`;
  }
});

$("btn-ephemeral-wallet").addEventListener("click", async () => {
  try {
    const w = WebAuthnPrfWallet.generateRandom(0);
    await enterWallet(w, "Ephemeral Demo Wallet");
  } catch (err) {
    $("auth-status").style.color = "#fca5a5";
    $("auth-status").textContent = `Failed to initialize wallet: ${err.message}`;
  }
});

$("btn-lock").addEventListener("click", () => {
  if (wallet && typeof wallet.zeroize === "function") {
    wallet.zeroize();
  }
  wallet = null;
  myShieldedAddrStr = "";
  myPrivateFrc20TagHex = "";
  resetShieldedCache();
  $("view-unlocked").classList.add("hidden");
  $("view-locked").classList.remove("hidden");
  $("auth-status").style.color = "#86efac";
  $("auth-status").textContent =
    "Wallet locked — active secret TypedArray buffers zeroized (JS GC may retain transient copies briefly).";
});

$("btn-copy-addr").addEventListener("click", () => {
  const tag = $("btn-copy-addr").querySelector(".copy-tag");
  copyTextWithFeedback(myShieldedAddrStr, tag, "Copy Private Addr");
});
$("btn-copy-shielded-addr").addEventListener("click", () =>
  copyTextWithFeedback(myShieldedAddrStr, $("btn-copy-shielded-addr"), "Copy")
);
$("btn-copy-fir1-tag").addEventListener("click", () =>
  copyTextWithFeedback(myPrivateFrc20TagHex, $("btn-copy-fir1-tag"), "Copy")
);
$("btn-copy-public-addr").addEventListener("click", () =>
  copyTextWithFeedback(wallet?.address, $("btn-copy-public-addr"), "Copy")
);

$("btn-refresh").addEventListener("click", () => refreshBalances(true));
$("rpc-url").addEventListener("change", () => checkNetwork());

$("btn-drip-fort").addEventListener("click", async () => {
  if (!wallet) return;
  const btn = $("btn-drip-fort");
  btn.disabled = true;
  logConsole("Requesting private ZK-STARK shielded FORT note from testnet faucet…");
  try {
    await ensureZkReady();
    const shieldedAddress = getWalletShieldedAddress(wallet);
    const r = await rpc.requestFaucet({
      asset: "FORT_SHIELDED",
      shielded_address: shieldedAddress,
    });
    logConsole(r);
    const entry = addActivity({
      label: "Faucet Private FORT (Shielded STARK)",
      detail: r.tx_hash ? `tx: ${r.tx_hash}` : r.message,
      state: "pending",
      txHash: r.tx_hash || null,
    });
    if (r.tx_hash) {
      await trackTxLifecycle(entry, r.tx_hash);
    }
    await refreshBalances(false);
  } catch (e) {
    logConsole(`Shielded faucet error: ${e.message}`);
  } finally {
    btn.disabled = false;
  }
});

$("btn-drip-fir1").addEventListener("click", async () => {
  if (!wallet) return;
  const btn = $("btn-drip-fir1");
  btn.disabled = true;
  logConsole(`Requesting private ${frc20Meta.symbol} drip to your anonymous STARK caller tag…`);
  try {
    await ensureZkReady();
    if (!frc20Contract) await checkNetwork();
    if (!frc20Contract) throw new Error("FRC-20 contract address unknown on this RPC");
    const privateTagHex = bytesToHex(getWalletShieldedContractTag(wallet, frc20Contract));
    const r = await rpc.requestFaucet({
      asset: "FRC20",
      owner_tag_hex: privateTagHex,
    });
    logConsole(r);
    const entry = addActivity({
      label: `Faucet Private ${frc20Meta.symbol} (Anonymous Tag)`,
      detail: r.tx_hash ? `tx: ${r.tx_hash}` : r.message,
      state: "pending",
      txHash: r.tx_hash || null,
    });
    if (r.tx_hash) {
      await trackTxLifecycle(entry, r.tx_hash);
    }
    await refreshBalances(false);
  } catch (e) {
    logConsole(`FRC-20 faucet error: ${e.message}`);
  } finally {
    btn.disabled = false;
  }
});

function updatePrivacyUI() {
  const asset = $("send-asset").value;
  const banner = $("privacy-banner");
  const title = $("privacy-banner-title");
  const body = $("privacy-banner-body");
  const toLabel = $("send-to-label");
  const toInput = $("send-to");
  const previewLabel = $("tx-preview-label");
  const submitBtn = $("btn-send-tx");

  if (asset === "PUBLIC_FORT") {
    banner.style.borderColor = "rgba(255,214,10,0.45)";
    banner.style.background = "rgba(255,214,10,0.06)";
    title.style.color = "#fde047";
    title.textContent = "TRANSPARENT PUBLIC TRANSFER MODE";
    body.innerHTML =
      "Signs a <strong>public ML-DSA-65</strong> transfer: your <code>fort1...</code> address, recipient, and amount will be visible on-chain. Switch back to <strong>Private FORT</strong> for ZK-STARK privacy.";
    toLabel.innerHTML = "Recipient Public Address (<code>fort1...</code>)";
    toInput.placeholder = "fort1...";
    previewLabel.textContent = "PRE-SIGN SUMMARY (PUBLIC TRANSPARENT TX)";
    submitBtn.textContent = "Sign Public Tx with ML-DSA-65 & Broadcast";
  } else if (asset === "SHIELDED_FRC20") {
    banner.style.borderColor = "rgba(168,85,247,0.5)";
    banner.style.background = "rgba(168,85,247,0.07)";
    title.style.color = "#d8b4fe";
    title.textContent = "SHIELDED GAS + PUBLIC FRC-20 CALLDATA (PRIVACY BOUNDARY)";
    body.innerHTML =
      "Funding note &amp; gas are shielded via <strong>Winterfell FRI ZK-STARK</strong> (zero <code>fort1...</code> address exposed). <strong>Visible on-chain:</strong> target contract, 68-byte FRC-20 transfer payload (recipient <code>tag32</code> + token amount), and your contract-scoped caller tag. RPC <code>/note-path</code> &amp; <code>/nullifier</code> queries disclose queried indices to the RPC host (point RPC URL to your own node for full metadata privacy).";
    toLabel.innerHTML = "Recipient Private Tag (64-char hex) or <code>fort1...</code>";
    toInput.placeholder = "64-char hex anonymous tag…";
    previewLabel.textContent = "PRE-PROVE SUMMARY (VISIBLE CONTRACT FIELDS + SHIELDED GAS)";
    submitBtn.textContent = "Generate ZK-STARK Proof & Transfer Tokens";
  } else {
    banner.style.borderColor = "rgba(48,209,88,0.45)";
    banner.style.background = "rgba(48,209,88,0.06)";
    title.style.color = "#86efac";
    title.textContent = "POST-QUANTUM SHIELDED MODE (v0.3.2 ZK-STARK)";
    body.innerHTML =
      "Generates a <strong>Winterfell FRI ZK-STARK</strong> proof locally in <code>fort_zk.wasm</code> and encrypts notes with <strong>ML-KEM-768</strong>. Sender, recipient, amount, and balance are concealed on-chain (zero <code>fort1...</code> exposed). Note: RPC <code>/note-path</code> &amp; <code>/nullifier</code> lookups are visible to the configured RPC provider; self-host an RPC node for full network metadata privacy.";
    toLabel.innerHTML = "Recipient Shielded Payment Address (<code>forts1:...</code>)";
    toInput.placeholder = "forts1:...";
    previewLabel.textContent = "PRE-PROVE SUMMARY (PRIVATE ZK-STARK TX)";
    submitBtn.textContent = "Generate ZK-STARK Proof & Broadcast";
  }
  updateTxPreview();
}

function updateTxPreview() {
  const el = $("tx-preview-text");
  if (!el) return;
  const asset = $("send-asset").value;
  const to = ($("send-to").value || "").trim();
  const rawInput = ($("send-amount").value || "").trim();
  const isFrc20 = asset === "SHIELDED_FRC20";
  const dec = isFrc20 ? frc20Meta.decimals : FORT_DECIMALS;
  const sym = isFrc20 ? frc20Meta.symbol : "FORT";
  try {
    const base = parseUnits(rawInput, dec);
    const norm = formatUnits(base, dec, 6);
    if (asset === "SHIELDED_FORT") {
      el.textContent = `🛡️ PRIVATE STARK · ${norm} FORT → ${to ? shortAddr(to) : "(enter forts1:...)"} · Chain ${chainId} · Shielded fee: ${formatUnits(SHIELDED_TRANSFER_FEE, FORT_DECIMALS, 12)} FORT`;
    } else if (asset === "SHIELDED_FRC20") {
      el.textContent = `🛡️ STARK GAS + VISIBLE CALLDATA · ${norm} ${sym} → ${to ? shortAddr(to) : "(enter 64-char tag)"} · Contract ${frc20Contract ? shortAddr(frc20Contract) : "(loading)"} · Chain ${chainId} · Fee: ${formatUnits(SHIELDED_CALL_FEE, FORT_DECIMALS, 12)} FORT (0 disclosed native value)`;
    } else {
      el.textContent = `🌐 PUBLIC TX · ${norm} FORT → ${to ? shortAddr(to) : "(enter fort1...)"} · Chain ${chainId} · Est. gas: 21,000+ @ 100 base/gas`;
    }
  } catch (e) {
    el.textContent = `Invalid amount: ${e.message}`;
  }
}

function syncAmountLabel(resetValue = false) {
  const isFrc20 = $("send-asset").value === "SHIELDED_FRC20";
  $("send-amount-label").textContent = isFrc20
    ? `Amount (${frc20Meta.symbol} tokens, ${frc20Meta.decimals} decimals — use '.' not ',')`
    : `Amount (FORT, ${FORT_DECIMALS} decimals — use '.' not ',')`;
  if (resetValue) {
    $("send-amount").value = isFrc20 ? "100" : "1";
  }
  updatePrivacyUI();
}

$("send-asset").addEventListener("change", () => syncAmountLabel(true));
$("send-to").addEventListener("input", updateTxPreview);
$("send-amount").addEventListener("input", updateTxPreview);
syncAmountLabel(false);

$("btn-send-tx").addEventListener("click", async () => {
  if (!wallet) return;
  const btn = $("btn-send-tx");
  const asset = $("send-asset").value;
  const to = $("send-to").value.trim();
  const rawInput = $("send-amount").value.trim();
  btn.disabled = true;
  try {
    if (!to) throw new Error("Enter a recipient address first.");

    if (asset === "SHIELDED_FORT") {
      await ensureZkReady();
      const recipient = decodeShieldedAddress(to);
      const amountBase = parseUnits(rawInput, FORT_DECIMALS);
      if (amountBase <= 0n) throw new Error("Enter a positive FORT amount.");
      const displayAmt = `${formatUnits(amountBase, FORT_DECIMALS, 6)} FORT`;

      const chosen = selectNotesForSpend(amountBase + SHIELDED_TRANSFER_FEE);
      logConsole(`Fetching Merkle proofs for ${chosen.length} shielded note(s)…`);
      const { anchorRoot, spends } = await fetchConsistentMerklePaths(chosen);

      logConsole(`Generating Winterfell FRI ZK-STARK proof locally in fort_zk.wasm for ${displayAmt}…`);
      await new Promise((r) => setTimeout(r, 20)); // allow UI to paint proving status
      const t0 = performance.now();
      const env = buildShieldedTransferTx({
        wallet,
        spends,
        recipient,
        amount: amountBase,
        fee: SHIELDED_TRANSFER_FEE,
        anchorRoot,
        chainId,
      });
      const proveMs = Math.round(performance.now() - t0);
      const proofBytes = env.witness.Shielded.stark_proof.length;
      logConsole(`STARK proof generated in ${proveMs} ms (${proofBytes.toLocaleString()} bytes)! Broadcasting privately…`);

      const resp = await rpc.submitTx(env);
      for (const sp of spends) spentNullifiers.add(sp.note.nullifier_hex);
      const entry = addActivity({
        label: `Private FORT (STARK ${proveMs}ms): ${displayAmt}`,
        detail: `tx: ${resp.tx_hash} · proof: ${proofBytes} B`,
        state: "pending",
        txHash: resp.tx_hash,
      });
      const receipt = await trackTxLifecycle(entry, resp.tx_hash);
      if (receipt) {
        logConsole({
          status: receipt.success ? "included" : "failed",
          privacy: "winterfell-fri-stark-v2",
          prove_ms: proveMs,
          proof_bytes: proofBytes,
          block_height: receipt.block_height,
          tx_hash: resp.tx_hash,
          fuel_consumed: receipt.fuel_consumed,
        });
      }
      await refreshBalances(false);
    } else if (asset === "SHIELDED_FRC20") {
      await ensureZkReady();
      if (!frc20Contract) throw new Error("FRC-20 contract address unknown on this RPC");
      const amountBase = parseUnits(rawInput, frc20Meta.decimals);
      if (amountBase <= 0n) throw new Error(`Enter a positive ${frc20Meta.symbol} amount.`);
      const displayAmt = `${formatUnits(amountBase, frc20Meta.decimals, 6)} ${frc20Meta.symbol}`;
      const recipientTag = resolveFrc20RecipientTag(to, frc20Contract);
      const calldata = encodeFrc20Transfer(recipientTag, amountBase);

      const chosen = selectNotesForSpend(SHIELDED_CALL_FEE);
      logConsole(`Fetching Merkle proofs for shielded gas note…`);
      const { anchorRoot, spends } = await fetchConsistentMerklePaths(chosen);

      logConsole(`Generating anonymous Winterfell FRI ZK-STARK contract call proof for ${displayAmt}…`);
      await new Promise((r) => setTimeout(r, 20));
      const t0 = performance.now();
      const env = buildShieldedContractCallTx({
        wallet,
        spends,
        contractAddress: frc20Contract,
        payload: calldata,
        fee: SHIELDED_CALL_FEE,
        gasLimit: 800_000,
        scoped: true,
        anchorRoot,
        chainId,
      });
      const proveMs = Math.round(performance.now() - t0);
      const proofBytes = env.witness.Shielded.stark_proof.length;
      logConsole(`Anonymous STARK proof generated in ${proveMs} ms (${proofBytes.toLocaleString()} bytes)! Broadcasting…`);

      const resp = await rpc.submitTx(env);
      for (const sp of spends) spentNullifiers.add(sp.note.nullifier_hex);
      const entry = addActivity({
        label: `Private ${frc20Meta.symbol} (STARK ${proveMs}ms): ${displayAmt}`,
        detail: `tx: ${resp.tx_hash} · proof: ${proofBytes} B · zero fort1 exposed`,
        state: "pending",
        txHash: resp.tx_hash,
      });
      const receipt = await trackTxLifecycle(entry, resp.tx_hash);
      if (receipt) {
        logConsole({
          status: receipt.success ? "included" : "failed",
          privacy: "winterfell-fri-stark-v2 (anonymous caller_tag)",
          prove_ms: proveMs,
          proof_bytes: proofBytes,
          block_height: receipt.block_height,
          tx_hash: resp.tx_hash,
          fuel_consumed: receipt.fuel_consumed,
        });
      }
      await refreshBalances(false);
    } else {
      const amountBase = parseUnits(rawInput, FORT_DECIMALS);
      if (amountBase <= 0n) throw new Error("Enter a positive FORT amount.");
      const displayAmt = `${formatUnits(amountBase, FORT_DECIMALS, 6)} FORT`;
      const body = {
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
      logConsole(`Signing PUBLIC transparent v3 transfer (${displayAmt}) with NIST ML-DSA-65…`);
      const env = wallet.signPublicTx(body);
      const resp = await rpc.submitTx(env);
      const entry = addActivity({
        label: `Public FORT: ${displayAmt}`,
        detail: `tx: ${resp.tx_hash}`,
        state: "pending",
        txHash: resp.tx_hash,
      });
      const receipt = await trackTxLifecycle(entry, resp.tx_hash);
      if (receipt) {
        logConsole({
          status: receipt.success ? "included" : "failed",
          block_height: receipt.block_height,
          tx_hash: resp.tx_hash,
          fuel_consumed: receipt.fuel_consumed,
        });
      }
      await refreshBalances(false);
    }
  } catch (e) {
    logConsole(`Send failed: ${e.message}`);
  } finally {
    btn.disabled = false;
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

ensureZkReady().catch(() => {});
checkNetwork();
