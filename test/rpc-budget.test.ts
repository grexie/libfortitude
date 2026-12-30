import test from "node:test";
import assert from "node:assert/strict";
import { FortitudeHttpError, FortitudeRpcClient } from "../src/rpc.js";

test("A18 rate limits and receipt recovery never replay writes", async (t) => {
  const rpc = new FortitudeRpcClient("https://rpc.invalid");
  let calls = 0;
  t.mock.method(globalThis, "fetch", async () => {
    calls++;
    return new Response("edge limit", { status: 429, headers: { "Retry-After": "3" } });
  });
  await assert.rejects(
    rpc.getAccount("fort1gx2thk34x9a55pddp5j4jqs38knz4wd2n48me3lapwax39t9wz8s4gnkd3"),
    e => e instanceof FortitudeHttpError && e.status === 429 && e.retryAfterMs === 3000
  );
  await assert.rejects(rpc.requestFaucet({asset:"FORT_SHIELDED"}), FortitudeHttpError);
  await assert.rejects(rpc.waitForReceipt("00", 250, 5), /Timed out/);
  assert.equal(calls, 3);
});

test("A18 temporary unavailability recovers, invalid requests terminate", async (t) => {
  const rpc = new FortitudeRpcClient("https://rpc.invalid");
  let calls = 0;
  t.mock.method(globalThis, "fetch", async () => {
    calls++;
    if (calls === 1) return new Response("upstream down", { status: 503 });
    if (calls === 2) return Response.json({ success: true });
    return Response.json({error: "invalid hash"}, {status: 400});
  });
  assert.equal((await rpc.waitForReceipt("00", 500, 5)).success, true);
  await assert.rejects(rpc.waitForReceipt("00", 500, 5), /invalid hash/);
  assert.equal(calls, 3);
});

test("A18 abort a stalled receipt read when its overall deadline expires", async (t) => {
  const rpc = new FortitudeRpcClient("https://rpc.invalid");
  let aborted = false;
  t.mock.method(globalThis, "fetch", (_url: string, init: RequestInit) =>
    new Promise((_resolve, reject) => {
      init.signal!.addEventListener("abort", () => {
        aborted = true;
        reject(new Error("cancelled"));
      });
    }));
  await assert.rejects(rpc.waitForReceipt("00", 40, 5), /Timed out/);
  assert.ok(aborted);
});

test("A18 no FRC-20 storage fallback when any view requests backoff", async (t) => {
  const rpc = new FortitudeRpcClient("https://rpc.invalid");
  const paths: string[] = [];
  t.mock.method(globalThis, "fetch", async (url: string) => {
    paths.push(new URL(url).pathname);
    const i = paths.length;
    if (i === 1) return new Response("", { status: 429 });
    if (i === 3) return new Response("", { status: 503, headers: { "Retry-After": "2" } });
    if (i === 6) {
      await new Promise(resolve => setTimeout(resolve, 5));
      return new Response("", { status: 429, headers: { "Retry-After": " 3 " } });
    }
    return new Response("", { status: 400 });
  });
  await assert.rejects(
    rpc.getFrc20Balance(
      "fort1gx2thk34x9a55pddp5j4jqs38knz4wd2n48me3lapwax39t9wz8s4gnkd3",
      new Uint8Array(32)
    ),
    e => e instanceof FortitudeHttpError && e.status === 429
  );
  await assert.rejects(
    rpc.getFrc20Metadata("fort1gx2thk34x9a55pddp5j4jqs38knz4wd2n48me3lapwax39t9wz8s4gnkd3"),
    e => e instanceof FortitudeHttpError && e.status === 429 && e.retryAfterMs === 3000
  );
  assert.deepEqual(paths, Array(6).fill("/call"));
});

test("v0.5.4 transient 503 auto-retry recovers reads and quorum-gated submitTx without replaying writes", async (t) => {
  const rpc = new FortitudeRpcClient("https://rpc.invalid", {
    retry503Attempts: 2,
    retry503DelayMs: 5,
  });

  // 1. GET /status recovers from transient 503 without Retry-After
  let statusCalls = 0;
  t.mock.method(globalThis, "fetch", async () => {
    statusCalls++;
    if (statusCalls === 1) {
      return Response.json(
        { ok: false, error: "waiting for current quorum and complete history" },
        { status: 503 }
      );
    }
    return Response.json({ chain_id: 4314, height: 53, slot_ms: 300, mempool_len: 0, validator: "fort1x", state_root: "", accounts_root: "", note_root: "", nullifier_root: "" });
  });
  const st = await rpc.getStatus();
  assert.equal(st.height, 53);
  assert.equal(statusCalls, 2);

  // 2. POST /call recovers from transient 503 without Retry-After
  let callCount = 0;
  t.mock.method(globalThis, "fetch", async () => {
    callCount++;
    if (callCount <= 2) {
      return Response.json(
        { ok: false, error: "waiting for current quorum and complete history" },
        { status: 503 }
      );
    }
    return Response.json({ output_hex: "01020304" });
  });
  const out = await rpc.callContract("fort1test", new Uint8Array([1, 2, 3, 4]));
  assert.deepEqual(Array.from(out), [1, 2, 3, 4]);
  assert.equal(callCount, 3);

  // 3. POST /tx retries ONLY explicit pre-admission quorum-readiness 503, NOT ambiguous proxy 503
  let txCalls = 0;
  t.mock.method(globalThis, "fetch", async () => {
    txCalls++;
    if (txCalls === 1) {
      return Response.json(
        { ok: false, error: "waiting for current quorum and complete history" },
        { status: 503 }
      );
    }
    return Response.json({ tx_hash: "aa".repeat(32) });
  });
  const txRes = await rpc.submitTx({} as any);
  assert.equal(txRes.tx_hash, "aa".repeat(32));
  assert.equal(txCalls, 2);

  let ambiguousTxCalls = 0;
  t.mock.method(globalThis, "fetch", async () => {
    ambiguousTxCalls++;
    return new Response("bad gateway", { status: 503 });
  });
  await assert.rejects(rpc.submitTx({} as any), (e: unknown) =>
    e instanceof FortitudeHttpError && e.status === 503);
  assert.equal(ambiguousTxCalls, 1);

  // 4. POST /faucet NEVER retries 503
  let faucetCalls = 0;
  t.mock.method(globalThis, "fetch", async () => {
    faucetCalls++;
    return Response.json(
      { ok: false, error: "waiting for current quorum and complete history" },
      { status: 503 }
    );
  });
  await assert.rejects(rpc.requestFaucet({ asset: "FORT_SHIELDED" }), (e: unknown) =>
    e instanceof FortitudeHttpError && e.status === 503);
  assert.equal(faucetCalls, 1);

  // 5. retry503Attempts: 0 disables retries completely
  const noRetry = new FortitudeRpcClient("https://rpc.invalid", { retry503Attempts: 0 });
  let disabledCalls = 0;
  t.mock.method(globalThis, "fetch", async () => {
    disabledCalls++;
    return Response.json({ ok: false, error: "waiting for current quorum and complete history" }, { status: 503 });
  });
  await assert.rejects(noRetry.getStatus(), FortitudeHttpError);
  assert.equal(disabledCalls, 1);
});

test("Gist verification uses separate explicit requests for both assets", async (t) => {
  const rpc = new FortitudeRpcClient("https://rpc.invalid");
  const sent: unknown[] = [];
  t.mock.method(globalThis, "fetch", async (url: string, params: RequestInit) => {
    assert.equal(url, "https://rpc.invalid/faucet");
    const body = JSON.parse(String(params.body));
    sent.push(body);
    return Response.json(
      body.issue_code ? { code: "public", claim_token: "private", expires_in: 600 } : { ok: true }
    );
  });
  for (const target of [
    { asset: "FRC20", owner_tag_hex: "aa".repeat(32) },
    { asset: "FORT_SHIELDED", address: "forts1:fixture" },
  ] as const) {
    const challenge = await rpc.requestFaucetCode(target);
    assert.deepEqual(sent.pop(), { ...target, issue_code: true });
    const proof = { ...target, claim_token: challenge.claim_token, gist_url: "https://gist.github.com/user/12345" };
    assert.equal((await rpc.requestFaucet(proof)).ok, true);
    assert.deepEqual(sent.pop(), proof);
  }
});

test("verified faucet preserves both rolling limits without Number conversion", async (t) => {
  const rpc = new FortitudeRpcClient("https://rpc.invalid");
  t.mock.method(globalThis, "fetch", async (url: string) => {
    assert.equal(url, "https://rpc.invalid/faucet/info");
    return Response.json({
      enabled: true,
      verification: "github-gist-v1",
      fort_drip_amount: "500000000000000000",
      frc20_drip_amount: "10000000000000000000",
      github_account_cooldown_seconds: 86400,
    });
  });
  const info = await rpc.getFaucetInfo();
  assert.equal(info.fort_drip_amount, "500000000000000000");
  assert.equal(info.frc20_drip_amount, "10000000000000000000");
  assert.equal(info.github_account_cooldown_seconds, 86400);
});
