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
  await assert.rejects(rpc.getAccount("a"), e =>
    e instanceof FortitudeHttpError && e.status === 429 && e.retryAfterMs === 3000);
  await assert.rejects(rpc.requestFaucet({asset:"FORT_SHIELDED",address:"forts1:fixture",claim_token:"local",gist_url:"https://gist.github.com/user/12345"}), FortitudeHttpError);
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
  await assert.rejects(rpc.getFrc20Balance("a", new Uint8Array(32)),
    e => e instanceof FortitudeHttpError && e.status === 429);
  await assert.rejects(rpc.getFrc20Metadata("a"),
    e => e instanceof FortitudeHttpError && e.status === 429 && e.retryAfterMs === 3000);
  assert.deepEqual(paths, Array(6).fill("/call"));
});

test("Gist verification uses separate explicit requests for both assets",async t=>{
  const rpc=new FortitudeRpcClient("https://rpc.invalid");
  const sent: unknown[]=[];
  t.mock.method(globalThis,"fetch",async (url:string,params:RequestInit)=>{
    assert.equal(url,"https://rpc.invalid/faucet");
    const body=JSON.parse(String(params.body)); sent.push(body);
    return Response.json(body.issue_code ? {code:"public",claim_token:"private",expires_in:600} : {ok:true});
  });
  for (const target of [{asset:"FRC20",owner_tag_hex:"aa".repeat(32)},{asset:"FORT_SHIELDED",address:"forts1:fixture"}] as const){
    const challenge=await rpc.requestFaucetCode(target);
    assert.deepEqual(sent.pop(),{...target,issue_code:true});
    const proof={...target,claim_token:challenge.claim_token,gist_url:"https://gist.github.com/user/12345"};
    assert.equal((await rpc.requestFaucet(proof)).ok,true);
    assert.deepEqual(sent.pop(),proof);
  }
});

test("verified faucet preserves both rolling limits without Number conversion", async t => {
  const rpc = new FortitudeRpcClient("https://rpc.invalid");
  t.mock.method(globalThis, "fetch", async (url: string) => {
    assert.equal(url, "https://rpc.invalid/faucet/info");
    return Response.json({ enabled: true, verification: "github-gist-v1",
      fort_drip_amount: "500000000000000000", frc20_drip_amount: "10000000000000000000",
      github_account_cooldown_seconds: 86400 });
  });
  const info = await rpc.getFaucetInfo();
  assert.equal(info.fort_drip_amount, "500000000000000000");
  assert.equal(info.frc20_drip_amount, "10000000000000000000");
  assert.equal(info.github_account_cooldown_seconds, 86400);
});
