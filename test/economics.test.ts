import assert from "node:assert/strict";
import test from "node:test";
import { feeBudgetCap, calibrateResourceFees, quoteResourceFee, grexieSaleRemainingAfter, GREXIE_PRIVATE_SALE_CAP,
  VESTING_TERM_MS, type ResourceOperation } from "../src/index.js";

const cold = {kind:"call",fuelLimit:100000n,minBaseFee:10n,targetBaseFee:10n} as const;
const req = {chainId:4134, height:10n, revision:7n, tip:0n, maxTotal:(1n<<128n)-1n};
const s = calibrateResourceFees(10_000_000n,7n,10n,20n);
const get = (operation:ResourceOperation, fields={}) => quoteResourceFee(s,{...req,operation,...fields});
test("FIP-100 ordinary load and local demand match Rust",()=>{
  const ops = [{kind:"transfer"},cold,{kind:"deploy",codeBytes:65536n}] as const;
  for (const [price,transfer,call,deploy] of [
    [10_000_000n,50000000000n,100000000000n,905360000000000n],
    [80_000_000_000n,6250000n,12500000n,113170000000n]]) {
    const table=calibrateResourceFees(price,7n,10n,20n);
    assert.deepEqual(ops.map(operation=>quoteResourceFee(table,{...req,operation}).total),[transfer,call,deploy]);
  }
  assert.equal(calibrateResourceFees(3n,7n,0n,10n).perByte,33333333333333334n);
  assert.equal(get({...cold,fuelLimit:150000n,targetBaseFee:15n}).total,225000000000n);
  assert.equal(get(cold,{height:20n,tip:3n,maxTotal:s.simpleCall+3n}).total,s.simpleCall+3n);
  assert.equal(quoteResourceFee({...s,simpleCall:3n},{...req,operation:{...cold,fuelLimit:100001n,targetBaseFee:15n}}).base,6n);
});
test("FIP-100 independent budget refuses an unchanged rate after a 10,000x price increase",()=>{
  const price = 100_000_000_000n;
  const table = calibrateResourceFees(price,8n,21n,30n);
  for (const [operation,budget,total] of [[{kind:"transfer"},5n,5000000n],[cold,10n,10000000n]] as const) {
    const maxTotal=feeBudgetCap(budget,price);
    assert.equal(maxTotal,total);
    assert.throws(()=>get(operation,{maxTotal}));
    const q={...req,revision:8n,height:21n,operation,maxTotal};
    assert.equal(quoteResourceFee(table,q).total,total);
    assert.throws(()=>quoteResourceFee(table,{...q,tip:1n}));
  }
  assert.equal(feeBudgetCap(1n,3n),33333333333333333n);
  assert.equal(feeBudgetCap(1n,(1n<<64n)-1n),0n);
  assert.throws(()=>feeBudgetCap(1n,0n));
  assert.throws(()=>feeBudgetCap(-1n,1n));
});
test("FIP-100 rejects stale, incompatible, overflowing and over-budget requests",()=>{
  for (const f of [{chainId:4080},{chainId:4314},{revision:0n},{height:9n},{height:21n},
    {maxTotal:s.simpleCall,tip:1n},{tip:-1n},{tip:req.maxTotal},{maxTotal:2}]) assert.throws(()=>get(cold,f));
  for(const n of [0n,-1n,1n<<64n]) assert.throws(()=>calibrateResourceFees(n,1n,10n,20n));
  for(const n of [0n,524289n]) assert.throws(()=>get({kind:"deploy",codeBytes:n}));
  assert.throws(()=>get({...cold,minBaseFee:0n}));
  assert.throws(()=>get({...cold,targetBaseFee:1n}));
  assert.throws(()=>get({...cold,fuelLimit:10000001n}));
  assert.throws(()=>quoteResourceFee({...s,perByte:req.maxTotal},{...req,operation:{kind:"deploy",codeBytes:2n}}));
});
test("FIP-101 private inventory has a single source and never refills",()=>{
  const unit=10n**18n, cap=GREXIE_PRIVATE_SALE_CAP;
  const first={chainId:4134,source:"grexie_treasury" as const,genesisMs:1n,blockMs:1n,
    released:1_000_000n*unit,otherCommitted:0n,soldOrReserved:0n,requested:cap};
  assert.equal(grexieSaleRemainingAfter(first),0n);
  assert.equal(first.released-cap,600000n*unit);
  for (const patch of [{chainId:4080},{chainId:4314},{released:0n},{released:first.released+1n},
    {blockMs:0n},{soldOrReserved:1n},{soldOrReserved:-1n},{otherCommitted:600000n*unit+1n},
    {requested:cap+1n},{requested:-1n},{released:undefined}] as const)
    assert.throws(()=>grexieSaleRemainingAfter({...first,...patch} as typeof first));
  for (const source of ["community_adoption","security_research","ecosystem_grants"] as const)
    assert.throws(()=>grexieSaleRemainingAfter({...first,source}));
  assert.equal(grexieSaleRemainingAfter({...first,blockMs:1n+VESTING_TERM_MS,released:10n*first.released,
    otherCommitted:700000n*unit,requested:0n}),300000n*unit);
});
