import assert from "node:assert/strict";
import test from "node:test";
import {
  quoteResourceFee,
  grexieSaleRemainingAfter,
  GREXIE_PRIVATE_SALE_CAP,
  VESTING_TERM_MS,
  type ResourceOperation,
} from "../src/index.js";

const req = { chainId: 4134, tip: 0n, maxTotal: (1n << 128n) - 1n };
const payment = { kind: "transfer" } as const;
const get = (operation: ResourceOperation, fields = {}) =>
  quoteResourceFee({ ...req, operation, ...fields });

test("FIP-100 fixed rates match Rust across resource limits", () => {
  for (const [operation, expected] of [
    [payment, 50000000000n],
    [{ kind: "call", fuelLimit: 1n }, 100000000000n],
    [{ kind: "call", fuelLimit: 100000n }, 100000000000n],
    [{ kind: "call", fuelLimit: 100001n }, 100001000000n],
    [{ kind: "call", fuelLimit: 10000000n }, 10000000000000n],
    [{ kind: "deploy", codeBytes: 1n }, 250001000000n],
    [{ kind: "deploy", codeBytes: 65536n }, 315536000000n],
  ] as const) {
    assert.equal(get(operation).total, expected);
    assert.throws(() => get(operation, { maxTotal: expected - 1n }));
    assert.equal(get(operation, { tip: 3n, maxTotal: expected + 3n }).total, expected + 3n);
    assert.throws(() => get(operation, { tip: 4n, maxTotal: expected + 3n }));
  }
});

test("FIP-100 changing the display price cannot affect a quote", () => {
  for (const usd of [1n, 80000n, 100000n]) {
    assert.equal(get(payment, { usd }).total, 50000000000n);
    assert.equal(get({ kind: "call", fuelLimit: 50000n }, { usd }).total, 100000000000n);
  }
});

test("FIP-100 rejects wrong network, invalid resources, overflow and over-budget totals", () => {
  for (const f of [{ chainId: 4080 }, { tip: -1n }, { tip: req.maxTotal }, { maxTotal: 2 }])
    assert.throws(() => get(payment, f));
  assert.equal(get(payment, { chainId: 4314 }).active, true);
  assert.equal(get(payment, { chainId: 4134 }).active, true);
  for (const n of [0n, 65537n, 524289n]) assert.throws(() => get({ kind: "deploy", codeBytes: n }));
  for (const n of [0n, 10000001n]) assert.throws(() => get({ kind: "call", fuelLimit: n }));
});

test("FIP-101 private inventory has a single source and never refills", () => {
  const unit = 10n ** 18n;
  const cap = GREXIE_PRIVATE_SALE_CAP;
  const first = {
    chainId: 4134,
    source: "grexie_treasury" as const,
    genesisMs: 1n,
    blockMs: 1n,
    released: 1_000_000n * unit,
    otherCommitted: 0n,
    soldOrReserved: 0n,
    requested: cap,
  };
  assert.equal(grexieSaleRemainingAfter(first), 0n);
  assert.equal(first.released - cap, 600000n * unit);
  for (const patch of [
    { chainId: 4080 },
    { chainId: 4314 },
    { released: 0n },
    { released: first.released + 1n },
    { blockMs: 0n },
    { soldOrReserved: 1n },
    { soldOrReserved: -1n },
    { otherCommitted: 600000n * unit + 1n },
    { requested: cap + 1n },
    { requested: -1n },
    { released: undefined },
  ] as const)
    assert.throws(() => grexieSaleRemainingAfter({ ...first, ...patch } as typeof first));
  for (const source of ["community_adoption", "security_research", "ecosystem_grants", "sponsored_transactions"] as const)
    assert.throws(() => grexieSaleRemainingAfter({ ...first, source }));
  assert.equal(
    grexieSaleRemainingAfter({
      ...first,
      blockMs: 1n + VESTING_TERM_MS,
      released: 10n * first.released,
      otherCommitted: 700000n * unit,
      requested: 0n,
    }),
    300000n * unit
  );
});
