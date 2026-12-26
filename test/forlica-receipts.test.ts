import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { computeReceiptDigest } from "../src/index.js";

test("eventless v2 and eventful v3 match Fortitude and bind record boundaries", () => {
  const r = {
    tx_hash: Array(32).fill(9),
    block_height: 42,
    tx_index: 3,
    success: true,
    status: "Success",
    fuel_consumed: 123,
    gas_paid: 0,
    base_fee_burned: 0,
    priority_tip: 0,
    deployed_contract: null,
    output: [1],
  };
  const digest = (events?: number[][]) =>
    Buffer.from(computeReceiptDigest({ ...r, events })).toString("hex");
  assert.equal(digest(), "cdc45e285383c752ef4e6ce8440f7d951003096a68c674781f62159a4a6018e1");
  assert.equal(digest([]), digest());
  assert.equal(
    digest([[2, 3], [4]]),
    "7fd086956465f2792544dcde34b2cb6b4a404cde1d3b728c975dd2a60589d532"
  );
  assert.notEqual(digest([[2], [3, 4]]), digest([[2, 3], [4]]));
  for (const invalid of [[[]], [[256]], [[-1]], [Array(4097).fill(1)], Array(65).fill([1])]) {
    assert.throws(() => digest(invalid));
  }
});

test("bundled standard FRC contracts use --storage slots and private FRCs omit caller-tag", () => {
  const contractsDir = path.resolve(import.meta.dirname, "../../contracts");
  for (const name of ["FRC34", "FRC734", "FRC3455", "FRC2634", "FRC4634", "FRC20"]) {
    const buf = fs.readFileSync(path.join(contractsDir, `${name}.solid`));
    assert.ok(buf.includes(Buffer.from("solid:chain-state/slots@0.1.0")), `${name}.solid must import slots`);
    assert.ok(!buf.includes(Buffer.from("solid:chain-state/kv@0.1.0")), `${name}.solid must not import legacy kv`);
    if (name !== "FRC20") {
      assert.ok(!buf.includes(Buffer.from("caller-tag")), `${name}.solid must not import caller-tag`);
    }
  }
});
